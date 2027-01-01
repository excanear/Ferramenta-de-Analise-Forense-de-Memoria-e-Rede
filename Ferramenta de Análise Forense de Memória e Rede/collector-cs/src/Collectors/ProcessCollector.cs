using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using ForensicCollector.Models;
using ForensicCollector.Security;
using ForensicCollector.Util;

namespace ForensicCollector.Collectors;

[SupportedOSPlatform("windows")]
public static class ProcessCollector
{
    public static List<ProcessInfo> CollectProcesses(List<string> limitations)
    {
        var withWindows = GetPidsWithWindows();
        var wmi = QueryWmi(limitations);
        var files = new Dictionary<string, FileDetails>(StringComparer.OrdinalIgnoreCase);

        var list = new List<ProcessInfo>();
        foreach (var (pid, listed) in ListProcesses())
        {
            var info = new ProcessInfo
            {
                Pid = pid,
                Name = listed.Name,
                ParentPid = listed.ParentPid,
                Path = pid > 4 ? GetImagePath(pid) : null, // 0 e 4 são o próprio kernel
                HasWindow = withWindows.Contains(pid),
                CommandLine = wmi.GetValueOrDefault(pid)
            };
            AddFileDetails(info, files);
            list.Add(info);
        }

        foreach (int pid in FindHiddenProcesses())
        {
            var path = GetImagePath(pid);
            var info = new ProcessInfo
            {
                Pid = pid,
                Name = path != null ? System.IO.Path.GetFileNameWithoutExtension(path) : "(desconhecido)",
                Path = path,
                IsHiddenCandidate = true
            };
            AddFileDetails(info, files);
            list.Add(info);
        }

        int withoutPath = list.Count(p => p.Path == null && p.Pid > 4);
        if (withoutPath > 0)
            limitations.Add($"Processos: {withoutPath} de {list.Count} sem caminho, hash e assinatura (acesso negado ou processo protegido).");
        return list.OrderBy(p => p.Pid).ToList();
    }

    /// <summary>
    /// PIDs que existem para o kernel mas não aparecem na lista de processos, como
    /// fazem rootkits que filtram a listagem. Só conta quem está vivo e ausente das
    /// listas tiradas antes e depois, para não confundir com processos que abriram
    /// ou fecharam durante a busca.
    /// </summary>
    public static List<int> FindHiddenProcesses()
    {
        var before = ListProcesses();
        int last = Math.Max(0x10000, before.Keys.Max() + 0x4000);
        var suspects = new List<int>();
        for (int pid = 8; pid <= last; pid += 4) // PIDs são múltiplos de 4
            if (!before.ContainsKey(pid) && IsRunning(pid))
                suspects.Add(pid);

        if (suspects.Count == 0) return suspects;
        Thread.Sleep(200);
        var after = ListProcesses();
        return suspects.Where(pid => !after.ContainsKey(pid) && IsRunning(pid)).ToList();
    }

    private static bool IsRunning(int pid)
    {
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, false, pid);
        if (handle == IntPtr.Zero) return false;
        try { return WaitForSingleObject(handle, 0) == WAIT_TIMEOUT; } // Sinalizado = já terminou
        finally { CloseHandle(handle); }
    }

    /// <summary>Lista de processos do kernel (NtQuerySystemInformation).</summary>
    public static Dictionary<int, (string Name, int ParentPid)> ListProcesses()
    {
        const int SystemProcessInformation = 5;
        const int STATUS_INFO_LENGTH_MISMATCH = unchecked((int)0xC0000004);
        int size = 0x80000;
        while (true)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int status = NtQuerySystemInformation(SystemProcessInformation, buffer, size, out int needed);
                if (status == STATUS_INFO_LENGTH_MISMATCH)
                {
                    size = Math.Max(size * 2, needed + 0x10000);
                    continue;
                }
                if (status != 0)
                    throw new Win32Exception($"NtQuerySystemInformation falhou: 0x{status:X8}");

                var result = new Dictionary<int, (string, int)>();
                IntPtr current = buffer;
                while (true)
                {
                    var entry = Marshal.PtrToStructure<SYSTEM_PROCESS_INFORMATION>(current);
                    int pid = (int)entry.UniqueProcessId;
                    string name = pid == 0 ? "Idle"
                        : entry.ImageName.Buffer == IntPtr.Zero ? "(sem nome)"
                        : Marshal.PtrToStringUni(entry.ImageName.Buffer, entry.ImageName.Length / 2);
                    result[pid] = (name, (int)entry.InheritedFromUniqueProcessId);
                    if (entry.NextEntryOffset == 0) return result;
                    current = IntPtr.Add(current, (int)entry.NextEntryOffset);
                }
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }

    private static Dictionary<int, string?> QueryWmi(List<string> limitations)
    {
        var commands = new Dictionary<int, string?>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT ProcessId, CommandLine FROM Win32_Process");
            foreach (ManagementObject mo in searcher.Get())
                using (mo)
                    commands[Convert.ToInt32(mo["ProcessId"] ?? 0)] = mo["CommandLine"] as string;
        }
        catch (Exception ex)
        {
            Logger.Warn("WMI Win32_Process", ex);
            limitations.Add($"Processos: linhas de comando não coletadas ({ex.Message.Trim()}).");
        }
        return commands;
    }

    private record FileDetails(string? Sha256, FileSignature Signature);

    private static void AddFileDetails(ProcessInfo info, Dictionary<string, FileDetails> cache)
    {
        if (info.Path == null) return;
        if (!cache.TryGetValue(info.Path, out var details))
        {
            string? hash = null;
            try
            {
                using var stream = new FileStream(info.Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                hash = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
            }
            catch (Exception ex) { Logger.Warn($"SHA256 {info.Path}", ex); }
            details = new FileDetails(hash, Authenticode.Verify(info.Path));
            cache[info.Path] = details;
        }
        info.Sha256 = details.Sha256;
        info.SignatureStatus = details.Signature.Status.ToString();
        info.IsSigned = details.Signature.Status == SignatureStatus.Valid;
        info.Publisher = details.Signature.Publisher;
    }

    private static string? GetImagePath(int pid)
    {
        // Este acesso funciona sem administrador para quase todos os processos
        IntPtr handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var path = new StringBuilder(32768);
            int size = path.Capacity;
            return QueryFullProcessImageName(handle, 0, path, ref size) ? path.ToString() : null;
        }
        finally { CloseHandle(handle); }
    }

    private static HashSet<int> GetPidsWithWindows()
    {
        var set = new HashSet<int>();
        EnumWindows((hWnd, _) =>
        {
            if (!IsWindowVisible(hWnd)) return true;
            GetWindowThreadProcessId(hWnd, out uint pid);
            if (pid != 0) set.Add((int)pid);
            return true;
        }, IntPtr.Zero);
        return set;
    }

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const uint SYNCHRONIZE = 0x100000;
    private const uint WAIT_TIMEOUT = 0x102;

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    // Só os campos iniciais; o restante não é usado
    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_PROCESS_INFORMATION
    {
        public uint NextEntryOffset;
        public uint NumberOfThreads;
        public long WorkingSetPrivateSize;
        public uint HardFaultCount;
        public uint NumberOfThreadsHighWatermark;
        public ulong CycleTime;
        public long CreateTime;
        public long UserTime;
        public long KernelTime;
        public UNICODE_STRING ImageName;
        public int BasePriority;
        public IntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(int infoClass, IntPtr info, int length, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder path, ref int size);

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowsProc callback, IntPtr lParam);

    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
}
