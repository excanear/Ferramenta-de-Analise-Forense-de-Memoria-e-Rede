using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using ForensicCollector.Models;

namespace ForensicCollector.Collectors;

[SupportedOSPlatform("windows")]
public static class NetworkCollector
{
    public static List<ConnectionInfo> CollectConnections()
    {
        var names = ProcessCollector.ListProcesses().ToDictionary(p => p.Key, p => p.Value.Name);
        var list = new List<ConnectionInfo>();

        list.AddRange(ReadTable<MIB_TCPROW_OWNER_PID>(GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_ALL).Select(r =>
            Tcp("IPv4", new IPAddress(r.localAddr), r.localPort, new IPAddress(r.remoteAddr), r.remotePort, r.state, r.owningPid)));
        list.AddRange(ReadTable<MIB_TCP6ROW_OWNER_PID>(GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_ALL).Select(r =>
            Tcp("IPv6", new IPAddress(r.localAddr, r.localScopeId), r.localPort, new IPAddress(r.remoteAddr, r.remoteScopeId), r.remotePort, r.state, r.owningPid)));
        list.AddRange(ReadTable<MIB_UDPROW_OWNER_PID>(GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID).Select(r =>
            Udp("IPv4", new IPAddress(r.localAddr), r.localPort, r.owningPid)));
        list.AddRange(ReadTable<MIB_UDP6ROW_OWNER_PID>(GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID).Select(r =>
            Udp("IPv6", new IPAddress(r.localAddr, r.localScopeId), r.localPort, r.owningPid)));

        foreach (var connection in list)
            connection.ProcessName = names.GetValueOrDefault(connection.Pid, string.Empty);
        return list.OrderBy(c => c.Pid).ThenBy(c => c.LocalPort).ToList();
    }

    private static ConnectionInfo Tcp(string family, IPAddress local, uint localPort, IPAddress remote, uint remotePort, uint state, uint pid) => new()
    {
        Protocol = "TCP",
        AddressFamily = family,
        LocalAddress = local.ToString(),
        LocalPort = Port(localPort),
        RemoteAddress = remote.ToString(),
        // Em uma porta em escuta, o Windows deixa lixo neste campo
        RemotePort = state == (uint)TcpState.Listen ? 0 : Port(remotePort),
        State = ((TcpState)state).ToString(),
        Pid = (int)pid
    };

    private static ConnectionInfo Udp(string family, IPAddress local, uint localPort, uint pid) => new()
    {
        Protocol = "UDP",
        AddressFamily = family,
        LocalAddress = local.ToString(),
        LocalPort = Port(localPort),
        Pid = (int)pid
    };

    private static int Port(uint networkOrder) => (ushort)IPAddress.NetworkToHostOrder((short)networkOrder);

    private delegate int TableReader(IntPtr table, ref int size, bool sort, int family, int tableClass, int reserved);

    private static List<T> ReadTable<T>(TableReader read, int family, int tableClass) where T : struct
    {
        const int ERROR_INSUFFICIENT_BUFFER = 122;
        int size = 0x4000;
        while (true)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                int error = read(buffer, ref size, true, family, tableClass, 0);
                if (error == ERROR_INSUFFICIENT_BUFFER)
                {
                    size += 0x1000; // A tabela pode crescer entre uma chamada e outra
                    continue;
                }
                if (error != 0) throw new Win32Exception(error);

                int count = Marshal.ReadInt32(buffer);
                var rows = new List<T>(count);
                for (int i = 0; i < count; i++)
                    rows.Add(Marshal.PtrToStructure<T>(IntPtr.Add(buffer, 4 + i * Marshal.SizeOf<T>())));
                return rows;
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }

    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;

    private enum TcpState : uint
    {
        Closed = 1, Listen, SynSent, SynReceived, Established, FinWait1, FinWait2, CloseWait, Closing, LastAck, TimeWait, DeleteTcb
    }

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, int reserved);

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedUdpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, int reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public uint localPort;
        public uint remoteAddr;
        public uint remotePort;
        public uint owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDPROW_OWNER_PID
    {
        public uint localAddr;
        public uint localPort;
        public uint owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] localAddr;
        public uint localScopeId;
        public uint localPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] remoteAddr;
        public uint remoteScopeId;
        public uint remotePort;
        public uint state;
        public uint owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_UDP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] localAddr;
        public uint localScopeId;
        public uint localPort;
        public uint owningPid;
    }
}
