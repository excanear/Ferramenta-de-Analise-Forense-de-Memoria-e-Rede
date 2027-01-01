using System.Runtime.Versioning;
using ForensicCollector.Models;
using ForensicCollector.Util;
using Microsoft.Win32;

namespace ForensicCollector.Collectors;

[SupportedOSPlatform("windows")]
public static class RegistryCollector
{
    private const string CurrentVersion = @"Software\Microsoft\Windows\CurrentVersion";

    public static RegistryInfo CollectPersistence(List<string> limitations)
    {
        var info = new RegistryInfo();
        foreach (var key in new[] { "Run", "RunOnce" })
        {
            CollectRunKey(info.RunKeys, RegistryHive.LocalMachine, RegistryView.Registry64, $@"{CurrentVersion}\{key}", $@"{CurrentVersion}\{key}");
            // Programas de 32 bits têm uma chave própria em HKLM
            CollectRunKey(info.RunKeys, RegistryHive.LocalMachine, RegistryView.Registry32, $@"{CurrentVersion}\{key}",
                $@"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\{key}");
            CollectRunKey(info.RunKeys, RegistryHive.CurrentUser, RegistryView.Default, $@"{CurrentVersion}\{key}", $@"{CurrentVersion}\{key}");
        }

        int failures = 0;
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var services = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        foreach (var name in services?.GetSubKeyNames() ?? Array.Empty<string>())
        {
            try
            {
                using var key = services!.OpenSubKey(name);
                if (key == null) continue;
                info.Services.Add(new ServiceEntry
                {
                    Name = name,
                    ImagePath = key.GetValue("ImagePath")?.ToString() ?? string.Empty,
                    StartType = key.GetValue("Start") is int start ? start : -1 // -1 = não informado (0 é Boot)
                });
            }
            catch (Exception ex) { failures++; Logger.Warn($"Serviço {name}", ex); }
        }
        if (failures > 0) limitations.Add($"Registro: {failures} serviços não puderam ser lidos.");
        return info;
    }

    private static void CollectRunKey(List<RunKeyEntry> entries, RegistryHive hive, RegistryView view, string path, string shownPath)
    {
        using var baseKey = RegistryKey.OpenBaseKey(hive, view);
        using var key = baseKey.OpenSubKey(path);
        foreach (var name in key?.GetValueNames() ?? Array.Empty<string>())
            entries.Add(new RunKeyEntry
            {
                Hive = hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU",
                KeyPath = shownPath,
                Name = name,
                Value = key!.GetValue(name)?.ToString() ?? string.Empty
            });
    }
}
