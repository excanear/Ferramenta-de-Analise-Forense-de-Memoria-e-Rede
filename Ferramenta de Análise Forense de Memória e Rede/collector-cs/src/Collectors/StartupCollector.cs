using ForensicCollector.Models;
using System.Runtime.Versioning;
using System.IO;

namespace ForensicCollector.Collectors;

[SupportedOSPlatform("windows")]
public static class StartupCollector
{
    public static List<StartupItem> Collect()
    {
        var list = new List<StartupItem>();
        list.AddRange(EnumDir("CurrentUser", Environment.GetFolderPath(Environment.SpecialFolder.Startup)));
        list.AddRange(EnumDir("AllUsers", Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)));
        return list;
    }

    private static IEnumerable<StartupItem> EnumDir(string scope, string? dir)
    {
        var items = new List<StartupItem>();
        if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) return items;
        foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
        {
            if (string.Equals(Path.GetFileName(f), "desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
            items.Add(new StartupItem
            {
                Scope = scope,
                Path = f,
                IsLink = string.Equals(Path.GetExtension(f), ".lnk", StringComparison.OrdinalIgnoreCase)
            });
        }
        return items;
    }
}
