using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Xml.Linq;
using ForensicCollector.Models;
using ForensicCollector.Util;

namespace ForensicCollector.Collectors;

/// <summary>
/// Lê as tarefas pela API do Agendador. Ela funciona sem administrador, ao
/// contrário da pasta System32\Tasks, e mostra o que o usuário pode ver.
/// </summary>
[SupportedOSPlatform("windows")]
public static class ScheduledTaskCollector
{
    private const int TASK_ENUM_HIDDEN = 1;

    /// <summary>Uma entrada por programa executado; tarefas sem programa também entram.</summary>
    public static List<ScheduledTaskEntry> Collect(List<string> limitations)
    {
        var type = Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!;
        dynamic service = Activator.CreateInstance(type)!;
        try
        {
            service.Connect();
            var entries = new List<ScheduledTaskEntry>();
            int failures = 0;
            CollectFolder(service.GetFolder("\\"), entries, ref failures);
            if (failures > 0)
                limitations.Add($"Tarefas agendadas: {failures} não puderam ser lidas.");
            return entries;
        }
        finally { Marshal.FinalReleaseComObject(service); }
    }

    private static void CollectFolder(dynamic folder, List<ScheduledTaskEntry> entries, ref int failures)
    {
        try
        {
            foreach (dynamic task in folder.GetTasks(TASK_ENUM_HIDDEN))
            {
                try { entries.AddRange(Parse((string)task.Path, (string)task.Name, (bool)task.Enabled, (string)task.Xml)); }
                catch (Exception ex) { failures++; Logger.Warn("Tarefa agendada", ex); }
            }
            foreach (dynamic child in folder.GetFolders(0))
                CollectFolder(child, entries, ref failures);
        }
        catch (Exception ex) { failures++; Logger.Warn("Pasta de tarefas", ex); }
    }

    public static List<ScheduledTaskEntry> Parse(string path, string name, bool enabled, string xml)
    {
        // O XML usa um namespace; aqui só importa o nome local dos elementos
        var actions = XDocument.Parse(xml).Descendants().Where(e => e.Name.LocalName == "Exec").Select(exec =>
        {
            string Value(string element) =>
                exec.Elements().FirstOrDefault(e => e.Name.LocalName == element)?.Value.Trim() ?? string.Empty;
            return (Command: Environment.ExpandEnvironmentVariables(Value("Command")), Arguments: Value("Arguments"));
        }).ToList();
        if (actions.Count == 0) actions.Add((string.Empty, string.Empty)); // Só aciona componentes COM

        return actions.Select(a => new ScheduledTaskEntry
        {
            TaskPath = path,
            Name = name,
            Enabled = enabled,
            ExecPath = a.Command,
            Arguments = a.Arguments
        }).ToList();
    }
}
