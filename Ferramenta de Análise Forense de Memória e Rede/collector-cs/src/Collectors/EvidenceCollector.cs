using System.Diagnostics;
using System.Security.Principal;
using ForensicCollector.Models;
using ForensicCollector.Util;

namespace ForensicCollector.Collectors;

/// <summary>Quais evidências coletar.</summary>
public record EvidenceSelection(
    bool Processes = true, bool Connections = true, bool Registry = true, bool Tasks = true,
    bool Wmi = true, bool Startup = true, bool Ifeo = true, bool AppInit = true);

/// <summary>Andamento de um item da coleta. State: start, done, failed ou skipped.</summary>
public record StepProgress(string Step, string State, string? Text = null, long Ms = 0);

/// <summary>Executa a coleta. Usado pela linha de comando e pela interface gráfica.</summary>
public static class EvidenceCollector
{
    public static EvidencePackage Collect(EvidenceSelection selection, Action<string> log, Action<StepProgress>? report = null)
    {
        var evidence = new EvidencePackage
        {
            TimestampUtc = DateTime.UtcNow,
            SystemInfo = new SystemInfo
            {
                Hostname = Environment.MachineName,
                Username = Environment.UserName,
                OsVersion = Environment.OSVersion.VersionString,
                IsElevated = IsElevated()
            }
        };
        var limits = evidence.Limitations;
        if (!evidence.SystemInfo.IsElevated)
            limits.Add("Coleta sem privilégios de administrador: processos, tarefas e assinaturas WMI protegidos podem faltar.");

        // Uma falha em um item não interrompe os demais, mas fica registrada no pacote
        void Step(bool enabled, string id, string name, Func<string> collect)
        {
            if (!enabled)
            {
                limits.Add($"{name}: não coletado, desmarcado pelo operador.");
                log($"{name}: desmarcado");
                report?.Invoke(new(id, "skipped"));
                return;
            }
            report?.Invoke(new(id, "start"));
            var clock = Stopwatch.StartNew();
            try
            {
                string text = collect();
                log($"{name}: {text}");
                report?.Invoke(new(id, "done", text, clock.ElapsedMilliseconds));
            }
            catch (Exception ex)
            {
                Logger.Warn(name, ex);
                limits.Add($"{name}: falha na coleta ({ex.Message.Trim()}).");
                log($"{name}: FALHA - {ex.Message.Trim()}");
                report?.Invoke(new(id, "failed", ex.Message.Trim(), clock.ElapsedMilliseconds));
            }
        }

        Step(selection.Processes, "processes", "Processos", () =>
        {
            evidence.Processes = ProcessCollector.CollectProcesses(limits);
            return $"{evidence.Processes.Count} coletados";
        });
        Step(selection.Connections, "connections", "Conexões de rede", () =>
        {
            evidence.Connections = NetworkCollector.CollectConnections();
            return $"{evidence.Connections.Count} coletadas";
        });
        Step(selection.Registry, "registry", "Registro", () =>
        {
            evidence.Registry = RegistryCollector.CollectPersistence(limits);
            return $"{evidence.Registry.RunKeys.Count} chaves Run e {evidence.Registry.Services.Count} serviços";
        });
        Step(selection.Tasks, "tasks", "Tarefas agendadas", () =>
        {
            evidence.ScheduledTasks = ScheduledTaskCollector.Collect(limits);
            return $"{evidence.ScheduledTasks.Count} ações coletadas";
        });
        Step(selection.Wmi, "wmi", "Assinaturas WMI", () =>
        {
            evidence.WmiSubscriptions = WmiPersistenceCollector.Collect();
            return $"{evidence.WmiSubscriptions.Count} coletadas";
        });
        Step(selection.Startup, "startup", "Itens de inicialização", () =>
        {
            evidence.StartupItems = StartupCollector.Collect();
            return $"{evidence.StartupItems.Count} coletados";
        });
        Step(selection.Ifeo, "ifeo", "IFEO", () =>
        {
            evidence.IfeoEntries = IfeoCollector.Collect(limits);
            return $"{evidence.IfeoEntries.Count} entradas";
        });
        Step(selection.AppInit, "appinit", "AppInit_DLLs", () =>
        {
            evidence.AppInit = AppInitCollector.Collect();
            return evidence.AppInit.LoadAppInitDlls ? "habilitado" : "desabilitado";
        });
        return evidence;
    }

    private static bool IsElevated()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
