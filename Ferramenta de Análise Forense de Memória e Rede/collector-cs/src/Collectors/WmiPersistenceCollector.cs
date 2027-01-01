using System.Management;
using System.Runtime.Versioning;
using ForensicCollector.Models;

namespace ForensicCollector.Collectors;

[SupportedOSPlatform("windows")]
public static class WmiPersistenceCollector
{
    public static List<WmiSubscription> Collect()
    {
        var scope = new ManagementScope(@"\\.\root\subscription");
        scope.Connect();

        List<T> Query<T>(string query, Func<ManagementBaseObject, T> read)
        {
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery(query));
            return searcher.Get().Cast<ManagementBaseObject>().Select(read).ToList();
        }
        static string Text(ManagementBaseObject mo, string property) => mo[property] as string ?? string.Empty;

        var filters = new Dictionary<string, string>();
        foreach (var (name, query) in Query("SELECT Name, Query FROM __EventFilter", mo => (Text(mo, "Name"), Text(mo, "Query"))))
            filters[name] = query;

        // Consumidores de tipos diferentes podem ter o mesmo nome
        var payloads = new Dictionary<(string Type, string Name), (string Command, string Script)>();
        foreach (var (name, command, exe) in Query("SELECT * FROM CommandLineEventConsumer", mo => (Text(mo, "Name"), Text(mo, "CommandLineTemplate"), Text(mo, "ExecutablePath"))))
            payloads[("CommandLineEventConsumer", name)] = ($"{exe} {command}".Trim(), string.Empty);
        foreach (var (name, script, file) in Query("SELECT * FROM ActiveScriptEventConsumer", mo => (Text(mo, "Name"), Text(mo, "ScriptText"), Text(mo, "ScriptFileName"))))
            payloads[("ActiveScriptEventConsumer", name)] = (file, script);

        return Query("SELECT Filter, Consumer FROM __FilterToConsumerBinding", mo =>
        {
            var (_, filter) = ParseReference(Text(mo, "Filter"));
            var (type, consumer) = ParseReference(Text(mo, "Consumer"));
            var payload = payloads.GetValueOrDefault((type, consumer), (string.Empty, string.Empty));
            return new WmiSubscription
            {
                FilterName = filter,
                FilterQuery = filters.GetValueOrDefault(filter, string.Empty),
                ConsumerName = consumer,
                ConsumerType = type,
                CommandLine = payload.Item1,
                ScriptText = payload.Item2
            };
        });
    }

    /// <summary>Separa \\PC\root\subscription:Tipo.Name="nome" em tipo e nome.</summary>
    public static (string Type, string Name) ParseReference(string reference)
    {
        const string marker = ".Name=\"";
        int index = reference.IndexOf(marker, StringComparison.Ordinal);
        if (index < 0) return (string.Empty, reference);
        string type = reference[..index];
        type = type[(type.LastIndexOf(':') + 1)..];
        string name = reference[(index + marker.Length)..].TrimEnd('"');
        return (type, name.Replace("\\\"", "\"").Replace("\\\\", "\\"));
    }
}
