using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using ForensicCollector.Collectors;
using ForensicCollector.Security;
using ForensicCollector.Util;

namespace ForensicCollector;

public static class Program
{
    public const string PasswordVariable = "FPKG_PASSWORD";
    public const string PfxPasswordVariable = "FPKG_PFX_PASSWORD";

    private const string Usage = """
        Uso: ForensicCollector <saida.fpkg> <senha> [opções]

        Para usar com janelas, abra o DFIR Forensics Toolkit, que chama este programa.

        Use - no lugar da senha para lê-la da variável de ambiente FPKG_PASSWORD.

        Opções:
          --no-encrypt           Não criptografa o pacote
          --hmac                 Com --no-encrypt: protege a integridade com HMAC-SHA256
          --sign                 Assina o pacote; exige --pfx
          --pfx <arquivo>        Certificado PFX/P12 com a chave privada
          --pfx-pass <senha>     Senha do certificado; use - para lê-la de FPKG_PFX_PASSWORD
          --only <itens>         Coleta só estes itens, separados por vírgula: processes,
                                 connections, registry, tasks, wmi, startup, ifeo, appinit
          --json                 Grava também um .json SEM criptografia ao lado do pacote
          --progress-json        Informa o andamento em JSON, um objeto por linha
          --log <arquivo>        Arquivo de log de erros
          --log-level <nível>    off, warn ou info
          -h, --help             Mostra esta ajuda

        Código de saída: 0 = pacote gerado, 1 = uso incorreto, 2 = falha.
        Exemplo: ForensicCollector evidencias.fpkg MinhaSenhaForte!
        """;

    [DllImport("kernel32.dll")]
    private static extern uint GetConsoleProcessList(uint[] processes, uint count);

    public static int Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch (IOException) { }
        if (args.Length == 0)
        {
            Console.Error.WriteLine(Usage);
            // Aberto com dois cliques, o console é só deste programa e sumiria antes da leitura
            if (!Console.IsInputRedirected && GetConsoleProcessList(new uint[1], 1) == 1)
            {
                Console.Error.Write("\nPressione uma tecla para fechar.");
                Console.ReadKey(true);
            }
            return 1;
        }
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine(Usage);
            return 0;
        }

        bool progressJson = args.Contains("--progress-json");
        CollectionJob job;
        try { job = ParseArguments(args); }
        catch (ArgumentException ex)
        {
            if (progressJson) WriteJson(new { @event = "error", message = ex.Message });
            else Console.Error.WriteLine($"Erro: {ex.Message}\n\n{Usage}");
            return 1;
        }

        try
        {
            if (progressJson)
            {
                var result = job.Run(_ => { }, step => WriteJson(new { @event = "step", step.Step, step.State, step.Text, step.Ms }));
                WriteJson(new { @event = "package", result.Path, result.Size, result.Protection, result.Signer, result.Fingerprint, result.Limitations });
                return 0;
            }
            Console.WriteLine("Coletando evidências. Isto pode levar alguns segundos.");
            job.Run(Console.WriteLine);
            return 0;
        }
        catch (Exception ex)
        {
            Logger.Warn("Coleta", ex);
            if (progressJson) WriteJson(new { @event = "error", message = ex.Message.Trim() });
            else Console.Error.WriteLine($"Erro: {ex.Message.Trim()}\nNenhum pacote foi concluído.");
            return 2;
        }
    }

    private static readonly JsonSerializerOptions ProgressOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static void WriteJson(object value)
    {
        Console.Out.WriteLine(JsonSerializer.Serialize(value, ProgressOptions));
        Console.Out.Flush();
    }

    public static CollectionJob ParseArguments(string[] args)
    {
        if (args.Length < 2 || args[0].StartsWith("--") || args[1].StartsWith("--"))
            throw new ArgumentException("Informe o arquivo de saída e a senha.");

        bool noEncrypt = false, hmac = false, sign = false, json = false;
        var selection = new EvidenceSelection();
        string? pfx = null, pfxPassword = null, log = null, logLevel = null;
        for (int i = 2; i < args.Length; i++)
        {
            string option = args[i];
            string Next() => ++i < args.Length ? args[i] : throw new ArgumentException($"Falta o valor de {option}.");
            switch (option)
            {
                case "--no-encrypt": noEncrypt = true; break;
                case "--hmac": hmac = true; break;
                case "--sign": sign = true; break;
                case "--json": json = true; break;
                case "--pfx": pfx = Next(); break;
                case "--pfx-pass": pfxPassword = Next(); break;
                case "--only": selection = ParseSelection(Next()); break;
                case "--progress-json": break; // Lida no Main
                case "--log": log = Next(); break;
                case "--log-level": logLevel = Next(); break;
                default: throw new ArgumentException($"Opção desconhecida: {option}");
            }
        }
        if (sign && pfx == null) throw new ArgumentException("--sign exige --pfx <arquivo>.");
        if (pfx != null && !sign) throw new ArgumentException("--pfx só tem efeito com --sign.");
        if (pfx != null && !File.Exists(pfx)) throw new ArgumentException($"PFX não encontrado: {pfx}");
        if (logLevel is not (null or "off" or "warn" or "info")) throw new ArgumentException("--log-level aceita off, warn ou info.");

        string password = args[1];
        if (password == "-")
            password = Environment.GetEnvironmentVariable(PasswordVariable)
                ?? throw new ArgumentException($"A variável de ambiente {PasswordVariable} não está definida.");
        if (pfxPassword == "-")
            pfxPassword = Environment.GetEnvironmentVariable(PfxPasswordVariable)
                ?? throw new ArgumentException($"A variável de ambiente {PfxPasswordVariable} não está definida.");
        Logger.Configure(log, logLevel);

        return new CollectionJob
        {
            OutputPath = args[0],
            Password = password,
            // O AES-GCM já garante a integridade, então --hmac só muda o pacote aberto
            Protection = !noEncrypt ? PackageFormat.Protection.Encrypted
                : hmac ? PackageFormat.Protection.Hmac : PackageFormat.Protection.None,
            ExportJson = json,
            PfxPath = pfx,
            PfxPassword = pfxPassword,
            Selection = selection
        };
    }

    private static EvidenceSelection ParseSelection(string list)
    {
        string[] known = { "processes", "connections", "registry", "tasks", "wmi", "startup", "ifeo", "appinit" };
        var chosen = list.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (chosen.Length == 0) throw new ArgumentException("--only exige ao menos um item.");
        if (chosen.FirstOrDefault(c => !known.Contains(c)) is { } unknown) throw new ArgumentException($"Item desconhecido em --only: {unknown}");
        bool Has(string item) => chosen.Contains(item);
        return new(Has("processes"), Has("connections"), Has("registry"), Has("tasks"), Has("wmi"), Has("startup"), Has("ifeo"), Has("appinit"));
    }
}
