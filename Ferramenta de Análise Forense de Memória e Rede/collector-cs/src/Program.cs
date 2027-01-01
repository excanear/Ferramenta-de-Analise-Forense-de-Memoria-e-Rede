using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using ForensicCollector.Security;
using ForensicCollector.UI;
using ForensicCollector.Util;

namespace ForensicCollector;

public static class Program
{
    public const string PasswordVariable = "FPKG_PASSWORD";

    private const string Usage = """
        Uso: ForensicCollector <saida.fpkg> <senha> [opções]
             ForensicCollector            (abre a interface gráfica)

        Use - no lugar da senha para lê-la da variável de ambiente FPKG_PASSWORD.

        Opções:
          --no-encrypt           Não criptografa o pacote
          --hmac                 Com --no-encrypt: protege a integridade com HMAC-SHA256
          --sign                 Assina o pacote; exige --pfx
          --pfx <arquivo>        Certificado PFX/P12 com a chave privada
          --pfx-pass <senha>     Senha do certificado
          --json                 Grava também um .json SEM criptografia ao lado do pacote
          --log <arquivo>        Arquivo de log de erros
          --log-level <nível>    off, warn ou info
          -h, --help             Mostra esta ajuda

        Código de saída: 0 = pacote gerado, 1 = uso incorreto, 2 = falha.
        Exemplo: ForensicCollector evidencias.fpkg MinhaSenhaForte!
        """;

    [DllImport("kernel32.dll")]
    private static extern bool FreeConsole();

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            FreeConsole(); // A interface gráfica não precisa da janela de console
            var app = new App();
            app.InitializeComponent();
            return app.Run();
        }

        try { Console.OutputEncoding = Encoding.UTF8; } catch (IOException) { }
        if (args.Contains("--help") || args.Contains("-h"))
        {
            Console.WriteLine(Usage);
            return 0;
        }

        CollectionJob job;
        try { job = ParseArguments(args); }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine($"Erro: {ex.Message}\n\n{Usage}");
            return 1;
        }

        try
        {
            Console.WriteLine("Coletando evidências. Isto pode levar alguns segundos.");
            job.Run(Console.WriteLine);
            return 0;
        }
        catch (Exception ex)
        {
            Logger.Warn("Coleta", ex);
            Console.Error.WriteLine($"Erro: {ex.Message.Trim()}\nNenhum pacote foi concluído.");
            return 2;
        }
    }

    public static CollectionJob ParseArguments(string[] args)
    {
        if (args.Length < 2 || args[0].StartsWith("--") || args[1].StartsWith("--"))
            throw new ArgumentException("Informe o arquivo de saída e a senha.");

        bool noEncrypt = false, hmac = false, sign = false, json = false;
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
            PfxPassword = pfxPassword
        };
    }
}
