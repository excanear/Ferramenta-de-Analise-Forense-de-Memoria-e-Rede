using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using ForensicCollector.Collectors;
using ForensicCollector.Security;

namespace ForensicCollector;

/// <summary>O pacote gravado e o que ficou de fora dele.</summary>
public record CollectionResult(string Path, long Size, string Protection, string? Signer, string? Fingerprint, IReadOnlyList<string> Limitations);

/// <summary>Uma coleta completa, pedida pela linha de comando ou pela interface gráfica.</summary>
public class CollectionJob
{
    public required string OutputPath { get; init; }
    public string Password { get; init; } = string.Empty;
    public PackageFormat.Protection Protection { get; init; } = PackageFormat.Protection.Encrypted;
    public bool ExportJson { get; init; }
    public string? PfxPath { get; init; } // Preenchido = assinar
    public string? PfxPassword { get; init; }
    public EvidenceSelection Selection { get; init; } = new();

    /// <summary>Gera o pacote ou lança uma exceção; nunca grava um pacote diferente do pedido.</summary>
    public CollectionResult Run(Action<string> log, Action<StepProgress>? report = null)
    {
        // Erros de configuração aparecem antes da coleta
        if (Protection != PackageFormat.Protection.None && string.IsNullOrEmpty(Password))
            throw new ArgumentException("Informe uma senha para proteger o pacote.");
        string output = Path.GetFullPath(OutputPath);
        string jsonPath = Path.ChangeExtension(output, ".json");
        if (ExportJson && jsonPath.Equals(output, StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("O pacote não pode ter a extensão .json quando o JSON também é exportado.");
        using X509Certificate2? certificate = PfxPath == null ? null : PackageFormat.LoadCertificate(PfxPath, PfxPassword);
        Directory.CreateDirectory(Path.GetDirectoryName(output)!);

        var evidence = EvidenceCollector.Collect(Selection, log, report);
        byte[] json = JsonSerializer.SerializeToUtf8Bytes(evidence, new JsonSerializerOptions { WriteIndented = true });
        byte[] package = PackageFormat.Pack(json, Password, Protection);
        if (certificate != null) package = PackageFormat.Sign(package, certificate);

        if (ExportJson)
        {
            WriteWhole(jsonPath, json);
            log($"ATENÇÃO: JSON sem criptografia gravado em {jsonPath}");
        }
        WriteWhole(output, package);

        log("Proteção: " + Protection switch
        {
            PackageFormat.Protection.Encrypted => "AES-256-GCM",
            PackageFormat.Protection.Hmac => "HMAC-SHA256, sem criptografia",
            _ => "nenhuma"
        } + (certificate != null ? $"; assinado por {certificate.Subject}" : "; sem assinatura digital"));
        foreach (var limitation in evidence.Limitations) log($"Limitação: {limitation}");
        log($"Pacote gerado: {output} ({package.Length / 1024.0:N1} KB)");
        return new CollectionResult(output, package.Length, Protection.ToString(), certificate?.Subject,
            certificate?.GetCertHashString(HashAlgorithmName.SHA256), evidence.Limitations);
    }

    /// <summary>Grava ao lado e troca no fim: uma interrupção não deixa um arquivo pela metade com o nome final.</summary>
    private static void WriteWhole(string path, byte[] content)
    {
        string partial = path + ".parcial";
        try
        {
            File.WriteAllBytes(partial, content);
            File.Move(partial, path, overwrite: true);
        }
        finally { File.Delete(partial); }
    }
}
