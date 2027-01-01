using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace ForensicCollector.Security;

/// <summary>
/// Pacote .fpkg, versão 2 (inteiros em little-endian):
///   cabeçalho de 38 bytes: "FPKG" | versão (1) | proteção (1) | salt (16) | nonce (12) | tamanho do conteúdo (4)
///   conteúdo: JSON cifrado + tag GCM, ou JSON + HMAC, ou só o JSON
///   opcional: tamanho (4) | assinatura CMS destacada, feita sobre tudo o que vem antes
/// O cabeçalho também é autenticado pelo GCM e pelo HMAC.
/// </summary>
public static class PackageFormat
{
    public const byte Version = 2;
    public const int HeaderSize = 38;
    public const int Iterations = 100_000;

    public enum Protection : byte { None = 0, Encrypted = 1, Hmac = 2 }

    public static byte[] Pack(byte[] json, string password, Protection protection)
    {
        if (protection != Protection.None && string.IsNullOrEmpty(password))
            throw new ArgumentException("Informe uma senha para proteger o pacote.");

        int trailer = protection switch { Protection.Encrypted => 16, Protection.Hmac => 32, _ => 0 };
        var package = new byte[HeaderSize + json.Length + trailer];
        var header = package.AsSpan(0, HeaderSize);
        var body = package.AsSpan(HeaderSize, json.Length);
        var tag = package.AsSpan(HeaderSize + json.Length);

        Encoding.ASCII.GetBytes("FPKG", header);
        header[4] = Version;
        header[5] = (byte)protection;
        if (protection != Protection.None) RandomNumberGenerator.Fill(header.Slice(6, 28)); // Salt e nonce
        BinaryPrimitives.WriteInt32LittleEndian(header[34..], json.Length + trailer);

        if (protection == Protection.Encrypted)
        {
            using var aes = new AesGcm(DeriveKey(password, header.Slice(6, 16)), 16);
            aes.Encrypt(header.Slice(22, 12), json, body, tag, header);
        }
        else
        {
            json.CopyTo(body);
            if (protection == Protection.Hmac)
                HMACSHA256.HashData(DeriveKey(password, header.Slice(6, 16)), package.AsSpan(0, HeaderSize + json.Length), tag);
        }
        return package;
    }

    public static X509Certificate2 LoadCertificate(string pfxPath, string? password)
    {
        // EphemeralKeySet: a chave privada não é gravada no computador analisado
        var certificate = new X509Certificate2(File.ReadAllBytes(pfxPath), password, X509KeyStorageFlags.EphemeralKeySet);
        if (!certificate.HasPrivateKey)
            throw new CryptographicException("O PFX não contém a chave privada.");
        return certificate;
    }

    public static byte[] Sign(byte[] package, X509Certificate2 certificate)
    {
        var cms = new SignedCms(new ContentInfo(package), detached: true);
        var signer = new CmsSigner(certificate) { IncludeOption = X509IncludeOption.EndCertOnly };
        signer.SignedAttributes.Add(new Pkcs9SigningTime());
        cms.ComputeSignature(signer);
        byte[] signature = cms.Encode();

        var result = new byte[package.Length + 4 + signature.Length];
        package.CopyTo(result, 0);
        BinaryPrimitives.WriteInt32LittleEndian(result.AsSpan(package.Length), signature.Length);
        signature.CopyTo(result, package.Length + 4);
        return result;
    }

    private static byte[] DeriveKey(string password, ReadOnlySpan<byte> salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
}
