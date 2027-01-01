using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using ForensicCollector.Util;
using Microsoft.Win32.SafeHandles;

namespace ForensicCollector.Security;

public enum SignatureStatus
{
    Unknown,   // Não foi possível verificar
    Valid,
    NotSigned,
    Invalid    // Assinado, mas alterado, expirado sem carimbo de tempo ou não confiável
}

public record FileSignature(SignatureStatus Status, string? Publisher);

/// <summary>
/// Verifica a assinatura de executáveis com WinVerifyTrust, inclusive a dos
/// arquivos do Windows, que fica em catálogos separados e não no próprio arquivo.
/// Não acessa a rede: a revogação de certificados não é consultada.
/// </summary>
[SupportedOSPlatform("windows")]
public static class Authenticode
{
    public static FileSignature Verify(string path)
    {
        try
        {
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            uint result = VerifyEmbedded(path, file);
            if (result == 0) return new(SignatureStatus.Valid, EmbeddedPublisher(path));
            if (result is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN)
                return VerifyCatalog(path, file, "SHA256") ?? VerifyCatalog(path, file, null)
                    ?? new(SignatureStatus.NotSigned, null);
            return new(SignatureStatus.Invalid, EmbeddedPublisher(path));
        }
        catch (Exception ex)
        {
            Logger.Warn($"Authenticode {path}", ex);
            return new(SignatureStatus.Unknown, null);
        }
    }

    private static uint VerifyEmbedded(string path, SafeFileHandle file)
    {
        var info = new WINTRUST_FILE_INFO
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(),
            pcwszFilePath = path,
            hFile = file.DangerousGetHandle()
        };
        return VerifyTrust(info, WTD_CHOICE_FILE);
    }

    private static FileSignature? VerifyCatalog(string path, SafeFileHandle file, string? algorithm)
    {
        if (!CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) return null;
        IntPtr catalog = IntPtr.Zero;
        try
        {
            uint size = 0;
            CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, null, 0);
            if (size == 0) return null;
            var hash = new byte[size];
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, hash, 0)) return null;

            catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
            if (catalog == IntPtr.Zero) return null; // Nenhum catálogo cita este arquivo

            var catalogInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
            if (!CryptCATCatalogInfoFromContext(catalog, ref catalogInfo, 0)) return null;

            IntPtr hashPointer = Marshal.AllocHGlobal(hash.Length);
            try
            {
                Marshal.Copy(hash, 0, hashPointer, hash.Length);
                var info = new WINTRUST_CATALOG_INFO
                {
                    cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                    pcwszCatalogFilePath = catalogInfo.wszCatalogFile,
                    pcwszMemberTag = Convert.ToHexString(hash),
                    pcwszMemberFilePath = path,
                    hMemberFile = file.DangerousGetHandle(),
                    pbCalculatedFileHash = hashPointer,
                    cbCalculatedFileHash = size,
                    hCatAdmin = admin
                };
                bool valid = VerifyTrust(info, WTD_CHOICE_CATALOG) == 0;
                return new(valid ? SignatureStatus.Valid : SignatureStatus.Invalid, CatalogPublisher(catalogInfo.wszCatalogFile));
            }
            finally { Marshal.FreeHGlobal(hashPointer); }
        }
        finally
        {
            if (catalog != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
            CryptCATAdminReleaseContext(admin, 0);
        }
    }

    private static uint VerifyTrust<T>(T info, uint choice) where T : struct
    {
        IntPtr infoPointer = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
        try
        {
            Marshal.StructureToPtr(info, infoPointer, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = WTD_UI_NONE,
                dwUnionChoice = choice,
                pInfo = infoPointer,
                dwStateAction = WTD_STATEACTION_VERIFY,
                dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE"); // WINTRUST_ACTION_GENERIC_VERIFY_V2
            uint result = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(new IntPtr(-1), ref action, ref data);
            return result;
        }
        finally
        {
            Marshal.DestroyStructure<T>(infoPointer);
            Marshal.FreeHGlobal(infoPointer);
        }
    }

    private static string? EmbeddedPublisher(string path)
    {
        try
        {
            using var certificate = X509Certificate.CreateFromSignedFile(path);
            return certificate.Subject;
        }
        catch (Exception ex) { Logger.Warn($"Certificado {path}", ex); return null; }
    }

    private static string? CatalogPublisher(string catalogPath)
    {
        try
        {
            var cms = new SignedCms();
            cms.Decode(File.ReadAllBytes(catalogPath));
            return cms.SignerInfos[0].Certificate?.Subject;
        }
        catch (Exception ex) { Logger.Warn($"Catálogo {catalogPath}", ex); return null; }
    }

    private const uint TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;
    private const uint TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003;
    private const uint TRUST_E_NOSIGNATURE = 0x800B0100;
    private const uint WTD_UI_NONE = 2;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pInfo;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    [DllImport("wintrust.dll")]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string? algorithm, IntPtr policy, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeFileHandle file, ref uint size, byte[]? hash, uint flags);

    [DllImport("wintrust.dll")]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, uint size, uint flags, IntPtr previous);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr catalog, ref CATALOG_INFO info, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr catalog, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr admin, uint flags);
}
