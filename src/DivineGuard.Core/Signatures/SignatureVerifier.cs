using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace DivineGuard.Core.Signatures;

/// <summary>Bir dosyanın dijital imzasının (Authenticode) Windows'a göre geçerli olup olmadığı.</summary>
public sealed record SignatureInfo(bool Trusted, string? Publisher, string Detail);

/// <summary>
/// Windows'un kendi imza doğrulaması (WinVerifyTrust): imza bozulmamış, sertifika zinciri güvenilir bir köke
/// bağlı ve süresi/iptali sorunsuz mu. İptal listesine ulaşılamazsa (çevrimdışı) imza yine geçerli sayılır;
/// sertifika iptal edilmişse geçersizdir.
/// </summary>
public static class SignatureVerifier
{
    private const uint CRYPT_E_NO_REVOCATION_CHECK = 0x80092012;
    private const uint CRYPT_E_REVOCATION_OFFLINE = 0x80092013;
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static SignatureInfo Verify(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        Marshal.StructureToPtr(fileInfo, pFile, false);
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = 2,               // WTD_UI_NONE
            fdwRevocationChecks = 1,      // WTD_REVOKE_WHOLECHAIN
            dwUnionChoice = 1,            // WTD_CHOICE_FILE
            pFile = pFile,
            dwStateAction = 1,            // WTD_STATEACTION_VERIFY
            dwProvFlags = 0x80,           // WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
        };
        var action = GenericVerifyV2;
        try
        {
            uint hr = unchecked((uint)WinVerifyTrust(IntPtr.Zero, ref action, ref data));
            bool trusted = hr == 0 || hr == CRYPT_E_REVOCATION_OFFLINE || hr == CRYPT_E_NO_REVOCATION_CHECK;
            string detail = hr switch
            {
                0 => "imza geçerli",
                CRYPT_E_REVOCATION_OFFLINE or CRYPT_E_NO_REVOCATION_CHECK => "imza geçerli (iptal listesine ulaşılamadı)",
                0x800B0100 => "imzasız",
                0x800B010C => "sertifika iptal edilmiş",
                _ => $"imza geçersiz (0x{hr:X8})",
            };
            return new SignatureInfo(trusted, trusted ? Publisher(path) : null, detail);
        }
        finally
        {
            data.dwStateAction = 2; // WTD_STATEACTION_CLOSE
            WinVerifyTrust(IntPtr.Zero, ref action, ref data);
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pFile);
            Marshal.FreeHGlobal(pFile);
        }
    }

    private static string? Publisher(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // imzalı dosyadan imzalayan sertifikayı almanın tek yolu
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return cert.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException) { return null; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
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
        public IntPtr pFile;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
}
