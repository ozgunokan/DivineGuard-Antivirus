using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace DivineGuard.Core.AppControl;

/// <summary>
/// Windows App Control'ün "Hash" kurallarında kullandığı Authenticode özetleri (SHA-1 ve SHA-256).
/// Program (PE) dosyalarında imza alanı ve sağlama toplamı hariç tutulur; MSI gibi dosyalarda kendi biçimine göre hesaplanır.
/// Windows'un kendi aracıyla (New-CIPolicyRule -Level Hash) birebir aynı değeri verir; o araç dosya başına ~13 sn
/// sürdüğü için doğrudan Windows API'si kullanılır (milisaniyeler).
/// </summary>
public static class AuthenticodeHash
{
    public sealed record Result(string Sha1, string Sha256);

    public static Result Compute(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        return Compute(fs.SafeFileHandle);
    }

    public static Result Compute(SafeFileHandle file) => new(Compute(file, "SHA1"), Compute(file, "SHA256"));

    private static string Compute(SafeFileHandle file, string alg)
    {
        if (!CryptCATAdminAcquireContext2(out var ctx, IntPtr.Zero, alg, IntPtr.Zero, 0))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Özet bağlamı açılamadı.");
        try
        {
            int size = 0;
            CryptCATAdminCalcHashFromFileHandle2(ctx, file, ref size, null, 0); // gereken boyutu öğren
            if (size <= 0) throw new Win32Exception(Marshal.GetLastWin32Error(), "Özet hesaplanamadı.");
            var buf = new byte[size];
            if (!CryptCATAdminCalcHashFromFileHandle2(ctx, file, ref size, buf, 0))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Özet hesaplanamadı.");
            return Convert.ToHexString(buf, 0, size);
        }
        finally { CryptCATAdminReleaseContext(ctx, 0); }
    }

    /// <summary>App Control'ün denetlediği dosya mı: program/kitaplık (MZ…PE başlığı) veya Windows Installer paketi.</summary>
    public static bool IsControlledFile(string path)
    {
        var ext = Path.GetExtension(path);
        if (ext.Equals(".msi", StringComparison.OrdinalIgnoreCase) || ext.Equals(".msp", StringComparison.OrdinalIgnoreCase))
            return true;
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1);
            Span<byte> head = stackalloc byte[64];
            if (fs.Read(head) < 64 || head[0] != 'M' || head[1] != 'Z') return false;
            int peOffset = BitConverter.ToInt32(head[0x3c..]);
            if (peOffset <= 0 || peOffset > fs.Length - 4) return false;
            fs.Position = peOffset;
            Span<byte> sig = stackalloc byte[4];
            return fs.Read(sig) == 4 && sig[0] == 'P' && sig[1] == 'E' && sig[2] == 0 && sig[3] == 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return false; }
    }

    [DllImport("wintrust.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr ctx, IntPtr subsystem, string hashAlg, IntPtr policy, uint flags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr ctx, SafeFileHandle file, ref int size, byte[]? hash, uint flags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr ctx, uint flags);
}
