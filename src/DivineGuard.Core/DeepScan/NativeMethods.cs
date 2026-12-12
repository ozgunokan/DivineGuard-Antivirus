using System.Reflection;
using System.Runtime.InteropServices;

namespace DivineGuard.Core.DeepScan;

/// <summary>
/// Derin tarama kütüphanesinin (libclamav, GPLv2 — https://www.clamav.net) C arayüzü.
/// Kütüphane ayrı bir süreç olarak değil, doğrudan servisin içine yüklenir.
/// Bildirimler: clamav.h (1.5). Windows'ta "unsigned long" 32 bittir.
/// </summary>
internal static unsafe partial class NativeMethods
{
    private const string Lib = "libclamav";

    public const uint CL_INIT_DEFAULT = 0;
    public const uint CL_DB_PHISHING = 0x2, CL_DB_PHISHING_URLS = 0x8, CL_DB_BYTECODE = 0x2000;
    public const uint CL_DB_STDOPT = CL_DB_PHISHING | CL_DB_PHISHING_URLS | CL_DB_BYTECODE;
    public const int CL_CLEAN = 0, CL_VIRUS = 1;

    // enum cl_engine_field
    public const int CL_ENGINE_MAX_SCANSIZE = 0, CL_ENGINE_MAX_FILESIZE = 1, CL_ENGINE_DB_VERSION = 8, CL_ENGINE_DB_TIME = 9,
        CL_ENGINE_TMPDIR = 13, CL_ENGINE_CVDCERTSDIR = 37;

    public const uint CL_SCAN_GENERAL_HEURISTICS = 0x4;

    [StructLayout(LayoutKind.Sequential)]
    public struct ScanOptions
    {
        public uint General, Parse, Heuristic, Mail, Dev;
    }

    private static string? s_dir;

    /// <summary>Kütüphanenin klasörünü bildirir (bağımlı DLL'ler de oradan yüklenir). İlk çağrıdan önce bir kez.</summary>
    public static void SetLibraryDirectory(string dir)
    {
        if (s_dir is not null) { s_dir = dir; return; }
        s_dir = dir;
        NativeLibrary.SetDllImportResolver(typeof(NativeMethods).Assembly, (name, _, _) =>
            name == Lib && s_dir is { } d ? NativeLibrary.Load(Path.Combine(d, Lib + ".dll")) : IntPtr.Zero);
    }

    [LibraryImport(Lib)] public static partial int cl_init(uint initoptions);
    [LibraryImport(Lib)] public static partial IntPtr cl_engine_new();
    [LibraryImport(Lib)] public static partial int cl_engine_set_num(IntPtr engine, int field, long num);
    [LibraryImport(Lib)] public static partial long cl_engine_get_num(IntPtr engine, int field, out int err);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] public static partial int cl_engine_set_str(IntPtr engine, int field, string str);
    [LibraryImport(Lib, StringMarshalling = StringMarshalling.Utf8)] public static partial int cl_load(string path, IntPtr engine, ref uint signo, uint dboptions);
    [LibraryImport(Lib)] public static partial int cl_engine_compile(IntPtr engine);
    [LibraryImport(Lib)] public static partial int cl_engine_free(IntPtr engine);
    [LibraryImport(Lib)] public static partial IntPtr cl_retver();
    [LibraryImport(Lib)] public static partial IntPtr cl_strerror(int err);

    [LibraryImport(Lib)] public static partial IntPtr cl_fmap_open_memory(IntPtr start, nuint len);
    [LibraryImport(Lib)] public static partial void cl_fmap_close(IntPtr map);

    [LibraryImport(Lib)]
    public static partial int cl_scanmap_callback(IntPtr map, IntPtr filename, out IntPtr virname, out uint scanned,
        IntPtr engine, ref ScanOptions options, IntPtr context);

    public static string ErrorText(int err) => Marshal.PtrToStringUTF8(cl_strerror(err)) ?? $"hata {err}";
}
