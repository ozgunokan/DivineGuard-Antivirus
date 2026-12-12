using System.Diagnostics;
using System.IO.MemoryMappedFiles;
using System.Runtime.InteropServices;
using static DivineGuard.Core.DeepScan.NativeMethods;

namespace DivineGuard.Core.DeepScan;

/// <summary>Hafif: yalnızca güncel tehdit imzaları (az bellek). Tam: eski zararlı arşivi de dahil.</summary>
public enum DeepScanMode { Light, Full }

public enum DeepVerdict { Clean, Infected, Error }

public sealed record DeepResult(DeepVerdict Verdict, string? ThreatName = null, string? Error = null);

/// <summary>
/// DivineGuard'ın derin tarama motoru: libclamav'ı süreç içinde çalıştırır. İmzaları yükler, derler ve
/// dosyaları açık bir akış üzerinden tarar (motor dosyayı kendisi açmaz; böylece dosyayı kim açtıysa onun
/// yetkisiyle okunur). Aynı anda birçok tarama yapılabilir; imzalar yenilenirken taramalar kısa süre bekler.
/// </summary>
public sealed unsafe class DeepScanEngine : IDisposable
{
    private static readonly object s_initLock = new();
    private static bool s_initialized;

    private readonly ReaderWriterLockSlim _lock = new();
    private readonly string _libDir;
    private IntPtr _engine;

    public DeepScanEngine(string libDir)
    {
        _libDir = libDir;
        lock (s_initLock)
        {
            if (!s_initialized)
            {
                NativeMethods.SetLibraryDirectory(libDir);
                int rc = cl_init(CL_INIT_DEFAULT);
                if (rc != CL_CLEAN) throw new InvalidOperationException("Derin tarama motoru başlatılamadı: " + ErrorText(rc));
                s_initialized = true;
            }
        }
    }

    public bool IsLoaded => _engine != IntPtr.Zero;
    public uint SignatureCount { get; private set; }
    public uint DatabaseVersion { get; private set; }
    public DateTimeOffset? DatabaseTime { get; private set; }
    public DeepScanMode Mode { get; private set; }
    public TimeSpan LoadTime { get; private set; }
    public static string? LibraryVersion => s_initialized ? Marshal.PtrToStringUTF8(cl_retver()) : null;

    /// <summary>İmza dosyalarının hangilerinin yükleneceği. Güncel tehditler daily, eski arşiv main'dedir.</summary>
    public static IReadOnlyList<string> DatabaseFiles(string dbDir, DeepScanMode mode)
    {
        if (!Directory.Exists(dbDir)) return [];
        string[] wanted = mode == DeepScanMode.Full ? ["main", "daily", "bytecode"] : ["daily", "bytecode"];
        var list = new List<string>();
        foreach (var name in wanted)
        {
            // freshclam fark güncellemelerinden sonra .cvd yerine .cld bırakabilir; hangisi varsa (yenisi) onu al.
            var pick = new[] { ".cld", ".cvd" }.Select(ext => Path.Combine(dbDir, name + ext)).Where(File.Exists)
                .OrderByDescending(File.GetLastWriteTimeUtc).FirstOrDefault();
            if (pick is not null) list.Add(pick);
        }
        return list;
    }

    /// <summary>
    /// İmzaları yükler ve eskisinin yerine geçirir. Bellek iki katına çıkmasın diye önce eski imzalar bırakılır;
    /// yükleme sürerken (birkaç saniye) gelen taramalar bekler.
    /// </summary>
    public void Load(string dbDir, DeepScanMode mode, string tempDir)
    {
        var files = DatabaseFiles(dbDir, mode);
        if (!files.Any(f => Path.GetFileName(f).StartsWith("daily", StringComparison.OrdinalIgnoreCase)))
            throw new FileNotFoundException("Derin tarama imzaları bulunamadı: " + dbDir);

        var sw = Stopwatch.StartNew();
        _lock.EnterWriteLock();
        try
        {
            FreeEngine();
            var e = cl_engine_new();
            if (e == IntPtr.Zero) throw new OutOfMemoryException("Derin tarama motoru oluşturulamadı.");
            try
            {
                Check(cl_engine_set_num(e, CL_ENGINE_MAX_FILESIZE, 512L * 1024 * 1024), "boyut sınırı");
                Check(cl_engine_set_num(e, CL_ENGINE_MAX_SCANSIZE, 512L * 1024 * 1024), "tarama sınırı");
                Directory.CreateDirectory(tempDir);
                Check(cl_engine_set_str(e, CL_ENGINE_TMPDIR, tempDir), "geçici klasör");
                var certs = Path.Combine(_libDir, "certs");
                if (Directory.Exists(certs)) Check(cl_engine_set_str(e, CL_ENGINE_CVDCERTSDIR, certs), "sertifika klasörü");

                uint sigs = 0;
                // E-posta oltalama imzaları dosya korumasına katkı sağlamaz; yüklenmez. Bytecode imzaları (resmi, imzalı) yüklenir.
                foreach (var f in files) Check(cl_load(f, e, ref sigs, CL_DB_BYTECODE), "imza yükleme: " + Path.GetFileName(f));
                Check(cl_engine_compile(e), "imza derleme");

                _engine = e;
                SignatureCount = sigs;
                Mode = mode;
                DatabaseVersion = (uint)cl_engine_get_num(e, CL_ENGINE_DB_VERSION, out _);
                var t = cl_engine_get_num(e, CL_ENGINE_DB_TIME, out _);
                DatabaseTime = t > 0 ? DateTimeOffset.FromUnixTimeSeconds(t) : null;
            }
            catch
            {
                cl_engine_free(e);
                throw;
            }
        }
        finally { _lock.ExitWriteLock(); }
        LoadTime = sw.Elapsed;
    }

    /// <summary>
    /// Akışı baştan sona tarar; motor akışı kapatmaz. Dosya akışları belleğe kopyalanmadan eşlenir
    /// (memory-mapped): motor dosyayı kendisi açmaz, akışı açanın yetkisiyle okunur.
    /// </summary>
    public DeepResult Scan(Stream content)
    {
        if (!content.CanSeek) return new DeepResult(DeepVerdict.Error, Error: "Akış konumlanabilir değil.");
        long length = content.Length;
        if (length == 0) return new DeepResult(DeepVerdict.Clean);

        if (content is MemoryStream ms && ms.TryGetBuffer(out var seg)) return ScanBytes(seg);
        if (content is not FileStream fs)
        {
            if (length > 64L * 1024 * 1024) return new DeepResult(DeepVerdict.Error, Error: "Akış çok büyük.");
            var copy = new byte[length];
            content.Position = 0;
            content.ReadExactly(copy);
            return ScanBytes(copy);
        }

        // Dosya eşlenmişken başka bir süreç onu kısaltamaz (Windows izin vermez); okuma güvenli.
        using var mmf = MemoryMappedFile.CreateFromFile(fs.SafeFileHandle, null, 0, MemoryMappedFileAccess.Read,
            HandleInheritability.None, leaveOpen: true);
        using var view = mmf.CreateViewAccessor(0, 0, MemoryMappedFileAccess.Read);
        byte* p = null;
        view.SafeMemoryMappedViewHandle.AcquirePointer(ref p);
        try
        {
            return ScanBytes(new ReadOnlySpan<byte>(p + view.PointerOffset, checked((int)length)));
        }
        finally { view.SafeMemoryMappedViewHandle.ReleasePointer(); }
    }
    /// <summary>Bellekteki veriyi tarar (küçük dosyalar ve testler için).</summary>
    public DeepResult ScanBytes(ReadOnlySpan<byte> data)
    {
        fixed (byte* p = data)
        {
            _lock.EnterReadLock();
            try
            {
                if (_engine == IntPtr.Zero) return new DeepResult(DeepVerdict.Error, Error: "İmzalar yüklü değil.");
                var map = cl_fmap_open_memory((IntPtr)p, (nuint)data.Length);
                if (map == IntPtr.Zero) return new DeepResult(DeepVerdict.Error, Error: "Veri eşlenemedi.");
                try { return ScanMap(map); }
                finally { cl_fmap_close(map); }
            }
            finally { _lock.ExitReadLock(); }
        }
    }

    private DeepResult ScanMap(IntPtr map)
    {
        var opts = new ScanOptions { General = CL_SCAN_GENERAL_HEURISTICS, Parse = uint.MaxValue };
        int rc = cl_scanmap_callback(map, IntPtr.Zero, out var virname, out _, _engine, ref opts, IntPtr.Zero);
        return rc switch
        {
            CL_CLEAN => new DeepResult(DeepVerdict.Clean),
            CL_VIRUS => new DeepResult(DeepVerdict.Infected, Marshal.PtrToStringUTF8(virname) ?? "Bilinmeyen"),
            _ => new DeepResult(DeepVerdict.Error, Error: ErrorText(rc)),
        };
    }

    private static void Check(int rc, string what)
    {
        if (rc != CL_CLEAN) throw new InvalidDataException($"Derin tarama motoru ({what}): {ErrorText(rc)}");
    }

    private void FreeEngine()
    {
        if (_engine == IntPtr.Zero) return;
        cl_engine_free(_engine);
        _engine = IntPtr.Zero;
        SignatureCount = 0;
    }

    public void Dispose()
    {
        _lock.EnterWriteLock();
        try { FreeEngine(); }
        finally { _lock.ExitWriteLock(); }
    }
}
