using DivineGuard.Core.DeepScan;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Signatures;

namespace DivineGuard.Core;

/// <summary>Diskteki imzaları yükleyip hazır bir <see cref="Scanner"/> kurar.</summary>
public static class ScannerFactory
{
    /// <summary>
    /// Tarayıcıyı kurar. Bir imza dosyası okunamazsa (izin, bozulma, kilit) tarayıcı yine kurulur:
    /// o kaynak boş sayılır ve <paramref name="warn"/> ile bildirilir. Koruma tek bir bozuk dosya yüzünden durmamalı.
    /// <paramref name="deep"/> verilirse derin tarama motoru da eklenir (o an hazır motoru, yoksa null döndürür).
    /// </summary>
    public static Scanner Create(DivineGuardPaths paths, ScannerOptions? options = null, Action<string>? warn = null,
        Func<DeepScanEngine?>? deep = null)
    {
        var bulk = Try(() => HashDatabase.Load(paths.BulkHashDb), HashDatabase.Empty, paths.BulkHashDb, warn);
        var named = Try(() => HashEngine.LoadNamedList(paths.CustomHashList), new Dictionary<Hash256, string>(), paths.CustomHashList, warn);
        options ??= new ScannerOptions();
        options = new ScannerOptions
        {
            MaxFileSize = options.MaxFileSize,
            MaxParallelism = options.MaxParallelism,
            // Karantina klasörü asla taranmaz, yoksa her taramada aynı dosyalar tekrar bulunur.
            ExcludedDirectories = [.. options.ExcludedDirectories, paths.QuarantineDir],
            AllowList = options.AllowList ?? new AllowList(paths.AllowList),
            UserExclusions = options.UserExclusions.Count > 0 ? options.UserExclusions : Try(() => Settings.Load(paths).Exclusions, [], paths.Settings, warn),
            SoftHeuristics = options.SoftHeuristics,
        };
        // Sıra önemli: ucuz ve kesin motorlar önce. Derin tarama en pahalısı (dosyanın tamamına bakar).
        List<IScanEngine> engines = [new EicarEngine(), new HashEngine(bulk, named: named)];
        if (deep is not null) engines.Add(new DeepEngine(deep));
        return new Scanner(engines, options);
    }

    private static T Try<T>(Func<T> load, T fallback, string path, Action<string>? warn)
    {
        try { return load(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            warn?.Invoke($"İmza dosyası okunamadı, atlanıyor: {path} — {ex.Message}");
            return fallback;
        }
    }
}
