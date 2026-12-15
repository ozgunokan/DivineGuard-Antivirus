using System.Diagnostics;
using System.Security.Cryptography;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Signatures;

namespace DivineGuard.Core;

public sealed class ScannerOptions
{
    /// <summary>Bundan büyük dosyalar atlanır (varsayılan 512 MB).</summary>
    public long MaxFileSize { get; init; } = 512L * 1024 * 1024;
    /// <summary>Aynı anda taranacak dosya sayısı.</summary>
    public int MaxParallelism { get; init; } = Math.Max(1, Environment.ProcessorCount - 1);
    /// <summary>Taranmayacak klasörler (örneğin karantina klasörü).</summary>
    public IReadOnlyList<string> ExcludedDirectories { get; init; } = [];
    /// <summary>
    /// Kullanıcının tarama dışında bıraktığı klasör ve dosyalar (<see cref="Settings.Exclusions"/>). Bu yollardaki dosyalar
    /// motorlara gösterilmez, temiz sayılır (özeti yine hesaplanır: App Control onayı için gerekir).
    /// </summary>
    public IReadOnlyList<string> UserExclusions { get; init; } = [];
    /// <summary>Güvenli kabul edilen dosyalar; bunlar hiçbir motor tarafından tehdit sayılmaz.</summary>
    public AllowList? AllowList { get; init; }
    /// <summary>
    /// Derin tarama motorunun kaba sezgisel tespitleri (<see cref="Scanner.IsHeuristicName"/>) kesin sayılmaz:
    /// dosya geçerli imzalıysa (Authenticode) temiz, değilse <see cref="Verdict.Suspicious"/> olur.
    /// Kesin imza ve YARA tespitleri her durumda tehdittir. false: sezgisel tespitler de tehdit sayılır.
    /// </summary>
    public bool SoftHeuristics { get; init; } = true;
}

/// <summary>
/// Dosyaları bir kez okur: okurken SHA-256'yı hesaplar ve ilk baytları saklar,
/// sonra sonucu sırayla her motora verir. İlk tespit eden motor kazanır.
/// </summary>
public sealed class Scanner
{
    public const int HeadSize = 64 * 1024;

    private readonly IReadOnlyList<IScanEngine> _engines;
    private readonly ScannerOptions _options;
    private readonly string[] _excluded;
    private readonly string[] _userDirs, _userFiles;

    public Scanner(IEnumerable<IScanEngine> engines, ScannerOptions? options = null)
    {
        _engines = engines.ToArray();
        _options = options ?? new ScannerOptions();
        _excluded = _options.ExcludedDirectories
            .Select(d => Path.TrimEndingDirectorySeparator(Path.GetFullPath(d)) + Path.DirectorySeparatorChar)
            .ToArray();
        var user = _options.UserExclusions.Where(p => !string.IsNullOrWhiteSpace(p) && Path.IsPathFullyQualified(p))
            .Select(p => Path.TrimEndingDirectorySeparator(Path.GetFullPath(p.Trim()))).ToArray();
        // Var olan bir dosya tek dosya olarak, geri kalan her şey (klasör ya da henüz olmayan yol) klasör olarak eşleşir.
        _userFiles = user.Where(File.Exists).ToArray();
        _userDirs = user.Where(p => !File.Exists(p)).Select(p => p + Path.DirectorySeparatorChar).ToArray();
    }

    /// <summary>Yol kullanıcının tarama dışında bıraktığı bir klasörün içinde mi, ya da dışarıda bırakılan dosyanın kendisi mi.</summary>
    public bool IsUserExcluded(string path)
    {
        if (_userDirs.Length == 0 && _userFiles.Length == 0) return false;
        string full;
        try { full = Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
        foreach (var f in _userFiles)
            if (string.Equals(full, f, StringComparison.OrdinalIgnoreCase)) return true;
        foreach (var d in _userDirs)
            if (full.StartsWith(d, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    public IReadOnlyList<IScanEngine> Engines => _engines;

    public static FileStream OpenForScan(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);

    /// <summary>
    /// Dosyayı tarar. <paramref name="open"/> dosyayı açar (varsayılan: bu sürecin yetkisiyle). Servis, başka bir
    /// kullanıcı adına tararken dosyayı o kullanıcının yetkisiyle açmak için kendi açıcısını verir.
    /// </summary>
    public ScanResult ScanFile(string path, Func<string, FileStream>? open = null)
    {
        var r = ScanFileCore(path, open);
        if (Scanned is { } cb)
        {
            try { cb(r); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { } // bildirim taramayı bozmaz
        }
        return r;
    }

    /// <summary>Her dosya taraması bitince çağrılır (servis, temiz programları App Control'e onaylamak için kullanır).</summary>
    public Action<ScanResult>? Scanned { get; set; }

    private ScanResult ScanFileCore(string path, Func<string, FileStream>? open)
    {
        try
        {
            using var fs = (open ?? OpenForScan)(path);
            if (fs.Length > _options.MaxFileSize)
                return new ScanResult(path, Verdict.Skipped, Message: "Dosya boyut sınırını aşıyor.");
            var r = ScanStream(fs, path);
            return r.IsThreat && _options.SoftHeuristics ? SoftenHeuristic(r, path) : r;
        }
        catch (FileNotFoundException)
        {
            return new ScanResult(path, Verdict.Error, Message: "Dosya bulunamadı.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new ScanResult(path, Verdict.Error, Message: ex.Message);
        }
    }

    /// <summary>
    /// Kaba sezgisel tespit mi: derin tarama motorunun "paketlenmiş program" veya "genel" imzaları. Bunlar Chromium/Electron
    /// tabanlı meşru uygulamalarda (Discord, Steam, NVIDIA app...) sık yanlış alarm verir. YARA kuralları hariç.
    /// </summary>
    public static bool IsHeuristicName(string? name) =>
        name is not null && !name.StartsWith("YARA.", StringComparison.Ordinal)
        && (name.StartsWith("Heuristics.", StringComparison.Ordinal) || name.Contains(".Packed.", StringComparison.Ordinal)
            || name.Contains("Generic", StringComparison.Ordinal));

    /// <summary>
    /// Sezgisel bir tespit: dosya Windows'un geçerli saydığı imzalıysa temiz, değilse şüpheli sayılır (nedeni sonuçta yazılır).
    /// </summary>
    private static ScanResult SoftenHeuristic(ScanResult r, string path)
    {
        if (r.Engine != DivineGuard.Core.Engines.DeepEngine.EngineName || !IsHeuristicName(r.ThreatName)) return r;
        var sig = Signatures.SignatureVerifier.Verify(path);
        return sig.Trusted
            ? r with { Verdict = Verdict.Clean, ThreatName = null, Engine = null, Message = $"İmzalı ({sig.Publisher ?? "yayıncı okunamadı"}, {sig.Detail}); sezgisel tespit yok sayıldı: {r.ThreatName}" }
            : r with { Verdict = Verdict.Suspicious, Message = $"Yalnızca sezgisel tespit, dosya {sig.Detail}: dokunulmadı. Güveniyorsanız: divineguard allow" };
    }

    /// <summary>Bir akışı tarar. <paramref name="displayPath"/> yalnızca raporlama içindir.</summary>
    public ScanResult ScanStream(Stream stream, string displayPath)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var head = new byte[HeadSize];
        int headLen = 0;
        long total = 0;
        var buf = new byte[1 << 16];
        int n;
        while ((n = stream.Read(buf, 0, buf.Length)) > 0)
        {
            if (headLen < HeadSize)
            {
                int take = Math.Min(n, HeadSize - headLen);
                Buffer.BlockCopy(buf, 0, head, headLen, take);
                headLen += take;
            }
            sha.AppendData(buf, 0, n);
            total += n;
        }

        Span<byte> digest = stackalloc byte[32];
        sha.GetHashAndReset(digest);
        var hash = Hash256.FromBytes(digest);

        var target = new ScanTarget
        {
            Path = displayPath,
            Length = total,
            Sha256 = hash,
            Head = head.AsMemory(0, headLen),
            Content = stream.CanSeek ? stream : null,
        };

        if (_options.AllowList?.Contains(hash) == true)
            return new ScanResult(displayPath, Verdict.Clean, Sha256: hash.ToString(), Message: "İzin listesinde.");
        if (IsUserExcluded(displayPath))
            return new ScanResult(displayPath, Verdict.Clean, Sha256: hash.ToString(), Message: "Tarama dışında bırakıldı.");

        foreach (var engine in _engines)
        {
            var d = engine.Inspect(target);
            if (d is not null)
                return new ScanResult(displayPath, Verdict.Infected, d.ThreatName, d.Engine, hash.ToString());
        }
        return new ScanResult(displayPath, Verdict.Clean, Sha256: hash.ToString());
    }

    /// <summary>Bir klasörü (alt klasörleriyle) veya tek bir dosyayı paralel tarar.</summary>
    public ScanSummary ScanPath(string path, Action<ScanResult>? onResult = null, CancellationToken ct = default)
    {
        var summary = new ScanSummary();
        var sw = Stopwatch.StartNew();

        if (File.Exists(path))
        {
            var r = ScanFile(path);
            summary.Add(r);
            onResult?.Invoke(r);
        }
        else if (Directory.Exists(path))
        {
            var po = new ParallelOptions { MaxDegreeOfParallelism = _options.MaxParallelism, CancellationToken = ct };
            try
            {
                Parallel.ForEach(EnumerateFiles(path), po, file =>
                {
                    var r = ScanFile(file);
                    summary.Add(r);
                    onResult?.Invoke(r);
                });
            }
            catch (OperationCanceledException) { }
        }
        else
        {
            var r = new ScanResult(path, Verdict.Error, Message: "Yol bulunamadı.");
            summary.Add(r);
            onResult?.Invoke(r);
        }

        summary.Elapsed = sw.Elapsed;
        return summary;
    }

    /// <summary>Klasördeki taranacak dosyalar (hariç tutulan klasörler ve bağlantı noktaları atlanır).</summary>
    public IEnumerable<string> EnumerateFiles(string root)
    {
        var eo = new EnumerationOptions
        {
            RecurseSubdirectories = true,
            IgnoreInaccessible = true,
            // Bağlantı noktalarını (junction/symlink) takip etme: döngüleri ve çift taramayı önler.
            AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline,
        };
        foreach (var f in Directory.EnumerateFiles(root, "*", eo))
        {
            if (IsExcluded(f) || IsUserExcluded(f)) continue;
            yield return f;
        }
    }

    private bool IsExcluded(string file)
    {
        foreach (var ex in _excluded)
            if (file.StartsWith(ex, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }
}
