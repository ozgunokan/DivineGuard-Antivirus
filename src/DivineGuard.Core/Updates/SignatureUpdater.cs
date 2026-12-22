using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using DivineGuard.Core.Signatures;

namespace DivineGuard.Core.Updates;

public enum UpdateStatus
{
    Updated,
    UpToDate,
    Failed,
}

public enum UpdateKind
{
    /// <summary>Gerekirse tam liste, değilse son 48 saat.</summary>
    Auto,
    Full,
    Recent,
}

public sealed record UpdateResult(UpdateStatus Status, string Message, int Added = 0, int Total = 0);

/// <summary>
/// MalwareBazaar SHA-256 imzalarını DivineGuard'ın imza sunucusundan (<see cref="SignatureMirror"/>) indirir ve yerel
/// veritabanıyla birleştirir. Tam liste en fazla saatte bir, son 48 saat listesi en fazla 5 dakikada bir çekilir.
/// </summary>
public sealed class SignatureUpdater
{
    private static readonly TimeSpan MinFullInterval = TimeSpan.FromHours(1);
    private static readonly TimeSpan MinRecentInterval = TimeSpan.FromMinutes(5);

    /// <summary>Hiç ilerleme olmadan art arda kaç kesintiye kadar yeniden denensin.</summary>
    private const int MaxStalledAttempts = 5;

    private readonly DivineGuardPaths _paths;
    private readonly HttpClient _http;
    private readonly TimeProvider _time;
    private readonly string _mirrorKey;

    /// <summary>Kesintiden sonra bekleme süresinin birimi (testlerde kısaltılır).</summary>
    internal TimeSpan RetryDelayUnit { get; set; } = TimeSpan.FromSeconds(2);

    /// <param name="mirrorPublicKeyPem">İmza aynasının açık anahtarı (testler kendi anahtarını verir).</param>
    public SignatureUpdater(DivineGuardPaths paths, HttpClient? http = null, TimeProvider? time = null,
        string mirrorPublicKeyPem = SignatureMirror.PublicKeyPem)
    {
        _paths = paths;
        _http = http ?? CreateHttpClient();
        _time = time ?? TimeProvider.System;
        _mirrorKey = mirrorPublicKeyPem;
    }

    public static HttpClient CreateHttpClient()
    {
        var http = new HttpClient(new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.None })
        {
            // Tek bir isteğin süresi. Sunucu zaten ~30 sn'de keser; indirici kaldığı yerden devam eder.
            Timeout = TimeSpan.FromMinutes(5),
        };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("DivineGuard-Updater/0.1");
        return http;
    }

    public async Task<UpdateResult> UpdateAsync(UpdateKind kind = UpdateKind.Auto, IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        _paths.EnsureCreated();
        var settings = Settings.Load(_paths);
        var manifest = SignatureManifest.Load(_paths);
        var now = _time.GetUtcNow();

        // Virüs veritabanı yalnızca DivineGuard'ın imza sunucusundan iner.
        UpdateResult r = SignatureMirror.Resolve(settings, _mirrorKey) is { } mirror
            ? await MirrorUpdateAsync(mirror, kind, settings, manifest, now, progress, ct)
            : new UpdateResult(UpdateStatus.Failed, "İmza sunucusunun adresi geçersiz (https olmalı).", 0, HashDatabase.Load(_paths.BulkHashDb).Count);
        if (r.Status == UpdateStatus.Failed)
        {
            manifest.LastAttempt = now;
            manifest.LastError = r.Message;
            manifest.Save(_paths);
        }
        return r;
    }

    /// <summary>İndirilen imzaları veritabanına işler ve kaydı günceller (kaydı kaydetmek çağıranın işi).</summary>
    private UpdateResult Apply(bool full, List<(Hash256, string?)> items, HashDatabase db, SignatureManifest manifest,
        DateTimeOffset now, string source = "")
    {
        if (items.Count == 0)
            throw new InvalidDataException("İndirilen dosyada hiç imza bulunamadı (biçim değişmiş olabilir).");

        int before = db.Count;
        // Tam listede baştan kur (listeden çıkarılmış yanlış pozitifler de gider), son 48 saatte birleştir.
        var updated = full ? HashDatabase.Create(items) : db.Merge(items);
        updated.Save(_paths.BulkHashDb);

        if (full) manifest.LastFullUpdate = now; else manifest.LastRecentUpdate = now;
        manifest.LastError = null;
        manifest.HashCount = updated.Count;
        manifest.FamilyCount = updated.KnownFamilyCount;

        int added = Math.Max(0, updated.Count - before);
        return new UpdateResult(UpdateStatus.Updated,
            $"{(full ? "Tam liste" : "Son 48 saat")} yüklendi{source}: {updated.Count:N0} imza, {updated.KnownFamilyCount:N0} zararlı ailesi.",
            added, updated.Count);
    }

    /// <summary>
    /// İmza sunucusundan günceller. Sunucunun imzalı listesi (index.json) doğrulanır; dosya listedeki SHA-256 ile aynı ve
    /// yeterince yeni olmalı. Herhangi bir sorunda <see cref="UpdateStatus.Failed"/> döner; veritabanına dokunulmaz.
    /// </summary>
    private async Task<UpdateResult> MirrorUpdateAsync(string mirror, UpdateKind kind, Settings settings, SignatureManifest manifest,
        DateTimeOffset now, IProgress<string>? progress, CancellationToken ct)
    {
        var db = HashDatabase.Load(_paths.BulkHashDb);
        bool fullWanted = db.Count == 0 || manifest.LastFullUpdate is null ||
                          now - manifest.LastFullUpdate > TimeSpan.FromDays(Math.Max(1, settings.FullRefreshDays));
        bool full = kind switch { UpdateKind.Full => true, UpdateKind.Recent => false, _ => fullWanted };
        var last = full ? manifest.LastFullUpdate : manifest.LastRecentUpdate ?? manifest.LastFullUpdate;
        if (last is not null && now - last < (full ? MinFullInterval : MinRecentInterval))
            return new UpdateResult(UpdateStatus.UpToDate,
                $"İmzalar güncel (son güncelleme {(now - last.Value).TotalMinutes:0} dk önce).", 0, db.Count);

        var tmp = Path.Combine(_paths.SignaturesDir, "download-mirror.tmp");
        try
        {
            progress?.Report("İmza sunucusu kontrol ediliyor...");
            var indexUrl = SignatureMirror.MalwareBazaarUrl(mirror, "index.json");
            var json = await _http.GetByteArrayAsync(indexUrl, ct);
            var sig = await _http.GetByteArrayAsync(indexUrl + ".sig", ct);
            var index = SignatureMirror.ReadIndex(json, sig, _mirrorKey);

            // Sunucuda güncel tam liste yoksa (abuse.ch tam listeyi sınırlamış olabilir) boş kalmayalım: son 48 saati
            // yükle. Tam liste bir sonraki güncellemede yine denenir.
            string? fallbackNote = null;
            if (full && kind == UpdateKind.Auto &&
                !(index.Files!.TryGetValue("full.csv.zip", out var f) && now - f.Updated <= SignatureMirror.FullMaxAge))
            {
                full = false;
                fallbackNote = " Sunucuda güncel tam liste yok; tam liste sonraki güncellemede yeniden denenecek.";
                var lastRecent = manifest.LastRecentUpdate ?? manifest.LastFullUpdate;
                if (lastRecent is not null && now - lastRecent < MinRecentInterval)
                    return new UpdateResult(UpdateStatus.UpToDate,
                        $"İmzalar güncel (son güncelleme {(now - lastRecent.Value).TotalMinutes:0} dk önce).", 0, db.Count);
            }

            var name = full ? "full.csv.zip" : "recent.csv";
            if (!index.Files!.TryGetValue(name, out var entry))
                throw new InvalidDataException($"İmza sunucusunda {name} yok.");
            var maxAge = full ? SignatureMirror.FullMaxAge : SignatureMirror.RecentMaxAge;
            if (now - entry.Updated > maxAge)
                throw new InvalidDataException($"İmza sunucusu güncel değil ({name}: {entry.Updated.ToLocalTime():dd.MM HH:mm}).");

            progress?.Report(full ? "Tam imza listesi indiriliyor..." : "Son 48 saatin imzaları indiriliyor...");
            await DownloadAsync(SignatureMirror.MalwareBazaarUrl(mirror, name), tmp, progress, ct);

            progress?.Report("İmzalar işleniyor...");
            List<(Hash256, string?)> items;
            await using (var fs = File.OpenRead(tmp))
            {
                if (!SignatureMirror.Matches(fs, entry))
                    throw new InvalidDataException("İnen dosya imza sunucusunun imzalı listesiyle eşleşmiyor; kullanılmadı.");
                items = full ? ReadZip(fs) : ReadCsv(fs);
            }
            // Son güncelleme zamanı olarak sunucudaki listenin zamanı kaydedilir: sunucu eskirse arayüzde görünür.
            var r = Apply(full, items, db, manifest, entry.Updated < now ? entry.Updated : now);
            if (fallbackNote is not null) r = r with { Message = r.Message + fallbackNote };
            manifest.LastAttempt = now;
            manifest.Save(_paths);
            return r;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException
                                       or TaskCanceledException && !ct.IsCancellationRequested)
        {
            return new UpdateResult(UpdateStatus.Failed, "İmza sunucusundan güncellenemedi: " + ex.Message, 0, db.Count);
        }
        finally
        {
            try { File.Delete(tmp); } catch (IOException) { }
        }
    }

    /// <summary>
    /// Bağlantı kesilirse kaldığı yerden (HTTP Range) devam eden indirici; tam liste yüzlerce MB. If-Range sayesinde dosya sunucuda
    /// indirme sırasında yeniden üretilirse (saatte bir) karışık parça birleştirilmez, baştan başlanır.
    /// </summary>
    internal async Task DownloadAsync(string url, string dest, IProgress<string>? progress, CancellationToken ct)
    {
        long have = 0;
        long? total = null;
        EntityTagHeaderValue? etag = null;
        DateTimeOffset? lastModified = null;
        int stalled = 0;
        var lastReport = DateTime.UtcNow;

        await using var fs = new FileStream(dest, FileMode.Create, FileAccess.Write, FileShare.Read, 1 << 16, useAsync: true);
        var buf = new byte[1 << 16];

        while (true)
        {
            ct.ThrowIfCancellationRequested();
            long startedAt = have;
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            // İlk istekte de Range gönderiyoruz: sunucu 206 ile toplam boyutu bildirir.
            req.Headers.Range = new RangeHeaderValue(have, null);
            if (have > 0)
            {
                if (etag is not null) req.Headers.IfRange = new RangeConditionHeaderValue(etag);
                else if (lastModified is not null) req.Headers.IfRange = new RangeConditionHeaderValue(lastModified.Value);
            }

            try
            {
                using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
                if (resp.StatusCode == HttpStatusCode.RequestedRangeNotSatisfiable && total is not null && have >= total)
                    break;
                if ((int)resp.StatusCode >= 500)
                    throw new HttpRequestException("Sunucu hatası: HTTP " + (int)resp.StatusCode);
                if (!resp.IsSuccessStatusCode)
                    throw new InvalidDataException("Sunucu hata döndürdü: HTTP " + (int)resp.StatusCode + " " + resp.ReasonPhrase);

                if (resp.StatusCode == HttpStatusCode.OK && have > 0)
                {
                    // Sunucu Range'i reddetti veya dosya değişti: baştan al.
                    progress?.Report("Sunucudaki dosya değişti, indirme baştan başlıyor...");
                    fs.SetLength(0);
                    fs.Position = 0;
                    have = startedAt = 0;
                    total = null;
                }

                if (have == 0)
                {
                    etag = resp.Headers.ETag;
                    lastModified = resp.Content.Headers.LastModified;
                }
                total ??= resp.Content.Headers.ContentRange?.Length
                          ?? (resp.StatusCode == HttpStatusCode.OK ? resp.Content.Headers.ContentLength : null);

                await using var src = await resp.Content.ReadAsStreamAsync(ct);
                int n;
                while ((n = await src.ReadAsync(buf, ct)) > 0)
                {
                    await fs.WriteAsync(buf.AsMemory(0, n), ct);
                    have += n;
                    if (progress is not null && DateTime.UtcNow - lastReport > TimeSpan.FromSeconds(3))
                    {
                        lastReport = DateTime.UtcNow;
                        progress.Report(total is > 0
                            ? $"İndiriliyor: %{have * 100 / total.Value} ({have / 1048576.0:0.0} / {total.Value / 1048576.0:0.0} MB)"
                            : $"İndiriliyor: {have / 1048576.0:0.0} MB");
                    }
                }

                if (total is null || have >= total) break; // tamamlandı
                // Akış hatasız bitti ama dosya eksik: aşağıda devam edilir.
            }
            catch (Exception ex) when (ex is IOException or HttpRequestException && !ct.IsCancellationRequested)
            {
                // Bağlantı kesildi; ilerleme varsa sayacı sıfırla ve kaldığı yerden devam et.
                if (have > startedAt) stalled = 0;
                if (++stalled > MaxStalledAttempts)
                    throw new IOException($"İndirme ilerlemeden {stalled - 1} kez kesildi ({have / 1048576.0:0.0} MB alındı): {ex.Message}", ex);
                await Task.Delay(RetryDelayUnit * Math.Min(15, stalled), ct);
                continue;
            }

            if (have > startedAt) stalled = 0;
            else if (++stalled > MaxStalledAttempts)
                throw new IOException("İndirme ilerlemiyor, vazgeçildi.");
        }

        await fs.FlushAsync(ct);
        if (total is not null && have != total)
            throw new IOException($"İndirme eksik: {have} / {total} bayt.");

        // abuse.ch hata durumunda bazen HTTP 200 ile JSON döner: {"query_status": "..."}
        await using var check = new FileStream(dest, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        var head = new byte[256];
        int got = await check.ReadAsync(head, ct);
        var text = System.Text.Encoding.UTF8.GetString(head, 0, got).TrimStart();
        if (text.StartsWith('{') && (text.Contains("query_status") || text.Contains("\"status\"")))
            throw new InvalidDataException("Sunucu yanıtı: " + text.Split('\n')[0]);
    }

    private static List<(Hash256, string?)> ReadZip(Stream s)
    {
        using var zip = new ZipArchive(s, ZipArchiveMode.Read);
        var entry = zip.Entries.FirstOrDefault(e => e.FullName.EndsWith(".csv", StringComparison.OrdinalIgnoreCase))
                    ?? zip.Entries.FirstOrDefault(e => e.Length > 0)
                    ?? throw new InvalidDataException("Zip dosyası boş.");
        using var es = entry.Open();
        return ReadCsv(es);
    }

    private static List<(Hash256, string?)> ReadCsv(Stream s)
    {
        using var reader = new StreamReader(s, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true, 1 << 16);
        return [.. MalwareBazaarCsv.Parse(reader)];
    }
}
