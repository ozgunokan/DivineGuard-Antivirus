using System.Net;
using System.Net.Http.Headers;
using DivineGuard.Core;
using DivineGuard.Core.Updates;

namespace DivineGuard.Tests;

/// <summary>
/// abuse.ch sunucusunu taklit eder: Range isteklerini destekler ve her yanıtı
/// <see cref="CutAfter"/> bayttan sonra keser (gerçek sunucu ~30 sn'de kesiyor).
/// </summary>
internal sealed class CuttingServer(byte[] content, int cutAfter) : HttpMessageHandler
{
    public int CutAfter { get; } = cutAfter;
    public int Requests { get; private set; }
    public byte[] Content { get; set; } = content;
    public string ETag { get; set; } = "\"v1\"";
    /// <summary>Bu kadar istekten sonra içerik değişir (sunucunun dosyayı yeniden üretmesi).</summary>
    public int? ChangeAfterRequests { get; set; }
    public byte[]? ChangedContent { get; set; }

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
    {
        Requests++;
        if (ChangeAfterRequests == Requests - 1 && ChangedContent is not null) { Content = ChangedContent; ETag = "\"v2\""; }

        long from = request.Headers.Range?.Ranges.First().From ?? 0;
        bool ifRangeOk = request.Headers.IfRange?.EntityTag?.Tag is not { } tag || tag == ETag;
        HttpResponseMessage resp;
        if (request.Headers.Range is not null && ifRangeOk)
        {
            resp = new HttpResponseMessage(HttpStatusCode.PartialContent);
            resp.Content = new StreamContent(new CutStream(Content, (int)from, CutAfter));
            resp.Content.Headers.ContentRange = new ContentRangeHeaderValue(from, Content.Length - 1, Content.Length);
        }
        else
        {
            resp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new CutStream(Content, 0, CutAfter)) };
        }
        resp.Headers.ETag = new EntityTagHeaderValue(ETag);
        return Task.FromResult(resp);
    }

    /// <summary>Verinin bir kısmını verip sonra bağlantı kopmuş gibi IOException fırlatan akış.</summary>
    private sealed class CutStream(byte[] data, int start, int cutAfter) : Stream
    {
        private int _pos = start;
        private int _sent;
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_pos >= data.Length) return 0;
            if (_sent >= cutAfter) throw new IOException("The response ended prematurely. (ResponseEnded)");
            int n = Math.Min(Math.Min(count, data.Length - _pos), cutAfter - _sent);
            Array.Copy(data, _pos, buffer, offset, n);
            _pos += n; _sent += n;
            return n;
        }
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => _pos; set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long o, SeekOrigin s) => throw new NotSupportedException();
        public override void SetLength(long v) => throw new NotSupportedException();
        public override void Write(byte[] b, int o, int c) => throw new NotSupportedException();
    }
}

public class UpdaterTests
{
    private static byte[] Data(int size, int seed)
    {
        var b = new byte[size];
        new Random(seed).NextBytes(b);
        return b;
    }

    [Fact]
    public async Task Download_resumes_after_repeated_cuts()
    {
        using var env = new TempEnv();
        var content = Data(1_000_000, 1);
        var server = new CuttingServer(content, cutAfter: 150_000);
        var updater = new SignatureUpdater(env.Paths, new HttpClient(server)) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };
        var dest = Path.Combine(env.Root, "dl.bin");

        await updater.DownloadAsync("https://test/full.csv.zip", dest, null, default);

        Assert.Equal(content, File.ReadAllBytes(dest));
        Assert.True(server.Requests >= 7, $"Kesintilerden sonra devam etmeliydi (istek sayısı {server.Requests}).");
    }

    [Fact]
    public async Task Download_restarts_when_file_changes_on_server()
    {
        using var env = new TempEnv();
        var v1 = Data(500_000, 1);
        var v2 = Data(400_000, 2);
        var server = new CuttingServer(v1, cutAfter: 100_000) { ChangeAfterRequests = 2, ChangedContent = v2 };
        var updater = new SignatureUpdater(env.Paths, new HttpClient(server)) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };
        var dest = Path.Combine(env.Root, "dl.bin");

        await updater.DownloadAsync("https://test/full.csv.zip", dest, null, default);

        // Eski ve yeni sürümün parçaları karışmamalı: sonuç tamamen yeni sürüm olmalı.
        Assert.Equal(v2, File.ReadAllBytes(dest));
    }

    [Fact]
    public async Task Full_update_falls_back_to_recent_list_when_full_download_fails()
    {
        using var env = new TempEnv();
        new Settings { AbuseChAuthKey = "test-key", SignatureServer = "" }.Save(env.Paths);
        var csv = """
            # "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature"
            "2026-12-12 10:00:00", "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d", "x", "y", "r", "a.exe", "exe", "m", "Remcos"
            """u8.ToArray();
        var handler = new RoutingHandler(req => req.RequestUri!.AbsolutePath.EndsWith("full.csv.zip")
            ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
            : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(csv) });
        var updater = new SignatureUpdater(env.Paths, new HttpClient(handler)) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };

        var r = await updater.UpdateAsync(UpdateKind.Auto);

        Assert.Equal(UpdateStatus.Updated, r.Status);
        Assert.Equal(1, r.Total);
        var m = SignatureManifest.Load(env.Paths);
        Assert.Null(m.LastFullUpdate); // tam liste bir sonraki sefer yine denensin
        Assert.NotNull(m.LastRecentUpdate);
    }

    [Fact]
    public async Task Recent_list_rate_limit_stops_all_requests_until_it_expires()
    {
        using var env = new TempEnv();
        new Settings { AbuseChAuthKey = "test-key", SignatureServer = "" }.Save(env.Paths);
        int requests = 0;
        var handler = new RoutingHandler(_ =>
        {
            requests++;
            var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            r.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(30));
            return r;
        });
        var updater = new SignatureUpdater(env.Paths, new HttpClient(handler)) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };

        var first = await updater.UpdateAsync(UpdateKind.Auto);
        Assert.Equal(UpdateStatus.Failed, first.Status);
        Assert.Equal(2, requests); // tam liste 429 → yedek plan (son 48 saat) de 429; yeniden deneme yok

        var m = SignatureManifest.Load(env.Paths);
        Assert.NotNull(m.RateLimitedUntil);
        Assert.InRange(m.RateLimitedUntil!.Value - DateTimeOffset.UtcNow, TimeSpan.FromMinutes(29), TimeSpan.FromMinutes(31));

        var second = await updater.UpdateAsync(UpdateKind.Auto);
        Assert.Equal(UpdateStatus.UpToDate, second.Status);
        Assert.Equal(2, requests); // sınır bitene kadar sunucuya hiç gidilmez
    }

    [Fact]
    public async Task Full_list_rate_limit_still_loads_the_recent_list()
    {
        // abuse.ch tam listeyi anahtar başına sıkı sınırlıyor (Retry-After ~13 saat); son 48 saat listesi ayrı sınırlı.
        using var env = new TempEnv();
        new Settings { AbuseChAuthKey = "test-key", SignatureServer = "" }.Save(env.Paths);
        var csv = "\"2026-12-12\", \"094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d\""u8.ToArray();
        var asked = new List<string>();
        var handler = new RoutingHandler(req =>
        {
            asked.Add(Path.GetFileName(req.RequestUri!.AbsolutePath));
            if (asked[^1] != "full.csv.zip") return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(csv) };
            var r = new HttpResponseMessage(HttpStatusCode.TooManyRequests);
            r.Headers.RetryAfter = new RetryConditionHeaderValue(TimeSpan.FromMinutes(771));
            return r;
        });
        var time = new FakeTime(DateTimeOffset.UtcNow);
        var updater = new SignatureUpdater(env.Paths, new HttpClient(handler), time) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };

        var first = await updater.UpdateAsync(UpdateKind.Auto);
        Assert.Equal(UpdateStatus.Updated, first.Status);
        Assert.Equal(["full.csv.zip", "recent.csv"], asked);
        var m = SignatureManifest.Load(env.Paths);
        Assert.Equal(1, m.HashCount);
        Assert.Null(m.RateLimitedUntil);
        Assert.NotNull(m.FullRateLimitedUntil);

        // Bir saat sonra: tam liste hâlâ sınırda, yalnızca son 48 saat istenir.
        time.Advance(TimeSpan.FromHours(1));
        asked.Clear();
        await updater.UpdateAsync(UpdateKind.Auto);
        Assert.Equal(["recent.csv"], asked);

        // Elle "tam liste" de sınır bitene kadar sunucuya gitmez.
        asked.Clear();
        Assert.Equal(UpdateStatus.UpToDate, (await updater.UpdateAsync(UpdateKind.Full)).Status);
        Assert.Empty(asked);
    }

    [Fact]
    public async Task Old_manifest_with_full_list_rate_limit_is_migrated()
    {
        // 0.2.6 ve öncesi: tam liste 429'u genel sınır olarak yazılmıştı ve son 48 saat de engelleniyordu.
        using var env = new TempEnv();
        new Settings { AbuseChAuthKey = "test-key", SignatureServer = "" }.Save(env.Paths);
        var now = DateTimeOffset.UtcNow;
        Directory.CreateDirectory(env.Paths.SignaturesDir);
        var t = now.AddMinutes(-30).ToString("O");
        File.WriteAllText(env.Paths.Manifest, $$"""{"lastAttempt":"{{t}}","lastFullAttempt":"{{t}}","rateLimitedUntil":"{{now.AddHours(12):O}}"}""");
        var csv = "\"2026-12-12\", \"094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d\""u8.ToArray();
        var asked = new List<string>();
        var handler = new RoutingHandler(req =>
        {
            asked.Add(Path.GetFileName(req.RequestUri!.AbsolutePath));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(csv) };
        });
        var updater = new SignatureUpdater(env.Paths, new HttpClient(handler), new FakeTime(now)) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };

        Assert.Equal(UpdateStatus.Updated, (await updater.UpdateAsync(UpdateKind.Auto)).Status);
        Assert.Equal(["recent.csv"], asked);
        Assert.NotNull(SignatureManifest.Load(env.Paths).FullRateLimitedUntil);
    }

    [Fact]
    public async Task Failed_full_attempt_is_not_retried_within_24_hours()
    {
        using var env = new TempEnv();
        new Settings { AbuseChAuthKey = "test-key", SignatureServer = "" }.Save(env.Paths);
        var csv = "\"2026-12-12\", \"094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d\""u8.ToArray();
        var asked = new List<string>();
        var handler = new RoutingHandler(req =>
        {
            asked.Add(Path.GetFileName(req.RequestUri!.AbsolutePath));
            return asked[^1] == "full.csv.zip"
                ? new HttpResponseMessage(HttpStatusCode.BadGateway)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(csv) };
        });
        var time = new FakeTime(DateTimeOffset.UtcNow);
        var updater = new SignatureUpdater(env.Paths, new HttpClient(handler), time) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };

        await updater.UpdateAsync(UpdateKind.Auto);
        Assert.Contains("full.csv.zip", asked);
        asked.Clear();

        time.Advance(TimeSpan.FromHours(2));
        await updater.UpdateAsync(UpdateKind.Auto);
        Assert.Equal(["recent.csv"], asked); // 2 saat sonra sadece kısa liste

        asked.Clear();
        time.Advance(TimeSpan.FromHours(23));
        await updater.UpdateAsync(UpdateKind.Auto);
        Assert.Equal("full.csv.zip", asked[0]); // 24 saat geçince tam liste yeniden denenir
    }

    private sealed class FakeTime(DateTimeOffset start) : TimeProvider
    {
        private DateTimeOffset _now = start;
        public void Advance(TimeSpan by) => _now += by;
        public override DateTimeOffset GetUtcNow() => _now;
    }

    private sealed class RoutingHandler(Func<HttpRequestMessage, HttpResponseMessage> route) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) =>
            Task.FromResult(route(request));
    }
}
