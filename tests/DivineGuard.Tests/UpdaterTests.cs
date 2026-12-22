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
}
