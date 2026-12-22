using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using DivineGuard.Core;
using DivineGuard.Core.DeepScan;
using DivineGuard.Core.Updates;

namespace DivineGuard.Tests;

public sealed class SignatureMirrorTests
{
    private const string Mirror = "https://ayna.test";
    private static readonly byte[] Csv =
        "\"2026-12-12\", \"094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d\""u8.ToArray();

    /// <summary>Aynayı taklit eder: index.json'u verilen anahtarla imzalar, dosyaları sunar, istenen yolları kaydeder.</summary>
    private sealed class FakeMirror : HttpMessageHandler
    {
        public readonly ECDsa Key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public string PublicPem => Key.ExportSubjectPublicKeyInfoPem();
        public readonly Dictionary<string, byte[]> Files = [];
        public readonly List<string> Asked = [];
        public DateTimeOffset Updated = DateTimeOffset.UtcNow;
        /// <summary>Listeye yazılan özet: null ise dosyanın gerçek özeti.</summary>
        public string? IndexShaOverride;
        public bool BreakSignature;

        public byte[] Index()
        {
            var files = Files.ToDictionary(f => f.Key, f => new MirrorFile(IndexShaOverride ?? Convert.ToHexStringLower(SHA256.HashData(f.Value)), f.Value.Length, Updated));
            return JsonSerializer.SerializeToUtf8Bytes(new MirrorIndex(1, files), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var uri = request.RequestUri!;
            Asked.Add(uri.Host + uri.AbsolutePath);
            byte[]? body = null;
            if (uri.Host == "ayna.test")
            {
                var name = Path.GetFileName(uri.AbsolutePath);
                var index = Index();
                if (name == "index.json") body = index;
                else if (name == "index.json.sig")
                {
                    body = Key.SignData(index, HashAlgorithmName.SHA256);
                    if (BreakSignature) body[0] ^= 1;
                }
                else Files.TryGetValue(name, out body);
            }
            return Task.FromResult(body is null
                ? new HttpResponseMessage(HttpStatusCode.NotFound)
                : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) });
        }
    }

    private static byte[] Zip(byte[] csv)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        using (var e = zip.CreateEntry("full.csv").Open()) e.Write(csv);
        return ms.ToArray();
    }

    private static (TempEnv env, FakeMirror mirror, SignatureUpdater updater) Setup(bool withRecentDb = true)
    {
        var env = new TempEnv();
        new Settings { SignatureServer = Mirror }.Save(env.Paths);
        var m = new FakeMirror();
        m.Files["recent.csv"] = Csv;
        m.Files["full.csv.zip"] = Zip(Csv);
        if (withRecentDb)
        {
            // Tam liste yakın zamanda inmiş: sıradaki güncelleme son 48 saat olur.
            Directory.CreateDirectory(env.Paths.SignaturesDir);
            new SignatureManifest { LastFullUpdate = DateTimeOffset.UtcNow.AddDays(-1) }.Save(env.Paths);
            DivineGuard.Core.Signatures.HashDatabase.Create([((DivineGuard.Core.Signatures.Hash256.TryParse("aa" + new string('0', 62), out var h) ? h : default), null)]).Save(env.Paths.BulkHashDb);
        }
        var u = new SignatureUpdater(env.Paths, new HttpClient(m), mirrorPublicKeyPem: m.PublicPem) { RetryDelayUnit = TimeSpan.FromMilliseconds(1) };
        return (env, m, u);
    }

    /// <summary>Hiçbir istek imza sunucusu dışına gitmedi.</summary>
    private static void OnlyMirrorAsked(FakeMirror m) => Assert.All(m.Asked, a => Assert.StartsWith("ayna.test/", a));

    [Fact]
    public async Task Updates_from_the_signature_server()
    {
        var (env, m, u) = Setup();
        using var _ = env;
        var r = await u.UpdateAsync();
        Assert.Equal(UpdateStatus.Updated, r.Status);
        Assert.Equal(["ayna.test/malwarebazaar/index.json", "ayna.test/malwarebazaar/index.json.sig", "ayna.test/malwarebazaar/recent.csv"], m.Asked);
        Assert.Equal(2, SignatureManifest.Load(env.Paths).HashCount);
    }

    [Fact]
    public async Task Full_list_is_used_on_first_run()
    {
        var (env, m, u) = Setup(withRecentDb: false);
        using var _ = env;
        var r = await u.UpdateAsync();
        Assert.Equal(UpdateStatus.Updated, r.Status);
        Assert.Contains("ayna.test/malwarebazaar/full.csv.zip", m.Asked);
        Assert.NotNull(SignatureManifest.Load(env.Paths).LastFullUpdate);
    }

    [Fact]
    public async Task First_run_without_full_list_on_server_loads_recent_list()
    {
        var (env, m, u) = Setup(withRecentDb: false);
        using var _ = env;
        m.Files.Remove("full.csv.zip"); // abuse.ch tam listeyi sınırlamış, sunucuda yok
        var r = await u.UpdateAsync();
        Assert.Equal(UpdateStatus.Updated, r.Status);
        Assert.Contains("tam liste sonraki güncellemede", r.Message);
        Assert.Contains("ayna.test/malwarebazaar/recent.csv", m.Asked);
        OnlyMirrorAsked(m);
        var man = SignatureManifest.Load(env.Paths);
        Assert.Null(man.LastFullUpdate); // tam liste bir sonraki güncellemede yine istenir
        Assert.NotNull(man.LastRecentUpdate);

        // Hemen ardından gelen güncelleme son 48 saati yeniden indirmez.
        m.Asked.Clear();
        Assert.Equal(UpdateStatus.UpToDate, (await u.UpdateAsync()).Status);
        Assert.DoesNotContain("ayna.test/malwarebazaar/recent.csv", m.Asked);
    }

    [Fact]
    public async Task Bad_index_signature_fails_without_downloading()
    {
        var (env, m, u) = Setup();
        using var _ = env;
        m.BreakSignature = true;
        var r = await u.UpdateAsync();
        Assert.Equal(UpdateStatus.Failed, r.Status);
        Assert.DoesNotContain("ayna.test/malwarebazaar/recent.csv", m.Asked); // imzasız listeye güvenip dosya indirilmedi
        OnlyMirrorAsked(m);
        Assert.Equal(r.Message, SignatureManifest.Load(env.Paths).LastError);
    }

    [Fact]
    public async Task File_not_matching_signed_index_is_rejected()
    {
        var (env, m, u) = Setup();
        using var _ = env;
        m.IndexShaOverride = new string('0', 64); // depolamadaki dosya değiştirilmiş
        var r = await u.UpdateAsync();
        Assert.Equal(UpdateStatus.Failed, r.Status);
        Assert.Contains("eşleşmiyor", r.Message);
        Assert.Equal(1, DivineGuard.Core.Signatures.HashDatabase.Load(env.Paths.BulkHashDb).Count); // veritabanına dokunulmadı
    }

    [Fact]
    public async Task Stale_server_list_is_not_used()
    {
        var (env, m, u) = Setup();
        using var _ = env;
        m.Updated = DateTimeOffset.UtcNow - SignatureMirror.RecentMaxAge - TimeSpan.FromMinutes(1);
        var r = await u.UpdateAsync();
        Assert.Equal(UpdateStatus.Failed, r.Status);
        Assert.Contains("güncel değil", r.Message);
        Assert.DoesNotContain("ayna.test/malwarebazaar/recent.csv", m.Asked);
        OnlyMirrorAsked(m);
    }

    [Fact]
    public void Resolve_accepts_only_https_and_a_configured_key()
    {
        const string pem = "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----";
        Assert.Equal("https://a.test", SignatureMirror.Resolve(new Settings { SignatureServer = "https://a.test/" }, pem));
        Assert.Null(SignatureMirror.Resolve(new Settings { SignatureServer = "http://a.test" }, pem));
        Assert.Equal(SignatureMirror.DefaultUrl, SignatureMirror.Resolve(new Settings { SignatureServer = "" }, pem)); // boş: varsayılan
        Assert.Null(SignatureMirror.Resolve(new Settings { SignatureServer = "https://a.test" }, "")); // anahtar yok
    }

    [Fact]
    public void Default_settings_use_the_built_in_server()
    {
        Assert.Equal(SignatureMirror.DefaultUrl, SignatureMirror.Resolve(new Settings()));
        Assert.StartsWith("https://", SignatureMirror.DefaultUrl);
    }

    [Fact]
    public void ClamAv_config_uses_only_the_signature_server()
    {
        var conf = DeepScanService.BuildUpdateConf(@"C:\db", @"C:\log", "https://ayna.test/clamav");
        Assert.Contains("PrivateMirror https://ayna.test/clamav", conf);
        Assert.DoesNotContain("DatabaseMirror", conf);
        Assert.DoesNotContain("clamav.net", conf);
    }

    [Fact]
    public void Old_settings_with_an_abuse_ch_key_still_load_and_drop_the_key()
    {
        using var env = new TempEnv();
        Directory.CreateDirectory(env.Paths.Root);
        File.WriteAllText(env.Paths.Settings, "{ \"abuseChAuthKey\": \"eski-anahtar\", \"realTimeEnabled\": false }");
        var s = Settings.Load(env.Paths);
        Assert.False(s.RealTimeEnabled);
        s.Save(env.Paths);
        Assert.DoesNotContain("eski-anahtar", File.ReadAllText(env.Paths.Settings));
    }

    [Fact]
    public void Daily_database_build_time_is_read_from_header()
    {
        using var env = new TempEnv();
        var header = "ClamAV-VDB:22 Dec 2026 06-28 +0000:28215:2107000:90:md5sum:dijitalimza:builder:1797920880";
        var bytes = new byte[600];
        Encoding.ASCII.GetBytes(header.PadRight(512)).CopyTo(bytes, 0);
        File.WriteAllBytes(Path.Combine(env.Root, "daily.cld"), bytes);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1797920880), DeepScanService.DailyBuildTime(env.Root));
        Assert.Null(DeepScanService.DailyBuildTime(Path.Combine(env.Root, "yok")));
    }
}
