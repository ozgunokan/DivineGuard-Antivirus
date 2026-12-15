using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using DivineGuard.Core.Updates;

namespace DivineGuard.Tests;

public sealed class AppUpdaterTests
{
    private const string Repo = AppUpdater.Repository;

    /// <summary>GitHub'ın yerine geçen sahte sunucu: adres → yanıt.</summary>
    private sealed class FakeGitHub(Dictionary<string, byte[]> routes) : HttpMessageHandler
    {
        public List<string> Requested { get; } = [];
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            var url = req.RequestUri!.ToString();
            Requested.Add(url);
            return Task.FromResult(routes.TryGetValue(url, out var body)
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) }
                : new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    /// <summary>Gerçek bir sürüm bilgisi taşıyan dosya: bu testin kendi derlemesi (ProductVersion'ı var).</summary>
    private static (byte[] Bytes, Version Version) SampleExe()
    {
        var path = typeof(AppUpdater).Assembly.Location;
        var v = AppUpdater.ParseVersion(FileVersionInfo.GetVersionInfo(path).ProductVersion!)!;
        return (File.ReadAllBytes(path), v);
    }

    private static (string PublicPem, Func<byte[], byte[]> Sign) NewKey()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return (key.ExportSubjectPublicKeyInfoPem(), data => key.SignData(data, HashAlgorithmName.SHA256));
    }

    private static Dictionary<string, byte[]> Release(Version v, byte[] exe, byte[]? sig, string? exeUrl = null)
    {
        var name = $"DivineGuard-Kurulum-{v.ToString(3)}.exe";
        var baseUrl = $"https://github.com/{Repo}/releases/download/v{v.ToString(3)}/";
        exeUrl ??= baseUrl + name;
        var assets = new List<string> { $$"""{"name":"{{name}}","browser_download_url":"{{exeUrl}}"}""" };
        if (sig is not null) assets.Add($$"""{"name":"{{name}}.sig","browser_download_url":"{{baseUrl + name}}.sig"}""");
        var routes = new Dictionary<string, byte[]>
        {
            [$"https://api.github.com/repos/{Repo}/releases/latest"] =
                Encoding.UTF8.GetBytes($$"""{"tag_name":"v{{v.ToString(3)}}","assets":[{{string.Join(",", assets)}}]}"""),
            [exeUrl] = exe,
        };
        if (sig is not null) routes[baseUrl + name + ".sig"] = sig;
        return routes;
    }

    private static string Older(Version v) => v.Build > 0 ? $"{v.Major}.{v.Minor}.{v.Build - 1}" : $"{v.Major}.{Math.Max(0, v.Minor - 1)}.99";

    [Fact]
    public async Task NewerSignedRelease_IsDownloadedVerifiedAndLaunched()
    {
        using var env = new TempEnv();
        var (exe, v) = SampleExe();
        var (pub, sign) = NewKey();
        string? launched = null;
        await using var u = new AppUpdater(env.Paths, Older(v), () => true, _ => { }, new FakeGitHub(Release(v, exe, sign(exe))), pub)
            { AnnounceDelay = TimeSpan.Zero, Launch = p => launched = p };

        var msg = await u.CheckAsync(CancellationToken.None);

        Assert.NotNull(launched);
        Assert.Equal(exe, File.ReadAllBytes(launched!));
        Assert.StartsWith(Path.Combine(env.Paths.Root, "updates"), launched);
        Assert.Contains("kuruluyor", msg);
        Assert.Null(u.LastError);
        Assert.True(u.Installing);                    // arayüz "güncelleniyor" gösterir
        Assert.Equal(v.ToString(3), u.BusyVersion);
    }

    [Fact]
    public async Task SameVersion_DoesNothing()
    {
        using var env = new TempEnv();
        var (exe, v) = SampleExe();
        var (pub, sign) = NewKey();
        var gh = new FakeGitHub(Release(v, exe, sign(exe)));
        bool launched = false;
        await using var u = new AppUpdater(env.Paths, v.ToString(3), () => true, _ => { }, gh, pub) { AnnounceDelay = TimeSpan.Zero, Launch = _ => launched = true };

        Assert.Contains("güncel", await u.CheckAsync(CancellationToken.None));
        Assert.False(launched);
        Assert.Single(gh.Requested); // kurulum dosyası indirilmedi
    }

    [Fact]
    public async Task TamperedFile_IsNotLaunched()
    {
        using var env = new TempEnv();
        var (exe, v) = SampleExe();
        var (pub, sign) = NewKey();
        var sig = sign(exe);
        var tampered = (byte[])exe.Clone();
        tampered[^1] ^= 0xFF;
        bool launched = false;
        await using var u = new AppUpdater(env.Paths, Older(v), () => true, _ => { }, new FakeGitHub(Release(v, tampered, sig)), pub)
            { AnnounceDelay = TimeSpan.Zero, Launch = _ => launched = true };

        var msg = await u.CheckAsync(CancellationToken.None);

        Assert.False(launched);
        Assert.Contains("imza", msg);
        Assert.False(u.Installing);
        Assert.Null(u.BusyVersion);
        Assert.Empty(Directory.EnumerateFiles(Path.Combine(env.Paths.Root, "updates"), "*.exe"));
    }

    [Fact]
    public async Task WrongKey_Unsigned_AndForeignUrl_AreRejected()
    {
        using var env = new TempEnv();
        var (exe, v) = SampleExe();
        var (pub, _) = NewKey();
        var (_, otherSign) = NewKey();
        bool launched = false;

        await using (var u = new AppUpdater(env.Paths, Older(v), () => true, _ => { }, new FakeGitHub(Release(v, exe, otherSign(exe))), pub)
            { AnnounceDelay = TimeSpan.Zero, Launch = _ => launched = true })
            Assert.Contains("imza", await u.CheckAsync(CancellationToken.None));

        await using (var u = new AppUpdater(env.Paths, Older(v), () => true, _ => { }, new FakeGitHub(Release(v, exe, null)), pub)
            { AnnounceDelay = TimeSpan.Zero, Launch = _ => launched = true })
            Assert.Contains("imzasız", await u.CheckAsync(CancellationToken.None));

        var (_, sign) = NewKey();
        await using (var u = new AppUpdater(env.Paths, Older(v), () => true, _ => { },
                   new FakeGitHub(Release(v, exe, sign(exe), exeUrl: "https://example.com/DivineGuard-Kurulum.exe")), pub)
            { AnnounceDelay = TimeSpan.Zero, Launch = _ => launched = true })
            Assert.Contains("Beklenmeyen indirme adresi", await u.CheckAsync(CancellationToken.None));

        Assert.False(launched);
    }

    [Fact]
    public async Task VersionMismatchBetweenTagAndFile_IsRejected()
    {
        using var env = new TempEnv();
        var (exe, v) = SampleExe();
        var (pub, sign) = NewKey();
        var claimed = new Version(v.Major + 1, 0, 0); // etiket daha yeni diyor ama dosya eski sürüm
        bool launched = false;
        await using var u = new AppUpdater(env.Paths, v.ToString(3), () => true, _ => { }, new FakeGitHub(Release(claimed, exe, sign(exe))), pub)
            { AnnounceDelay = TimeSpan.Zero, Launch = _ => launched = true };

        Assert.Contains("uyuşmuyor", await u.CheckAsync(CancellationToken.None));
        Assert.False(launched);
    }

    [Theory]
    [InlineData("v0.2.4", "0.2.4")]
    [InlineData("0.3.0+abc123", "0.3.0")]
    [InlineData("1.2", "1.2.0")]
    [InlineData("v1.0.0-beta", "1.0.0")]
    public void ParseVersion_HandlesTagsAndBuildMetadata(string input, string expected) =>
        Assert.Equal(Version.Parse(expected), AppUpdater.ParseVersion(input));

    [Fact]
    public void EmbeddedPublicKey_IsValidP256()
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(AppUpdater.PublicKeyPem);
        Assert.Equal(256, key.KeySize);
    }

    /// <summary>
    /// Gerçek anahtarla elle imzalanmış bir dosya varsa (DG_UPDATE_SIG_TEST=dosya yolu, yanında .sig), gömülü açık
    /// anahtarla doğrulanır. CI'da bu değişken yoktur; test hiçbir şey yapmadan geçer.
    /// </summary>
    [Fact]
    public void RealKeySignature_VerifiesWhenProvided()
    {
        var file = Environment.GetEnvironmentVariable("DG_UPDATE_SIG_TEST");
        if (string.IsNullOrEmpty(file)) return;
        using var fs = File.OpenRead(file);
        Assert.True(AppUpdater.VerifySignature(fs, File.ReadAllBytes(file + ".sig")));
    }
}
