using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using DivineGuard.Core;
using DivineGuard.Core.DeepScan;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Ipc;
using DivineGuard.Service;
using Microsoft.Extensions.Logging.Abstractions;

namespace DivineGuard.Tests;

/// <summary>Derin tarama motorunun yönetimi ve servis içi taramalar.</summary>
public sealed class DeepScanTests : IAsyncLifetime
{
    private readonly TempEnv _env = new();
    private readonly string _pipe = "DivineGuard.Test." + Guid.NewGuid().ToString("N");
    private readonly CancellationTokenSource _cts = new();
    private ProtectionEngine _engine = null!;
    private Task _server = null!;
    private IpcClient _client = null!;
    private readonly byte[] _bad = "derin tarama testi zararlısı"u8.ToArray();

    public async Task InitializeAsync()
    {
        File.WriteAllText(_env.Paths.CustomHashList, Convert.ToHexStringLower(SHA256.HashData(_bad)) + " Test.JobBad\n");
        new Settings { WatchedFolders = [_env.Watch], ProcessGuardEnabled = false }.Save(_env.Paths);
        _engine = new ProtectionEngine(_env.Paths, NullLogger.Instance, engineInstallDir: Path.Combine(_env.Root, "no-engine"));
        await _engine.ApplySettingsAsync();
        _server = new PipeServer(_engine, NullLogger.Instance, _pipe).RunAsync(_cts.Token);
        _client = new IpcClient(_pipe);
    }

    public async Task DisposeAsync()
    {
        _cts.Cancel();
        try { await _server; } catch (OperationCanceledException) { }
        await _engine.DisposeAsync();
        _env.Dispose();
    }

    private async Task<ScanJobStatus> RunJobAsync(params string[] paths)
    {
        var start = await _client.SendAsync(IpcCommands.ScanStart,
            new() { ["paths"] = JsonSerializer.Serialize(paths, IpcJson.Options) });
        Assert.True(start.Ok, start.Error);
        var id = start.As<string>()!;
        for (int i = 0; i < 100; i++)
        {
            var st = (await _client.SendAsync(IpcCommands.ScanStatus, new() { ["id"] = id })).As<ScanJobStatus>();
            Assert.NotNull(st);
            if (st!.Done) return st;
            await Task.Delay(100);
        }
        throw new TimeoutException("Tarama bitmedi.");
    }

    [Fact]
    public async Task Service_scans_folder_for_the_client()
    {
        var dir = Directory.CreateDirectory(Path.Combine(_env.Root, "scanme", "alt")).FullName;
        File.WriteAllBytes(Path.Combine(dir, "kotu.bin"), _bad);
        File.WriteAllText(Path.Combine(dir, "temiz.txt"), "temiz");
        File.WriteAllText(Path.Combine(_env.Root, "scanme", "temiz2.txt"), "temiz");

        var st = await RunJobAsync(Path.Combine(_env.Root, "scanme"));

        Assert.Equal(3, st.Scanned);
        Assert.Equal(0, st.Errors);
        var t = Assert.Single(st.Threats);
        Assert.Equal("Test.JobBad", t.ThreatName);
        Assert.EndsWith("kotu.bin", t.Path);
        Assert.False(st.DeepScanActive); // motor kurulu değil: hızlı motorlarla yapıldı ve bu bildirildi
        Assert.True(File.Exists(t.Path)); // elle tarama dosyaya dokunmaz
    }

    [Fact]
    public async Task Missing_path_counts_as_error()
    {
        var st = await RunJobAsync(Path.Combine(_env.Root, "yok-boyle-bir-yer"));
        Assert.Equal(0, st.Scanned);
        Assert.Equal(1, st.Errors);
    }

    [Theory]
    [InlineData("goreli\\yol")]
    [InlineData(@"\\sunucu\paylasim")]
    public async Task Relative_and_network_paths_are_refused(string path)
    {
        var r = await _client.SendAsync(IpcCommands.ScanStart, new() { ["paths"] = JsonSerializer.Serialize(new[] { path }, IpcJson.Options) });
        Assert.False(r.Ok);
    }

    [Fact]
    public async Task Unknown_job_is_not_found()
    {
        var r = await _client.SendAsync(IpcCommands.ScanStatus, new() { ["id"] = "yok" });
        Assert.False(r.Ok);
    }

    [Fact]
    public async Task Job_can_be_cancelled()
    {
        var dir = Directory.CreateDirectory(Path.Combine(_env.Root, "cok")).FullName;
        for (int i = 0; i < 300; i++) File.WriteAllText(Path.Combine(dir, $"{i}.txt"), new string('x', 20_000));
        var start = await _client.SendAsync(IpcCommands.ScanStart, new() { ["paths"] = JsonSerializer.Serialize(new[] { dir }, IpcJson.Options) });
        var id = start.As<string>()!;
        Assert.True((await _client.SendAsync(IpcCommands.ScanCancel, new() { ["id"] = id })).Ok);
        ScanJobStatus? st = null;
        for (int i = 0; i < 100 && st is not { Done: true }; i++)
        {
            await Task.Delay(50);
            st = (await _client.SendAsync(IpcCommands.ScanStatus, new() { ["id"] = id })).As<ScanJobStatus>();
        }
        Assert.True(st!.Done);
        Assert.True(st.Cancelled);
    }

    [Fact]
    public async Task Status_reports_engine_not_installed_and_toggle_disables_it()
    {
        for (int i = 0; i < 50 && _engine.Deep?.State != DeepScanState.NotInstalled; i++) await Task.Delay(50);
        var s = await _client.GetStatusAsync();
        Assert.Equal("NotInstalled", s!.DeepState);
        Assert.Equal("kurulu değil", s.DeepText);
        Assert.Equal("Light", s.DeepMode);

        var set = Settings.Load(_env.Paths);
        set.DeepScanEnabled = false;
        set.Save(_env.Paths);
        await _engine.ApplySettingsAsync();
        s = await _client.GetStatusAsync();
        Assert.Equal("Disabled", s!.DeepState);
        Assert.Equal("kapalı", s.DeepText);
    }

    [Fact]
    public async Task Selftest_says_engine_not_ready()
    {
        var r = await _client.SendAsync(IpcCommands.SelfTest);
        Assert.False(r.Ok);
        Assert.Contains("hazır değil", r.Error);
    }
}

public sealed class DeepScanUnitTests
{
    [Fact]
    public void Light_mode_skips_main_database_and_prefers_newest_file()
    {
        var dir = Directory.CreateTempSubdirectory("dg-db-").FullName;
        try
        {
            foreach (var f in new[] { "main.cvd", "daily.cvd", "daily.cld", "bytecode.cvd", "safebrowsing.cvd" })
                File.WriteAllText(Path.Combine(dir, f), "x");
            File.SetLastWriteTimeUtc(Path.Combine(dir, "daily.cvd"), DateTime.UtcNow.AddDays(-3));

            var light = DeepScanEngine.DatabaseFiles(dir, DeepScanMode.Light).Select(p => Path.GetFileName(p)!).ToArray();
            var full = DeepScanEngine.DatabaseFiles(dir, DeepScanMode.Full).Select(p => Path.GetFileName(p)!).ToArray();

            Assert.Equal(["daily.cld", "bytecode.cvd"], light);
            Assert.Equal(["main.cvd", "daily.cld", "bytecode.cvd"], full);
            Assert.Empty(DeepScanEngine.DatabaseFiles(Path.Combine(dir, "yok"), DeepScanMode.Full));
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void Update_config_points_at_private_database_folder()
    {
        var conf = DeepScanService.BuildUpdateConf(@"C:\veri\engine\db", @"C:\veri\engine\update.log", "https://ayna.test/clamav");
        Assert.Contains(@"DatabaseDirectory C:\veri\engine\db", conf);
        Assert.Contains(@"UpdateLogFile C:\veri\engine\update.log", conf);
        Assert.DoesNotContain("TCPSocket", conf); // ağ portu yok
    }

    [Fact]
    public void Zipped_eicar_is_a_valid_archive_with_the_test_string()
    {
        using var zip = new ZipArchive(new MemoryStream(EicarEngine.CreateZippedTestBytes()));
        var e = Assert.Single(zip.Entries);
        using var s = e.Open();
        var ms = new MemoryStream();
        s.CopyTo(ms);
        Assert.Equal(EicarEngine.CreateTestBytes(), ms.ToArray());
    }

    [Fact]
    public void Scanner_uses_the_given_file_opener()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "temiz");
            var scanner = new Scanner([new EicarEngine()], new ScannerOptions());
            int calls = 0;
            var r = scanner.ScanFile(path, p => { calls++; return Scanner.OpenForScan(p); });
            Assert.Equal(Verdict.Clean, r.Verdict);
            Assert.Equal(1, calls);

            var denied = scanner.ScanFile(path, _ => throw new UnauthorizedAccessException("yok"));
            Assert.Equal(Verdict.Error, denied.Verdict);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Engine_not_ready_means_no_detection()
    {
        var e = new DeepEngine(() => null);
        using var ms = new MemoryStream(EicarEngine.CreateTestBytes());
        Assert.Null(e.Inspect(new ScanTarget { Path = "x", Length = ms.Length, Sha256 = TempEnv.Sha(ms.ToArray()), Head = ms.ToArray(), Content = ms }));
    }

    /// <summary>
    /// Gerçek motorla: yalnızca DIVINEGUARD_TEST_ENGINE (kütüphane klasörü) ve DIVINEGUARD_TEST_ENGINE_DB
    /// (imza klasörü) verildiyse çalışır. EICAR bellekte zip'lenir; dosya yolu sınaması için geçici dosyaya yazılır.
    /// </summary>
    [Fact]
    public void Real_engine_finds_zipped_eicar_in_memory_and_file()
    {
        var lib = Environment.GetEnvironmentVariable("DIVINEGUARD_TEST_ENGINE");
        var db = Environment.GetEnvironmentVariable("DIVINEGUARD_TEST_ENGINE_DB");
        if (lib is null || db is null) return;

        using var engine = new DeepScanEngine(lib);
        engine.Load(db, DeepScanMode.Light, Path.Combine(Path.GetTempPath(), "dg-deep-test-tmp"));
        var zip = EicarEngine.CreateZippedTestBytes();

        var mem = engine.ScanBytes(zip);
        Assert.Equal(DeepVerdict.Infected, mem.Verdict);
        Assert.Contains("Eicar", mem.ThreatName);
        Assert.DoesNotContain("ClamAV", mem.ThreatName);

        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllBytes(path, zip);
            using var fs = Scanner.OpenForScan(path);
            Assert.Equal(DeepVerdict.Infected, engine.Scan(fs).Verdict);
        }
        finally { File.Delete(path); }

        Assert.Equal(DeepVerdict.Clean, engine.ScanBytes("temiz bir metin"u8).Verdict);
    }

    [Fact]
    public void Rule_files_are_found_in_all_folders_recursively()
    {
        using var t = new TempEnv();
        var a = Directory.CreateDirectory(Path.Combine(t.Root, "a", "alt")).FullName;
        var b = Path.Combine(t.Root, "b");
        File.WriteAllText(Path.Combine(a, "x.yar"), "");
        File.WriteAllText(Path.Combine(a, "y.YARA"), "");
        File.WriteAllText(Path.Combine(a, "not-rule.txt"), "");
        var found = DeepScanEngine.RuleFiles([Path.Combine(t.Root, "a"), b, Path.Combine(t.Root, "yok")]);
        Assert.Equal(["x.yar", "y.YARA"], found.Select(Path.GetFileName));
    }

    [Theory]
    [InlineData("YARA.Ransom_Foo.UNOFFICIAL", "YARA.Ransom_Foo")]
    [InlineData("Win.Trojan.Agent-123", "Win.Trojan.Agent-123")]
    public void Unofficial_suffix_is_hidden(string raw, string shown) => Assert.Equal(shown, DeepEngine.CleanName(raw));

    /// <summary>Gerçek motorla: YARA kuralı yakalar; motorun desteklemediği kural atlanır, motoru düşürmez.</summary>
    [Fact]
    public void Real_engine_loads_yara_rules_and_skips_unsupported_ones()
    {
        var lib = Environment.GetEnvironmentVariable("DIVINEGUARD_TEST_ENGINE");
        var db = Environment.GetEnvironmentVariable("DIVINEGUARD_TEST_ENGINE_DB");
        if (lib is null || db is null) return;

        using var t = new TempEnv();
        var rules = Directory.CreateDirectory(Path.Combine(t.Root, "rules")).FullName;
        File.WriteAllText(Path.Combine(rules, "good.yara"),
            "rule DivineGuard_Test_Probe { strings: $a = \"DG-YARA-TEST-4471\" condition: $a }");
        File.WriteAllText(Path.Combine(rules, "needs_pe.yara"),
            "import \"pe\"\nrule Needs_Pe { condition: pe.number_of_sections > 1 }");
        File.WriteAllText(Path.Combine(rules, "broken.yar"), "rule {{{ bu kural değil");

        using var engine = new DeepScanEngine(lib);
        engine.Load(db, DeepScanMode.Light, Path.Combine(Path.GetTempPath(), "dg-deep-test-tmp"), DeepScanEngine.RuleFiles([rules]));

        Assert.Equal(1, engine.RuleFileCount);
        Assert.Equal(2, engine.SkippedRuleFiles.Count);
        var hit = new DeepEngine(() => engine).Inspect(Target("xx DG-YARA-TEST-4471 xx"u8.ToArray()));
        Assert.Equal("YARA.DivineGuard_Test_Probe", hit?.ThreatName);
        Assert.Equal(DeepVerdict.Clean, engine.ScanBytes("temiz bir metin"u8).Verdict);
    }

    private static ScanTarget Target(byte[] data) =>
        new() { Path = "x", Length = data.Length, Sha256 = TempEnv.Sha(data), Head = data, Content = new MemoryStream(data) };
}
