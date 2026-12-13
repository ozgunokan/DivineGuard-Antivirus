using DivineGuard.Core;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Signatures;

namespace DivineGuard.Tests;

public sealed class SignedExemptionTests
{
    /// <summary>Her dosyada verilen adla tespit yapan sahte motor.</summary>
    private sealed class FakeEngine(string name, string threat) : IScanEngine
    {
        public string Name => name;
        public Detection? Inspect(ScanTarget target) => new(threat, name);
    }

    private static Scanner ScannerWith(string engine, string threat, bool trust = true) =>
        new([new FakeEngine(engine, threat)], new ScannerOptions { SoftHeuristics = trust });

    /// <summary>Gömülü Authenticode imzalı, Windows'un güvendiği bir dosya: testleri çalıştıran .NET programı (Microsoft imzalı).</summary>
    private static string? SignedFile()
    {
        var p = Environment.ProcessPath;
        return p is not null && SignatureVerifier.Verify(p).Trusted ? p : null;
    }

    [Theory]
    [InlineData("Win.Packed.Mikey-9859688-0", true)]
    [InlineData("Win.Trojan.Generic-9947715-0", true)]
    [InlineData("Heuristics.Encrypted.Zip", true)]
    [InlineData("YARA.Win32_Ransomware_Generic", false)]   // YARA kuralı: kesin kabul edilir
    [InlineData("Win.Trojan.Emotet-1234", false)]
    [InlineData("Eicar-Signature", false)]
    public void HeuristicNames(string name, bool heuristic) => Assert.Equal(heuristic, Scanner.IsHeuristicName(name));

    [Fact]
    public void SignedFile_HeuristicDetection_IsIgnored()
    {
        var f = SignedFile();
        if (f is null) return; // bu ortamda imzalı bir dosya bulunamadı
        var r = ScannerWith(DeepEngine.EngineName, "Win.Packed.Mikey-9859688-0").ScanFile(f);
        Assert.Equal(Verdict.Clean, r.Verdict);
        Assert.Contains("sezgisel tespit yok sayıldı", r.Message);
        Assert.Contains("Microsoft", r.Message);
        Assert.NotNull(r.Sha256);
    }

    [Fact]
    public void SignedFile_ExactOrYaraDetection_StillCounts()
    {
        var f = SignedFile();
        if (f is null) return;
        Assert.True(ScannerWith(DeepEngine.EngineName, "Win.Trojan.Emotet-1234").ScanFile(f).IsThreat);
        Assert.True(ScannerWith(DeepEngine.EngineName, "YARA.Test_Generic").ScanFile(f).IsThreat);
        Assert.True(ScannerWith("Hash", "Win.Packed.Mikey-1").ScanFile(f).IsThreat); // başka motorun tespiti
        Assert.True(ScannerWith(DeepEngine.EngineName, "Win.Packed.Mikey-1", trust: false).ScanFile(f).IsThreat);
    }

    [Fact]
    public void UnsignedFile_HeuristicDetection_IsSuspicious()
    {
        using var env = new TempEnv();
        var f = Path.Combine(env.Root, "imzasiz.dll");
        File.Copy(typeof(SignedExemptionTests).Assembly.Location, f);
        Assert.False(SignatureVerifier.Verify(f).Trusted);
        var r = ScannerWith(DeepEngine.EngineName, "Win.Packed.Mikey-9859688-0").ScanFile(f);
        Assert.Equal(Verdict.Suspicious, r.Verdict);
        Assert.False(r.IsThreat);
        Assert.Equal("Şüpheli: Win.Packed.Mikey-9859688-0", r.DisplayName);
        // Kesin tespit imzasız dosyada tehdit olarak kalır.
        Assert.True(ScannerWith(DeepEngine.EngineName, "Win.Trojan.Emotet-1234").ScanFile(f).IsThreat);
    }

    [Fact]
    public void TamperedSignedFile_IsNotTrusted()
    {
        var src = SignedFile();
        if (src is null) return;
        using var env = new TempEnv();
        var f = Path.Combine(env.Root, "bozuk.exe");
        var bytes = File.ReadAllBytes(src);
        bytes[bytes.Length / 2] ^= 0xFF; // imzalı içeriğin ortasında tek bayt değişti
        File.WriteAllBytes(f, bytes);
        Assert.False(SignatureVerifier.Verify(f).Trusted);
        Assert.Equal(Verdict.Suspicious, ScannerWith(DeepEngine.EngineName, "Win.Packed.Mikey-9859688-0").ScanFile(f).Verdict);
    }

    private static ScannerHolder HeuristicHolder(TempEnv env) =>
        new(() => new Scanner([new FakeEngine(DeepEngine.EngineName, "Win.Packed.Mikey-9859688-0")],
            new ScannerOptions { AllowList = new AllowList(env.Paths.AllowList), ExcludedDirectories = [env.Paths.QuarantineDir] }));

    [Fact]
    public void Suspicious_is_never_quarantined_even_in_quarantine_mode()
    {
        using var env = new TempEnv();
        var f = Path.Combine(env.Watch, "a.bin");
        File.WriteAllText(f, "x");
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.Quarantine);
        var ev = handler.ReportSuspicious(new ScanResult(f, Verdict.Suspicious, "Win.Packed.X", DeepEngine.EngineName), "test");
        Assert.True(ev.IsSuspicious);
        Assert.Null(ev.QuarantineId);
        Assert.True(File.Exists(f));
        Assert.True(Assert.Single(handler.ReadHistory()).IsSuspicious);
    }

    [Fact]
    public async Task RealTime_suspicious_file_is_reported_once_and_left_alone()
    {
        using var env = new TempEnv();
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.Quarantine);
        var tcs = new TaskCompletionSource<DetectionEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        handler.Detected += e => tcs.TrySetResult(e);
        using var monitor = new RealTimeMonitor(HeuristicHolder(env), handler, env.Paths,
            new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(100) });
        monitor.Start([env.Watch]);

        var file = Path.Combine(env.Watch, "guncelleme.nupkg");
        File.WriteAllText(file, "paket");
        var done = await Task.WhenAny(tcs.Task, Task.Delay(TimeSpan.FromSeconds(10)));
        Assert.True(done == tcs.Task, "Şüpheli bildirimi gelmedi.");
        var ev = await tcs.Task;
        Assert.Equal(DetectionEvent.SuspiciousAction, ev.Action);
        File.SetLastAccessTimeUtc(file, DateTime.UtcNow); // aynı sürüme yeni olay: tekrar bildirilmemeli
        await Task.Delay(1000);
        Assert.True(File.Exists(file));
        Assert.Single(handler.ReadHistory());
    }

    [Fact]
    public async Task ProcessGuard_does_not_kill_suspicious_program()
    {
        using var env = new TempEnv();
        var exe = Path.Combine(env.Watch, "imzasiz-ping.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "ping.exe"), exe); // kopya: Windows katalog imzası geçmez
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.Quarantine);
        using var guard = new ProcessGuard(HeuristicHolder(env), handler);
        using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(exe, "-n 10 127.0.0.1")
        { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true })!;
        try
        {
            var ev = await guard.CheckAsync(p.Id);
            Assert.NotNull(ev);
            Assert.True(ev!.IsSuspicious);
            Assert.False(p.HasExited);
            Assert.True(File.Exists(exe));
            Assert.Null(await guard.CheckAsync(p.Id)); // bir kez bildirilir
        }
        finally { if (!p.HasExited) p.Kill(); }
    }
}
