using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using DivineGuard.Core.AppControl;

namespace DivineGuard.Tests;

public sealed class AppControlTests
{
    /// <summary>Politikayı yüklemek yerine son XML'i saklayan sahte yükleyici.</summary>
    private sealed class FakeDeployer : IPolicyDeployer
    {
        public int Calls;
        public string? FailWith;
        /// <summary>Politika adına (archive/recent) göre son yüklenen XML.</summary>
        public readonly Dictionary<string, string> Xml = [];
        public readonly List<string> Order = [];
        public string? Archive => Xml.GetValueOrDefault("archive");
        public string? Recent => Xml.GetValueOrDefault("recent");
        public Task<string?> DeployAsync(string xmlPath, string binaryPath, CancellationToken ct)
        {
            Calls++;
            var name = Path.GetFileNameWithoutExtension(xmlPath);
            Order.Add(name);
            if (FailWith is null) Xml[name] = File.ReadAllText(xmlPath);
            return Task.FromResult(FailWith);
        }
    }

    private const string BaseId = "{11111111-2222-3333-4444-555555555555}";

    /// <summary>İmzasız bir program dosyası (testin kendi kitaplığı) kopyası.</summary>
    private static string CopyTestPe(string dir, string name = "prog.dll")
    {
        var dest = Path.Combine(dir, name);
        File.Copy(typeof(AppControlTests).Assembly.Location, dest, overwrite: true);
        return dest;
    }

    private static string FlatSha(string path) => Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path)));

    /// <summary>Arka plan döngüsü varsayılan olarak çalışmaz (1 saat): testler yüklemeyi DeployNowAsync ile kendisi tetikler.</summary>
    private static AppControlManager NewManager(TempEnv env, FakeDeployer d, bool installed = true, TimeSpan? loop = null)
    {
        var dir = Path.Combine(env.Root, "appcontrol");
        Directory.CreateDirectory(dir);
        if (installed) File.WriteAllText(Path.Combine(dir, "base.json"), JsonSerializer.Serialize(new { basePolicyId = BaseId, mode = "Audit" }));
        return new AppControlManager(dir, d, deployDelay: loop ?? TimeSpan.FromHours(1));
    }

    [Fact]
    public void AuthenticodeHash_MatchesSpecForUnsignedPe()
    {
        // İmzasız bir PE'de Authenticode özeti: dosyanın tamamı, sağlama toplamı (4 bayt) ve sertifika tablosu girişi (8 bayt) hariç.
        using var env = new TempEnv();
        var pe = CopyTestPe(env.Root);
        var b = File.ReadAllBytes(pe);
        int opt = BitConverter.ToInt32(b, 0x3c) + 24;
        bool pe32Plus = BitConverter.ToUInt16(b, opt) == 0x20b;
        int checksum = opt + 64, certEntry = opt + (pe32Plus ? 112 : 96) + 4 * 8;
        Assert.Equal(0, BitConverter.ToInt32(b, certEntry + 4)); // imzasız
        var data = b[..checksum].Concat(b[(checksum + 4)..certEntry]).Concat(b[(certEntry + 8)..]).ToArray();

        var h = AuthenticodeHash.Compute(pe);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(data)), h.Sha256);
        Assert.Equal(Convert.ToHexString(SHA1.HashData(data)), h.Sha1);

        File.AppendAllText(pe, "x"); // tek bayt eklemek özeti değiştirir
        Assert.NotEqual(h.Sha256, AuthenticodeHash.Compute(pe).Sha256);
    }

    [Fact]
    public void IsControlledFile_OnlyProgramsAndInstallers()
    {
        using var env = new TempEnv();
        Assert.True(AuthenticodeHash.IsControlledFile(CopyTestPe(env.Root)));
        var txt = Path.Combine(env.Root, "a.txt"); File.WriteAllText(txt, "MZ ama program değil");
        Assert.False(AuthenticodeHash.IsControlledFile(txt));
        var msi = Path.Combine(env.Root, "kur.msi"); File.WriteAllText(msi, "x");
        Assert.True(AuthenticodeHash.IsControlledFile(msi));
    }

    [Fact]
    public async Task Approve_AddsHashRulesAndDeploys()
    {
        using var env = new TempEnv();
        var d = new FakeDeployer();
        await using var m = NewManager(env, d);
        Assert.True(m.Enabled);
        m.Start();
        var pe = CopyTestPe(env.Root);
        Assert.True(m.Approve(pe, FlatSha(pe)));
        Assert.False(m.Approve(pe, FlatSha(pe))); // ikinci kez eklenmez
        Assert.True(await m.DeployNowAsync());

        var h = AuthenticodeHash.Compute(pe);
        // Açılıştaki ilk yükleme arşivi kurar: dosya orada, "yeni" politika boş.
        Assert.Contains(h.Sha256, d.Archive);
        Assert.Contains(h.Sha1, d.Archive);
        Assert.DoesNotContain(h.Sha256, d.Recent);
        Assert.Contains($"<BasePolicyID>{BaseId}</BasePolicyID>", d.Archive);
        Assert.Contains("Supplemental Policy", d.Recent);
        Assert.Equal(1, m.ApprovedCount);

        // Sonraki onaylar yalnızca küçük "yeni" politikaya gider; arşiv yeniden yüklenmez.
        var pe2 = CopyTestPe(env.Root, "iki.dll");
        File.AppendAllText(pe2, "farklı");
        d.Order.Clear();
        Assert.True(m.Approve(pe2, FlatSha(pe2)));
        Assert.True(await m.DeployNowAsync());
        Assert.Equal(["recent"], d.Order);
        Assert.Contains(AuthenticodeHash.Compute(pe2).Sha256, d.Recent);
        Assert.Equal(1, m.ArchivedCount);
    }

    [Fact]
    public async Task Approve_RejectsFileChangedAfterScan()
    {
        // Tarama ile onay arasında dosya değiştirilirse (ör. temiz dosyanın yerine zararlı konursa) onaylanmaz.
        using var env = new TempEnv();
        await using var m = NewManager(env, new FakeDeployer());
        m.Start();
        var pe = CopyTestPe(env.Root);
        var scanned = FlatSha(pe);
        File.AppendAllText(pe, "değişti");
        Assert.False(m.Approve(pe, scanned));
        Assert.Equal(0, m.ApprovedCount);
    }

    [Fact]
    public async Task Approve_IgnoresNonProgramsAndDisabledState()
    {
        using var env = new TempEnv();
        var txt = Path.Combine(env.Root, "not.txt"); File.WriteAllText(txt, "merhaba");
        await using (var m = NewManager(env, new FakeDeployer()))
        {
            m.Start();
            Assert.False(m.Approve(txt, FlatSha(txt)));
        }
        using var env2 = new TempEnv();
        var d = new FakeDeployer();
        await using var off = NewManager(env2, d, installed: false);
        off.Start();
        var pe = CopyTestPe(env2.Root);
        Assert.False(off.Enabled);
        Assert.False(off.Approve(pe, FlatSha(pe)));
        Assert.False(await off.DeployNowAsync());
        Assert.Equal(0, d.Calls);
    }

    [Fact]
    public async Task ApprovedList_SurvivesRestart_AndSupplementalIdIsStable()
    {
        using var env = new TempEnv();
        var d1 = new FakeDeployer();
        var pe = CopyTestPe(env.Root);
        await using (var m = NewManager(env, d1))
        {
            m.Start();
            m.Approve(pe, FlatSha(pe));
            await m.DeployNowAsync();
        }
        var id1 = System.Text.RegularExpressions.Regex.Match(d1.Archive!, "<PolicyID>(.*?)</PolicyID>").Groups[1].Value;

        var d2 = new FakeDeployer();
        await using var m2 = NewManager(env, d2);
        m2.Start();
        Assert.Equal(1, m2.ApprovedCount);
        Assert.False(m2.Approve(pe, FlatSha(pe)));
        await m2.DeployNowAsync();
        Assert.Contains($"<PolicyID>{id1}</PolicyID>", d2.Archive);
        Assert.Contains(AuthenticodeHash.Compute(pe).Sha256, d2.Archive);
    }

    [Fact]
    public async Task RecentPolicy_RollsIntoArchive()
    {
        using var env = new TempEnv();
        var d = new FakeDeployer();
        var dir = Path.Combine(env.Root, "appcontrol");
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "base.json"), JsonSerializer.Serialize(new { basePolicyId = BaseId, mode = "Audit" }));
        await using var m = new AppControlManager(dir, d, deployDelay: TimeSpan.FromHours(1)) { RollThreshold = 2 };
        m.Start();
        await m.DeployNowAsync();
        for (int i = 0; i < 3; i++)
        {
            var pe = CopyTestPe(env.Root, $"p{i}.dll");
            File.AppendAllText(pe, new string('x', i + 1));
            Assert.True(m.Approve(pe, FlatSha(pe)));
        }
        d.Order.Clear();
        await m.DeployNowAsync(); // 3 > 2: arşiv yeniden kurulur, yeni boşalır
        Assert.Equal(["archive", "recent"], d.Order);
        Assert.Equal(3, m.ArchivedCount);
        Assert.DoesNotContain("ID_ALLOW_H_", d.Recent);        // gerçek dosya kalmadı
        Assert.Contains("ID_ALLOW_BOS_YER_TUTUCU", d.Recent); // yalnızca yer tutucu (Windows boş politikayı yüklemez)
    }

    [Fact]
    public async Task SamePolicy_VersionAlwaysIncreases()
    {
        using var env = new TempEnv();
        var d = new FakeDeployer();
        await using var m = NewManager(env, d);
        m.Start();
        var versions = new List<Version>();
        for (int i = 0; i < 3; i++)
        {
            await m.DeployNowAsync();
            versions.Add(Version.Parse(System.Text.RegularExpressions.Regex.Match(d.Recent!, "<VersionEx>(.*?)</VersionEx>").Groups[1].Value));
        }
        Assert.True(versions[1] > versions[0] && versions[2] > versions[1]);
    }

    [Fact]
    public async Task FailedDeploy_IsRetried()
    {
        using var env = new TempEnv();
        var d = new FakeDeployer { FailWith = "denenmiş hata" };
        await using var m = NewManager(env, d, loop: TimeSpan.FromMilliseconds(50));
        m.Start();
        var pe = CopyTestPe(env.Root);
        m.Approve(pe, FlatSha(pe));
        Assert.False(await m.DeployNowAsync());
        Assert.Equal("denenmiş hata", m.LastError);
        d.FailWith = null;
        // Arka plan döngüsü (50 ms) tekrar dener.
        var sw = Stopwatch.StartNew();
        while (m.LastError is not null && sw.Elapsed < TimeSpan.FromSeconds(5)) await Task.Delay(50);
        Assert.Null(m.LastError);
        Assert.NotNull(m.LastDeploy);
    }

    [Fact]
    public void PolicyVersion_IncreasesOverTime()
    {
        var t = new DateTimeOffset(2026, 12, 13, 10, 0, 0, TimeSpan.Zero);
        var a = Version.Parse(AppControlPolicy.VersionFor(t));
        var b = Version.Parse(AppControlPolicy.VersionFor(t.AddSeconds(4)));
        var c = Version.Parse(AppControlPolicy.VersionFor(new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero)));
        Assert.True(b > a && c > b);
        var last = Version.Parse(AppControlPolicy.VersionFor(new DateTimeOffset(2026, 12, 31, 23, 59, 59, TimeSpan.Zero)));
        Assert.True(last.Revision <= ushort.MaxValue && last.Build <= ushort.MaxValue);
    }

    [Fact]
    public void ToDosPath_ConvertsDevicePath()
    {
        var sys = Environment.GetFolderPath(Environment.SpecialFolder.System); // C:\Windows\system32
        var letter = sys[..2];
        var buf = new System.Text.StringBuilder(1024);
        Assert.True(QueryDosDeviceW(letter, buf, buf.Capacity) > 0);
        var device = buf + sys[2..] + @"\notepad.exe";
        Assert.Equal(sys + @"\notepad.exe", CodeIntegrityWatcher.ToDosPath(device), ignoreCase: true);
        Assert.Null(CodeIntegrityWatcher.ToDosPath(@"\Device\YokBoyleBirSurucu\a.exe"));
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int QueryDosDeviceW(string device, System.Text.StringBuilder target, int max);

    [Fact]
    public void CiToolResult_Parsing()
    {
        Assert.Null(WindowsPolicyDeployer.ParseCiToolResult(0, "{\"OperationResult\":0}"));
        Assert.Contains("0x80070002", WindowsPolicyDeployer.ParseCiToolResult(0, "{\"OperationResult\":-2147024894}"));
        Assert.NotNull(WindowsPolicyDeployer.ParseCiToolResult(1, "bozuk"));
    }

    /// <summary>
    /// Üretilen XML'i Windows'un kendi aracı (ConvertFrom-CIPolicy) kabul ediyor mu. Yönetici gerekmez.
    /// ConfigCI modülü olmayan Windows sürümlerinde atlanır.
    /// </summary>
    [Fact]
    public async Task GeneratedPolicy_IsAcceptedByWindows()
    {
        using var env = new TempEnv();
        // Boş "yeni" politikayı da kabul etmeli. Windows kuralsız ek politikayı yüklemediği için (CiTool 0x80070032)
        // boş politikada hiçbir dosyayla eşleşmeyen bir yer tutucu kural olmalı.
        var empty = AppControlPolicy.BuildSupplemental(BaseId, "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEF}", "10.0.0.1", []);
        Assert.Contains("ID_ALLOW_BOS_YER_TUTUCU", empty);
        Assert.Contains(AppControlPolicy.PlaceholderHash, empty);
        Assert.Contains("<FileRulesRef>", empty);
        await AssertAccepted(env, empty, "empty");
        var files = Enumerable.Range(0, 3).Select(i =>
            new ApprovedFile(new string('A', 39) + i, new string('B', 63) + i, new string('c', 64), $@"C:\x\a&b<{i}>.exe", DateTimeOffset.Now)).ToList();
        await AssertAccepted(env, AppControlPolicy.BuildSupplemental(BaseId, "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
            AppControlPolicy.VersionFor(DateTimeOffset.Now), files), "full");
    }

    [Fact]
    public void PolicyId_IsReadFromGeneratedXml()
    {
        using var env = new TempEnv();
        var xml = Path.Combine(env.Root, "p.xml");
        File.WriteAllText(xml, AppControlPolicy.BuildSupplemental(BaseId, "{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEF}", "10.0.0.1", []));
        Assert.Equal("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEF}", WindowsPolicyDeployer.ReadPolicyId(xml));
        Assert.Null(WindowsPolicyDeployer.ReadPolicyId(Path.Combine(env.Root, "yok.xml")));
    }

    [Fact]
    public void Windows10_PolicyFileGoesToActiveFolderNamedById()
    {
        // CiTool olmayan Windows'ta politika, çoklu politika klasörüne "{kimlik}.cip" adıyla yazılır.
        var path = WindowsPolicyDeployer.ActivePolicyPath("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEF}");
        Assert.Equal(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            @"CodeIntegrity\CiPolicies\Active\{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEF}.cip"), path, ignoreCase: true);
    }

    private static async Task AssertAccepted(TempEnv env, string policyXml, string name)
    {
        var xml = Path.Combine(env.Root, name + ".xml");
        var cip = Path.Combine(env.Root, name + ".cip");
        File.WriteAllText(xml, policyXml);

        var psi = new ProcessStartInfo("powershell.exe") { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-Command",
                     $"if (-not (Get-Command ConvertFrom-CIPolicy -ErrorAction SilentlyContinue)) {{ exit 3 }}; $ErrorActionPreference='Stop'; ConvertFrom-CIPolicy -XmlFilePath '{xml}' -BinaryFilePath '{cip}' | Out-Null" })
            psi.ArgumentList.Add(a);
        using var p = Process.Start(psi)!;
        var output = await p.StandardOutput.ReadToEndAsync() + await p.StandardError.ReadToEndAsync();
        await p.WaitForExitAsync();
        if (p.ExitCode == 3) return; // bu Windows'ta araç yok
        Assert.True(p.ExitCode == 0, output);
        Assert.True(new FileInfo(cip).Length > 0);
    }
}
