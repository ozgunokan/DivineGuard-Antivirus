using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using DivineGuard.Core;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Signatures;
using DivineGuard.Service;
using Microsoft.Extensions.Logging.Abstractions;

namespace DivineGuard.Tests;

/// <summary>
/// Okunamayan veri dosyaları korumayı durdurmamalı. (0.1.0 kurulumunda dosyaların izin listesi boş kalmış,
/// servis imza dosyasını okuyamayınca açılır açılmaz kapanmıştı.)
/// </summary>
public sealed class ResilienceTests : IDisposable
{
    private readonly TempEnv _env = new();
    private readonly List<string> _denied = [];

    /// <summary>Dosyayı bu kullanıcı için okunamaz yapar (servisin gördüğü "erişim reddedildi" durumu).</summary>
    private void DenyRead(string path)
    {
        var fi = new FileInfo(path);
        var acl = fi.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.ReadData, AccessControlType.Deny));
        fi.SetAccessControl(acl);
        _denied.Add(path);
        Assert.Throws<UnauthorizedAccessException>(() => File.ReadAllBytes(path));
    }

    public void Dispose()
    {
        foreach (var p in _denied)
        {
            var fi = new FileInfo(p);
            var acl = fi.GetAccessControl();
            acl.RemoveAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.ReadData, AccessControlType.Deny));
            fi.SetAccessControl(acl);
        }
        _env.Dispose();
    }

    [Fact]
    public void Scanner_still_works_when_bulk_database_is_unreadable()
    {
        var bad = "özel liste zararlısı"u8.ToArray();
        HashDatabase.Create([(TempEnv.Sha([1, 2, 3]), "X")]).Save(_env.Paths.BulkHashDb);
        File.WriteAllText(_env.Paths.CustomHashList, $"{TempEnv.Sha(bad)} Test.Custom\n");
        DenyRead(_env.Paths.BulkHashDb);

        var warnings = new List<string>();
        var scanner = ScannerFactory.Create(_env.Paths, warn: warnings.Add);

        Assert.Contains(warnings, w => w.Contains("malwarebazaar.dgh"));
        Assert.Equal("EICAR-Test-File", scanner.ScanStream(new MemoryStream(EicarEngine.CreateTestBytes()), "eicar").ThreatName);
        Assert.Equal("Test.Custom", scanner.ScanStream(new MemoryStream(bad), "x").ThreatName);
    }

    [Fact]
    public void Unreadable_settings_fall_back_to_safe_defaults()
    {
        new Settings { RealTimeEnabled = false, ThreatAction = ThreatAction.ReportOnly }.Save(_env.Paths);
        DenyRead(_env.Paths.Settings);

        string? warning = null;
        var s = Settings.Load(_env.Paths, w => warning = w);
        Assert.NotNull(warning);
        Assert.True(s.RealTimeEnabled);
        Assert.True(s.ProcessGuardEnabled);
        Assert.Equal(ThreatAction.Quarantine, s.ThreatAction);
    }

    [Fact]
    public async Task Service_engine_starts_and_reports_status_with_unreadable_files()
    {
        HashDatabase.Create([(TempEnv.Sha([1, 2, 3]), "X")]).Save(_env.Paths.BulkHashDb);
        File.WriteAllText(_env.Paths.Manifest, "{}");
        new Settings { WatchedFolders = [_env.Watch], ProcessGuardEnabled = false }.Save(_env.Paths);
        File.WriteAllText(_env.Paths.AllowList, Convert.ToHexStringLower(SHA256.HashData([9])) + "\n");
        foreach (var f in new[] { _env.Paths.BulkHashDb, _env.Paths.Manifest, _env.Paths.Settings, _env.Paths.AllowList })
            DenyRead(f);

        await using var engine = new ProtectionEngine(_env.Paths, NullLogger.Instance, engineInstallDir: Path.Combine(_env.Root, "no-engine"));
        await engine.ApplySettingsAsync();
        var status = engine.GetStatus();
        engine.WriteStatusFile();

        Assert.True(status.RealTimeActive); // ayarlar okunamadı → varsayılan: koruma açık
        Assert.Equal(0, status.Signatures);
        Assert.NotNull(engine.Holder.Current.ScanStream(new MemoryStream(EicarEngine.CreateTestBytes()), "e").ThreatName);
    }
}

public class DefaultFolderTests
{
    [Fact]
    public void Users_root_comes_from_windows_profile_list_not_from_own_profile()
    {
        // Servis SYSTEM olarak çalışınca kendi profili system32\config\systemprofile olur; bu yol oradan türetilmemeli.
        var root = Settings.UsersRoot();
        Assert.NotNull(root);
        var expected = Path.GetDirectoryName(Environment.GetEnvironmentVariable("PUBLIC"))!;
        Assert.Equal(expected, root, ignoreCase: true);
        Assert.Contains(root, Settings.DefaultWatchedFolders(), StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(Settings.DefaultWatchedFolders(), f => f.Contains("system32", StringComparison.OrdinalIgnoreCase));
    }
}
