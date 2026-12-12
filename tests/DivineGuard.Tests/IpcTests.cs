using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using DivineGuard.Core;
using DivineGuard.Core.Ipc;
using DivineGuard.Service;
using Microsoft.Extensions.Logging.Abstractions;

namespace DivineGuard.Tests;

/// <summary>Gerçek bir adlandırılmış kanal üzerinden servis motoruyla konuşan testler.</summary>
public sealed class IpcTests : IAsyncLifetime
{
    private readonly TempEnv _env = new();
    private readonly string _pipe = "DivineGuard.Test." + Guid.NewGuid().ToString("N");
    private readonly CancellationTokenSource _cts = new();
    private ProtectionEngine _engine = null!;
    private Task _server = null!;
    private IpcClient _client = null!;
    private readonly byte[] _bad = "ipc testi zararlısı"u8.ToArray();

    private static bool TestIsElevated
    {
        get
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public async Task InitializeAsync()
    {
        File.WriteAllText(_env.Paths.CustomHashList,
            Convert.ToHexStringLower(SHA256.HashData(_bad)) + " Test.IpcBad\n");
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

    [Fact]
    public async Task Status_is_returned_over_the_pipe()
    {
        var s = await _client.GetStatusAsync();
        Assert.NotNull(s);
        Assert.True(s!.RealTimeActive);
        Assert.Equal([_env.Watch], s.WatchedFolders);
        Assert.Equal("Kapalı", s.ProcessGuardMode);
        Assert.Equal(1, s.Signatures); // özel imza
    }

    [Fact]
    public async Task Missing_service_gives_clear_error()
    {
        var r = await new IpcClient("DivineGuard.NoSuchPipe." + Guid.NewGuid().ToString("N")) { ConnectTimeout = TimeSpan.FromMilliseconds(200) }
            .SendAsync(IpcCommands.Status);
        Assert.False(r.Ok);
        Assert.Contains("çalışmıyor", r.Error);
    }

    [Fact]
    public async Task Non_admin_cannot_change_settings_or_restore()
    {
        if (TestIsElevated) return; // testler yönetici olarak çalışıyorsa bu durum sınanamaz

        var view = new SettingsView(false, false, ThreatAction.ReportOnly, 60, [], [], false);
        var r = await _client.SendAsync(IpcCommands.SettingsSet, new() { ["settings"] = JsonSerializer.Serialize(view, IpcJson.Options) });
        Assert.False(r.Ok);
        Assert.True(r.AdminRequired);
        Assert.True(Settings.Load(_env.Paths).RealTimeEnabled); // ayar değişmemiş olmalı
        Assert.True((await _client.GetStatusAsync())!.RealTimeActive);

        var restore = await _client.SendAsync(IpcCommands.QuarantineRestore, new() { ["id"] = "x" });
        Assert.True(restore.AdminRequired);
    }

    [Fact]
    public async Task Admin_settings_change_is_applied_live()
    {
        var view = new SettingsView(false, false, ThreatAction.ReportOnly, 120, [_env.Watch], [], false);
        var r = await _engine.HandleAsync(new IpcRequest(IpcCommands.SettingsSet,
            new() { ["settings"] = JsonSerializer.Serialize(view, IpcJson.Options) }), isAdmin: true, default);
        Assert.True(r.Ok, r.Error);

        var s = await _client.GetStatusAsync();
        Assert.False(s!.RealTimeActive);
        Assert.Equal(ThreatAction.ReportOnly, s.ThreatAction);
        Assert.Equal(120, Settings.Load(_env.Paths).UpdateIntervalMinutes);
    }

    [Fact]
    public async Task Service_refuses_to_quarantine_a_clean_file()
    {
        var clean = Path.Combine(_env.Root, "temiz.txt");
        File.WriteAllText(clean, "temiz");
        var r = await _client.SendAsync(IpcCommands.HandleThreat, new() { ["path"] = clean });
        Assert.False(r.Ok);
        Assert.True(File.Exists(clean));
    }

    [Fact]
    public async Task Threat_found_by_ui_is_quarantined_by_service_and_key_is_not_leaked()
    {
        var bad = Path.Combine(_env.Root, "zararli.bin"); // izlenen klasörün dışında: sadece istekle karantinaya alınmalı
        File.WriteAllBytes(bad, _bad);

        var r = await _client.SendAsync(IpcCommands.HandleThreat, new() { ["path"] = bad });
        Assert.True(r.Ok, r.Error);
        var ev = r.As<DetectionEvent>()!;
        Assert.Equal("Test.IpcBad", ev.ThreatName);
        Assert.NotNull(ev.QuarantineId);
        Assert.False(File.Exists(bad));

        var list = await _client.SendAsync(IpcCommands.QuarantineList);
        var raw = list.Data!.Value.GetRawText();
        Assert.Contains("Test.IpcBad", raw);
        Assert.DoesNotContain("\"key\"", raw, StringComparison.OrdinalIgnoreCase); // karartma anahtarı gönderilmemeli

        var history = await _client.SendAsync(IpcCommands.History);
        Assert.Single(history.As<List<DetectionEvent>>()!);
    }
}
