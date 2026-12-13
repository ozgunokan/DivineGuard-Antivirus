using System.Reflection;
using System.Security.Principal;
using System.Text.Json;
using DivineGuard.Core;
using DivineGuard.Core.DeepScan;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Ipc;
using DivineGuard.Core.Quarantine;
using DivineGuard.Core.Signatures;
using DivineGuard.Core.Updates;

namespace DivineGuard.Service;

/// <summary>
/// Servisin çalışan koruması: tarayıcı, gerçek zamanlı izleyici, süreç koruması ve güncelleme.
/// Ayarlar değişince servis yeniden başlatılmadan korumayı yeniden kurar. Arayüz komutlarını da burası yanıtlar.
/// </summary>
public sealed class ProtectionEngine : IAsyncDisposable
{
    private static readonly string Version =
        typeof(ProtectionEngine).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion.Split('+')[0] ?? "0.1";

    private readonly DivineGuardPaths _paths;
    private readonly ILogger _log;
    private readonly DateTimeOffset _startedAt = DateTimeOffset.Now;
    private readonly SemaphoreSlim _applyLock = new(1, 1);
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private readonly bool _elevated;
    private RealTimeMonitor? _monitor;
    private ProcessGuard? _guard;
    private DeepScanService? _deep;
    private readonly string _engineInstallDir;
    private Settings _settings = new();
    private volatile string? _updateProgress;
    private int _threats;

    /// <param name="engineInstallDir">Derin tarama motorunun klasörü; null ise kurulum klasörü (testler kendi klasörünü verir).</param>
    public ProtectionEngine(DivineGuardPaths paths, ILogger log, string? engineInstallDir = null)
    {
        _paths = paths;
        _engineInstallDir = engineInstallDir ?? DivineGuardPaths.EngineInstallDir;
        _log = log;
        paths.EnsureCreated();
        // Okunamayan imza dosyası korumayı durdurmaz: o kaynak atlanır ve hata olarak kaydedilir.
        Holder = new ScannerHolder(() => ScannerFactory.Create(paths, warn: m => _log.LogError("{Message}", m), deep: () => _deep?.Engine));
        Jobs = new ScanJobManager(() => Holder.Current, () => _deep?.Engine is not null);
        Handler = new ThreatHandler(paths);
        Quarantine = new QuarantineStore(paths);
        Handler.Detected += ev =>
        {
            Interlocked.Increment(ref _threats);
            _log.LogWarning("TEHDİT: {Threat} — {Path} — {Action} ({Source})", ev.ThreatName, ev.Path, ev.Action, ev.Source);
        };
        using var id = WindowsIdentity.GetCurrent();
        _elevated = id.IsSystem || new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public ScannerHolder Holder { get; }
    public ThreatHandler Handler { get; }
    public QuarantineStore Quarantine { get; }
    public ScanJobManager Jobs { get; }
    public DeepScanService? Deep => _deep;
    public bool UpdateInProgress => _updateLock.CurrentCount == 0;

    /// <summary>Ayarları dosyadan okur ve korumayı bunlara göre (yeniden) kurar.</summary>
    public async Task ApplySettingsAsync()
    {
        await _applyLock.WaitAsync();
        try
        {
            _settings = Settings.Load(_paths, m => _log.LogError("{Message}", m));

            if (_monitor is not null) { await _monitor.StopAsync(); _monitor.Dispose(); _monitor = null; }
            _guard?.Dispose();
            _guard = null;

            if (_settings.RealTimeEnabled)
            {
                _monitor = new RealTimeMonitor(Holder, Handler, _paths);
                _monitor.Warning += m => _log.LogWarning("{Message}", m);
                _monitor.Start(_settings.EffectiveWatchedFolders);
                _log.LogInformation("Gerçek zamanlı koruma açık: {Folders}", string.Join(", ", _monitor.WatchedFolders));
            }
            else _log.LogWarning("Gerçek zamanlı koruma ayarlardan kapatılmış.");

            if (_settings.ProcessGuardEnabled)
            {
                _guard = new ProcessGuard(Holder, Handler);
                _guard.Warning += m => _log.LogWarning("{Message}", m);
                _guard.Start();
                _log.LogInformation("Süreç koruması açık ({Mode}).", _guard.Mode);
            }
            else _log.LogWarning("Süreç koruması ayarlardan kapatılmış.");

            if (_settings.DeepScanEnabled && _deep is null)
            {
                _deep = new DeepScanService(_engineInstallDir, _paths.EngineDataDir, _settings.DeepScanMode, m => _log.LogWarning("{Message}", m),
                    [DivineGuardPaths.BundledRulesDir(_engineInstallDir), _paths.RulesDir]);
                _deep.StateChanged += OnDeepStateChanged;
                _deep.Start();
            }
            else if (_settings.DeepScanEnabled && _deep is not null)
            {
                await _deep.SetModeAsync(_settings.DeepScanMode);
            }
            else if (!_settings.DeepScanEnabled && _deep is not null)
            {
                _deep.StateChanged -= OnDeepStateChanged;
                await _deep.DisposeAsync();
                _deep = null;
                _log.LogWarning("Derin tarama ayarlardan kapatılmış.");
            }
        }
        finally { _applyLock.Release(); }
    }

    private void OnDeepStateChanged()
    {
        if (_deep?.State != DeepScanState.Ready) return;
        // Derin tarama hazır olmadan "temiz" sayılıp önbelleğe alınan dosyalar ve çalışan programlar onunla da taransın:
        // izleyici ve süreç korumasını yeniden kur (önbellekleri sıfırlanır, çalışan süreçler yeniden taranır).
        _ = Task.Run(async () =>
        {
            try { await ApplySettingsAsync(); }
            catch (Exception ex) { _log.LogError(ex, "Derin tarama hazır olunca koruma yeniden kurulamadı."); }
        });
    }

    /// <summary>İmzaları günceller. Aynı anda yalnızca bir güncelleme çalışır; diğer çağrılar false döner.</summary>
    public async Task<UpdateResult?> UpdateAsync(UpdateKind kind, CancellationToken ct)
    {
        if (!await _updateLock.WaitAsync(0, ct)) return null;
        try
        {
            _updateProgress = "Güncelleme başlıyor...";
            var r = await new SignatureUpdater(_paths).UpdateAsync(kind, new Progress<string>(m => _updateProgress = m), ct);
            switch (r.Status)
            {
                case UpdateStatus.Updated:
                    Holder.Reload();
                    _log.LogInformation("İmzalar güncellendi: {Message}", r.Message);
                    break;
                case UpdateStatus.UpToDate: break;
                case UpdateStatus.NeedsAuthKey: _log.LogWarning("{Message}", r.Message); break;
                default: _log.LogError("{Message}", r.Message); break;
            }
            return r;
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            _log.LogError(ex, "İmza güncellemesi beklenmedik şekilde başarısız oldu.");
            return new UpdateResult(UpdateStatus.Failed, ex.Message);
        }
        finally
        {
            _updateProgress = null;
            _updateLock.Release();
        }
    }

    public ServiceStatus GetStatus()
    {
        var manifest = SignatureManifest.Load(_paths);
        var hash = Holder.Current.Engines.OfType<HashEngine>().FirstOrDefault();
        return new ServiceStatus(
            DateTimeOffset.Now, _startedAt, Version, _elevated,
            _monitor is not null, _monitor?.WatchedFolders ?? [], _monitor?.ScannedCount ?? 0,
            _guard?.Mode ?? "Kapalı",
            hash?.SignatureCount ?? 0, manifest.FamilyCount,
            manifest.LastSuccess, manifest.LastError,
            UpdateInProgress, _updateProgress,
            !string.IsNullOrEmpty(_settings.EffectiveAuthKey),
            _threats, SafeQuarantineCount(), _settings.ThreatAction,
            (_deep?.State ?? DeepScanState.Disabled).ToString(), _deep?.Detail, _deep?.Signatures ?? 0,
            _deep?.DatabaseVersion ?? 0, _deep?.DatabaseTime, (_deep?.Mode ?? _settings.DeepScanMode).ToString(),
            _deep?.RuleFiles ?? 0);
    }

    private int SafeQuarantineCount()
    {
        try { return Quarantine.List().Count; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return 0; }
    }

    public void WriteStatusFile()
    {
        try
        {
            var path = Path.Combine(_paths.LogsDir, "status.json");
            File.WriteAllText(path + ".tmp", JsonSerializer.Serialize(GetStatus(), new JsonSerializerOptions(IpcJson.Options) { WriteIndented = true }));
            File.Move(path + ".tmp", path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _log.LogDebug(ex, "Durum dosyası yazılamadı."); }
    }

    /// <summary>Arayüzden gelen bir komutu yanıtlar. <paramref name="isAdmin"/>: istemci yönetici mi.</summary>
    public Task<IpcResponse> HandleAsync(IpcRequest req, bool isAdmin, CancellationToken ct) =>
        HandleAsync(req, new ClientInfo(isAdmin, null), ct);

    public async Task<IpcResponse> HandleAsync(IpcRequest req, ClientInfo client, CancellationToken ct)
    {
        bool isAdmin = client.IsAdmin;
        try
        {
            switch (req.Command)
            {
                case IpcCommands.Status:
                    return IpcResponse.Success(GetStatus());

                case IpcCommands.History:
                    return IpcResponse.Success(Handler.ReadHistory(int.TryParse(req.Arg("max"), out var m) ? m : 200));

                case IpcCommands.QuarantineList:
                    return IpcResponse.Success(Quarantine.List()
                        .Select(i => new QuarantineInfo(i.Id, i.OriginalPath, i.ThreatName, i.Length, i.QuarantinedAt)).ToList());

                case IpcCommands.QuarantineDelete:
                {
                    var id = req.Arg("id") ?? throw new ArgumentException("id gerekli");
                    Quarantine.Remove(id);
                    _log.LogInformation("Karantinadan kalıcı olarak silindi: {Id}", id);
                    return IpcResponse.Success();
                }

                case IpcCommands.QuarantineRestore:
                {
                    // Zararlı sayılan bir dosyayı geri getirmek korumayı zayıflatır: yalnızca yönetici.
                    if (!isAdmin) return IpcResponse.NeedsAdmin();
                    var item = Quarantine.Find(req.Arg("id") ?? "") ?? throw new FileNotFoundException("Karantinada bulunamadı.");
                    if (Hash256.TryParse(item.Sha256, out var h))
                        new AllowList(_paths.AllowList).Add(h, $"geri yüklendi: {item.ThreatName}");
                    var dest = Quarantine.Restore(item.Id, req.Arg("to"));
                    _log.LogWarning("Karantinadan geri yüklendi ve izin listesine eklendi: {Path}", dest);
                    return IpcResponse.Success(dest);
                }

                case IpcCommands.HandleThreat:
                {
                    // Servis dosyayı kendisi yeniden tarar ve yalnızca gerçekten tehditse karantinaya alır.
                    // Böylece herhangi bir kullanıcı servise rastgele dosya sildiremez.
                    var path = req.Arg("path");
                    if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path) || !File.Exists(path))
                        return IpcResponse.Fail("Dosya bulunamadı.");
                    var result = Holder.Current.ScanFile(path);
                    if (!result.IsThreat) return IpcResponse.Fail("Dosya yeniden tarandı ve temiz çıktı.");
                    return IpcResponse.Success(await Handler.HandleAsync(result, req.Arg("source") ?? "Elle tarama", ct));
                }

                case IpcCommands.UpdateNow:
                {
                    if (UpdateInProgress) return IpcResponse.Success("Güncelleme zaten sürüyor.");
                    var kind = req.Arg("kind") == "full" ? UpdateKind.Full : UpdateKind.Auto;
                    _ = Task.Run(() => UpdateAsync(kind, CancellationToken.None), CancellationToken.None);
                    return IpcResponse.Success("Güncelleme başlatıldı.");
                }

                case IpcCommands.SettingsGet:
                {
                    var s = Settings.Load(_paths);
                    return IpcResponse.Success(new SettingsView(s.RealTimeEnabled, s.ProcessGuardEnabled, s.ThreatAction,
                        s.UpdateIntervalMinutes, s.WatchedFolders, Settings.DefaultWatchedFolders(),
                        !string.IsNullOrEmpty(s.EffectiveAuthKey), DeepScanEnabled: s.DeepScanEnabled, DeepScanMode: s.DeepScanMode));
                }

                case IpcCommands.ScanStart:
                {
                    var list = JsonSerializer.Deserialize<List<string>>(req.Arg("paths") ?? "[]", IpcJson.Options) ?? [];
                    if (list.Count == 0) return IpcResponse.Fail("Taranacak yol yok.");
                    // Göreli yol veya ağ yolu kabul edilmez: servis yalnızca yerel, tam yolları tarar.
                    if (list.Any(p => !Path.IsPathFullyQualified(p) || p.StartsWith(@"\\", StringComparison.Ordinal)))
                        return IpcResponse.Fail("Yalnızca yerel tam yollar taranabilir.");
                    try { return IpcResponse.Success(Jobs.Start(list, client)); }
                    catch (InvalidOperationException ex) { return IpcResponse.Fail(ex.Message); }
                }

                case IpcCommands.SelfTest:
                {
                    if (_deep?.Engine is not { } eng) return IpcResponse.Fail("Derin tarama motoru hazır değil.");
                    var zip = EicarEngine.CreateZippedTestBytes();
                    var dr = eng.ScanBytes(zip);
                    return dr.Verdict == DeepVerdict.Infected ? IpcResponse.Success(dr.ThreatName)
                        : IpcResponse.Fail(dr.Error ?? "Test örneği yakalanmadı.");
                }

                case IpcCommands.ScanStatus:
                    return Jobs.Get(req.Arg("id") ?? "", client) is { } st
                        ? IpcResponse.Success(st) : IpcResponse.Fail("Tarama bulunamadı.");

                case IpcCommands.ScanCancel:
                    return Jobs.Cancel(req.Arg("id") ?? "", client) ? IpcResponse.Success() : IpcResponse.Fail("Tarama bulunamadı.");

                case IpcCommands.SettingsSet:
                {
                    if (!isAdmin) return IpcResponse.NeedsAdmin();
                    var view = JsonSerializer.Deserialize<SettingsView>(req.Arg("settings") ?? "", IpcJson.Options)
                               ?? throw new ArgumentException("Ayarlar okunamadı.");
                    var s = Settings.Load(_paths);
                    s.RealTimeEnabled = view.RealTimeEnabled;
                    s.ProcessGuardEnabled = view.ProcessGuardEnabled;
                    s.DeepScanEnabled = view.DeepScanEnabled;
                    s.DeepScanMode = view.DeepScanMode;
                    s.ThreatAction = view.ThreatAction;
                    s.UpdateIntervalMinutes = view.UpdateIntervalMinutes <= 0 ? 0 : Math.Clamp(view.UpdateIntervalMinutes, 5, 24 * 60); // 0 = otomatik güncelleme kapalı
                    s.WatchedFolders = [.. view.WatchedFolders.Where(f => !string.IsNullOrWhiteSpace(f)).Select(f => f.Trim())];
                    if (!string.IsNullOrWhiteSpace(view.NewAuthKey)) s.AbuseChAuthKey = view.NewAuthKey.Trim();
                    s.Save(_paths);
                    _log.LogWarning("Ayarlar değiştirildi: gerçek zamanlı={RT}, süreç={PG}, eylem={Action}",
                        s.RealTimeEnabled, s.ProcessGuardEnabled, s.ThreatAction);
                    await ApplySettingsAsync();
                    return IpcResponse.Success();
                }

                default:
                    return IpcResponse.Fail("Bilinmeyen komut: " + req.Command);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException
                                       or InvalidDataException or JsonException)
        {
            return IpcResponse.Fail(ex.Message);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_monitor is not null) await _monitor.StopAsync();
        _monitor?.Dispose();
        _guard?.Dispose();
        Jobs.CancelAll();
        if (_deep is not null) await _deep.DisposeAsync();
    }
}
