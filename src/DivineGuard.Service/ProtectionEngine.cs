using System.Reflection;
using System.Security.Principal;
using System.Text.Json;
using System.Collections.Concurrent;
using DivineGuard.Core;
using DivineGuard.Core.AppControl;
using DivineGuard.Core.Defender;
using DivineGuard.Core.DeepScan;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Ipc;
using DivineGuard.Core.Protection;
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
    // Koruma duraklatma: yalnızca bellekte tutulur, servis (bilgisayar) yeniden başlayınca koruma kendiliğinden açılır.
    private DateTimeOffset? _pausedUntil;
    private bool _pausedUntilRestart;
    private Timer? _resumeTimer;
    private bool Paused => _pausedUntilRestart || (_pausedUntil is { } t && t > DateTimeOffset.Now);
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private readonly bool _elevated;
    private RealTimeMonitor? _monitor;
    private ProcessGuard? _guard;
    private UsbScanner? _usb;
    private AppUpdater? _updater;
    private DeepScanService? _deep;
    private readonly string _engineInstallDir;
    private Settings _settings = new();
    private volatile string? _updateProgress;
    private volatile bool _manualUpdate;
    private int _threats;
    private AppControlManager? _appControl;
    private CodeIntegrityWatcher? _ciWatcher;
    private readonly ConcurrentDictionary<string, DateTime> _recentBlocked = new(StringComparer.OrdinalIgnoreCase);
    private Timer? _defenderTimer;
    private volatile string? _defenderError;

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
            if (ev.IsSuspicious)
            {
                _log.LogWarning("ŞÜPHELİ (dokunulmadı): {Threat} — {Path} ({Source})", ev.ThreatName, ev.Path, ev.Source);
                return;
            }
            Interlocked.Increment(ref _threats);
            _log.LogWarning("TEHDİT: {Threat} — {Path} — {Action} ({Source})", ev.ThreatName, ev.Path, ev.Action, ev.Source);
        };
        // Temiz çıkan programlar App Control'e onaylanır (yalnızca derin tarama hazırken: imza veritabanı + YARA ile taranmış olmalı).
        Holder.Scanned += r =>
        {
            if (r.Verdict == Verdict.Clean && r.Sha256 is { } sha && _appControl is { Enabled: true } ac && _deep?.State == DeepScanState.Ready)
                ac.Approve(r.Path, sha);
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
        if (_disposing) { _applyLock.Release(); return; } // servis kapanıyor: korumayı yeniden kurma
        try
        {
            _settings = Settings.Load(_paths, m => _log.LogError("{Message}", m));
            // Ek korumalar: hata verirlerse kaydedilir, temel koruma (tarama, izleyici, süreç koruması) yine kurulur.
            try { StartAppControlOnce(); }
            catch (Exception ex) { _log.LogError(ex, "App Control başlatılamadı; bilinmeyen programları önceden engelleme çalışmıyor."); }
            try { ApplyDefender(); }
            catch (Exception ex) { _log.LogError(ex, "Defender ayarı uygulanamadı."); }

            if (_monitor is not null) { await _monitor.StopAsync(); _monitor.Dispose(); _monitor = null; }
            _guard?.Dispose();
            _guard = null;

            if (Paused)
                _log.LogWarning("Koruma duraklatıldı ({Until}): gerçek zamanlı koruma ve süreç koruması kapalı.",
                    _pausedUntilRestart ? "yeniden başlatılana kadar" : _pausedUntil!.Value.LocalDateTime.ToString("HH:mm"));
            else if (_settings.RealTimeEnabled)
            {
                _monitor = new RealTimeMonitor(Holder, Handler, _paths);
                _monitor.Warning += m => _log.LogWarning("{Message}", m);
                _monitor.Start(_settings.EffectiveWatchedFolders);
                _log.LogInformation("Gerçek zamanlı koruma açık: {Folders}", string.Join(", ", _monitor.WatchedFolders));
            }
            else _log.LogWarning("Gerçek zamanlı koruma ayarlardan kapatılmış.");

            if (Paused) { }
            else if (_settings.ProcessGuardEnabled)
            {
                _guard = new ProcessGuard(Holder, Handler);
                _guard.Warning += m => _log.LogWarning("{Message}", m);
                _guard.Start();
                _log.LogInformation("Süreç koruması açık ({Mode}).", _guard.Mode);
            }
            else _log.LogWarning("Süreç koruması ayarlardan kapatılmış.");

            if (_settings.UsbScanEnabled && _usb is null)
            {
                try
                {
                    _usb = new UsbScanner(Holder, Handler, () => Paused);
                    _usb.Info += m => _log.LogInformation("{Message}", m);
                    _usb.Warning += m => _log.LogWarning("{Message}", m);
                    _usb.Start();
                    _log.LogInformation("USB taraması açık: takılan USB sürücüler taranır.");
                }
                catch (Exception ex) when (ex is System.Management.ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
                {
                    _usb?.Dispose();
                    _usb = null;
                    _log.LogError(ex, "USB taraması başlatılamadı.");
                }
            }
            else if (!_settings.UsbScanEnabled && _usb is not null)
            {
                _usb.Dispose();
                _usb = null;
                _log.LogWarning("USB taraması ayarlardan kapatılmış.");
            }

            if (_updater is null && _elevated)
            {
                _updater = new AppUpdater(_paths, Version, () => _settings.AutoUpdateEnabled, m => _log.LogWarning("{Message}", m));
                _updater.Start();
            }

            if (_settings.DeepScanEnabled && _deep is null)
            {
                _deep = new DeepScanService(_engineInstallDir, _paths.EngineDataDir, _settings.DeepScanMode, m => _log.LogWarning("{Message}", m),
                    [DivineGuardPaths.BundledRulesDir(_engineInstallDir), _paths.RulesDir],
                    DivineGuard.Core.Updates.SignatureMirror.Resolve(_settings));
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

    private void StartAppControlOnce()
    {
        if (_appControl is not null) return;
        _appControl = new AppControlManager(_paths.AppControlDir, warn: m => _log.LogWarning("{Message}", m));
        if (!_appControl.Enabled)
        {
            _log.LogInformation("App Control kurulu değil (bilinmeyen programları önceden engelleme kapalı).");
            return;
        }
        _appControl.Start();
        _log.LogInformation("App Control açık ({Mode}), {Count} onaylı dosya.", _appControl.Base!.Mode, _appControl.ApprovedCount);
        try
        {
            _ciWatcher = new CodeIntegrityWatcher(OnCodeIntegrityEvent, m => _log.LogWarning("{Message}", m));
        }
        catch (Exception ex) when (ex is System.Diagnostics.Eventing.Reader.EventLogException or UnauthorizedAccessException or InvalidOperationException)
        {
            _log.LogError(ex, "Code Integrity olayları dinlenemiyor; engellenen yeni programlar kendiliğinden onaylanmayacak.");
        }
    }

    /// <summary>
    /// Windows onaylanmamış bir programı engelledi (veya denetim modunda engellerdi). Dosyayı hemen tara: temizse
    /// onaylanır ve politika beklemeden yüklenir (kullanıcı programı tekrar açabilir), zararlıysa karantinaya alınır.
    /// </summary>
    private void OnCodeIntegrityEvent(string path, bool enforced)
    {
        var now = DateTime.UtcNow;
        // Aynı dosya için art arda gelen olaylar (her yükleme denemesi bir olay) tek taramaya iner.
        if (_recentBlocked.TryGetValue(path, out var last) && now - last < TimeSpan.FromSeconds(30)) return;
        _recentBlocked[path] = now;
        if (_recentBlocked.Count > 5000) _recentBlocked.Clear();
        _ = Task.Run(async () =>
        {
            try
            {
                if (_deep?.State != DeepScanState.Ready)
                {
                    if (enforced) _log.LogWarning("Engellendi, derin tarama henüz hazır olmadığı için onaylanamadı: {Path}", path);
                    return;
                }
                var r = Holder.Current.ScanFile(path); // temizse Scanned olayı onaylar
                if (r.IsThreat) { await Handler.HandleAsync(r, "App Control", CancellationToken.None); return; }
                if (r.IsSuspicious)
                {
                    // Onaylanmaz: engelleme modunda kullanıcı izin verene kadar (divineguard allow) çalışamaz.
                    Handler.ReportSuspicious(r, enforced ? "App Control (engellendi)" : "App Control");
                    return;
                }
                if (r.Verdict == Verdict.Clean && _appControl is { } ac)
                {
                    await ac.DeployNowAsync();
                    if (enforced) _log.LogInformation("Engellenen program tarandı, temiz; onaylandı, yeniden çalıştırılabilir: {Path}", path);
                }
            }
            catch (Exception ex) { _log.LogError(ex, "Engellenen dosya işlenemedi: {Path}", path); }
        });
    }

    private string DefenderStatePath => Path.Combine(_paths.Root, "defender-disabled.flag");

    /// <summary>
    /// Ayar açıksa Defender'ın gerçek zamanlı korumasını kapatır ve dakikada bir kapalı tutar (Windows kendisi geri açabilir).
    /// Ayar kapalıysa ve Defender'ı daha önce biz kapattıysak geri açar.
    /// </summary>
    private void ApplyDefender()
    {
        _defenderTimer?.Dispose();
        _defenderTimer = null;
        if (_settings.DisableDefender)
        {
            _defenderTimer = new Timer(_ => EnforceDefenderOff(), null, TimeSpan.Zero, TimeSpan.FromMinutes(1));
        }
        else if (File.Exists(DefenderStatePath))
        {
            RestoreDefender("ayar kapatıldı");
        }
        else _defenderError = null;
    }

    private void EnforceDefenderOff()
    {
        var err = DefenderControl.SetRealTime(false);
        if (err is null)
        {
            if (_defenderError is not null) _log.LogInformation("Microsoft Defender gerçek zamanlı koruması kapatıldı (önceki deneme başarısızdı).");
            if (!File.Exists(DefenderStatePath))
            {
                File.WriteAllText(DefenderStatePath, DateTimeOffset.Now.ToString("O"));
                _log.LogWarning("Microsoft Defender gerçek zamanlı koruması kapatıldı (DivineGuard çalışırken kapalı kalır).");
            }
        }
        else if (err != _defenderError) _log.LogWarning("Defender kapatılamadı: {Error}", err);
        _defenderError = err;
    }

    private void RestoreDefender(string why)
    {
        var err = DefenderControl.SetRealTime(true);
        if (err is null)
        {
            try { File.Delete(DefenderStatePath); } catch (IOException) { }
            _log.LogWarning("Microsoft Defender gerçek zamanlı koruması geri açıldı ({Why}).", why);
        }
        else _log.LogError("Defender geri açılamadı ({Why}): {Error}", why, err);
        _defenderError = err;
    }

    private void OnDeepStateChanged()
    {
        if (_disposing || _deep?.State != DeepScanState.Ready) return;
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
            _deep?.RuleFiles ?? 0,
            _appControl is { Enabled: true } ac ? ac.Base!.Mode : "Kapalı", _appControl?.ApprovedCount ?? 0,
            _appControl?.LastDeploy, _appControl?.LastError,
            _settings.DisableDefender || File.Exists(DefenderStatePath) ? DefenderControl.GetStatus().Text : "", _defenderError,
            _pausedUntilRestart ? null : Paused ? _pausedUntil : null, _pausedUntilRestart,
            _usb?.Scans, _usb is not null, _updater?.StatusText ?? (_settings.AutoUpdateEnabled ? "" : "kapalı"),
            Jobs.ActiveCount + (_usb?.Scans.Count(u => !u.Done) ?? 0),
            _manualUpdate, _updater?.BusyVersion, _updater?.Installing ?? false);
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

                case IpcCommands.AppUpdate:
                {
                    if (!isAdmin) return IpcResponse.NeedsAdmin();
                    if (_updater is null) return IpcResponse.Fail("Güncelleyici yalnızca servis olarak (yönetici yetkisiyle) çalışır.");
                    return IpcResponse.Success(await _updater.CheckAsync(ct));
                }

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
                    // Servis dosyayı kendisi yeniden tarar ve yalnızca tehdit veya şüpheliyse karantinaya alır
                    // (şüpheli dosyayı karantinaya almak kullanıcının kararıdır).
                    // Böylece herhangi bir kullanıcı servise rastgele dosya sildiremez.
                    var path = req.Arg("path");
                    if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path) || !File.Exists(path))
                        return IpcResponse.Fail("Dosya bulunamadı.");
                    var result = Holder.Current.ScanFile(path);
                    if (!result.IsThreat && !result.IsSuspicious) return IpcResponse.Fail("Dosya yeniden tarandı ve temiz çıktı.");
                    return IpcResponse.Success(await Handler.HandleAsync(result, req.Arg("source") ?? "Elle tarama", ct));
                }

                case IpcCommands.ProtectionPause:
                {
                    // Korumayı kapatmak zararlı bir programın işine yarar: yalnızca yönetici.
                    if (!isAdmin) return IpcResponse.NeedsAdmin();
                    if (!int.TryParse(req.Arg("minutes"), out var minutes) || minutes < 0 || minutes > 24 * 60)
                        return IpcResponse.Fail("Süre 0 (yeniden başlatılana kadar) ile 1440 dakika arasında olmalı.");
                    _resumeTimer?.Dispose();
                    _resumeTimer = null;
                    if (minutes == 0) { _pausedUntilRestart = true; _pausedUntil = null; }
                    else
                    {
                        _pausedUntilRestart = false;
                        _pausedUntil = DateTimeOffset.Now.AddMinutes(minutes);
                        _resumeTimer = new Timer(_ => _ = ResumeAsync("süre doldu"), null, TimeSpan.FromMinutes(minutes), Timeout.InfiniteTimeSpan);
                    }
                    _log.LogWarning("Koruma duraklatıldı: {Duration}", minutes == 0 ? "bilgisayar yeniden başlatılana kadar" : $"{minutes} dakika");
                    await ApplySettingsAsync();
                    return IpcResponse.Success(GetStatus());
                }

                case IpcCommands.ProtectionResume:
                    await ResumeAsync("kullanıcı sürdürdü");
                    return IpcResponse.Success(GetStatus());

                case IpcCommands.AllowAdd:
                {
                    // Yanlış alarm veren bir dosyayı güvenli say: hiçbir motor onu tehdit saymaz. Korumayı zayıflatır: yalnızca yönetici.
                    if (!isAdmin) return IpcResponse.NeedsAdmin();
                    var path = req.Arg("path");
                    if (string.IsNullOrEmpty(path) || !Path.IsPathFullyQualified(path) || !File.Exists(path))
                        return IpcResponse.Fail("Dosya bulunamadı.");
                    // Yalnızca özet hesaplanır (büyük dosyada bile hızlı); tam tarama arka planda yapılır, böylece
                    // istemci beklerken zaman aşımı olmaz. Temiz çıkan tarama App Control onayını da yapar.
                    Hash256 h;
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan))
                        h = Hash256.FromBytes(System.Security.Cryptography.SHA256.HashData(fs));
                    new AllowList(_paths.AllowList).Add(h, $"elle izin verildi ({Path.GetFileName(path)})");
                    _log.LogWarning("İzin listesine eklendi: {Path}", path);
                    _ = Task.Run(() =>
                    {
                        try { Holder.Current.ScanFile(path); }
                        catch (Exception ex) { _log.LogError(ex, "İzin verilen dosya yeniden taranamadı: {Path}", path); }
                    }, CancellationToken.None);
                    return IpcResponse.Success(h.ToString());
                }

                case IpcCommands.UpdateNow:
                {
                    if (UpdateInProgress) return IpcResponse.Success("Güncelleme zaten sürüyor.");
                    var kind = req.Arg("kind") == "full" ? UpdateKind.Full : UpdateKind.Auto;
                    _manualUpdate = true;
                    _ = Task.Run(async () =>
                    {
                        try { await UpdateAsync(kind, CancellationToken.None); }
                        finally { _manualUpdate = false; }
                    }, CancellationToken.None);
                    return IpcResponse.Success("Güncelleme başlatıldı.");
                }

                case IpcCommands.SettingsGet:
                {
                    var s = Settings.Load(_paths);
                    return IpcResponse.Success(new SettingsView(s.RealTimeEnabled, s.ProcessGuardEnabled, s.ThreatAction,
                        s.UpdateIntervalMinutes, s.WatchedFolders, Settings.DefaultWatchedFolders(),
                        !string.IsNullOrEmpty(s.EffectiveAuthKey), DeepScanEnabled: s.DeepScanEnabled, DeepScanMode: s.DeepScanMode,
                        Exclusions: s.Exclusions, UsbScanEnabled: s.UsbScanEnabled, AutoUpdateEnabled: s.AutoUpdateEnabled));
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
                    s.UsbScanEnabled = view.UsbScanEnabled;
                    s.AutoUpdateEnabled = view.AutoUpdateEnabled;
                    var oldExclusions = s.Exclusions;
                    if (view.Exclusions is { } ex)
                    {
                        var list = ex.Where(p => !string.IsNullOrWhiteSpace(p)).Select(p => p.Trim()).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                        if (list.FirstOrDefault(p => !Path.IsPathFullyQualified(p)) is { } rel) return IpcResponse.Fail($"Tam yol olmalı: {rel}");
                        // Bütün bir sürücüyü (C:\) dışarıda bırakmak korumayı tamamen kapatır.
                        if (list.FirstOrDefault(p => Path.GetPathRoot(p)?.TrimEnd('\\') == p.TrimEnd('\\')) is { } root) return IpcResponse.Fail($"Bütün bir sürücü tarama dışında bırakılamaz: {root}");
                        s.Exclusions = list;
                    }
                    s.Save(_paths);
                    if (!oldExclusions.SequenceEqual(s.Exclusions, StringComparer.OrdinalIgnoreCase))
                    {
                        _log.LogWarning("Tarama dışında bırakılanlar değişti: {List}", s.Exclusions.Count == 0 ? "(yok)" : string.Join("; ", s.Exclusions));
                        Holder.Reload();
                    }
                    _log.LogWarning("Ayarlar değiştirildi: gerçek zamanlı={RT}, süreç={PG}, USB={Usb}, otomatik güncelleme={AU}, eylem={Action}",
                        s.RealTimeEnabled, s.ProcessGuardEnabled, s.UsbScanEnabled, s.AutoUpdateEnabled, s.ThreatAction);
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

    private async Task ResumeAsync(string why)
    {
        if (!Paused && _resumeTimer is null) return;
        _resumeTimer?.Dispose();
        _resumeTimer = null;
        _pausedUntil = null;
        _pausedUntilRestart = false;
        _log.LogWarning("Koruma yeniden açıldı ({Why}).", why);
        try { await ApplySettingsAsync(); }
        catch (Exception ex) { _log.LogError(ex, "Koruma yeniden açılamadı."); }
    }

    private volatile bool _disposing;

    public async ValueTask DisposeAsync()
    {
        _disposing = true;
        // Süren bir "korumayı yeniden kur" işinin bitmesini bekle; sonra başlayanlar hiçbir şey yapmaz.
        if (await _applyLock.WaitAsync(TimeSpan.FromSeconds(20))) _applyLock.Release();
        _resumeTimer?.Dispose();
        _defenderTimer?.Dispose();
        // Servis duruyor: Defender'ı biz kapattıysak geri aç (cihaz korumasız kalmasın).
        if (File.Exists(DefenderStatePath)) RestoreDefender("DivineGuard durduruluyor");
        _ciWatcher?.Dispose();
        if (_appControl is not null) await _appControl.DisposeAsync();
        if (_monitor is not null) await _monitor.StopAsync();
        _monitor?.Dispose();
        _guard?.Dispose();
        _usb?.Dispose();
        if (_updater is not null) await _updater.DisposeAsync();
        Jobs.CancelAll();
        if (_deep is not null) await _deep.DisposeAsync();
    }
}
