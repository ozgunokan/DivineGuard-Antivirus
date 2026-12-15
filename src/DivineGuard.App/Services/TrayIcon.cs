using System.IO;
using System.Windows;
using DivineGuard.Core;
using Forms = System.Windows.Forms;

namespace DivineGuard.App.Services;

/// <summary>
/// Sistem tepsisindeki DivineGuard simgesi. Durum değişince simge rengi değişir (mavi taçlı kalkan = korunuyor,
/// turuncu = dikkat, kırmızı = servis çalışmıyor) ve tehdit engellenince Windows bildirimi gösterilir.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    private readonly Forms.NotifyIcon _icon;
    private readonly System.Drawing.Icon _ok, _warn, _alert;
    private readonly AppState _state;
    private string _level = "";
    // Tarama sürerken simgenin köşesinde dönen halka (her durum rengi için ayrı kareler, ilk gerektiğinde üretilir).
    private readonly Dictionary<string, System.Drawing.Icon[]> _spin = [];
    private readonly System.Windows.Threading.DispatcherTimer _anim = new() { Interval = TimeSpan.FromMilliseconds(110) };
    private int _frame;
    private string _activity = "";              // "", "scan" ya da "update": simgede dönen rozet
    private DateTime _updateShownUntil;         // kısa süren elle güncelleme de en az birkaç saniye görünsün
    private string? _announcedInstall;
    private readonly Forms.ToolStripMenuItem _pauseMenu, _resumeItem;

    public TrayIcon(AppState state, Action open, Action quickScan, Action update, Action exit)
    {
        _state = state;
        _ok = LoadIcon("divineguard.ico");
        _warn = LoadIcon("divineguard-warn.ico");
        _alert = LoadIcon("divineguard-alert.ico");
        _anim.Tick += (_, _) =>
        {
            var frames = Frames(_activity == "update" ? "update" : _level);
            _frame = (_frame + 1) % frames.Length;
            _icon!.Icon = frames[_frame];
        };

        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("DivineGuard'ı aç", null, (_, _) => open());
        menu.Items.Add("Hızlı tarama", null, (_, _) => quickScan());
        menu.Items.Add("Virüs veritabanını güncelle", null, (_, _) => { _updateShownUntil = DateTime.UtcNow.AddSeconds(4); update(); UpdateIcon(); });
        menu.Items.Add(new Forms.ToolStripSeparator());
        // Korumayı duraklat: yönetici onayı ister (zararlı bir program korumayı kapatamasın).
        _pauseMenu = new Forms.ToolStripMenuItem("Korumayı duraklat");
        _pauseMenu.DropDownItems.Add("15 dakika", null, async (_, _) => await PauseAsync(15));
        _pauseMenu.DropDownItems.Add("1 saat", null, async (_, _) => await PauseAsync(60));
        _pauseMenu.DropDownItems.Add("Bilgisayar yeniden başlatılana kadar", null, async (_, _) => await PauseAsync(0));
        _resumeItem = new Forms.ToolStripMenuItem("Korumayı sürdür", null, async (_, _) => await ResumeAsync()) { Visible = false };
        menu.Items.Add(_pauseMenu);
        menu.Items.Add(_resumeItem);
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("Arayüzden çık (koruma devam eder)", null, (_, _) => exit());

        _icon = new Forms.NotifyIcon
        {
            Icon = _ok,
            Text = "DivineGuard",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _icon.MouseClick += (_, e) => { if (e.Button == Forms.MouseButtons.Left) open(); };
        _icon.BalloonTipClicked += (_, _) => open();

        state.StatusChanged += UpdateIcon;
        state.NewDetection += OnDetection;
        state.ConnectionChanged += connected =>
        {
            if (!connected) Notify("Koruma servisi durdu", "DivineGuard koruma servisi yanıt vermiyor. Bilgisayarınız şu an korunmuyor.", Forms.ToolTipIcon.Error);
            else Notify("Koruma yeniden etkin", "DivineGuard koruma servisi yeniden çalışıyor.", Forms.ToolTipIcon.Info);
        };
        UpdateIcon();
    }

    private System.Drawing.Icon Base(string level) => level switch { "ok" => _ok, "warn" => _warn, _ => _alert };

    private System.Drawing.Icon[] Frames(string key)
    {
        if (key is not ("ok" or "warn" or "update")) key = "alert";
        if (!_spin.TryGetValue(key, out var f))
            _spin[key] = f = key == "update"
                ? TrayIconFrames.Spinner(_ok, TrayIconFrames.Update, arrow: true)
                : TrayIconFrames.Spinner(Base(key), key switch { "ok" => TrayIconFrames.Ok, "warn" => TrayIconFrames.Warn, _ => TrayIconFrames.Alert });
        return f;
    }

    private static System.Drawing.Icon LoadIcon(string name)
    {
        var info = Application.GetResourceStream(new Uri($"pack://application:,,,/Assets/{name}"))
                   ?? throw new FileNotFoundException(name);
        using var s = info.Stream;
        return new System.Drawing.Icon(s, Forms.SystemInformation.SmallIconSize);
    }

    private void UpdateIcon()
    {
        var s = _state.Status;
        var (level, text) = s switch
        {
            null => ("alert", "DivineGuard — koruma servisi çalışmıyor"),
            { Paused: true } => ("warn", $"DivineGuard — koruma duraklatıldı ({s.PauseText})"),
            { RealTimeActive: false } => ("warn", "DivineGuard — gerçek zamanlı koruma kapalı"),
            { Signatures: 0, DeepReady: false } => ("warn", "DivineGuard — virüs veritabanı boş, güncelleme gerekli"),
            _ => ("ok", $"DivineGuard — korunuyorsunuz\n{s.Signatures + (s.DeepReady ? s.DeepSignatures : 0):N0} imza"),
        };
        // Öncelik: DivineGuard'ın kendi güncellemesi > tarama > elle istenen veritabanı güncellemesi.
        // Zamanlanmış (saatlik) veritabanı güncellemeleri simgeyi oynatmaz.
        if (s?.ManualUpdate == true) _updateShownUntil = DateTime.UtcNow.AddSeconds(3);
        string activity =
            s?.AppUpdateVersion is not null ? "update"
            : s?.Scanning == true ? "scan"
            : DateTime.UtcNow < _updateShownUntil && s is not null ? "update"
            : "";
        if (level != _level || activity != _activity)
        {
            _level = level;
            _activity = activity;
            if (activity != "") { if (!_anim.IsEnabled) _anim.Start(); }
            else { _anim.Stop(); _icon.Icon = Base(level); }
        }
        if (s?.AppUpdateVersion is { } v)
            text = $"DivineGuard {v} sürümüne güncelleniyor\n{(s.AppUpdateInstalling ? "kuruluyor; simge birkaç saniye kaybolup geri gelecek" : "indiriliyor")}";
        else if (activity == "scan") text = text.Split('\n')[0] + $"\nTaranıyor ({s!.ActiveScans} tarama sürüyor)";
        else if (activity == "update") text = text.Split('\n')[0] + "\nVirüs veritabanı güncelleniyor";
        if (s is { AppUpdateInstalling: true, AppUpdateVersion: { } nv } && _announcedInstall != nv)
        {
            _announcedInstall = nv;
            Notify("DivineGuard güncelleniyor", $"Yeni sürüm ({nv}) kuruluyor. Simge birkaç saniye kaybolup geri gelecek; koruma kısa süre içinde kaldığı yerden devam eder.");
        }
        if (s?.UsbScans?.FirstOrDefault(u => !u.Done) is { } usb) text += $"\nUSB taranıyor: {usb.Drive} ({usb.Scanned:N0} dosya)";
        _icon.Text = text.Length > 127 ? text[..127] : text; // Windows sınırı
        AnnounceUsb(s);
        AnnounceVersion(s);
        bool paused = s?.Paused == true;
        _pauseMenu.Visible = s is not null && !paused;
        _resumeItem.Visible = paused;
    }

    private readonly HashSet<string> _usbStarted = [], _usbFinished = [];
    private bool _usbPrimed;

    /// <summary>USB taraması başlayınca ve bitince bildirir (arayüz açılmadan önce biten taramalar bildirilmez).</summary>
    private void AnnounceUsb(Core.Ipc.ServiceStatus? s)
    {
        if (s is null) return;
        foreach (var u in s.UsbScans ?? [])
        {
            var key = $"{u.Drive}|{u.Started:O}";
            var name = string.IsNullOrWhiteSpace(u.Label) ? u.Drive : $"{u.Drive} ({u.Label})";
            if (!_usbPrimed) { _usbStarted.Add(key); if (u.Done) _usbFinished.Add(key); continue; }
            if (_usbStarted.Add(key) && !u.Done)
                Notify("USB taranıyor", $"{name} taranıyor. Bitince haber vereceğiz; bu sırada kullanmaya devam edebilirsiniz.");
            if (u.Done && _usbFinished.Add(key))
            {
                if (u.Cancelled) Notify("USB taraması yarıda kaldı", $"{name}: {u.Scanned:N0} dosya tarandı (sürücü çıkarıldı ya da koruma duraklatıldı).", Forms.ToolTipIcon.Warning);
                else if (u.Threats > 0) Notify("USB'de tehdit bulundu", $"{name}: {u.Threats} tehdit engellendi, {u.Scanned:N0} dosya tarandı.", Forms.ToolTipIcon.Warning);
                else Notify("USB temiz", $"{name}: {u.Scanned:N0} dosya tarandı, tehdit yok" + (u.Suspicious > 0 ? $" ({u.Suspicious} şüpheli dosya, dokunulmadı)." : "."));
            }
        }
        _usbPrimed = true;
    }

    private bool _versionChecked;

    /// <summary>Otomatik güncellemeden sonra arayüz yeniden açılınca "güncellendi" bildirimi gösterir.</summary>
    private void AnnounceVersion(Core.Ipc.ServiceStatus? s)
    {
        if (s is null || _versionChecked) return;
        _versionChecked = true;
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "DivineGuard");
            var file = Path.Combine(dir, "son-surum.txt");
            var last = File.Exists(file) ? File.ReadAllText(file).Trim() : null;
            if (last == s.Version) return;
            Directory.CreateDirectory(dir);
            File.WriteAllText(file, s.Version);
            if (last is not null) Notify("DivineGuard güncellendi", $"Sürüm {last} → {s.Version}. Koruma çalışıyor.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    private async Task PauseAsync(int minutes)
    {
        var r = await Elevation.SendAsAdminAsync(_state.Client, Core.Ipc.IpcCommands.ProtectionPause,
            new() { ["minutes"] = minutes.ToString() });
        await _state.RefreshAsync();
        if (!r.Ok) { Notify("Koruma duraklatılamadı", r.Error ?? "Bilinmeyen hata.", Forms.ToolTipIcon.Error); return; }
        Notify("Koruma duraklatıldı",
            (minutes == 0 ? "Bilgisayar yeniden başlatılana kadar" : $"{_state.Status?.PauseText ?? $"{minutes} dakika"}") +
            " yeni dosyalar ve başlayan programlar taranmıyor. Sağ tık → \"Korumayı sürdür\" ile hemen açabilirsiniz.",
            Forms.ToolTipIcon.Warning);
    }

    private async Task ResumeAsync()
    {
        var r = await _state.Client.SendAsync(Core.Ipc.IpcCommands.ProtectionResume);
        await _state.RefreshAsync();
        if (r.Ok) Notify("Koruma yeniden açık", "Gerçek zamanlı koruma ve süreç koruması çalışıyor.");
        else Notify("Koruma açılamadı", r.Error ?? "Bilinmeyen hata.", Forms.ToolTipIcon.Error);
    }

    private void OnDetection(DetectionEvent e)
    {
        var file = Path.GetFileName(e.Path);
        if (e.IsSuspicious)
        {
            Notify("Şüpheli dosya", $"{e.ThreatName}\n{file} — dokunulmadı. Tanımıyorsanız Tarama/Geçmiş ekranından karantinaya alın.");
            return;
        }
        var body = e.QuarantineId is not null
            ? $"{e.ThreatName}\n{file} karantinaya alındı."
            : $"{e.ThreatName}\n{file} — {e.Action}";
        Notify("Tehdit engellendi", body, Forms.ToolTipIcon.Warning);
    }

    public void Notify(string title, string text, Forms.ToolTipIcon kind = Forms.ToolTipIcon.Info) =>
        _icon.ShowBalloonTip(5000, title, text, kind);

    public void Dispose()
    {
        _icon.Visible = false;
        _icon.Dispose();
        _anim.Stop();
        _ok.Dispose(); _warn.Dispose(); _alert.Dispose();
        foreach (var f in _spin.Values.SelectMany(x => x)) f.Dispose();
    }
}
