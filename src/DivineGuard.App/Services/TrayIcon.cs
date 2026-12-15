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
    private readonly Forms.ToolStripMenuItem _pauseMenu, _resumeItem;

    public TrayIcon(AppState state, Action open, Action quickScan, Action update, Action exit)
    {
        _state = state;
        _ok = LoadIcon("divineguard.ico");
        _warn = LoadIcon("divineguard-warn.ico");
        _alert = LoadIcon("divineguard-alert.ico");

        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("DivineGuard'ı aç", null, (_, _) => open());
        menu.Items.Add("Hızlı tarama", null, (_, _) => quickScan());
        menu.Items.Add("Virüs veritabanını güncelle", null, (_, _) => update());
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
            { Signatures: 0 } => ("warn", "DivineGuard — virüs veritabanı boş, güncelleme gerekli"),
            _ => ("ok", $"DivineGuard — korunuyorsunuz\n{s.Signatures:N0} imza"),
        };
        if (level != _level)
        {
            _level = level;
            _icon.Icon = level switch { "ok" => _ok, "warn" => _warn, _ => _alert };
        }
        _icon.Text = text.Length > 127 ? text[..127] : text; // Windows sınırı
        bool paused = s?.Paused == true;
        _pauseMenu.Visible = s is not null && !paused;
        _resumeItem.Visible = paused;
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
        _ok.Dispose(); _warn.Dispose(); _alert.Dispose();
    }
}
