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
