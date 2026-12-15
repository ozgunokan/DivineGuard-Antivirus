using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DivineGuard.App.Services;
using DivineGuard.Core;
using DivineGuard.Core.Ipc;

namespace DivineGuard.App.Pages;

/// <summary>Tespit satırlarının ekranda gösterilen hali.</summary>
public sealed record DetectionRow(string ThreatName, string Path, string Action, string Source, string TimeText)
{
    /// <summary>Karantina başarılıysa yeşil, sadece bildirildiyse turuncu, başarısızsa kırmızı.</summary>
    public string ActionColor => Action switch
    {
        "Karantinaya alındı" => "#3DD68C",
        "Bildirildi" => "#F5A524",
        _ => "#FF5D6E",
    };
    public string ActionBackground => Action switch
    {
        "Karantinaya alındı" => "#16302A",
        "Bildirildi" => "#33280F",
        _ => "#3A1A24",
    };

    public static DetectionRow From(DetectionEvent e) =>
        new(e.ThreatName, e.Path, e.Action, e.Source, Format.When(e.Time));
}

public static class Format
{
    public static string When(DateTimeOffset t)
    {
        var local = t.ToLocalTime();
        var ago = DateTimeOffset.Now - local;
        if (ago < TimeSpan.FromMinutes(1)) return "az önce";
        if (ago < TimeSpan.FromHours(1)) return $"{(int)ago.TotalMinutes} dk önce";
        if (local.Date == DateTime.Today) return $"bugün {local:HH:mm}";
        if (local.Date == DateTime.Today.AddDays(-1)) return $"dün {local:HH:mm}";
        return local.ToString("dd.MM.yyyy HH:mm");
    }

    public static string Size(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} B",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{bytes / 1048576.0:0.#} MB",
        _ => $"{bytes / 1073741824.0:0.##} GB",
    };
}

public partial class HomePage : UserControl, IPage
{
    private readonly AppState _state;
    private readonly Action<string> _navigate;
    private string? _bannerTarget;

    public HomePage(AppState state, Action<string> navigate)
    {
        _state = state;
        _navigate = navigate;
        InitializeComponent();
        state.StatusChanged += Render;
        state.NewDetection += e => { _ = LoadRecentAsync(); };
        Render();
    }

    public void OnShown()
    {
        Render();
        _ = LoadRecentAsync();
    }

    private Brush Res(string key) => (Brush)FindResource(key);

    private void Render()
    {
        var s = _state.Status;
        Greeting.Text = $"{Environment.MachineName} bilgisayarının koruma durumu";

        // Durum seviyesi ve uyarı şeridi
        string level;
        if (s is null)
        {
            level = "bad";
            HeroTitle.Text = "Korunmuyorsunuz";
            HeroSub.Text = "DivineGuard koruma servisi çalışmıyor. Servisi kurun veya başlatın.";
            ShowBanner("Koruma servisi çalışmıyor. Kurulum betiğiyle servisi kurun veya Hizmetler'den başlatın.", null, null);
        }
        else if (s.Paused)
        {
            level = "warn";
            HeroTitle.Text = "Koruma duraklatıldı";
            HeroSub.Text = $"Koruma {s.PauseText} duraklatıldı. Yeni dosyalar ve başlayan programlar taranmıyor.";
            ShowBanner($"Koruma {s.PauseText} duraklatıldı.", "Şimdi sürdür", "resume");
        }
        else if (!s.RealTimeActive)
        {
            level = "warn";
            HeroTitle.Text = "Dikkat gerekiyor";
            HeroSub.Text = "Gerçek zamanlı koruma kapalı. Yeni dosyalar otomatik taranmıyor.";
            ShowBanner("Gerçek zamanlı koruma kapalı.", "Ayarlara git", "settings");
        }
        else if (s.Signatures == 0 && !s.DeepReady)
        {
            level = "warn";
            HeroTitle.Text = "Dikkat gerekiyor";
            HeroSub.Text = "Virüs veritabanı boş. Koruma yalnızca test dosyasını tanıyabiliyor.";
            ShowBanner(s.HasAuthKey ? "Virüs veritabanı boş. Güncellemeyi başlatın." : "Virüs veritabanını indirmek için ücretsiz abuse.ch anahtarı gerekiyor.",
                s.HasAuthKey ? null : "Anahtar ekle", s.HasAuthKey ? null : "settings");
        }
        else
        {
            level = "ok";
            HeroTitle.Text = "Korunuyorsunuz";
            HeroSub.Text = s.LastSignatureUpdate is { } u
                ? $"Tüm korumalar açık. Virüs veritabanı {Format.When(u)} güncellendi."
                : "Tüm korumalar açık.";
            if (s.Signatures == 0)
            {
                // ClamAV imzalarıyla koruma sürüyor; yalnızca MalwareBazaar listesi henüz inmedi.
                HeroSub.Text = $"Tüm korumalar açık. Derin tarama {s.DeepSignatures / 1000.0:N0} bin imzayla koruyor.";
                if (!s.HasAuthKey) ShowBanner("MalwareBazaar listesi için ücretsiz abuse.ch anahtarı gerekiyor (derin tarama koruması bundan bağımsız çalışıyor).", "Anahtar ekle", "settings");
                else if (s.UpdateInProgress) Banner.Visibility = Visibility.Collapsed;
                else ShowBanner("MalwareBazaar listesi henüz inmedi" + (s.LastUpdateError is { } e0 ? ": " + e0 : "; otomatik olarak tekrar denenecek."), null, null);
            }
            else if (!s.HasAuthKey) ShowBanner("abuse.ch anahtarı yok; virüs veritabanı artık güncellenmeyecek.", "Anahtar ekle", "settings");
            else if (s.LastUpdateError is { } err && s.LastSignatureUpdate is { } lu && DateTimeOffset.Now - lu > TimeSpan.FromDays(2))
                ShowBanner("Son güncelleme başarısız: " + err, null, null);
            else Banner.Visibility = Visibility.Collapsed;
        }

        // Kalkan ve taç marka mavisinde; dikkat gerekiyorsa kalkan rozetle birlikte turuncu/kırmızıya döner.
        static Color C(string hex) => (Color)ColorConverter.ConvertFromString(hex);
        var (rimTop, rimBottom, crownTop, crownBottom, glow, badge) = level switch
        {
            "ok" => ("#7CD4FF", "#2563EB", "#D2F1FF", "#4AA8FF", "#3B9CFF", "#3DD68C"),
            "warn" => ("#FFD27A", "#DE6E1E", "#FFE9B8", "#F5A524", "#F5A524", "#F5A524"),
            _ => ("#FF9AA2", "#C8283C", "#FFD3D7", "#FF5D6E", "#FF5D6E", "#FF5D6E"),
        };
        HeroShield.Stroke = new LinearGradientBrush(C(rimTop), C(rimBottom), 90);
        HeroCrown.Stroke = new LinearGradientBrush(C(crownTop), C(crownBottom), 90);
        HeroGlow.Color = C(glow);
        HeroBadge.Fill = new SolidColorBrush(C(badge));
        HeroCheck.Visibility = level == "ok" ? Visibility.Visible : Visibility.Collapsed;
        HeroBang.Visibility = level == "ok" ? Visibility.Collapsed : Visibility.Visible;

        // Güncelleme düğmesi
        UpdateButton.IsEnabled = s is not null && !s.UpdateInProgress;
        UpdateButton.Content = s?.UpdateInProgress == true ? "Güncelleniyor..." : "Veritabanını Güncelle";

        // Bilgi kutuları
        if (s is null)
        {
            RtValue.Text = PgValue.Text = SigValue.Text = QValue.Text = "—";
            RtSub.Text = PgSub.Text = SigSub.Text = QSub.Text = "servis yok";
            RtValue.Foreground = PgValue.Foreground = Res("Bad");
            return;
        }
        RtValue.Text = s.RealTimeActive ? "Açık" : "Kapalı";
        RtValue.Foreground = Res(s.RealTimeActive ? "Good" : "Bad");
        RtSub.Text = s.RealTimeActive ? $"{s.FilesScanned:N0} dosya tarandı" : "yeni dosyalar taranmıyor";

        bool pgOn = s.ProcessGuardMode != "Kapalı";
        PgValue.Text = pgOn ? "Açık" : "Kapalı";
        PgValue.Foreground = Res(pgOn ? "Good" : "Bad");
        PgSub.Text = s.ProcessGuardMode switch
        {
            "WMI" => "anlık süreç izleme",
            "Yoklama" => s.RunningElevated ? "yoklama modu (WMI yeniden deneniyor)" : "yoklama modu (yönetici değil)",
            _ => "programlar taranmıyor",
        };

        // Toplam imza: MalwareBazaar listesi + derin tarama (ClamAV). İkisi ayrı satırlarda açıklanır.
        SigValue.Text = $"{s.Signatures + (s.DeepReady ? s.DeepSignatures : 0):N0}";
        SigValue.Foreground = Res(s.Signatures > 0 || s.DeepReady ? "Text" : "Warn");
        SigSub.Text = "MalwareBazaar: " + (s.UpdateInProgress ? (s.UpdateProgress ?? "güncelleniyor...")
            : s.LastSignatureUpdate is { } t ? $"{s.Signatures:N0} imza · {Format.When(t)}" : "henüz inmedi");
        // Derin tarama kendi imzalarını taşır; durumunu ayrı satırda göster.
        SigSub.Text += $"\nDerin tarama: {s.DeepText}";

        QValue.Text = $"{s.QuarantineCount:N0} dosya";
        QValue.Foreground = Res("Text");
        QSub.Text = s.ThreatsSinceStart > 0 ? $"bu oturumda {s.ThreatsSinceStart} tehdit engellendi" : "bu oturumda tehdit yok";
    }

    private void ShowBanner(string text, string? buttonText, string? target)
    {
        Banner.Visibility = Visibility.Visible;
        BannerText.Text = text;
        BannerButton.Visibility = buttonText is null ? Visibility.Collapsed : Visibility.Visible;
        BannerButton.Content = buttonText;
        _bannerTarget = target;
    }

    private async Task LoadRecentAsync()
    {
        var items = await _state.GetHistoryAsync(5);
        Recent.ItemsSource = items.Select(DetectionRow.From).ToList();
        NoRecent.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private async void BannerButton_Click(object sender, RoutedEventArgs e)
    {
        if (_bannerTarget == "resume")
        {
            await _state.Client.SendAsync(IpcCommands.ProtectionResume);
            await _state.RefreshAsync();
            return;
        }
        if (_bannerTarget is not null) _navigate(_bannerTarget);
    }

    private void QuickScan_Click(object sender, RoutedEventArgs e)
    {
        _navigate("scan");
        ((MainWindow)Window.GetWindow(this)!).ScanPage.StartQuick();
    }

    private async void Update_Click(object sender, RoutedEventArgs e)
    {
        UpdateButton.IsEnabled = false;
        UpdateButton.Content = "Güncelleniyor...";
        var r = await _state.Client.SendAsync(IpcCommands.UpdateNow);
        if (!r.Ok) MessageBox.Show(r.Error, "DivineGuard", MessageBoxButton.OK, MessageBoxImage.Warning);
        await _state.RefreshAsync();
    }

    private void AllHistory_Click(object sender, RoutedEventArgs e) => _navigate("history");
}
