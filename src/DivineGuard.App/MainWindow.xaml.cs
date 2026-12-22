using System.Windows;
using System.Windows.Controls;
using DivineGuard.App.Pages;
using DivineGuard.App.Services;

namespace DivineGuard.App;

/// <summary>Sayfaların ortak arayüzü: sayfa her gösterildiğinde verisini tazeler.</summary>
public interface IPage
{
    void OnShown();
}

public partial class MainWindow : Window
{
    private readonly AppState _state;
    private readonly Dictionary<string, UserControl> _pages;

    public MainWindow(AppState state)
    {
        _state = state;
        InitializeComponent();
        HomePage = new HomePage(state, Navigate);
        ScanPage = new ScanPage(state);
        _pages = new()
        {
            ["home"] = HomePage,
            ["scan"] = ScanPage,
            ["quarantine"] = new QuarantinePage(state),
            ["history"] = new HistoryPage(state),
            ["settings"] = SettingsPage = new SettingsPage(state),
            ["about"] = new AboutPage(state),
        };
        SourceInitialized += (_, _) => Native.UseDarkTitleBar(this);
        state.StatusChanged += UpdateSidebar;
        NavHome.IsChecked = true;
        UpdateSidebar();
    }

    public HomePage HomePage { get; }
    public ScanPage ScanPage { get; }
    public SettingsPage SettingsPage { get; private set; } = null!;

    public void Navigate(string page)
    {
        var nav = page switch
        {
            "scan" => NavScan,
            "quarantine" => NavQuarantine,
            "history" => NavHistory,
            "settings" => NavSettings,
            "about" => NavAbout,
            _ => NavHome,
        };
        if (nav.IsChecked == true) ShowPage(page);
        else nav.IsChecked = true; // Checked olayı sayfayı gösterir
    }

    private void Nav_Checked(object sender, RoutedEventArgs e)
    {
        if (_pages is null) return; // InitializeComponent sırasında
        var key = sender == NavScan ? "scan" : sender == NavQuarantine ? "quarantine"
            : sender == NavHistory ? "history" : sender == NavSettings ? "settings" : sender == NavAbout ? "about" : "home";
        ShowPage(key);
    }

    private void ShowPage(string key)
    {
        var page = _pages[key];
        PageHost.Content = page;
        (page as IPage)?.OnShown();
    }

    private void UpdateSidebar()
    {
        var s = _state.Status;
        if (s is null)
        {
            StatusDot.Fill = (System.Windows.Media.Brush)FindResource("Bad");
            StatusText.Text = "Servis çalışmıyor";
            return;
        }
        bool ok = s.RealTimeActive && s.Signatures > 0;
        StatusDot.Fill = (System.Windows.Media.Brush)FindResource(ok ? "Good" : "Warn");
        StatusText.Text = s.Paused ? "Koruma duraklatıldı" : ok ? "Koruma etkin" : "Dikkat gerekiyor";
        VersionText.Text = $"Sürüm {s.Version}";
    }
}
