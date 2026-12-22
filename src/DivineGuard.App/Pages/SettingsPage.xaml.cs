using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using DivineGuard.App.Services;
using DivineGuard.Core;
using DivineGuard.Core.Ipc;

namespace DivineGuard.App.Pages;

public partial class SettingsPage : UserControl, IPage
{
    private readonly AppState _state;
    private SettingsView? _loaded;

    public SettingsPage(AppState state)
    {
        _state = state;
        InitializeComponent();
        TabProtection.IsChecked = true;
    }

    /// <summary>Sekmeyi açar: protection, deep, folders, updates.</summary>
    public void ShowTab(string tab)
    {
        var rb = tab switch { "deep" => TabDeep, "folders" => TabFolders, "updates" => TabUpdates, _ => TabProtection };
        if (rb.IsChecked == true) Tab_Checked(rb, new RoutedEventArgs()); else rb.IsChecked = true;
    }

    private void Tab_Checked(object sender, RoutedEventArgs e)
    {
        if (PanelProtection is null) return; // InitializeComponent sırasında
        PanelProtection.Visibility = sender == TabProtection ? Visibility.Visible : Visibility.Collapsed;
        PanelDeep.Visibility = sender == TabDeep ? Visibility.Visible : Visibility.Collapsed;
        PanelFolders.Visibility = sender == TabFolders ? Visibility.Visible : Visibility.Collapsed;
        PanelUpdates.Visibility = sender == TabUpdates ? Visibility.Visible : Visibility.Collapsed;
    }

    public void OnShown() => _ = LoadAsync();

    private async Task LoadAsync()
    {
        SaveResult.Text = "";
        var r = await _state.Client.SendAsync(IpcCommands.SettingsGet);
        if (r.Ok) _loaded = r.As<SettingsView>();
        else
        {
            // Servis yoksa ayarları dosyadan göster (kaydetmek servis gerektirir).
            var s = Settings.Load(_state.Paths);
            _loaded = new SettingsView(s.RealTimeEnabled, s.ProcessGuardEnabled, s.ThreatAction, s.UpdateIntervalMinutes,
                s.WatchedFolders, Settings.DefaultWatchedFolders(), DeepScanEnabled: s.DeepScanEnabled, DeepScanMode: s.DeepScanMode,
                Exclusions: s.Exclusions, UsbScanEnabled: s.UsbScanEnabled, AutoUpdateEnabled: s.AutoUpdateEnabled);
        }
        if (_loaded is null) return;

        RealTime.IsChecked = _loaded.RealTimeEnabled;
        ProcessGuard.IsChecked = _loaded.ProcessGuardEnabled;
        DeepScan.IsChecked = _loaded.DeepScanEnabled;
        UsbScan.IsChecked = _loaded.UsbScanEnabled;
        AutoUpdate.IsChecked = _loaded.AutoUpdateEnabled;
        DeepFull.IsChecked = _loaded.DeepScanMode == DivineGuard.Core.DeepScan.DeepScanMode.Full;
        DeepLight.IsChecked = !DeepFull.IsChecked;
        ActionQuarantine.IsChecked = _loaded.ThreatAction == ThreatAction.Quarantine;
        ActionReport.IsChecked = _loaded.ThreatAction == ThreatAction.ReportOnly;
        Folders.Text = string.Join(Environment.NewLine, _loaded.WatchedFolders);
        DefaultFolders.Text = string.Join(Environment.NewLine, _loaded.DefaultWatchedFolders);
        Exclusions.Text = string.Join(Environment.NewLine, _loaded.Exclusions ?? []);

        SaveButton.IsEnabled = _state.Connected;
        if (!_state.Connected) Result("Koruma servisi çalışmadığı için ayarlar kaydedilemez.", "Warn");

        var st = _state.Status;
        DbStatus.Text = st is null ? "Koruma servisi çalışmıyor." :
            $"Hash imzaları: {st.Signatures:N0}" + (st.LastSignatureUpdate is { } u ? $" · son güncelleme {Format.When(u)}" : "") + "\n" +
            $"Derin tarama: {st.DeepText}" + (st.DeepDbTime is { } t ? $" · veritabanı {Format.When(t)}" : "") +
            (st.LastUpdateError is { } err ? "\nSon hata: " + err : "");
    }

    private async void Save_Click(object sender, RoutedEventArgs e)
    {
        if (_loaded is null) return;
        var folders = Folders.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var missing = folders.Where(f => !System.IO.Directory.Exists(f)).ToList();
        if (missing.Count > 0)
        {
            ShowTab("folders");
            Result("Bu klasörler bulunamadı: " + string.Join(", ", missing), "Bad");
            return;
        }
        var exclusions = Exclusions.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        var bad = exclusions.Where(p => !System.IO.Path.IsPathFullyQualified(p)).ToList();
        if (bad.Count > 0)
        {
            ShowTab("folders");
            Result("Tarama dışı yollar tam yol olmalı (ör. D:\\Oyunlar): " + string.Join(", ", bad), "Bad");
            return;
        }
        if (RealTime.IsChecked != true && _loaded.RealTimeEnabled)
        {
            var ok = MessageBox.Show(Window.GetWindow(this)!,
                "Gerçek zamanlı korumayı kapatırsanız yeni dosyalar otomatik taranmaz. Emin misiniz?",
                "Korumayı kapat", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
            if (ok != MessageBoxResult.Yes) return;
        }

        var view = _loaded with
        {
            RealTimeEnabled = RealTime.IsChecked == true,
            ProcessGuardEnabled = ProcessGuard.IsChecked == true,
            DeepScanEnabled = DeepScan.IsChecked == true,
            UsbScanEnabled = UsbScan.IsChecked == true,
            AutoUpdateEnabled = AutoUpdate.IsChecked == true,
            DeepScanMode = DeepFull.IsChecked == true ? DivineGuard.Core.DeepScan.DeepScanMode.Full : DivineGuard.Core.DeepScan.DeepScanMode.Light,
            ThreatAction = ActionReport.IsChecked == true ? ThreatAction.ReportOnly : ThreatAction.Quarantine,
            WatchedFolders = folders,
            Exclusions = exclusions,
        };

        SaveButton.IsEnabled = false;
        Result("Windows yönetici onayı bekleniyor...", "Muted");
        // Gerekirse Windows "Bu uygulamanın değişiklik yapmasına izin verilsin mi?" diye sorar.
        var r = await Elevation.SendAsAdminAsync(_state.Client, IpcCommands.SettingsSet,
            new() { ["settings"] = JsonSerializer.Serialize(view, IpcJson.Options) });
        SaveButton.IsEnabled = true;

        if (!r.Ok) { Result("Kaydedilemedi: " + r.Error, "Bad"); return; }

        await LoadAsync();
        Result("Kaydedildi ve uygulandı.", "Good");
        await _state.RefreshAsync();
    }

    private void Result(string text, string color)
    {
        SaveResult.Text = text;
        SaveResult.Foreground = (Brush)FindResource(color);
    }

    private void AddExcluded(string path)
    {
        var lines = Exclusions.Text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).ToList();
        if (lines.Contains(path, StringComparer.OrdinalIgnoreCase)) return;
        lines.Add(path);
        Exclusions.Text = string.Join(Environment.NewLine, lines);
        Result("Eklendi; uygulamak için \"Kaydet ve uygula\".", "Muted");
    }

    private void AddExcludedFolder_Click(object sender, RoutedEventArgs e)
    {
        var d = new Microsoft.Win32.OpenFolderDialog { Title = "Tarama dışında bırakılacak klasör" };
        if (d.ShowDialog(Window.GetWindow(this)) == true) AddExcluded(d.FolderName);
    }

    private void AddExcludedFile_Click(object sender, RoutedEventArgs e)
    {
        var d = new Microsoft.Win32.OpenFileDialog { Title = "Tarama dışında bırakılacak dosya", CheckFileExists = true };
        if (d.ShowDialog(Window.GetWindow(this)) == true) AddExcluded(d.FileName);
    }

}
