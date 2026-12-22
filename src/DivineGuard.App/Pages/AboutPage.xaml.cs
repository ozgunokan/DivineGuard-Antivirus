using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using DivineGuard.App.Services;
using DivineGuard.Core.Updates;

namespace DivineGuard.App.Pages;

public partial class AboutPage : UserControl, IPage
{
    private const string Repo = "https://github.com/ozgunokan/DivineGuard-Antivirus";
    private readonly AppState _state;

    public AboutPage(AppState state)
    {
        _state = state;
        InitializeComponent();
        state.StatusChanged += () => { if (IsVisible) Refresh(); };
    }

    public void OnShown() => Refresh();

    private void Refresh()
    {
        var st = _state.Status;
        Title.Text = $"DivineGuard {st?.Version ?? ""}".Trim();
        Info.Text =
            $"Koruma servisi: {(st is null ? "çalışmıyor" : st.RunningElevated ? "çalışıyor (sistem yetkisiyle)" : "çalışıyor (yönetici değil — geliştirme modu)")}\n" +
            $"Bu pencere: {(_state.IsElevated ? "yönetici" : "standart kullanıcı")}\n" +
            $"Derin tarama: {st?.DeepText ?? "bilinmiyor"}{(st is { DeepReady: true } ? $" — veritabanı {st.DeepDbVersion}" : "")}{(st?.DeepState is "Failed" or "NotInstalled" && st.DeepDetail is { } d ? $" — {d}" : "")}\n" +
            (string.IsNullOrEmpty(st?.AppUpdateText) ? "" : $"Otomatik güncelleme: {st!.AppUpdateText}\n") +
            $"İmza sunucusu: {SignatureMirror.DefaultUrl}\n" +
            $"Veri klasörü: {_state.Paths.Root}";
    }

    private static void Open(string url) => Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
    private void Repo_Click(object sender, RoutedEventArgs e) => Open(Repo);
    private void Releases_Click(object sender, RoutedEventArgs e) => Open(Repo + "/releases");
}
