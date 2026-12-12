using System.Windows;
using System.Windows.Controls;
using DivineGuard.App.Services;
using DivineGuard.Core.Ipc;
using DivineGuard.Core.Quarantine;

namespace DivineGuard.App.Pages;

public sealed record QuarantineRow(string Id, string ThreatName, string OriginalPath, string Details);

public partial class QuarantinePage : UserControl, IPage
{
    private readonly AppState _state;
    private List<QuarantineInfo> _items = [];

    public QuarantinePage(AppState state)
    {
        _state = state;
        InitializeComponent();
    }

    public void OnShown() => _ = LoadAsync();

    private async Task LoadAsync()
    {
        Message.Visibility = Visibility.Collapsed;
        var r = await _state.Client.SendAsync(IpcCommands.QuarantineList);
        if (r.Ok)
        {
            _items = r.As<List<QuarantineInfo>>() ?? [];
        }
        else
        {
            // Servis yoksa klasörü doğrudan okumayı dene (kurulumda yalnızca yöneticilere açıktır).
            try
            {
                _items = [.. new QuarantineStore(_state.Paths).List()
                    .Select(i => new QuarantineInfo(i.Id, i.OriginalPath, i.ThreatName, i.Length, i.QuarantinedAt))];
            }
            catch (UnauthorizedAccessException)
            {
                _items = [];
                ShowMessage("Koruma servisi çalışmıyor ve karantina klasörünü okuma izniniz yok.");
            }
        }

        List.ItemsSource = _items.Select(i => new QuarantineRow(i.Id, i.ThreatName, i.OriginalPath,
            $"{Format.Size(i.Length)} · {Format.When(i.QuarantinedAt)} karantinaya alındı")).ToList();
        Empty.Visibility = _items.Count == 0 && Message.Visibility != Visibility.Visible ? Visibility.Visible : Visibility.Collapsed;
    }

    private void ShowMessage(string text)
    {
        Message.Text = text;
        Message.Visibility = Visibility.Visible;
    }

    private QuarantineInfo? ItemOf(object sender) =>
        _items.FirstOrDefault(i => i.Id == (string)((FrameworkElement)sender).Tag);

    private async void Restore_Click(object sender, RoutedEventArgs e)
    {
        if (ItemOf(sender) is not { } item) return;
        var ok = MessageBox.Show(Window.GetWindow(this)!,
            $"{item.ThreatName} olarak tespit edilen dosya geri yüklenecek:\n\n{item.OriginalPath}\n\n" +
            "Dosya güvenli kabul edilip izin listesine eklenecek ve bir daha tehdit sayılmayacak. " +
            "Sadece dosyanın zararsız olduğundan eminseniz devam edin.",
            "Karantinadan geri yükle", MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (ok != MessageBoxResult.Yes) return;

        var r = await Elevation.SendAsAdminAsync(_state.Client, IpcCommands.QuarantineRestore, new() { ["id"] = item.Id });
        if (!r.Ok) { ShowMessage("Geri yüklenemedi: " + r.Error); return; }
        ShowMessage($"Geri yüklendi: {r.As<string>()}");
        await LoadAsync();
        Message.Visibility = Visibility.Visible;
    }

    private async void Delete_Click(object sender, RoutedEventArgs e)
    {
        if (ItemOf(sender) is not { } item) return;
        var ok = MessageBox.Show(Window.GetWindow(this)!,
            $"{item.ThreatName}\n{item.OriginalPath}\n\nBu dosya kalıcı olarak silinecek. Bu işlem geri alınamaz.",
            "Kalıcı olarak sil", MessageBoxButton.YesNo, MessageBoxImage.Question, MessageBoxResult.No);
        if (ok != MessageBoxResult.Yes) return;

        var r = await _state.Client.SendAsync(IpcCommands.QuarantineDelete, new() { ["id"] = item.Id });
        if (!r.Ok) { ShowMessage("Silinemedi: " + r.Error); return; }
        await LoadAsync();
    }

    private void Refresh_Click(object sender, RoutedEventArgs e) => _ = LoadAsync();

}
