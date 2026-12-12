using System.Windows;
using System.Windows.Controls;
using DivineGuard.App.Services;

namespace DivineGuard.App.Pages;

public partial class HistoryPage : UserControl, IPage
{
    private readonly AppState _state;

    public HistoryPage(AppState state)
    {
        _state = state;
        InitializeComponent();
        state.NewDetection += e => { if (IsVisible) _ = LoadAsync(); };
    }

    public void OnShown() => _ = LoadAsync();

    private async Task LoadAsync()
    {
        var items = await _state.GetHistoryAsync(500);
        List.ItemsSource = items.Select(DetectionRow.From).ToList();
        Empty.Visibility = items.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        Sub.Text = items.Count == 0
            ? "DivineGuard'ın tespit ettiği ve engellediği tehditler."
            : $"Son {items.Count} tespit. En yenisi en üstte.";
    }

    private void Refresh_Click(object sender, RoutedEventArgs e) => _ = LoadAsync();
}
