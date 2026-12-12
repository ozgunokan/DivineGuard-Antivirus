using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;

namespace DivineGuard.App.Services;

public static class Native
{
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    /// <summary>Windows 10/11'de pencerenin başlık çubuğunu koyu yapar (uygulamanın koyu temasıyla uyumlu).</summary>
    public static void UseDarkTitleBar(Window window)
    {
        var hwnd = new WindowInteropHelper(window).EnsureHandle();
        int on = 1;
        if (DwmSetWindowAttribute(hwnd, 20, ref on, sizeof(int)) != 0) // DWMWA_USE_IMMERSIVE_DARK_MODE
            DwmSetWindowAttribute(hwnd, 19, ref on, sizeof(int));      // eski Windows 10 sürümleri
        int caption = 0x00281510; // başlık rengi (BGR): #101528
        DwmSetWindowAttribute(hwnd, 35, ref caption, sizeof(int));     // DWMWA_CAPTION_COLOR (Windows 11)
    }
}
