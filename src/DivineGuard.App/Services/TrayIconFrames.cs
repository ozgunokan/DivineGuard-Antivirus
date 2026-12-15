using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;

namespace DivineGuard.App.Services;

/// <summary>
/// Tepsi simgesinin tarama animasyonu: kalkan simgesinin sağ alt köşesine dönen bir halka rozeti çizilir. Kareler
/// çalışma anında ekranın simge boyutunda üretilir (yüksek DPI'da da keskin kalır).
/// </summary>
internal static class TrayIconFrames
{
    /// <summary>Rozet rengi durumu da gösterir: yeşil = korunuyor, turuncu = dikkat (köşedeki uyarı noktasının yerini alır).</summary>
    public static readonly Color Ok = Color.FromArgb(22, 163, 74), Warn = Color.FromArgb(245, 158, 11), Alert = Color.FromArgb(239, 68, 68);
    /// <summary>Güncelleme rozeti: mor zemin, ucunda ok olan dönen beyaz yay (mavi kalkandan ve taramadaki düz halkadan ayırt edilsin).</summary>
    public static readonly Color Update = Color.FromArgb(124, 58, 237);

    public static Icon[] Spinner(Icon baseIcon, Color badge, int frames = 8, bool arrow = false)
    {
        var result = new Icon[frames];
        for (int i = 0; i < frames; i++) result[i] = Frame(baseIcon, badge, i * 360f / frames, arrow);
        return result;
    }

    /// <summary>Tek bir kare: <paramref name="angle"/> derecede başlayan 270°'lik yay.</summary>
    public static Icon Frame(Icon baseIcon, Color badgeColor, float angle, bool arrow = false)
    {
        var size = baseIcon.Size;
        using var bmp = new Bitmap(size.Width, size.Height, System.Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = Graphics.FromImage(bmp))
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            g.Clear(Color.Transparent);
            g.DrawIcon(baseIcon, new Rectangle(Point.Empty, size));

            float d = size.Width * 0.62f;                 // rozet çapı
            var badge = new RectangleF(size.Width - d, size.Height - d, d, d);
            float border = Math.Max(1f, size.Width / 16f);
            var ink = Color.White;
            using (var bg = new SolidBrush(badgeColor)) g.FillEllipse(bg, badge);
            using (var edge = new Pen(ink, border)) g.DrawEllipse(edge, Inset(badge, border / 2));

            float stroke = Math.Max(1.5f, size.Width * 0.11f);
            var ring = Inset(badge, border + stroke * (arrow ? 1.1f : 0.9f));
            using var pen = new Pen(ink, stroke) { StartCap = LineCap.Round, EndCap = LineCap.Round };
            const float sweep = 270;
            g.DrawArc(pen, ring, angle, arrow ? sweep - 40 : sweep);
            if (arrow)
            {
                // Yayın ucuna, dönüş yönünde (saat yönü) bir ok başı.
                double a = (angle + sweep - 40) * Math.PI / 180;
                float cx = ring.X + ring.Width / 2, cy = ring.Y + ring.Height / 2, r = ring.Width / 2;
                var tip = new PointF(cx + r * (float)Math.Cos(a), cy + r * (float)Math.Sin(a));
                var tangent = new PointF(-(float)Math.Sin(a), (float)Math.Cos(a));   // saat yönü
                var normal = new PointF((float)Math.Cos(a), (float)Math.Sin(a));
                float len = stroke * 2.0f, half = stroke * 1.6f;
                var head = new[]
                {
                    new PointF(tip.X + tangent.X * len, tip.Y + tangent.Y * len),
                    new PointF(tip.X + normal.X * half, tip.Y + normal.Y * half),
                    new PointF(tip.X - normal.X * half, tip.Y - normal.Y * half),
                };
                using var head2 = new SolidBrush(ink);
                g.FillPolygon(head2, head);
            }
        }
        var h = bmp.GetHicon();
        try { return (Icon)Icon.FromHandle(h).Clone(); }
        finally { DestroyIcon(h); }
    }

    private static RectangleF Inset(RectangleF r, float by) => new(r.X + by, r.Y + by, r.Width - 2 * by, r.Height - 2 * by);

    [DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr handle);
}
