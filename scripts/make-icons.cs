#:property TargetFramework=net10.0-windows
#:property UseWPF=true
#:property OutputType=Exe
#:property PublishAot=false
#:property PublishTrimmed=false
// DivineGuard simgelerini üretir: kalkan içinde taç (DivineWRT logosundaki taçtan uyarlandı).
// Kullanım: dotnet run --file scripts/make-icons.cs -- <Assets klasörü> [önizleme klasörü]
// Şekiller src/DivineGuard.App/Theme.xaml'daki ShieldGeometry / CrownGeometry ile aynı tutulmalı.
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;

const string Shield = "M50,4 L89,17 L89,47 C89,72 73,88 50,97 C27,88 11,72 11,47 L11,17 Z";
// Taç (çizgi): ana üçgen + iki yan uç; yan uçlardan inen çizgiler ortada bir V oluşturur.
const string Crown = "M31,63 L69,63 L50,29 Z M31,63 L25,43 L50,57 L75,43 L69,63";
// Küçük boyutlar için dolu taç silueti (16-24 piksel).
const string CrownSolid = "M26,64 L22,38 L37,50 L50,27 L63,50 L78,38 L74,64 Z";

int[] sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256];
var outDir = args.Length > 0 ? args[0] : ".";
var previewDir = args.Length > 1 ? args[1] : null;

var t = new Thread(() =>
{
    foreach (var (name, badge) in new[] { ("divineguard", (Color?)null), ("divineguard-warn", C("#F5A524")), ("divineguard-alert", C("#FF5D6E")) })
    {
        var frames = sizes.Select(s => Render(s, badge)).ToList();
        WriteIco(Path.Combine(outDir, name + ".ico"), sizes, frames);
        if (previewDir is not null)
        {
            Directory.CreateDirectory(previewDir);
            for (int i = 0; i < sizes.Length; i++) File.WriteAllBytes(Path.Combine(previewDir, $"{name}-{sizes[i]}.png"), frames[i]);
        }
        Console.WriteLine($"{name}.ico yazıldı ({sizes.Length} boyut)");
    }
});
t.SetApartmentState(ApartmentState.STA);
t.Start();
t.Join();

static Color C(string hex) => (Color)ColorConverter.ConvertFromString(hex);
static LinearGradientBrush V(string top, string bottom) => new(C(top), C(bottom), new Point(0, 0), new Point(0, 1));

static byte[] Render(int size, Color? badge)
{
    var root = new ContainerVisual { Transform = new ScaleTransform(size / 100.0, size / 100.0) };
    var shield = Geometry.Parse(Shield);
    bool small = size < 32;

    var body = new DrawingVisual();
    using (var dc = body.RenderOpen())
    {
        if (small)
        {
            // Küçükte çizgiler kaybolur: dolu mavi kalkan, beyaz dolu taç.
            dc.DrawGeometry(V("#5CC0FF", "#1D4ED8"), null, shield);
            dc.DrawGeometry(Brushes.White, null, Geometry.Parse(CrownSolid));
        }
        else
        {
            dc.DrawGeometry(V("#16357A", "#050B1E"), new Pen(V("#7CD4FF", "#2563EB"), 5) { LineJoin = PenLineJoin.Round }, shield);
        }
    }
    root.Children.Add(body);

    if (!small)
    {
        var crown = Geometry.Parse(Crown);
        Pen CrownPen(Brush b, double w) => new(b, w) { LineJoin = PenLineJoin.Round, StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
        // Logodaki gibi parlama: bulanık kopya altta.
        var glow = new DrawingVisual { Effect = new BlurEffect { Radius = Math.Max(2, size * 0.05), KernelType = KernelType.Gaussian } };
        using (var dc = glow.RenderOpen()) dc.DrawGeometry(null, CrownPen(new SolidColorBrush(Color.FromArgb(230, 0x3B, 0x9C, 0xFF)), 8), crown);
        root.Children.Add(glow);
        var line = new DrawingVisual();
        using (var dc = line.RenderOpen()) dc.DrawGeometry(null, CrownPen(V("#D2F1FF", "#4AA8FF"), size >= 64 ? 5 : 6.5), crown);
        root.Children.Add(line);
    }

    if (badge is { } bc)
    {
        var b = new DrawingVisual();
        using (var dc = b.RenderOpen())
        {
            dc.DrawEllipse(new SolidColorBrush(bc), new Pen(new SolidColorBrush(C("#0B1020")), small ? 6 : 5), new Point(77, 77), 20, 20);
            if (size >= 32)
            {
                var p = new Pen(new SolidColorBrush(C("#0B1020")), 7) { StartLineCap = PenLineCap.Round, EndLineCap = PenLineCap.Round };
                dc.DrawLine(p, new Point(77, 67), new Point(77, 78));
                dc.DrawLine(p, new Point(77, 87), new Point(77, 87.2));
            }
        }
        root.Children.Add(b);
    }

    var bmp = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
    bmp.Render(root);
    var enc = new PngBitmapEncoder();
    enc.Frames.Add(BitmapFrame.Create(bmp));
    using var ms = new MemoryStream();
    enc.Save(ms);
    return ms.ToArray();
}

static void WriteIco(string path, int[] sizes, List<byte[]> pngs)
{
    using var w = new BinaryWriter(File.Create(path));
    w.Write((short)0); w.Write((short)1); w.Write((short)sizes.Length);
    int offset = 6 + 16 * sizes.Length;
    for (int i = 0; i < sizes.Length; i++)
    {
        w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
        w.Write((byte)(sizes[i] >= 256 ? 0 : sizes[i]));
        w.Write((byte)0); w.Write((byte)0);
        w.Write((short)1); w.Write((short)32);
        w.Write(pngs[i].Length); w.Write(offset);
        offset += pngs[i].Length;
    }
    foreach (var p in pngs) w.Write(p);
}
