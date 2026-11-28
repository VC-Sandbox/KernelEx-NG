// wpfstep.cs - probe: WPF start-up in small logged steps, to find the one that ends the process with the CLR's
// "Unrecoverable system error" (wpf.cs died inside XamlReader.Parse). The last RUN line is the step. C:\T\WPFSTEP.LOG
using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using System.Windows.Threading;
class P {
    [STAThread] static int Main() {
        T.Init("WPFSTEP");
        T.Run("Dispatcher.CurrentDispatcher", delegate { T.Log("thread " + Dispatcher.CurrentDispatcher.Thread.ManagedThreadId); });
        T.Run("Colors/Brushes", delegate { T.Log(Brushes.Red.Color.ToString()); });
        T.Run("SystemParameters", delegate { T.Log("hover " + SystemParameters.MouseHoverTime + " workarea " + SystemParameters.WorkArea); });
        T.Run("new FontFamily(Arial)", delegate { T.Log(new FontFamily("Arial").Source); });
        T.Run("SystemFonts.MessageFontFamily", delegate { T.Log(SystemFonts.MessageFontFamily.Source); });
        T.Run("Typeface + GlyphTypeface", delegate { GlyphTypeface g; T.Log("glyph " + new Typeface("Arial").TryGetGlyphTypeface(out g) + " " + (g == null ? "" : g.FontUri.ToString())); });
        T.Run("new Rectangle", delegate { new Rectangle(); });
        T.Run("new TextBlock", delegate { new TextBlock(); });
        T.Run("new Button", delegate { new Button(); });
        T.Run("new StackPanel", delegate { new StackPanel(); });
        T.Run("TextBlock measure", delegate { TextBlock t = new TextBlock(); t.Text = "Hello"; t.Measure(new Size(200, 50)); T.Log("size " + t.DesiredSize); });
        T.Run("RenderTargetBitmap of a Rectangle", delegate {
            Rectangle r = new Rectangle(); r.Width = 20; r.Height = 20; r.Fill = Brushes.Red; r.Measure(new Size(20, 20)); r.Arrange(new Rect(0, 0, 20, 20));
            RenderTargetBitmap b = new RenderTargetBitmap(20, 20, 96, 96, PixelFormats.Pbgra32); b.Render(r);
            int[] px = new int[1]; b.CopyPixels(new Int32Rect(10, 10, 1, 1), px, 4, 0); T.Log("pixel " + px[0].ToString("X8"));
        });
        T.Run("XamlReader.Parse <Rectangle/>", delegate { XamlReader.Parse("<Rectangle xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'/>"); });
        T.Run("XamlReader.Parse <StackPanel/>", delegate { XamlReader.Parse("<StackPanel xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'/>"); });
        return T.End();
    }
}
