using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class SetupWindowSnapshotRenderer
{
    internal static void RenderToPng(
        SetupWindow window,
        string outputPath,
        double width = 920,
        double height = 680,
        double dpi = 144)
    {
        ArgumentNullException.ThrowIfNull(window);
        ArgumentException.ThrowIfNullOrWhiteSpace(outputPath);
        if (width <= 0 || height <= 0 || dpi <= 0)
            throw new ArgumentOutOfRangeException(nameof(width));
        if (Thread.CurrentThread.GetApartmentState() != ApartmentState.STA)
            throw new InvalidOperationException("SetupWindowSnapshotRenderer.RenderToPng must run on an STA thread.");

        var fullPath = Path.GetFullPath(outputPath);
        var directory = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        var target = window.RootVisual;
        var previousWidth = target.Width;
        var previousHeight = target.Height;
        try
        {
            target.Width = width;
            target.Height = height;
            target.ApplyTemplate();
            target.Measure(new Size(width, height));
            target.Arrange(new Rect(0, 0, width, height));
            target.UpdateLayout();

            // Flush queued template bindings (e.g. ComboBox PART_EditableTextBox synchronization).
            window.Dispatcher.Invoke(static () => { }, DispatcherPriority.ContextIdle);
            target.Measure(new Size(width, height));
            target.Arrange(new Rect(0, 0, width, height));
            target.UpdateLayout();

            var pixelWidth = Math.Max(1, (int)Math.Round(width * dpi / 96.0));
            var pixelHeight = Math.Max(1, (int)Math.Round(height * dpi / 96.0));

            var bitmap = new RenderTargetBitmap(pixelWidth, pixelHeight, dpi, dpi, PixelFormats.Pbgra32);
            bitmap.Render(target);
            bitmap.Freeze();

            var encoder = new PngBitmapEncoder();
            encoder.Frames.Add(BitmapFrame.Create(bitmap));
            using var stream = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.Read);
            encoder.Save(stream);
        }
        finally
        {
            target.Width = previousWidth;
            target.Height = previousHeight;
        }
    }
}
