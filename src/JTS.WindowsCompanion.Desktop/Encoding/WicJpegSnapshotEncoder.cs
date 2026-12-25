using System.Windows.Media;
using System.Windows.Media.Imaging;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Wire;

namespace JTS.WindowsCompanion.Desktop.Encoding;

public interface IJpegSnapshotEncoder
{
    byte[] EncodeJpeg(DesktopRawFrame frame, int quality = 85);
}

/// <summary>
/// Encodes a raw BGRA32 desktop frame to a single-image JPEG via Windows Imaging Component (WIC),
/// completely independent of MediaFoundationH264Encoder state so observe snapshots never advance
/// or disrupt H.264 reference frames.
/// </summary>
public sealed class WicJpegSnapshotEncoder : IJpegSnapshotEncoder
{
    public const int DefaultQuality = 85;

    public byte[] EncodeJpeg(DesktopRawFrame frame, int quality = DefaultQuality)
    {
        ArgumentNullException.ThrowIfNull(frame);
        if (quality is < 1 or > 100)
        {
            throw new ArgumentOutOfRangeException(nameof(quality));
        }

        if (frame.Width is < 1 or > 7680 || frame.Height is < 1 or > 4320 || (long)frame.Width * frame.Height > 33_177_600L)
        {
            throw new DesktopOperationException(DesktopErrorCodes.FrameInvalid, "Frame dimensions exceed desktop-v1 bounds.");
        }

        var bitmap = BitmapSource.Create(
            frame.Width,
            frame.Height,
            frame.DpiX,
            frame.DpiY,
            PixelFormats.Bgra32,
            palette: null,
            pixels: frame.BgraPixels,
            stride: frame.Stride);
        bitmap.Freeze();

        var currentQuality = quality;
        while (true)
        {
            var encoder = new JpegBitmapEncoder
            {
                QualityLevel = currentQuality,
            };
            encoder.Frames.Add(BitmapFrame.Create(bitmap));

            using var stream = new MemoryStream(Math.Min(512 * 1024, frame.Width * frame.Height));
            encoder.Save(stream);
            var bytes = stream.ToArray();

            if (bytes.Length is > 0 and <= DesktopEnvelopeWire.MaximumDecodedPayloadBytes)
            {
                return bytes;
            }

            if (bytes.Length > DesktopEnvelopeWire.MaximumDecodedPayloadBytes && currentQuality > 35)
            {
                currentQuality = Math.Max(35, currentQuality - 15);
                continue;
            }

            throw new DesktopOperationException(
                DesktopErrorCodes.FrameInvalid,
                "Encoded JPEG snapshot exceeds the 6 MiB desktop-v1 frame payload limit.");
        }
    }
}
