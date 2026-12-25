using JTS.WindowsCompanion.Desktop.Capture;

namespace JTS.WindowsCompanion.Desktop.Encoding;

internal static class BgraToNv12Converter
{
    public static int GetNv12ByteCount(int width, int height)
    {
        if (width <= 0 || (width & 1) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(width), "NV12 requires a positive even width.");
        }

        if (height <= 0 || (height & 1) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(height), "NV12 requires a positive even height.");
        }

        return checked(width * height * 3 / 2);
    }

    public static byte[] Convert(DesktopRawFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        var aligned = frame.EnsureEvenDimensions();
        var output = new byte[GetNv12ByteCount(aligned.Width, aligned.Height)];
        Convert(aligned.BgraPixels, aligned.Stride, aligned.Width, aligned.Height, output);
        return output;
    }

    public static unsafe void Convert(
        ReadOnlySpan<byte> bgra,
        int bgraStride,
        int width,
        int height,
        Span<byte> nv12Destination)
    {
        if ((width & 1) != 0 || (height & 1) != 0 || width <= 0 || height <= 0)
        {
            throw new ArgumentException("NV12 conversion requires positive even dimensions.");
        }

        var requiredNv12 = GetNv12ByteCount(width, height);
        if (nv12Destination.Length < requiredNv12)
        {
            throw new ArgumentException("Destination NV12 buffer is too small.", nameof(nv12Destination));
        }

        if (bgraStride < width * 4 || bgra.Length < (height - 1) * bgraStride + width * 4)
        {
            throw new ArgumentException("Source BGRA buffer is smaller than the declared dimensions.", nameof(bgra));
        }

        fixed (byte* srcBase = bgra)
        fixed (byte* dstBase = nv12Destination)
        {
            var yPlane = dstBase;
            var uvPlane = dstBase + (width * height);

            for (var y = 0; y < height; y += 2)
            {
                var srcRow0 = srcBase + (y * bgraStride);
                var srcRow1 = srcRow0 + bgraStride;
                var dstY0 = yPlane + (y * width);
                var dstY1 = dstY0 + width;
                var dstUv = uvPlane + ((y >> 1) * width);

                for (var x = 0; x < width; x += 2)
                {
                    var p00 = srcRow0 + (x * 4);
                    var p01 = p00 + 4;
                    var p10 = srcRow1 + (x * 4);
                    var p11 = p10 + 4;

                    int b00 = p00[0], g00 = p00[1], r00 = p00[2];
                    int b01 = p01[0], g01 = p01[1], r01 = p01[2];
                    int b10 = p10[0], g10 = p10[1], r10 = p10[2];
                    int b11 = p11[0], g11 = p11[1], r11 = p11[2];

                    dstY0[x] = ClampByte(((66 * r00 + 129 * g00 + 25 * b00 + 128) >> 8) + 16);
                    dstY0[x + 1] = ClampByte(((66 * r01 + 129 * g01 + 25 * b01 + 128) >> 8) + 16);
                    dstY1[x] = ClampByte(((66 * r10 + 129 * g10 + 25 * b10 + 128) >> 8) + 16);
                    dstY1[x + 1] = ClampByte(((66 * r11 + 129 * g11 + 25 * b11 + 128) >> 8) + 16);

                    var avgR = (r00 + r01 + r10 + r11 + 2) >> 2;
                    var avgG = (g00 + g01 + g10 + g11 + 2) >> 2;
                    var avgB = (b00 + b01 + b10 + b11 + 2) >> 2;

                    dstUv[x] = ClampByte(((-38 * avgR - 74 * avgG + 112 * avgB + 128) >> 8) + 128);
                    dstUv[x + 1] = ClampByte(((112 * avgR - 94 * avgG - 18 * avgB + 128) >> 8) + 128);
                }
            }
        }
    }

    private static byte ClampByte(int value) =>
        (byte)(value < 0 ? 0 : (value > 255 ? 255 : value));
}
