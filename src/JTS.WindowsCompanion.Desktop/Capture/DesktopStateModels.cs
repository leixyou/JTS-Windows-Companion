using System.Text.Json.Serialization;

namespace JTS.WindowsCompanion.Desktop.Capture;

public readonly record struct DesktopMonitorBounds(int OriginX, int OriginY, int Width, int Height)
{
    public bool ContainsLocalPoint(int x, int y) =>
        Width > 0 && Height > 0 && x >= 0 && x < Width && y >= 0 && y < Height;
}

public sealed record DesktopMonitorDescriptor(
    [property: JsonPropertyName("id")] string Id,
    [property: JsonPropertyName("width")] int Width,
    [property: JsonPropertyName("height")] int Height,
    [property: JsonPropertyName("originX")] int OriginX,
    [property: JsonPropertyName("originY")] int OriginY,
    [property: JsonPropertyName("dpiX")] int DpiX,
    [property: JsonPropertyName("dpiY")] int DpiY,
    [property: JsonIgnore] bool IsPrimary = false)
{
    [JsonIgnore]
    public DesktopMonitorBounds Bounds => new(OriginX, OriginY, Width, Height);

    public static (int Width, int Height) NormalizeEvenDimensions(int width, int height)
    {
        var clampedWidth = Math.Clamp(width, 2, 7680);
        var clampedHeight = Math.Clamp(height, 2, 4320);
        var evenWidth = clampedWidth & ~1;
        var evenHeight = clampedHeight & ~1;
        return (Math.Max(2, evenWidth), Math.Max(2, evenHeight));
    }
}

public sealed record DesktopSessionSummary(
    [property: JsonPropertyName("sessionId")] int SessionId,
    [property: JsonPropertyName("state")] string State,
    [property: JsonPropertyName("stationName")] string? StationName = null,
    [property: JsonPropertyName("isConsole")] bool IsConsole = false);

public sealed record DesktopEnvironmentSample(
    bool Available,
    string? RawDesktopName,
    bool HasInteractiveUser,
    bool IsUacPromptActive = false,
    string? ErrorCode = null);

public sealed class DesktopRawFrame
{
    public DesktopRawFrame(
        int width,
        int height,
        int stride,
        byte[] bgraPixels,
        int originX,
        int originY,
        int dpiX,
        int dpiY,
        DateTimeOffset capturedAt)
    {
        ArgumentNullException.ThrowIfNull(bgraPixels);
        if (width is < 1 or > 7680)
        {
            throw new ArgumentOutOfRangeException(nameof(width));
        }

        if (height is < 1 or > 4320)
        {
            throw new ArgumentOutOfRangeException(nameof(height));
        }

        if (stride < width * 4)
        {
            throw new ArgumentOutOfRangeException(nameof(stride));
        }

        if (bgraPixels.Length < (height - 1) * stride + width * 4)
        {
            throw new ArgumentException("BGRA pixel buffer is smaller than width * height * 4.", nameof(bgraPixels));
        }

        Width = width;
        Height = height;
        Stride = stride;
        BgraPixels = bgraPixels;
        OriginX = originX;
        OriginY = originY;
        DpiX = dpiX > 0 ? dpiX : 96;
        DpiY = dpiY > 0 ? dpiY : 96;
        CapturedAt = capturedAt;
    }

    public int Width { get; }

    public int Height { get; }

    public int Stride { get; }

    public byte[] BgraPixels { get; }

    public int OriginX { get; }

    public int OriginY { get; }

    public int DpiX { get; }

    public int DpiY { get; }

    public DateTimeOffset CapturedAt { get; }

    public DesktopMonitorBounds Bounds => new(OriginX, OriginY, Width, Height);

    /// <summary>
    /// Ensures even width &amp; height (required for NV12 4:2:0 H.264 encoding so encoded SPS dimensions
    /// match body.width / body.height byte-for-byte on Mac VideoToolbox).
    /// </summary>
    public DesktopRawFrame EnsureEvenDimensions()
    {
        if ((Width & 1) == 0 && (Height & 1) == 0 && Width >= 2 && Height >= 2 && Stride == Width * 4)
        {
            return this;
        }

        var (evenWidth, evenHeight) = DesktopMonitorDescriptor.NormalizeEvenDimensions(Width, Height);
        var targetStride = evenWidth * 4;
        var output = new byte[evenHeight * targetStride];
        var copyRows = Math.Min(Height, evenHeight);
        var copyBytesPerRow = Math.Min(Width, evenWidth) * 4;

        for (var y = 0; y < copyRows; y++)
        {
            Buffer.BlockCopy(BgraPixels, y * Stride, output, y * targetStride, copyBytesPerRow);
            if (evenWidth > Width && Width > 0)
            {
                // Pad 1 trailing column by duplicating the rightmost pixel.
                Buffer.BlockCopy(output, y * targetStride + (Width - 1) * 4, output, y * targetStride + Width * 4, 4);
            }
        }

        if (evenHeight > Height && Height > 0)
        {
            Buffer.BlockCopy(output, (Height - 1) * targetStride, output, Height * targetStride, targetStride);
        }

        return new DesktopRawFrame(
            evenWidth,
            evenHeight,
            targetStride,
            output,
            OriginX,
            OriginY,
            DpiX,
            DpiY,
            CapturedAt);
    }
}

public sealed record DesktopCapabilitiesInfo(
    [property: JsonPropertyName("h264")] bool H264 = true,
    [property: JsonPropertyName("jpeg")] bool Jpeg = true,
    [property: JsonPropertyName("input")] bool Input = true,
    [property: JsonPropertyName("manualInput")] bool ManualInput = true,
    [property: JsonPropertyName("fillCredential")] bool FillCredential = true,
    [property: JsonPropertyName("uia")] bool Uia = true,
    [property: JsonPropertyName("command")] bool Command = true,
    [property: JsonPropertyName("files")] bool Files = true);

public sealed record DesktopWireStateObject(
    [property: JsonPropertyName("status")] string Status,
    [property: JsonPropertyName("desktop")] string Desktop,
    [property: JsonPropertyName("selectedMonitorID")] string? SelectedMonitorId,
    [property: JsonPropertyName("monitors")] IReadOnlyList<DesktopMonitorDescriptor> Monitors,
    [property: JsonPropertyName("streaming")] bool Streaming,
    [property: JsonPropertyName("capabilities")] DesktopCapabilitiesInfo Capabilities,
    [property: JsonPropertyName("errorCode")] string? ErrorCode = null);

public sealed record DesktopWireStateEnvelopeBody(
    [property: JsonPropertyName("state")] DesktopWireStateObject State);
