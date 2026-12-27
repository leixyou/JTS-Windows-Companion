using System.Runtime.InteropServices;

namespace JTS.WindowsCompanion.Desktop.Capture;

/// <summary>
/// Captures physical desktop monitors using primary DXGI Desktop Duplication (IDXGIOutput1::DuplicateOutput)
/// with seamless automatic fallback to GDI BitBlt(SRCCOPY | CAPTUREBLT) + DrawIconEx cursor synthesis
/// (essential for Winlogon lock screens, UAC Secure desktops, and virtual/headless GPUs).
/// </summary>
public sealed class DxgiAndGdiScreenCapturer : IScreenCapturer
{
    private readonly object _gate = new();
    private readonly WindowsDesktopFollower? _desktopFollower;
    private readonly bool _preferDxgi;

    private const long MonitorCacheTtlMs = 250;

    private string? _selectedMonitorId;
    private IReadOnlyList<DesktopMonitorDescriptor> _cachedMonitors = [];
    private long _monitorsEnumeratedAtTick;
    private DxgiOutputDuplicator? _duplicator;
    private string? _duplicatorMonitorId;
    private bool _disposed;

    public DxgiAndGdiScreenCapturer(WindowsDesktopFollower? desktopFollower = null, bool preferDxgi = true)
    {
        _desktopFollower = desktopFollower;
        _preferDxgi = preferDxgi;
    }

    public DesktopMonitorDescriptor? SelectedMonitor
    {
        get
        {
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                var monitors = _cachedMonitors.Count > 0 ? _cachedMonitors : EnumerateMonitorsCore();
                _cachedMonitors = monitors;
                return ResolveMonitor(monitors, _selectedMonitorId);
            }
        }
    }

    public IReadOnlyList<DesktopMonitorDescriptor> EnumerateMonitors()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _desktopFollower?.BindCurrentThreadToInputDesktop();
            var monitors = EnumerateMonitorsCore();
            _cachedMonitors = monitors;
            _monitorsEnumeratedAtTick = Environment.TickCount64;
            if (_selectedMonitorId is not null && monitors.All(m => !string.Equals(m.Id, _selectedMonitorId, StringComparison.Ordinal)))
            {
                _selectedMonitorId = (monitors.FirstOrDefault(m => m.IsPrimary) ?? monitors.FirstOrDefault())?.Id;
                ResetDuplicatorLocked();
            }
            else if (_selectedMonitorId is null && monitors.Count > 0)
            {
                _selectedMonitorId = (monitors.FirstOrDefault(m => m.IsPrimary) ?? monitors[0]).Id;
            }

            return monitors;
        }
    }

    public DesktopMonitorDescriptor SelectMonitor(string monitorId)
    {
        if (string.IsNullOrWhiteSpace(monitorId))
        {
            throw new DesktopOperationException(DesktopErrorCodes.MonitorNotFound, "A non-empty monitorID is required.");
        }

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var monitors = EnumerateMonitorsCore();
            _cachedMonitors = monitors;
            _monitorsEnumeratedAtTick = Environment.TickCount64;
            var target = monitors.FirstOrDefault(m => string.Equals(m.Id, monitorId, StringComparison.Ordinal))
                ?? throw new DesktopOperationException(DesktopErrorCodes.MonitorNotFound, $"Monitor '{monitorId}' is not connected.");

            if (!string.Equals(_selectedMonitorId, target.Id, StringComparison.Ordinal))
            {
                _selectedMonitorId = target.Id;
                ResetDuplicatorLocked();
            }

            return target;
        }
    }

    public DesktopRawFrame CaptureFrame()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _desktopFollower?.BindCurrentThreadToInputDesktop();

            var monitors = _cachedMonitors.Count > 0
                && Environment.TickCount64 - _monitorsEnumeratedAtTick < MonitorCacheTtlMs
                ? _cachedMonitors
                : EnumerateMonitorsCore();
            if (!ReferenceEquals(monitors, _cachedMonitors))
            {
                _cachedMonitors = monitors;
                _monitorsEnumeratedAtTick = Environment.TickCount64;
            }

            var monitor = ResolveMonitor(monitors, _selectedMonitorId)
                ?? throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "No display monitors are available for capture.");
            _selectedMonitorId = monitor.Id;

            var currentDesktop = _desktopFollower?.CurrentSnapshot.Desktop ?? "default";
            var canUseDxgi = _preferDxgi && string.Equals(currentDesktop, "default", StringComparison.OrdinalIgnoreCase);

            if (canUseDxgi)
            {
                var dxgiFrame = TryCaptureViaDxgiLocked(monitor);
                if (dxgiFrame is not null)
                {
                    return dxgiFrame.EnsureEvenDimensions();
                }

                // Refresh monitor topology before GDI fallback in case DXGI failed due to a display mode switch.
                monitors = EnumerateMonitorsCore();
                _cachedMonitors = monitors;
                _monitorsEnumeratedAtTick = Environment.TickCount64;
                monitor = ResolveMonitor(monitors, _selectedMonitorId)
                    ?? throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "No display monitors are available for capture.");
                _selectedMonitorId = monitor.Id;
            }
            else
            {
                ResetDuplicatorLocked();
            }

            return CaptureViaGdi(monitor).EnsureEvenDimensions();
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            ResetDuplicatorLocked();
        }
    }

    private DesktopRawFrame? TryCaptureViaDxgiLocked(DesktopMonitorDescriptor monitor)
    {
        try
        {
            if (_duplicator is null || !string.Equals(_duplicatorMonitorId, monitor.Id, StringComparison.Ordinal))
            {
                ResetDuplicatorLocked();
                _duplicator = DxgiOutputDuplicator.TryCreate(monitor);
                _duplicatorMonitorId = _duplicator is not null ? monitor.Id : null;
            }

            if (_duplicator is null)
            {
                return null;
            }

            var frame = _duplicator.TryCapture(monitor, out var accessLost);
            if (accessLost)
            {
                ResetDuplicatorLocked();
                return null;
            }

            return frame;
        }
        catch
        {
            ResetDuplicatorLocked();
            return null;
        }
    }

    private void ResetDuplicatorLocked()
    {
        _duplicator?.Dispose();
        _duplicator = null;
        _duplicatorMonitorId = null;
    }

    private static DesktopMonitorDescriptor? ResolveMonitor(
        IReadOnlyList<DesktopMonitorDescriptor> monitors,
        string? selectedId)
    {
        if (monitors.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrEmpty(selectedId))
        {
            var match = monitors.FirstOrDefault(m => string.Equals(m.Id, selectedId, StringComparison.Ordinal));
            if (match is not null)
            {
                return match;
            }
        }

        return monitors.FirstOrDefault(m => m.IsPrimary) ?? monitors[0];
    }

    private static IReadOnlyList<DesktopMonitorDescriptor> EnumerateMonitorsCore()
    {
        var list = new List<DesktopMonitorDescriptor>();
        var handles = new List<IntPtr>();

        MonitorEnumProc callback = (hMonitor, _, _, _) =>
        {
            handles.Add(hMonitor);
            return true;
        };

        _ = EnumDisplayMonitors(IntPtr.Zero, IntPtr.Zero, callback, IntPtr.Zero);

        var ordinal = 0;
        foreach (var hMonitor in handles)
        {
            ordinal++;
            var info = new MonitorInfoExW { Size = Marshal.SizeOf<MonitorInfoExW>() };
            if (!GetMonitorInfoW(hMonitor, ref info))
            {
                continue;
            }

            var rawWidth = info.Monitor.Right - info.Monitor.Left;
            var rawHeight = info.Monitor.Bottom - info.Monitor.Top;
            if (rawWidth <= 0 || rawHeight <= 0)
            {
                continue;
            }

            var (evenWidth, evenHeight) = DesktopMonitorDescriptor.NormalizeEvenDimensions(rawWidth, rawHeight);

            int dpiX = 96, dpiY = 96;
            try
            {
                if (GetDpiForMonitor(hMonitor, 0, out var rawDpiX, out var rawDpiY) == 0 && rawDpiX > 0 && rawDpiY > 0)
                {
                    dpiX = (int)rawDpiX;
                    dpiY = (int)rawDpiY;
                }
            }
            catch
            {
                // Keep 96 DPI fallback if Shcore fails in non-interactive environments.
            }

            var id = NormalizeMonitorId(info.DeviceName, ordinal);
            var isPrimary = (info.Flags & 1u) != 0;
            list.Add(new DesktopMonitorDescriptor(
                Id: id,
                Width: evenWidth,
                Height: evenHeight,
                OriginX: info.Monitor.Left,
                OriginY: info.Monitor.Top,
                DpiX: dpiX,
                DpiY: dpiY,
                IsPrimary: isPrimary));
        }

        if (list.Count == 0)
        {
            var primaryWidth = GetSystemMetrics(0); // SM_CXSCREEN
            var primaryHeight = GetSystemMetrics(1); // SM_CYSCREEN
            if (primaryWidth > 0 && primaryHeight > 0)
            {
                var (evenWidth, evenHeight) = DesktopMonitorDescriptor.NormalizeEvenDimensions(primaryWidth, primaryHeight);
                list.Add(new DesktopMonitorDescriptor(
                    Id: "DISPLAY1",
                    Width: evenWidth,
                    Height: evenHeight,
                    OriginX: 0,
                    OriginY: 0,
                    DpiX: 96,
                    DpiY: 96,
                    IsPrimary: true));
            }
        }

        return list;
    }

    private static string NormalizeMonitorId(string? deviceName, int ordinal)
    {
        if (string.IsNullOrWhiteSpace(deviceName))
        {
            return $"DISPLAY{ordinal}";
        }

        var trimmed = deviceName.Trim();
        if (trimmed.StartsWith(@"\\.\", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }

        return string.IsNullOrWhiteSpace(trimmed) ? $"DISPLAY{ordinal}" : trimmed;
    }

    private static unsafe DesktopRawFrame CaptureViaGdi(DesktopMonitorDescriptor monitor)
    {
        var width = monitor.Width;
        var height = monitor.Height;
        var stride = width * 4;

        var screenDc = GetDC(IntPtr.Zero);
        if (screenDc == IntPtr.Zero)
        {
            throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "GetDC(NULL) failed on the active input desktop.");
        }

        var memoryDc = IntPtr.Zero;
        var dibBitmap = IntPtr.Zero;
        var oldObject = IntPtr.Zero;

        try
        {
            memoryDc = CreateCompatibleDC(screenDc);
            if (memoryDc == IntPtr.Zero)
            {
                throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "CreateCompatibleDC failed.");
            }

            var bmi = new BitmapInfoHeader
            {
                Size = (uint)sizeof(BitmapInfoHeader),
                Width = width,
                Height = -height, // Top-down DIB
                Planes = 1,
                BitCount = 32,
                Compression = 0, // BI_RGB
                SizeImage = (uint)(stride * height),
            };

            dibBitmap = CreateDIBSection(memoryDc, ref bmi, 0, out var bitsPtr, IntPtr.Zero, 0);
            if (dibBitmap == IntPtr.Zero || bitsPtr == IntPtr.Zero)
            {
                throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "CreateDIBSection failed.");
            }

            oldObject = SelectObject(memoryDc, dibBitmap);

            const uint SrcCopyCaptureBlt = 0x00CC0020u | 0x40000000u; // SRCCOPY | CAPTUREBLT
            if (!BitBlt(memoryDc, 0, 0, width, height, screenDc, monitor.OriginX, monitor.OriginY, SrcCopyCaptureBlt))
            {
                // Retry pure SRCCOPY if CAPTUREBLT is rejected on restricted desktop surfaces.
                if (!BitBlt(memoryDc, 0, 0, width, height, screenDc, monitor.OriginX, monitor.OriginY, 0x00CC0020u))
                {
                    throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "GDI BitBlt failed on the active desktop.");
                }
            }

            DrawCursorOnDc(memoryDc, monitor.OriginX, monitor.OriginY, width, height);
            _ = GdiFlush();

            var pixels = new byte[stride * height];
            Marshal.Copy(bitsPtr, pixels, 0, pixels.Length);
            ForceOpaqueAlpha(pixels);

            return new DesktopRawFrame(
                width,
                height,
                stride,
                pixels,
                monitor.OriginX,
                monitor.OriginY,
                monitor.DpiX,
                monitor.DpiY,
                DateTimeOffset.UtcNow);
        }
        finally
        {
            if (oldObject != IntPtr.Zero && memoryDc != IntPtr.Zero)
            {
                _ = SelectObject(memoryDc, oldObject);
            }

            if (dibBitmap != IntPtr.Zero)
            {
                _ = DeleteObject(dibBitmap);
            }

            if (memoryDc != IntPtr.Zero)
            {
                _ = DeleteDC(memoryDc);
            }

            _ = ReleaseDC(IntPtr.Zero, screenDc);
        }
    }

    internal static void DrawCursorOnDc(IntPtr targetDc, int monitorOriginX, int monitorOriginY, int width, int height)
    {
        var cursorInfo = new CursorInfo { Size = Marshal.SizeOf<CursorInfo>() };
        if (!GetCursorInfo(ref cursorInfo) || (cursorInfo.Flags & 0x00000001) == 0 || cursorInfo.CursorHandle == IntPtr.Zero)
        {
            return;
        }

        var cursorCopy = CopyIcon(cursorInfo.CursorHandle);
        var iconToInspect = cursorCopy != IntPtr.Zero ? cursorCopy : cursorInfo.CursorHandle;
        try
        {
            int hotspotX = 0, hotspotY = 0;
            if (GetIconInfo(iconToInspect, out var iconInfo))
            {
                hotspotX = iconInfo.HotspotX;
                hotspotY = iconInfo.HotspotY;
                if (iconInfo.MaskBitmap != IntPtr.Zero)
                {
                    _ = DeleteObject(iconInfo.MaskBitmap);
                }

                if (iconInfo.ColorBitmap != IntPtr.Zero)
                {
                    _ = DeleteObject(iconInfo.ColorBitmap);
                }
            }

            var drawX = cursorInfo.ScreenPosition.X - hotspotX - monitorOriginX;
            var drawY = cursorInfo.ScreenPosition.Y - hotspotY - monitorOriginY;
            if (drawX >= -64 && drawY >= -64 && drawX < width + 64 && drawY < height + 64)
            {
                _ = DrawIconEx(targetDc, drawX, drawY, iconToInspect, 0, 0, 0, IntPtr.Zero, 0x0003); // DI_NORMAL
            }
        }
        finally
        {
            if (cursorCopy != IntPtr.Zero)
            {
                _ = DestroyIcon(cursorCopy);
            }
        }
    }

    internal static unsafe void ForceOpaqueAlpha(byte[] bgraPixels)
    {
        fixed (byte* basePtr = bgraPixels)
        {
            var pixelCount = bgraPixels.Length / 4;
            var uintPtr = (uint*)basePtr;
            for (var i = 0; i < pixelCount; i++)
            {
                uintPtr[i] |= 0xFF000000u;
            }
        }
    }

    private sealed unsafe class DxgiOutputDuplicator : IDisposable
    {
        private static readonly Guid IidIdxgiFactory1 = new("770AAE78-F26F-4DBA-A829-253C83D1B387");
        private static readonly Guid IidIdxgiOutput1 = new("00CDDEA8-939B-4B83-A340-A685226666CC");
        private static readonly Guid IidId3D11Texture2D = new("6F15AAF2-D208-4E89-9AB4-489535D34F9C");

        private const int DxgiErrorNotFound = unchecked((int)0x887A0002);
        private const int DxgiErrorWaitTimeout = unchecked((int)0x887A0027);
        private const int DxgiErrorAccessLost = unchecked((int)0x887A0026);
        private const int DxgiErrorAccessDenied = unchecked((int)0x80070005);

        private IntPtr _device;
        private IntPtr _context;
        private IntPtr _duplication;
        private IntPtr _stagingTexture;
        private int _stagingWidth;
        private int _stagingHeight;
        private byte[]? _lastPixels;
        private bool _disposed;

        private DxgiOutputDuplicator(IntPtr device, IntPtr context, IntPtr duplication)
        {
            _device = device;
            _context = context;
            _duplication = duplication;
        }

        public static DxgiOutputDuplicator? TryCreate(DesktopMonitorDescriptor targetMonitor)
        {
            if (CreateDXGIFactory1(in IidIdxgiFactory1, out var factory) < 0 || factory == IntPtr.Zero)
            {
                return null;
            }

            try
            {
                for (uint adapterIndex = 0; ; adapterIndex++)
                {
                    var hrAdapter = FactoryEnumAdapters1(factory, adapterIndex, out var adapter);
                    if (hrAdapter == DxgiErrorNotFound || hrAdapter < 0 || adapter == IntPtr.Zero)
                    {
                        break;
                    }

                    try
                    {
                        for (uint outputIndex = 0; ; outputIndex++)
                        {
                            var hrOutput = AdapterEnumOutputs(adapter, outputIndex, out var output);
                            if (hrOutput == DxgiErrorNotFound || hrOutput < 0 || output == IntPtr.Zero)
                            {
                                break;
                            }

                            try
                            {
                                if (OutputGetDesc(output, out var desc) < 0 || desc.AttachedToDesktop == 0)
                                {
                                    continue;
                                }

                                // Require identity desktop rotation (1 = DXGI_MODE_ROTATION_IDENTITY) for direct BGRA copy;
                                // rotated monitors seamlessly use GDI BitBlt which Windows rotates automatically.
                                if (desc.Rotation is not (0 or 1))
                                {
                                    continue;
                                }

                                if (desc.DesktopCoordinates.Left != targetMonitor.OriginX
                                    || desc.DesktopCoordinates.Top != targetMonitor.OriginY)
                                {
                                    continue;
                                }

                                if (QueryInterface(output, in IidIdxgiOutput1, out var output1) < 0 || output1 == IntPtr.Zero)
                                {
                                    continue;
                                }

                                try
                                {
                                    uint[] featureLevels = [0xB000u, 0xA100u, 0xA000u]; // 11_0, 10_1, 10_0
                                    int hrDevice;
                                    IntPtr device, context;
                                    fixed (uint* flPtr = featureLevels)
                                    {
                                        hrDevice = D3D11CreateDevice(
                                            adapter,
                                            0, // D3D_DRIVER_TYPE_UNKNOWN (required when non-null adapter is passed)
                                            IntPtr.Zero,
                                            0x20u, // D3D11_CREATE_DEVICE_BGRA_SUPPORT
                                            (IntPtr)flPtr,
                                            (uint)featureLevels.Length,
                                            7u, // D3D11_SDK_VERSION
                                            out device,
                                            out _,
                                            out context);
                                    }

                                    if (hrDevice < 0 || device == IntPtr.Zero || context == IntPtr.Zero)
                                    {
                                        ReleaseCom(ref context);
                                        ReleaseCom(ref device);
                                        continue;
                                    }

                                    var hrDup = Output1DuplicateOutput(output1, device, out var duplication);
                                    if (hrDup < 0 || duplication == IntPtr.Zero)
                                    {
                                        ReleaseCom(ref duplication);
                                        ReleaseCom(ref context);
                                        ReleaseCom(ref device);
                                        continue;
                                    }

                                    return new DxgiOutputDuplicator(device, context, duplication);
                                }
                                finally
                                {
                                    ReleaseCom(ref output1);
                                }
                            }
                            finally
                            {
                                ReleaseCom(ref output);
                            }
                        }
                    }
                    finally
                    {
                        ReleaseCom(ref adapter);
                    }
                }

                return null;
            }
            finally
            {
                ReleaseCom(ref factory);
            }
        }

        public DesktopRawFrame? TryCapture(DesktopMonitorDescriptor monitor, out bool accessLost)
        {
            accessLost = false;
            if (_disposed || _duplication == IntPtr.Zero)
            {
                accessLost = true;
                return null;
            }

            var timeoutMs = _lastPixels is null ? 60u : 2u;
            var hr = DuplicationAcquireNextFrame(_duplication, timeoutMs, out _, out var desktopResource);
            if (hr == DxgiErrorWaitTimeout)
            {
                if (_lastPixels is null)
                {
                    // Desktop is static before first DXGI update; let GDI grab the immediate pixels.
                    return null;
                }

                // DesktopRawFrame.BgraPixels is treated as immutable by downstream encoders, so reusing
                // the cached buffer avoids an 8 MiB LOH allocation and memcpy on every unchanged frame.
                return new DesktopRawFrame(
                    monitor.Width,
                    monitor.Height,
                    monitor.Width * 4,
                    _lastPixels,
                    monitor.OriginX,
                    monitor.OriginY,
                    monitor.DpiX,
                    monitor.DpiY,
                    DateTimeOffset.UtcNow);
            }

            if (hr is DxgiErrorAccessLost or DxgiErrorAccessDenied || hr < 0 || desktopResource == IntPtr.Zero)
            {
                accessLost = true;
                return null;
            }

            var acquiredFrame = true;
            var desktopTexture = IntPtr.Zero;
            try
            {
                if (QueryInterface(desktopResource, in IidId3D11Texture2D, out desktopTexture) < 0 || desktopTexture == IntPtr.Zero)
                {
                    accessLost = true;
                    return null;
                }

                Texture2DGetDesc(desktopTexture, out var srcDesc);
                if (srcDesc.Format != 87u /* DXGI_FORMAT_B8G8R8A8_UNORM */ || srcDesc.Width == 0 || srcDesc.Height == 0)
                {
                    // HDR / 10-bit or non-BGRA8 surface: cleanly fall back to GDI BitBlt which tone-maps to BGRA8.
                    accessLost = true;
                    return null;
                }

                if (!EnsureStagingTexture((int)srcDesc.Width, (int)srcDesc.Height, srcDesc.Format))
                {
                    accessLost = true;
                    return null;
                }

                ContextCopyResource(_context, _stagingTexture, desktopTexture);
                _ = DuplicationReleaseFrame(_duplication);
                acquiredFrame = false;

                if (ContextMap(_context, _stagingTexture, 0, 1u /* D3D11_MAP_READ */, 0, out var mapped) < 0 || mapped.DataPointer == IntPtr.Zero)
                {
                    accessLost = true;
                    return null;
                }

                byte[] pixels;
                try
                {
                    var targetWidth = monitor.Width;
                    var targetHeight = monitor.Height;
                    var targetStride = targetWidth * 4;
                    pixels = new byte[targetStride * targetHeight];

                    var copyRows = Math.Min((int)srcDesc.Height, targetHeight);
                    var copyRowBytes = Math.Min((int)srcDesc.Width, targetWidth) * 4;
                    var srcPitch = (int)mapped.RowPitch;

                    fixed (byte* dstBase = pixels)
                    {
                        var srcBase = (byte*)mapped.DataPointer;
                        if (srcPitch == targetStride && copyRowBytes == targetStride)
                        {
                            var totalBytes = (long)copyRows * targetStride;
                            Buffer.MemoryCopy(srcBase, dstBase, pixels.Length, totalBytes);
                        }
                        else
                        {
                            for (var y = 0; y < copyRows; y++)
                            {
                                Buffer.MemoryCopy(
                                    srcBase + ((long)y * srcPitch),
                                    dstBase + ((long)y * targetStride),
                                    targetStride,
                                    copyRowBytes);
                            }
                        }
                    }
                }
                finally
                {
                    ContextUnmap(_context, _stagingTexture, 0);
                }

                OverlaySystemCursorOnBgra(pixels, monitor.OriginX, monitor.OriginY, monitor.Width, monitor.Height);
                ForceOpaqueAlpha(pixels);
                _lastPixels = pixels;

                return new DesktopRawFrame(
                    monitor.Width,
                    monitor.Height,
                    monitor.Width * 4,
                    pixels,
                    monitor.OriginX,
                    monitor.OriginY,
                    monitor.DpiX,
                    monitor.DpiY,
                    DateTimeOffset.UtcNow);
            }
            finally
            {
                ReleaseCom(ref desktopTexture);
                ReleaseCom(ref desktopResource);
                if (acquiredFrame)
                {
                    _ = DuplicationReleaseFrame(_duplication);
                }
            }
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _lastPixels = null;
            ReleaseCom(ref _stagingTexture);
            ReleaseCom(ref _duplication);
            ReleaseCom(ref _context);
            ReleaseCom(ref _device);
        }

        private bool EnsureStagingTexture(int width, int height, uint format)
        {
            if (_stagingTexture != IntPtr.Zero && _stagingWidth == width && _stagingHeight == height)
            {
                return true;
            }

            ReleaseCom(ref _stagingTexture);
            var desc = new D3D11Texture2DDesc
            {
                Width = (uint)width,
                Height = (uint)height,
                MipLevels = 1,
                ArraySize = 1,
                Format = format,
                SampleCount = 1,
                SampleQuality = 0,
                Usage = 3u, // D3D11_USAGE_STAGING
                BindFlags = 0,
                CpuAccessFlags = 0x20000u, // D3D11_CPU_ACCESS_READ
                MiscFlags = 0,
            };

            if (DeviceCreateTexture2D(_device, in desc, IntPtr.Zero, out _stagingTexture) < 0 || _stagingTexture == IntPtr.Zero)
            {
                _stagingTexture = IntPtr.Zero;
                return false;
            }

            _stagingWidth = width;
            _stagingHeight = height;
            return true;
        }

        private static void OverlaySystemCursorOnBgra(byte[] pixels, int originX, int originY, int width, int height)
        {
            var cursorInfo = new CursorInfo { Size = Marshal.SizeOf<CursorInfo>() };
            if (!GetCursorInfo(ref cursorInfo) || (cursorInfo.Flags & 0x00000001) == 0 || cursorInfo.CursorHandle == IntPtr.Zero)
            {
                return;
            }

            // Render cursor into a small 64x64 top-down DIB pre-filled from the underlying desktop patch, then copy back.
            const int PatchSize = 64;
            var cursorScreenX = cursorInfo.ScreenPosition.X - originX - 32;
            var cursorScreenY = cursorInfo.ScreenPosition.Y - originY - 32;
            var clipLeft = Math.Max(0, cursorScreenX);
            var clipTop = Math.Max(0, cursorScreenY);
            var clipRight = Math.Min(width, cursorScreenX + PatchSize);
            var clipBottom = Math.Min(height, cursorScreenY + PatchSize);
            if (clipRight <= clipLeft || clipBottom <= clipTop)
            {
                return;
            }

            var patchW = clipRight - clipLeft;
            var patchH = clipBottom - clipTop;
            var screenDc = GetDC(IntPtr.Zero);
            if (screenDc == IntPtr.Zero)
            {
                return;
            }

            var memDc = IntPtr.Zero;
            var dib = IntPtr.Zero;
            var old = IntPtr.Zero;
            try
            {
                memDc = CreateCompatibleDC(screenDc);
                if (memDc == IntPtr.Zero)
                {
                    return;
                }

                var bmi = new BitmapInfoHeader
                {
                    Size = (uint)sizeof(BitmapInfoHeader),
                    Width = patchW,
                    Height = -patchH,
                    Planes = 1,
                    BitCount = 32,
                    Compression = 0,
                    SizeImage = (uint)(patchW * patchH * 4),
                };

                dib = CreateDIBSection(memDc, ref bmi, 0, out var bits, IntPtr.Zero, 0);
                if (dib == IntPtr.Zero || bits == IntPtr.Zero)
                {
                    return;
                }

                old = SelectObject(memDc, dib);
                var srcStride = width * 4;
                var patchStride = patchW * 4;
                for (var y = 0; y < patchH; y++)
                {
                    Marshal.Copy(pixels, (clipTop + y) * srcStride + clipLeft * 4, IntPtr.Add(bits, y * patchStride), patchStride);
                }

                DrawCursorOnDc(memDc, originX + clipLeft, originY + clipTop, patchW, patchH);
                _ = GdiFlush();

                for (var y = 0; y < patchH; y++)
                {
                    Marshal.Copy(IntPtr.Add(bits, y * patchStride), pixels, (clipTop + y) * srcStride + clipLeft * 4, patchStride);
                }
            }
            finally
            {
                if (old != IntPtr.Zero && memDc != IntPtr.Zero)
                {
                    _ = SelectObject(memDc, old);
                }

                if (dib != IntPtr.Zero)
                {
                    _ = DeleteObject(dib);
                }

                if (memDc != IntPtr.Zero)
                {
                    _ = DeleteDC(memDc);
                }

                _ = ReleaseDC(IntPtr.Zero, screenDc);
            }
        }

        private static int QueryInterface(IntPtr unk, in Guid iid, out IntPtr result)
        {
            fixed (Guid* iidPtr = &iid)
            {
                IntPtr outPtr = IntPtr.Zero;
                var vtbl = *(IntPtr**)unk;
                var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, IntPtr*, int>)vtbl[0];
                var hr = fn(unk, iidPtr, &outPtr);
                result = outPtr;
                return hr;
            }
        }

        private static void ReleaseCom(ref IntPtr unk)
        {
            var ptr = unk;
            unk = IntPtr.Zero;
            if (ptr != IntPtr.Zero)
            {
                var vtbl = *(IntPtr**)ptr;
                var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint>)vtbl[2];
                _ = fn(ptr);
            }
        }

        // IDXGIFactory1::EnumAdapters1 is vtable slot 12 (IUnknown 0..2, IDXGIObject 3..6, IDXGIFactory 7..11, IDXGIFactory1 12..13)
        private static int FactoryEnumAdapters1(IntPtr factory, uint index, out IntPtr adapter)
        {
            IntPtr outPtr = IntPtr.Zero;
            var vtbl = *(IntPtr**)factory;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, int>)vtbl[12];
            var hr = fn(factory, index, &outPtr);
            adapter = outPtr;
            return hr;
        }

        // IDXGIAdapter::EnumOutputs is vtable slot 7 (IUnknown 0..2, IDXGIObject 3..6, IDXGIAdapter 7..9)
        private static int AdapterEnumOutputs(IntPtr adapter, uint index, out IntPtr output)
        {
            IntPtr outPtr = IntPtr.Zero;
            var vtbl = *(IntPtr**)adapter;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, int>)vtbl[7];
            var hr = fn(adapter, index, &outPtr);
            output = outPtr;
            return hr;
        }

        // IDXGIOutput::GetDesc is vtable slot 7 (IUnknown 0..2, IDXGIObject 3..6, IDXGIOutput 7..)
        private static int OutputGetDesc(IntPtr output, out DxgiOutputDesc desc)
        {
            DxgiOutputDesc local = default;
            var vtbl = *(IntPtr**)output;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, DxgiOutputDesc*, int>)vtbl[7];
            var hr = fn(output, &local);
            desc = local;
            return hr;
        }

        // IDXGIOutput1::DuplicateOutput is vtable slot 22 (IDXGIOutput has slots 7..18 -> 19..22 on IDXGIOutput1)
        private static int Output1DuplicateOutput(IntPtr output1, IntPtr device, out IntPtr duplication)
        {
            IntPtr outPtr = IntPtr.Zero;
            var vtbl = *(IntPtr**)output1;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr*, int>)vtbl[22];
            var hr = fn(output1, device, &outPtr);
            duplication = outPtr;
            return hr;
        }

        // IDXGIOutputDuplication::AcquireNextFrame is vtable slot 8 (IUnknown 0..2, IDXGIObject 3..6, GetDesc 7, AcquireNextFrame 8, ..., ReleaseFrame 14)
        private static int DuplicationAcquireNextFrame(
            IntPtr duplication,
            uint timeoutMs,
            out DxgiOutduplFrameInfo frameInfo,
            out IntPtr desktopResource)
        {
            DxgiOutduplFrameInfo info = default;
            IntPtr res = IntPtr.Zero;
            var vtbl = *(IntPtr**)duplication;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, DxgiOutduplFrameInfo*, IntPtr*, int>)vtbl[8];
            var hr = fn(duplication, timeoutMs, &info, &res);
            frameInfo = info;
            desktopResource = res;
            return hr;
        }

        private static int DuplicationReleaseFrame(IntPtr duplication)
        {
            var vtbl = *(IntPtr**)duplication;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, int>)vtbl[14];
            return fn(duplication);
        }

        // ID3D11Device::CreateTexture2D is vtable slot 5
        private static int DeviceCreateTexture2D(IntPtr device, in D3D11Texture2DDesc desc, IntPtr initialData, out IntPtr texture)
        {
            fixed (D3D11Texture2DDesc* descPtr = &desc)
            {
                IntPtr outPtr = IntPtr.Zero;
                var vtbl = *(IntPtr**)device;
                var fn = (delegate* unmanaged[Stdcall]<IntPtr, D3D11Texture2DDesc*, IntPtr, IntPtr*, int>)vtbl[5];
                var hr = fn(device, descPtr, initialData, &outPtr);
                texture = outPtr;
                return hr;
            }
        }

        // ID3D11Texture2D::GetDesc is vtable slot 10 (IUnknown 0..2, ID3D11DeviceChild 3..6, ID3D11Resource 7..9, ID3D11Texture2D::GetDesc 10)
        private static void Texture2DGetDesc(IntPtr texture, out D3D11Texture2DDesc desc)
        {
            D3D11Texture2DDesc local = default;
            var vtbl = *(IntPtr**)texture;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, D3D11Texture2DDesc*, void>)vtbl[10];
            fn(texture, &local);
            desc = local;
        }

        // ID3D11DeviceContext::Map is slot 14, Unmap is slot 15, CopyResource is slot 47
        private static int ContextMap(IntPtr context, IntPtr resource, uint subresource, uint mapType, uint mapFlags, out D3D11MappedSubresource mapped)
        {
            D3D11MappedSubresource local = default;
            var vtbl = *(IntPtr**)context;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, uint, uint, uint, D3D11MappedSubresource*, int>)vtbl[14];
            var hr = fn(context, resource, subresource, mapType, mapFlags, &local);
            mapped = local;
            return hr;
        }

        private static void ContextUnmap(IntPtr context, IntPtr resource, uint subresource)
        {
            var vtbl = *(IntPtr**)context;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, uint, void>)vtbl[15];
            fn(context, resource, subresource);
        }

        private static void ContextCopyResource(IntPtr context, IntPtr dstResource, IntPtr srcResource)
        {
            var vtbl = *(IntPtr**)context;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr, void>)vtbl[47];
            fn(context, dstResource, srcResource);
        }

        [StructLayout(LayoutKind.Sequential)]
        private unsafe struct DxgiOutputDesc
        {
            public fixed char DeviceName[32];
            public Win32Rect DesktopCoordinates;
            public int AttachedToDesktop;
            public int Rotation;
            public IntPtr Monitor;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DxgiOutduplFrameInfo
        {
            public long LastPresentTime;
            public long LastMouseUpdateTime;
            public uint AccumulatedFrames;
            public int RectsCoalesced;
            public int ProtectedContentMaskedOut;
            public Win32Point PointerPosition;
            public int PointerVisible;
            public uint TotalMetadataBufferSize;
            public uint PointerShapeBufferSize;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct D3D11Texture2DDesc
        {
            public uint Width;
            public uint Height;
            public uint MipLevels;
            public uint ArraySize;
            public uint Format;
            public uint SampleCount;
            public uint SampleQuality;
            public uint Usage;
            public uint BindFlags;
            public uint CpuAccessFlags;
            public uint MiscFlags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct D3D11MappedSubresource
        {
            public IntPtr DataPointer;
            public uint RowPitch;
            public uint DepthPitch;
        }

        [DllImport("dxgi.dll", ExactSpelling = true)]
        private static extern int CreateDXGIFactory1(in Guid riid, out IntPtr factory);

        [DllImport("d3d11.dll", ExactSpelling = true)]
        private static extern int D3D11CreateDevice(
            IntPtr adapter,
            int driverType,
            IntPtr software,
            uint flags,
            IntPtr featureLevels,
            uint featureLevelsCount,
            uint sdkVersion,
            out IntPtr device,
            out uint featureLevel,
            out IntPtr immediateContext);
    }

    private delegate bool MonitorEnumProc(IntPtr hMonitor, IntPtr hdcMonitor, IntPtr lprcMonitor, IntPtr dwData);

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct MonitorInfoExW
    {
        public int Size;
        public Win32Rect Monitor;
        public Win32Rect Work;
        public uint Flags;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string DeviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct BitmapInfoHeader
    {
        public uint Size;
        public int Width;
        public int Height;
        public ushort Planes;
        public ushort BitCount;
        public uint Compression;
        public uint SizeImage;
        public int XPelsPerMeter;
        public int YPelsPerMeter;
        public uint ClrUsed;
        public uint ClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CursorInfo
    {
        public int Size;
        public int Flags;
        public IntPtr CursorHandle;
        public Win32Point ScreenPosition;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IconInfo
    {
        [MarshalAs(UnmanagedType.Bool)]
        public bool IsIcon;
        public int HotspotX;
        public int HotspotY;
        public IntPtr MaskBitmap;
        public IntPtr ColorBitmap;
    }

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumDisplayMonitors(IntPtr hdc, IntPtr lprcClip, MonitorEnumProc lpfnEnum, IntPtr dwData);

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetMonitorInfoW(IntPtr hMonitor, ref MonitorInfoExW lpmi);

    [DllImport("shcore.dll")]
    private static extern int GetDpiForMonitor(IntPtr hmonitor, int dpiType, out uint dpiX, out uint dpiY);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    private static extern IntPtr CreateDIBSection(
        IntPtr hdc,
        ref BitmapInfoHeader pbmi,
        uint usage,
        out IntPtr ppvBits,
        IntPtr hSection,
        uint offset);

    [DllImport("gdi32.dll")]
    private static extern IntPtr SelectObject(IntPtr hdc, IntPtr h);

    [DllImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeleteObject(IntPtr ho);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool BitBlt(
        IntPtr hdc,
        int x,
        int y,
        int cx,
        int cy,
        IntPtr hdcSrc,
        int x1,
        int y1,
        uint rop);

    [DllImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GdiFlush();

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetCursorInfo(ref CursorInfo pci);

    [DllImport("user32.dll")]
    private static extern IntPtr CopyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetIconInfo(IntPtr hIcon, out IconInfo piconinfo);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DrawIconEx(
        IntPtr hdc,
        int xLeft,
        int yTop,
        IntPtr hIcon,
        int cxWidth,
        int cyWidth,
        uint istepIfAniCur,
        IntPtr hbrFlickerFreeDraw,
        uint diFlags);
}
