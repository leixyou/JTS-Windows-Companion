using System.Windows.Media.Imaging;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Encoding;
using JTS.WindowsCompanion.Desktop.Input;
using Xunit;

namespace JTS.WindowsCompanion.Desktop.Tests;

public sealed class MediaEncodingAndDesktopStateTests
{
    [Fact]
    public async Task WicJpegSnapshotEncoder_EncodesExactDimensionsAndQuadrantColorsOnBackgroundMtaThread()
    {
        var encoder = new WicJpegSnapshotEncoder();
        // Test non-multiple-of-16 even dimensions (640x360) on a thread-pool MTA thread.
        var frame = CreateSyntheticQuadrantFrame(width: 640, height: 360, boxOffsetX: 20);

        var jpegBytes = await Task.Run(() => encoder.EncodeJpeg(frame, quality: 85));
        Assert.NotEmpty(jpegBytes);
        Assert.Equal(0xFF, jpegBytes[0]);
        Assert.Equal(0xD8, jpegBytes[1]);

        using var ms = new MemoryStream(jpegBytes);
        var decoder = new JpegBitmapDecoder(ms, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
        Assert.Single(decoder.Frames);
        var decoded = new FormatConvertedBitmap(decoder.Frames[0], System.Windows.Media.PixelFormats.Bgra32, null, 0);
        Assert.Equal(640, decoded.PixelWidth);
        Assert.Equal(360, decoded.PixelHeight);

        var decodedPixels = new byte[640 * 360 * 4];
        decoded.CopyPixels(decodedPixels, 640 * 4, 0);

        // Top-left quadrant was pure red (B=0, G=0, R=255)
        var tlOffset = (40 * 640 + 40) * 4;
        Assert.True(decodedPixels[tlOffset + 2] > 210); // Red
        Assert.True(decodedPixels[tlOffset + 0] < 45);  // Blue

        // Bottom-right quadrant was pure blue (B=255, G=0, R=0)
        var brOffset = (300 * 640 + 580) * 4;
        Assert.True(decodedPixels[brOffset + 0] > 210); // Blue
        Assert.True(decodedPixels[brOffset + 2] < 45);  // Red
    }

    [Fact]
    public void MediaFoundationH264Encoder_OutputsValidAnnexBSpsPpsIdrAndOrderedPFramesWithoutJpegInterference()
    {
        var jpegEncoder = new WicJpegSnapshotEncoder();
        using var h264Encoder = new MediaFoundationH264Encoder();

        // Use 640x360 (360 is NOT a multiple of 16, exercising SPS frame_cropping_flag == 1 so Mac VideoToolbox
        // CMVideoFormatDescriptionGetDimensions must equal exact 640x360!).
        var frame0 = CreateSyntheticQuadrantFrame(width: 640, height: 360, boxOffsetX: 0);
        var au0 = h264Encoder.Encode(frame0);

        Assert.True(au0.IsKeyframe);
        Assert.Equal(640, au0.Width);
        Assert.Equal(360, au0.Height);
        AssertStartsWithFourByteStartCode(au0.AnnexBBytes);

        var nals0 = H264AnnexBNormalizer.ParseStrictAnnexBNals(au0.AnnexBBytes);
        Assert.True(nals0.Count >= 3);
        Assert.Equal(H264AnnexBNormalizer.NalTypeSps, nals0[0][0] & 0x1F);
        Assert.Equal(H264AnnexBNormalizer.NalTypePps, nals0[1][0] & 0x1F);
        Assert.Contains(nals0, n => (n[0] & 0x1F) == H264AnnexBNormalizer.NalTypeIdrSlice);
        Assert.DoesNotContain(nals0, n => (n[0] & 0x1F) is H264AnnexBNormalizer.NalTypeAud or H264AnnexBNormalizer.NalTypeSei);

        Assert.True(H264AnnexBNormalizer.TryParseSpsDimensions(nals0[0], out var spsWidth, out var spsHeight));
        Assert.Equal(640, spsWidth);
        Assert.Equal(360, spsHeight);

        // Encode dependent P-frames with moving rectangle, interleaving an independent WIC JPEG observe snapshot mid-GOP!
        var sawNonIdrPFrame = false;
        for (var i = 1; i <= 4; i++)
        {
            if (i == 2)
            {
                var observeJpeg = jpegEncoder.EncodeJpeg(CreateSyntheticQuadrantFrame(640, 360, boxOffsetX: 99));
                Assert.True(observeJpeg.Length > 100);
            }

            var nextFrame = CreateSyntheticQuadrantFrame(width: 640, height: 360, boxOffsetX: i * 24);
            var au = h264Encoder.Encode(nextFrame);
            AssertStartsWithFourByteStartCode(au.AnnexBBytes);

            var nals = H264AnnexBNormalizer.ParseStrictAnnexBNals(au.AnnexBBytes);
            Assert.NotEmpty(nals);
            if (!au.IsKeyframe)
            {
                sawNonIdrPFrame = true;
                Assert.Contains(nals, n => (n[0] & 0x1F) == H264AnnexBNormalizer.NalTypeNonIdrSlice);
            }
        }

        Assert.True(sawNonIdrPFrame, "Expected Media Foundation H.264 encoder to emit dependent P-frames after the initial IDR.");

        // Force keyframe recovery and verify next access unit immediately begins with SPS(7) + PPS(8) + IDR(5).
        h264Encoder.RequestKeyframe();
        var recovered = h264Encoder.Encode(CreateSyntheticQuadrantFrame(640, 360, boxOffsetX: 140));
        Assert.True(recovered.IsKeyframe);
        var recoveredNals = H264AnnexBNormalizer.ParseStrictAnnexBNals(recovered.AnnexBBytes);
        Assert.Equal(H264AnnexBNormalizer.NalTypeSps, recoveredNals[0][0] & 0x1F);
        Assert.Equal(H264AnnexBNormalizer.NalTypePps, recoveredNals[1][0] & 0x1F);
        Assert.Contains(recoveredNals, n => (n[0] & 0x1F) == H264AnnexBNormalizer.NalTypeIdrSlice);
    }

    [Fact]
    public void EnsureEvenDimensions_AlignsOddFrameSizesForH264AndJpegConsistency()
    {
        var oddPixels = new byte[321 * 241 * 4];
        for (var i = 3; i < oddPixels.Length; i += 4)
        {
            oddPixels[i] = 0xFF;
        }

        var oddFrame = new DesktopRawFrame(321, 241, 321 * 4, oddPixels, 0, 0, 96, 96, DateTimeOffset.UtcNow);
        var aligned = oddFrame.EnsureEvenDimensions();
        Assert.Equal(320, aligned.Width);
        Assert.Equal(240, aligned.Height);

        using var h264 = new MediaFoundationH264Encoder(preferHardwareMft: false);
        var encoded = h264.Encode(aligned);
        var nals = H264AnnexBNormalizer.ParseStrictAnnexBNals(encoded.AnnexBBytes);
        Assert.True(H264AnnexBNormalizer.TryParseSpsDimensions(nals[0], out var spsW, out var spsH));
        Assert.Equal(aligned.Width, spsW);
        Assert.Equal(aligned.Height, spsH);
    }

    [Fact]
    public void AdaptiveStreamController_AdaptsBitrateAndFrameRateAndEnforces30SecondLease()
    {
        var t0 = new DateTimeOffset(2026, 10, 2, 12, 0, 0, TimeSpan.Zero);
        var controller = new AdaptiveStreamController(t0);
        controller.ConfigureStream(requestedFrameRate: 24, now: t0);

        Assert.Equal(24, controller.TargetFrameRate);
        Assert.Equal(AdaptiveStreamController.DefaultBitrateBps, controller.TargetBitrateBps);
        Assert.False(controller.IsLeaseExpired(t0.AddSeconds(29)));
        Assert.True(controller.IsLeaseExpired(t0.AddSeconds(31)));

        // Severe congestion reduces bitrate and FPS within [500kbps..4Mbps] and [5..24fps].
        var (congestedBitrate, congestedFps) = controller.RecordFeedback(
            deliveryLatencyMs: 600,
            deliveredBytes: 40_000,
            now: t0.AddSeconds(10));
        Assert.InRange(congestedBitrate, AdaptiveStreamController.MinimumBitrateBps, AdaptiveStreamController.DefaultBitrateBps - 1);
        Assert.InRange(congestedFps, AdaptiveStreamController.MinimumFrameRate, 20);
        Assert.False(controller.IsLeaseExpired(t0.AddSeconds(39)));

        // Healthy low-latency feedback ramps bitrate & FPS back up without exceeding ceiling.
        for (var step = 1; step <= 16; step++)
        {
            _ = controller.RecordFeedback(deliveryLatencyMs: 20, deliveredBytes: 60_000, now: t0.AddSeconds(10 + step));
        }

        Assert.Equal(AdaptiveStreamController.MaximumBitrateBps, controller.TargetBitrateBps);
        Assert.Equal(24, controller.TargetFrameRate);
    }

    [Fact]
    public void WindowsDesktopFollower_MapsAllDesktopStatesAndRotatesGenerationOnDesktopSessionOrMonitorSwitch()
    {
        var probe = new FakeDesktopProbe
        {
            Sample = new DesktopEnvironmentSample(Available: true, RawDesktopName: "Default", HasInteractiveUser: true),
        };

        var rotations = 0;
        var observations = new ObservationLedger();
        var heldInputs = new HeldInputJournal();
        var inputBackend = new RecordingInputBackend();
        var follower = new WindowsDesktopFollower(
            probe,
            initialSessionId: 1,
            onGenerationRotated: () =>
            {
                rotations++;
                observations.Clear();
                heldInputs.ReleaseAll(inputBackend);
            });

        var monitors1 = new[]
        {
            new DesktopMonitorDescriptor("DISPLAY1", 1920, 1080, 0, 0, 96, 96, IsPrimary: true),
        };

        var init = follower.Refresh(monitors1, "DISPLAY1");
        Assert.False(init.RotatedGeneration);
        Assert.Equal("ready", init.Snapshot.Status);
        Assert.Equal("default", init.Snapshot.Desktop);
        var gen0 = init.Snapshot.Generation;

        // Seed observation & held Shift key before desktop lock switch.
        observations.Record(Guid.NewGuid(), Guid.NewGuid(), gen0, 1, monitors1[0].Bounds);
        heldInputs.RecordKey(0x10, pressed: true);

        // 1. Switch to Winlogon lock screen -> status:"locked", desktop:"winlogon"
        probe.Sample = new DesktopEnvironmentSample(Available: true, RawDesktopName: "Winlogon", HasInteractiveUser: true);
        var locked = follower.Refresh(monitors1, "DISPLAY1");
        Assert.True(locked.RotatedGeneration);
        Assert.NotEqual(gen0, locked.Snapshot.Generation);
        Assert.Equal("locked", locked.Snapshot.Status);
        Assert.Equal("winlogon", locked.Snapshot.Desktop);
        Assert.NotNull(locked.StateEnvelope);
        Assert.Equal("state", locked.StateEnvelope!.Kind);
        Assert.Equal(0, observations.Count);
        Assert.Empty(heldInputs.HeldKeys);
        Assert.Contains(inputBackend.Events, e => e == "keyUp:16");

        // 2. Switch to UAC Secure desktop -> status:"uac", desktop:"secure"
        probe.Sample = new DesktopEnvironmentSample(Available: true, RawDesktopName: "Winlogon", HasInteractiveUser: true, IsUacPromptActive: true);
        var uac = follower.Refresh(monitors1, "DISPLAY1");
        Assert.True(uac.RotatedGeneration);
        Assert.Equal("uac", uac.Snapshot.Status);
        Assert.Equal("secure", uac.Snapshot.Desktop);

        // 3. Switch to boot login screen (no logged-in user) -> status:"waitingForLogin", desktop:"winlogon"
        probe.Sample = new DesktopEnvironmentSample(Available: true, RawDesktopName: "Winlogon", HasInteractiveUser: false);
        var waiting = follower.Refresh(monitors1, "DISPLAY1");
        Assert.True(waiting.RotatedGeneration);
        Assert.Equal("waitingForLogin", waiting.Snapshot.Status);
        Assert.Equal("winlogon", waiting.Snapshot.Desktop);

        // 4. Monitor topology change rotates generation again.
        var monitors2 = new[]
        {
            new DesktopMonitorDescriptor("DISPLAY1", 2560, 1440, 0, 0, 144, 144, IsPrimary: true),
        };
        var resized = follower.Refresh(monitors2, "DISPLAY1");
        Assert.True(resized.RotatedGeneration);
        Assert.Equal(4, rotations);
    }

    [Fact]
    public void DxgiAndGdiScreenCapturer_EnumeratesMonitorsValidatesSelectionAndCapturesLiveOrFallbackFrames()
    {
        var sampleBgra = new byte[] { 10, 20, 30, 0, 40, 50, 60, 128 };
        DxgiAndGdiScreenCapturer.ForceOpaqueAlpha(sampleBgra);
        Assert.Equal(0xFF, sampleBgra[3]);
        Assert.Equal(0xFF, sampleBgra[7]);

        using var capturerDxgi = new DxgiAndGdiScreenCapturer(preferDxgi: true);
        using var capturerGdi = new DxgiAndGdiScreenCapturer(preferDxgi: false);

        var missingEx = Assert.Throws<DesktopOperationException>(() => capturerDxgi.SelectMonitor("__NO_SUCH_MONITOR__"));
        Assert.Equal(DesktopErrorCodes.MonitorNotFound, missingEx.ErrorCode);

        var monitors = capturerDxgi.EnumerateMonitors();
        foreach (var monitor in monitors)
        {
            Assert.Equal(0, monitor.Width & 1);
            Assert.Equal(0, monitor.Height & 1);
            Assert.InRange(monitor.Width, 2, 7680);
            Assert.InRange(monitor.Height, 2, 4320);
        }

        if (monitors.Count > 0 && System.Diagnostics.Process.GetCurrentProcess().SessionId > 0)
        {
            var selected = capturerDxgi.SelectMonitor(monitors[0].Id);
            Assert.Equal(monitors[0].Id, selected.Id);

            try
            {
                var gdiFrame = capturerGdi.CaptureFrame();
                Assert.Equal(selected.Width, gdiFrame.Width);
                Assert.Equal(selected.Height, gdiFrame.Height);
                Assert.Equal(0xFF, gdiFrame.BgraPixels[3]);

                var dxgiOrFallbackFrame = capturerDxgi.CaptureFrame();
                Assert.Equal(selected.Width, dxgiOrFallbackFrame.Width);
                Assert.Equal(selected.Height, dxgiOrFallbackFrame.Height);

                var jpeg = new WicJpegSnapshotEncoder().EncodeJpeg(dxgiOrFallbackFrame);
                Assert.NotEmpty(jpeg);
            }
            catch (DesktopOperationException ex) when (ex.ErrorCode == DesktopErrorCodes.Unavailable)
            {
                // Acceptable if the CI runner executes inside a locked/disconnected headless desktop.
            }
        }
    }

    internal static DesktopRawFrame CreateSyntheticQuadrantFrame(int width, int height, int boxOffsetX)
    {
        var stride = width * 4;
        var pixels = new byte[stride * height];
        for (var y = 0; y < height; y++)
        {
            var topHalf = y < height / 2;
            for (var x = 0; x < width; x++)
            {
                var leftHalf = x < width / 2;
                var idx = y * stride + x * 4;
                if (topHalf && leftHalf)
                {
                    // Pure Red
                    pixels[idx + 0] = 0;
                    pixels[idx + 1] = 0;
                    pixels[idx + 2] = 255;
                }
                else if (topHalf)
                {
                    // Pure Green
                    pixels[idx + 0] = 0;
                    pixels[idx + 1] = 255;
                    pixels[idx + 2] = 0;
                }
                else if (leftHalf)
                {
                    // Yellow
                    pixels[idx + 0] = 0;
                    pixels[idx + 1] = 220;
                    pixels[idx + 2] = 220;
                }
                else
                {
                    // Pure Blue
                    pixels[idx + 0] = 255;
                    pixels[idx + 1] = 0;
                    pixels[idx + 2] = 0;
                }

                // Moving white square for inter-frame motion estimation in P-frames.
                var boxX = (40 + boxOffsetX) % Math.Max(1, width - 64);
                if (x >= boxX && x < boxX + 48 && y >= height / 3 && y < height / 3 + 48)
                {
                    pixels[idx + 0] = 255;
                    pixels[idx + 1] = 255;
                    pixels[idx + 2] = 255;
                }

                pixels[idx + 3] = 255;
            }
        }

        return new DesktopRawFrame(width, height, stride, pixels, 0, 0, 96, 96, DateTimeOffset.UtcNow);
    }

    private static void AssertStartsWithFourByteStartCode(byte[] annexB)
    {
        Assert.True(annexB.Length > 4);
        Assert.Equal(0x00, annexB[0]);
        Assert.Equal(0x00, annexB[1]);
        Assert.Equal(0x00, annexB[2]);
        Assert.Equal(0x01, annexB[3]);
    }
}

internal sealed class FakeDesktopProbe : IDesktopEnvironmentProbe
{
    public DesktopEnvironmentSample Sample { get; set; } =
        new(Available: true, RawDesktopName: "Default", HasInteractiveUser: true);

    public List<DesktopSessionSummary> Sessions { get; } =
    [
        new DesktopSessionSummary(1, "active", "Console", IsConsole: true),
        new DesktopSessionSummary(2, "disconnected", "RDP-Tcp#0", IsConsole: false),
    ];

    public int GetActiveConsoleSessionId() => 1;

    public IReadOnlyList<DesktopSessionSummary> EnumerateSessions() => Sessions;

    public DesktopEnvironmentSample ProbeInputDesktop(int sessionId, bool bindCallingThread) => Sample;
}

internal sealed class RecordingInputBackend : IInputSynthesisBackend
{
    public DesktopMonitorBounds VirtualScreen { get; set; } = new(-1920, 0, 3840, 1080);

    public List<string> Events { get; } = [];

    public (int X, int Y)? LastNormalizedMove { get; private set; }

    public string LastTypedText { get; private set; } = string.Empty;

    public int SasCount { get; private set; }

    public DesktopMonitorBounds GetVirtualScreenBounds() => VirtualScreen;

    public void BindToInputDesktop() => Events.Add("bindDesktop");

    public void SendMouseMoveNormalized(int normalizedX, int normalizedY)
    {
        LastNormalizedMove = (normalizedX, normalizedY);
        Events.Add($"move:{normalizedX},{normalizedY}");
    }

    public void SendMouseButton(DesktopMouseButton button, bool pressed) =>
        Events.Add($"mouse:{button}:{(pressed ? "down" : "up")}");

    public void SendMouseWheel(int delta) => Events.Add($"wheel:{delta}");

    public void SendVirtualKey(ushort virtualKey, bool pressed) =>
        Events.Add($"{(pressed ? "keyDown" : "keyUp")}:{virtualKey}");

    public void SendUnicodeCharacters(ReadOnlySpan<char> utf16Units)
    {
        var str = new string(utf16Units);
        LastTypedText += str;
        Events.Add($"unicode:{utf16Units.Length}");
    }

    public void SendSecureAttentionSequence()
    {
        SasCount++;
        Events.Add("sendSAS");
    }
}
