using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Input;
using JTS.WindowsCompanion.Desktop.Wire;
using Xunit;

namespace JTS.WindowsCompanion.Desktop.Tests;

public sealed class InputAndCredentialTests
{
    [Fact]
    public void Win32InputStruct_MatchesExactArchitectureAbiSize()
    {
        var expectedSize = Environment.Is64BitProcess ? 40 : 28;
        Assert.Equal(expectedSize, Win32InputSynthesisBackend.NativeInputStructSize);
    }

    [Fact]
    public void ObservationLedger_EnforcesSingleUse10SecondTtlGenerationAnd128CapacityCap()
    {
        var ledger = new ObservationLedger();
        var t0 = new DateTimeOffset(2026, 10, 2, 12, 0, 0, TimeSpan.Zero);
        var gen = Guid.NewGuid();
        var bounds = new DesktopMonitorBounds(0, 0, 1920, 1080);

        // Single-use consumption
        var obs1 = Guid.NewGuid();
        ledger.Record(obs1, Guid.NewGuid(), gen, sessionId: 1, bounds, t0);
        var consumed = ledger.Consume(obs1, gen, currentSessionId: 1, t0.AddSeconds(3));
        Assert.Equal(obs1, consumed.ObservationId);

        // Replay must fail closed
        var replayEx = Assert.Throws<DesktopOperationException>(() =>
            ledger.Consume(obs1, gen, currentSessionId: 1, t0.AddSeconds(3)));
        Assert.Equal(DesktopErrorCodes.ObservationStale, replayEx.ErrorCode);

        // 30-second actionable window allows multi-step AI vision reasoning before expiring
        var obsStillValid = Guid.NewGuid();
        ledger.Record(obsStillValid, Guid.NewGuid(), gen, sessionId: 1, bounds, t0);
        Assert.Equal(obsStillValid, ledger.Consume(obsStillValid, gen, currentSessionId: 1, t0.AddSeconds(25)).ObservationId);

        // 30-second expiry
        var obsExpired = Guid.NewGuid();
        ledger.Record(obsExpired, Guid.NewGuid(), gen, sessionId: 1, bounds, t0);
        var expiredEx = Assert.Throws<DesktopOperationException>(() =>
            ledger.Consume(obsExpired, gen, currentSessionId: 1, t0.AddSeconds(30.1)));
        Assert.Equal(DesktopErrorCodes.ObservationStale, expiredEx.ErrorCode);

        // Generation mismatch
        var obsWrongGen = Guid.NewGuid();
        ledger.Record(obsWrongGen, Guid.NewGuid(), gen, sessionId: 1, bounds, t0);
        var genEx = Assert.Throws<DesktopOperationException>(() =>
            ledger.Consume(obsWrongGen, Guid.NewGuid(), currentSessionId: 1, t0.AddSeconds(1)));
        Assert.Equal(DesktopErrorCodes.SessionChanged, genEx.ErrorCode);

        // 128 capacity eviction of oldest
        var oldestId = Guid.NewGuid();
        ledger.Record(oldestId, Guid.NewGuid(), gen, 1, bounds, t0);
        for (var i = 1; i <= 128; i++)
        {
            ledger.Record(Guid.NewGuid(), Guid.NewGuid(), gen, 1, bounds, t0.AddMilliseconds(i));
        }

        Assert.Equal(128, ledger.Count);
        Assert.Throws<DesktopOperationException>(() => ledger.Consume(oldestId, gen, 1, t0.AddSeconds(2)));
    }

    [Fact]
    public void WindowsInputInjector_MapsMultiMonitorCoordinatesTracksHeldInputsAndRoutesCtrlAltDelToSendSas()
    {
        var ledger = new ObservationLedger();
        var journal = new HeldInputJournal();
        var backend = new RecordingInputBackend
        {
            // Dual-monitor virtual desktop spanning X=[-1920..1920), Y=[0..1080)
            VirtualScreen = new DesktopMonitorBounds(-1920, 0, 3840, 1080),
        };
        var injector = new WindowsInputInjector(ledger, journal, backend);

        var gen = Guid.NewGuid();
        var leftMonitor = new DesktopMonitorBounds(-1920, 0, 1920, 1080);
        var rightMonitor = new DesktopMonitorBounds(0, 0, 1920, 1080);
        var now = DateTimeOffset.UtcNow;

        // Top-left pixel (0, 0) on left monitor (-1920, 0) -> normalized (0, 0)
        var obsLeft = Guid.NewGuid();
        ledger.Record(obsLeft, Guid.NewGuid(), gen, 1, leftMonitor, now);
        injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsLeft.ToString("D"), kind = "pointerMove", x = 0, y = 0 }),
            gen,
            1,
            now);
        Assert.Equal((0, 0), backend.LastNormalizedMove);

        // Bottom-right pixel (1919, 1079) on right monitor (0, 0) -> normalized (65535, 65535)
        var obsRight = Guid.NewGuid();
        ledger.Record(obsRight, Guid.NewGuid(), gen, 1, rightMonitor, now);
        injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsRight.ToString("D"), kind = "pointerButton", x = 1919, y = 1079, button = "left", pressed = true }),
            gen,
            1,
            now);
        Assert.Equal((65535, 65535), backend.LastNormalizedMove);
        Assert.Contains(DesktopMouseButton.Left, journal.HeldMouseButtons);

        // Press Ctrl key and keep held, then simulate disconnect -> ReleaseAll releases both left mouse button and Ctrl!
        var obsKey = Guid.NewGuid();
        ledger.Record(obsKey, Guid.NewGuid(), gen, 1, rightMonitor, now);
        injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsKey.ToString("D"), kind = "key", virtualKey = 0x11, pressed = true }),
            gen,
            1,
            now);
        Assert.Contains((ushort)0x11, journal.HeldKeys);

        injector.ReleaseAllHeldInputs();
        Assert.Empty(journal.HeldKeys);
        Assert.Empty(journal.HeldMouseButtons);
        Assert.Contains("mouse:Left:up", backend.Events);
        Assert.Contains("keyUp:17", backend.Events);

        // Ctrl+Alt+Delete chord routes to SendSAS(false)
        var obsSas = Guid.NewGuid();
        ledger.Record(obsSas, Guid.NewGuid(), gen, 1, rightMonitor, now);
        injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsSas.ToString("D"), kind = "keyChord", virtualKeys = new[] { 0x11, 0x12, 0x2E } }),
            gen,
            1,
            now);
        Assert.Equal(1, backend.SasCount);

        // Unicode text up to 4096 code units succeeds; 4097 rejected
        var obsText = Guid.NewGuid();
        ledger.Record(obsText, Guid.NewGuid(), gen, 1, rightMonitor, now);
        injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsText.ToString("D"), kind = "text", text = "Hello 世界 🚀" }),
            gen,
            1,
            now);
        Assert.Equal("Hello 世界 🚀", backend.LastTypedText);

        var obsTooLong = Guid.NewGuid();
        ledger.Record(obsTooLong, Guid.NewGuid(), gen, 1, rightMonitor, now);
        var tooLongEx = Assert.Throws<DesktopOperationException>(() => injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsTooLong.ToString("D"), kind = "text", text = new string('a', 4097) }),
            gen,
            1,
            now));
        Assert.Equal(DesktopErrorCodes.RequestInvalid, tooLongEx.ErrorCode);

        // Trackpad/horizontal scroll without "delta" key (Mac CompanionDesktopWorkspace.swift omits delta when 0)
        // moves pointer cleanly and skips SendMouseWheel without throwing!
        var eventsBeforeScroll = backend.Events.Count;
        var obsZeroScroll = Guid.NewGuid();
        ledger.Record(obsZeroScroll, Guid.NewGuid(), gen, 1, rightMonitor, now);
        injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsZeroScroll.ToString("D"), kind = "scroll", x = 100, y = 200 }),
            gen,
            1,
            now);
        var newScrollEvents = backend.Events.Skip(eventsBeforeScroll).ToArray();
        Assert.Contains(newScrollEvents, e => e.StartsWith("move:", StringComparison.Ordinal));
        Assert.DoesNotContain(newScrollEvents, e => e.StartsWith("wheel:", StringComparison.Ordinal));

        // Non-integer or out-of-range scroll delta is still rejected.
        var obsBadDelta = Guid.NewGuid();
        ledger.Record(obsBadDelta, Guid.NewGuid(), gen, 1, rightMonitor, now);
        Assert.Throws<DesktopOperationException>(() => injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obsBadDelta.ToString("D"), kind = "scroll", delta = 12_001 }),
            gen,
            1,
            now));
    }

    [Fact]
    public void ExecuteAction_ScrollWithoutDeltaKey_AcceptsOmittedZeroDeltaFromMacTrackpadAndRejectsFractionalDelta()
    {
        var ledger = new ObservationLedger();
        var journal = new HeldInputJournal();
        var backend = new RecordingInputBackend();
        var injector = new WindowsInputInjector(ledger, journal, backend);

        var gen = Guid.NewGuid();
        var bounds = new DesktopMonitorBounds(0, 0, 1920, 1080);
        var now = DateTimeOffset.UtcNow;

        var obs1 = Guid.NewGuid();
        ledger.Record(obs1, Guid.NewGuid(), gen, 1, bounds, now);
        injector.ExecuteAction(
            DesktopEnvelope.ToBodyElement(new { observationID = obs1.ToString("D"), kind = "scroll", x = 320, y = 240 }),
            gen,
            1,
            now);
        Assert.NotNull(backend.LastNormalizedMove);
        Assert.DoesNotContain(backend.Events, e => e.StartsWith("wheel:", StringComparison.Ordinal));

        var obsFloat = Guid.NewGuid();
        ledger.Record(obsFloat, Guid.NewGuid(), gen, 1, bounds, now);
        using var floatDoc = System.Text.Json.JsonDocument.Parse(
            $"{{\"observationID\":\"{obsFloat:D}\",\"kind\":\"scroll\",\"x\":10,\"y\":10,\"delta\":1.5}}");
        var floatEx = Assert.Throws<DesktopOperationException>(() =>
            injector.ExecuteAction(floatDoc.RootElement, gen, 1, now));
        Assert.Equal(DesktopErrorCodes.RequestInvalid, floatEx.ErrorCode);
    }

    [Fact]
    public void FillCredential_EnforcesWinlogonAndSecureDesktopMatchAndZeroesAllSecretBuffers()
    {
        var ledger = new ObservationLedger();
        var journal = new HeldInputJournal();
        var backend = new RecordingInputBackend();
        var injector = new WindowsInputInjector(ledger, journal, backend);

        var gen = Guid.NewGuid();
        var bounds = new DesktopMonitorBounds(0, 0, 1920, 1080);
        var now = DateTimeOffset.UtcNow;
        var secretBase64 = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("S3cr3t!Pass#2026"));

        // 1. Login credential on regular 'default' desktop MUST fail with CREDENTIAL_DESKTOP_MISMATCH and consume observationID!
        var obsMismatch = Guid.NewGuid();
        ledger.Record(obsMismatch, Guid.NewGuid(), gen, 1, bounds, now);
        var mismatchEx = Assert.Throws<DesktopOperationException>(() =>
            injector.FillCredential(
                DesktopEnvelope.ToBodyElement(new
                {
                    purpose = "login",
                    credentialRef = "jts-target-1",
                    observationID = obsMismatch.ToString("D"),
                    secretBase64,
                }),
                gen,
                1,
                () => "default",
                now));
        Assert.Equal(DesktopErrorCodes.CredentialDesktopMismatch, mismatchEx.ErrorCode);
        Assert.Equal(0, ledger.Count);
        Assert.Equal(string.Empty, backend.LastTypedText);

        // 2. Login credential on 'winlogon' desktop succeeds, injects password + Enter, and zeroes both utf8 and char buffers!
        var obsLogin = Guid.NewGuid();
        ledger.Record(obsLogin, Guid.NewGuid(), gen, 1, bounds, now);
        byte[]? inspectedUtf8 = null;
        char[]? inspectedChars = null;

        _ = injector.FillCredentialCore(
            DesktopEnvelope.ToBodyElement(new
            {
                purpose = "login",
                credentialRef = "jts-target-1",
                observationID = obsLogin.ToString("D"),
                secretBase64,
            }),
            gen,
            1,
            () => "winlogon",
            now,
            (utf8, chars) =>
            {
                inspectedUtf8 = utf8;
                inspectedChars = chars;
            });

        Assert.Equal("S3cr3t!Pass#2026", backend.LastTypedText);
        Assert.Contains("keyDown:13", backend.Events);
        Assert.Contains("keyUp:13", backend.Events);
        Assert.NotNull(inspectedUtf8);
        Assert.NotNull(inspectedChars);
        Assert.All(inspectedUtf8!, b => Assert.Equal(0, b));
        Assert.All(inspectedChars!, c => Assert.Equal('\0', c));

        // 3. Elevation credential on 'secure' desktop succeeds (and rejects 'winlogon').
        var obsWrongElev = Guid.NewGuid();
        ledger.Record(obsWrongElev, Guid.NewGuid(), gen, 1, bounds, now);
        var elevMismatch = Assert.Throws<DesktopOperationException>(() =>
            injector.FillCredential(
                DesktopEnvelope.ToBodyElement(new
                {
                    purpose = "elevation",
                    credentialRef = "jts-target-1",
                    observationID = obsWrongElev.ToString("D"),
                    secretBase64,
                }),
                gen,
                1,
                () => "winlogon",
                now));
        Assert.Equal(DesktopErrorCodes.CredentialDesktopMismatch, elevMismatch.ErrorCode);

        var obsElev = Guid.NewGuid();
        ledger.Record(obsElev, Guid.NewGuid(), gen, 1, bounds, now);
        _ = injector.FillCredential(
            DesktopEnvelope.ToBodyElement(new
            {
                purpose = "elevation",
                credentialRef = "jts-target-1",
                observationID = obsElev.ToString("D"),
                secretBase64,
            }),
            gen,
            1,
            () => "secure",
            now);
    }

    [Fact]
    public void ExecuteManualInput_DispatchesWithoutObservationLedgerValidatesFrameDimensionsAndTracksHeldInputs()
    {
        var ledger = new ObservationLedger();
        var journal = new HeldInputJournal();
        var backend = new RecordingInputBackend
        {
            VirtualScreen = new DesktopMonitorBounds(0, 0, 1920, 1080),
        };
        var injector = new WindowsInputInjector(ledger, journal, backend);
        var monitor = new DesktopMonitorBounds(0, 0, 1920, 1080);

        // Seed an unrelated AI observation and verify manualInput never consumes or mutates it.
        var aiObs = Guid.NewGuid();
        var gen = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;
        ledger.Record(aiObs, Guid.NewGuid(), gen, 1, monitor, now);

        _ = injector.ExecuteManualInput(
            DesktopEnvelope.ToBodyElement(new
            {
                kind = "pointerButton",
                x = 1919,
                y = 1079,
                button = "left",
                pressed = true,
                frameWidth = 1920,
                frameHeight = 1080,
            }),
            monitor);

        Assert.Equal((65535, 65535), backend.LastNormalizedMove);
        Assert.Contains(DesktopMouseButton.Left, journal.HeldMouseButtons);
        Assert.Equal(1, ledger.Count);

        // Mismatched frameWidth/frameHeight fails closed with SessionChanged so clicks never land on stale geometry.
        var resizeEx = Assert.Throws<DesktopOperationException>(() =>
            injector.ExecuteManualInput(
                DesktopEnvelope.ToBodyElement(new
                {
                    kind = "click",
                    x = 100,
                    y = 100,
                    frameWidth = 1280,
                    frameHeight = 720,
                }),
                monitor));
        Assert.Equal(DesktopErrorCodes.SessionChanged, resizeEx.ErrorCode);

        // Partial frame dimension pair fails closed with RequestInvalid.
        var partialEx = Assert.Throws<DesktopOperationException>(() =>
            injector.ExecuteManualInput(
                DesktopEnvelope.ToBodyElement(new
                {
                    kind = "pointerMove",
                    x = 10,
                    y = 10,
                    frameWidth = 1920,
                }),
                monitor));
        Assert.Equal(DesktopErrorCodes.RequestInvalid, partialEx.ErrorCode);

        // Releasing all held inputs still clears buttons held via manualInput.
        injector.ReleaseAllHeldInputs();
        Assert.Empty(journal.HeldMouseButtons);
        Assert.Contains("mouse:Left:up", backend.Events);
        Assert.Equal(aiObs, ledger.Consume(aiObs, gen, 1, now).ObservationId);
    }
}
