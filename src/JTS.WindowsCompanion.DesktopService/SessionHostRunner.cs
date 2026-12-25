using System.Text.Json;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Encoding;
using JTS.WindowsCompanion.Desktop.Input;
using JTS.WindowsCompanion.Desktop.Wire;

namespace JTS.WindowsCompanion.DesktopService;

/// <summary>
/// Per-session host worker bridging the private --service &lt;-&gt; --session-host pipe to
/// <see cref="DesktopSessionOrchestrator"/>, plus explicit internal drain / flushHeldInput
/// and binding-verification control operations for disconnect and revocation cleanup.
/// </summary>
public sealed class SessionHostWorker
{
    public const string InternalDrainOperation = "internal.drain";
    public const string InternalFlushHeldInputOperation = "internal.flushHeldInput";
    public const string InternalVerifyBindingOperation = "internal.verifyBinding";

    private readonly SemaphoreSlim _controlGate = new(1, 1);
    private readonly DesktopSessionOrchestrator _orchestrator;
    private readonly IScreenCapturer _capturer;

    public SessionHostWorker(DesktopSessionOrchestrator orchestrator, IScreenCapturer capturer)
    {
        _orchestrator = orchestrator ?? throw new ArgumentNullException(nameof(orchestrator));
        _capturer = capturer ?? throw new ArgumentNullException(nameof(capturer));
    }

    public DesktopSessionOrchestrator Orchestrator => _orchestrator;

    public async Task RunAsync(Stream transportStream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transportStream);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var writerTask = _orchestrator.Channel.PumpToStreamAsync(transportStream, linked.Token);

        try
        {
            while (!linked.IsCancellationRequested)
            {
                var incoming = await DesktopEnvelopeWire.ReadAsync(transportStream, linked.Token).ConfigureAwait(false);
                if (incoming is null)
                {
                    break;
                }

                await DispatchIncomingAsync(incoming, linked.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            await _orchestrator.DisconnectAsync().ConfigureAwait(false);
            _orchestrator.Channel.Complete();
            await linked.CancelAsync().ConfigureAwait(false);
            try
            {
                await writerTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    private async Task DispatchIncomingAsync(DesktopEnvelope incoming, CancellationToken cancellationToken)
    {
        await _controlGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (incoming.Kind == "request" && incoming.Id is not null)
            {
                if (incoming.Operation is InternalDrainOperation or InternalFlushHeldInputOperation)
                {
                    await _orchestrator.DisconnectAsync().ConfigureAwait(false);
                    var reply = DesktopEnvelope.CreateResponse(
                        incoming.Id,
                        incoming.Operation,
                        _orchestrator.CurrentGeneration,
                        _orchestrator.CurrentSessionId,
                        new { drained = true });
                    await _orchestrator.Channel.EnqueuePriorityAsync(reply, cancellationToken).ConfigureAwait(false);
                    return;
                }

                if (incoming.Operation == InternalVerifyBindingOperation)
                {
                    var transition = _orchestrator.DesktopFollower.Refresh(
                        _capturer.EnumerateMonitors(),
                        _capturer.SelectedMonitor?.Id,
                        bindCallingThread: true);

                    if (transition.RotatedGeneration && transition.StateEnvelope is not null)
                    {
                        await _orchestrator.Channel.EnqueuePriorityAsync(transition.StateEnvelope, cancellationToken).ConfigureAwait(false);
                    }

                    var valid = TryReadVerifyArguments(incoming.Body, out var requestedGen, out var requestedSessionId)
                        && _orchestrator.IsActiveSessionBinding(requestedGen, requestedSessionId);

                    var snap = transition.Snapshot;
                    var reply = DesktopEnvelope.CreateResponse(
                        incoming.Id,
                        InternalVerifyBindingOperation,
                        snap.Generation,
                        snap.SessionId,
                        new
                        {
                            valid,
                            currentGeneration = snap.Generation.ToString("D"),
                            currentSessionId = snap.SessionId,
                            status = snap.Status,
                            desktop = snap.Desktop,
                        });
                    await _orchestrator.Channel.EnqueuePriorityAsync(reply, cancellationToken).ConfigureAwait(false);
                    return;
                }
            }

            _ = await _orchestrator.ProcessRequestAsync(incoming, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            _controlGate.Release();
        }
    }

    private static bool TryReadVerifyArguments(JsonElement body, out Guid generation, out int sessionId)
    {
        generation = Guid.Empty;
        sessionId = -1;

        if (body.ValueKind != JsonValueKind.Object
            || !body.TryGetProperty("generation", out var genProp)
            || genProp.ValueKind != JsonValueKind.String
            || !DesktopEnvelopeWire.TryParseLowercaseUuid(genProp.GetString(), out generation)
            || generation == Guid.Empty
            || !body.TryGetProperty("sessionId", out var sidProp)
            || sidProp.ValueKind != JsonValueKind.Number
            || !sidProp.TryGetInt32(out sessionId))
        {
            return false;
        }

        return true;
    }
}

internal static class SessionHostRunner
{
    public static async Task<int> RunAsync(DesktopServiceLaunchOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Mode != DesktopServiceMode.SessionHost
            || string.IsNullOrEmpty(options.PipeName)
            || options.SessionId is not { } targetSessionId
            || targetSessionId < 1)
        {
            throw new ArgumentException("Invalid --session-host launch options.", nameof(options));
        }

        // Hard verify --session-host runs as LocalSystem inside the exact target interactive session.
        Win32TokenHelpers.RequireLocalSystemServiceIdentity();
        var actualSessionId = Win32TokenHelpers.GetCurrentProcessSessionId();
        if (actualSessionId != targetSessionId)
        {
            throw new UnauthorizedAccessException("DESKTOP_SESSION_HOST_SESSION_MISMATCH");
        }

        using var pipe = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
            options.PipeName,
            TimeSpan.FromSeconds(10),
            expectedServerProcessId: null,
            cancellationToken).ConfigureAwait(false);

        var probe = new ThreadBindingDesktopEnvironmentProbe(Win32DesktopEnvironmentProbe.Instance, targetSessionId);
        var captureFollower = new WindowsDesktopFollower(probe, initialSessionId: targetSessionId);
        using var capturer = new DxgiAndGdiScreenCapturer(captureFollower, preferDxgi: true);
        var jpegEncoder = new WicJpegSnapshotEncoder();
        using var h264Encoder = new MediaFoundationH264Encoder(preferHardwareMft: true);
        var inputBackend = new SessionBoundWin32InputBackend(probe, targetSessionId);

        await using var orchestrator = new DesktopSessionOrchestrator(
            capturer,
            jpegEncoder,
            h264Encoder,
            environmentProbe: probe,
            inputBackend: inputBackend,
            initialSessionId: targetSessionId,
            ownsMediaResources: false);

        var worker = new SessionHostWorker(orchestrator, capturer);
        await worker.RunAsync(pipe, cancellationToken).ConfigureAwait(false);
        return 0;
    }

    /// <summary>
    /// Ensures every desktop probe inside --session-host dynamically switches the calling thread's
    /// Win32 desktop (SetThreadDesktop) across Default, Winlogon, and UAC Secure desktops.
    /// </summary>
    private sealed class ThreadBindingDesktopEnvironmentProbe(IDesktopEnvironmentProbe inner, int boundSessionId) : IDesktopEnvironmentProbe
    {
        public int GetActiveConsoleSessionId() => inner.GetActiveConsoleSessionId();

        public IReadOnlyList<DesktopSessionSummary> EnumerateSessions() => inner.EnumerateSessions();

        public DesktopEnvironmentSample ProbeInputDesktop(int sessionId, bool bindCallingThread) =>
            inner.ProbeInputDesktop(sessionId, bindCallingThread: bindCallingThread || sessionId == boundSessionId);
    }

    private sealed class SessionBoundWin32InputBackend : IInputSynthesisBackend
    {
        private readonly IDesktopEnvironmentProbe _probe;
        private readonly int _sessionId;
        private readonly Win32InputSynthesisBackend _inner;

        public SessionBoundWin32InputBackend(IDesktopEnvironmentProbe probe, int sessionId)
        {
            _probe = probe;
            _sessionId = sessionId;
            _inner = new Win32InputSynthesisBackend();
        }

        public DesktopMonitorBounds GetVirtualScreenBounds()
        {
            BindToInputDesktop();
            return _inner.GetVirtualScreenBounds();
        }

        public void BindToInputDesktop() =>
            _ = _probe.ProbeInputDesktop(_sessionId, bindCallingThread: true);

        public void SendMouseMoveNormalized(int normalizedX, int normalizedY) =>
            _inner.SendMouseMoveNormalized(normalizedX, normalizedY);

        public void SendMouseButton(DesktopMouseButton button, bool pressed) =>
            _inner.SendMouseButton(button, pressed);

        public void SendMouseWheel(int delta) =>
            _inner.SendMouseWheel(delta);

        public void SendVirtualKey(ushort virtualKey, bool pressed) =>
            _inner.SendVirtualKey(virtualKey, pressed);

        public void SendUnicodeCharacters(ReadOnlySpan<char> utf16Units) =>
            _inner.SendUnicodeCharacters(utf16Units);

        public void SendSecureAttentionSequence() =>
            _inner.SendSecureAttentionSequence();
    }
}
