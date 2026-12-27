using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Encoding;
using JTS.WindowsCompanion.Desktop.Input;
using JTS.WindowsCompanion.Desktop.UserSession;
using JTS.WindowsCompanion.Desktop.Wire;

namespace JTS.WindowsCompanion.Desktop;

/// <summary>
/// Full-duplex desktop-v1 session orchestrator wiring RPC dispatch (status, sessions, selectSession,
/// selectMonitor, observe, startStream, stopStream, streamFeedback, action, fillCredential, and
/// optional user operations) with pre-credit H.264 push streaming over DesktopPriorityChannel.
/// </summary>
public sealed class DesktopSessionOrchestrator : IAsyncDisposable, IDisposable
{
    private readonly SemaphoreSlim _rpcGate = new(1, 1);
    private readonly object _streamGate = new();
    private readonly DesktopPriorityChannel _channel;
    private readonly WindowsDesktopFollower _desktopFollower;
    private readonly IScreenCapturer _capturer;
    private readonly IJpegSnapshotEncoder _jpegEncoder;
    private readonly IH264VideoEncoder _h264Encoder;
    private readonly AdaptiveStreamController _streamController;
    private readonly ObservationLedger _observations;
    private readonly HeldInputJournal _heldInputs;
    private readonly WindowsInputInjector _inputInjector;
    private readonly IDesktopUserOperationsDispatcher? _userDispatcher;
    private readonly Func<DateTimeOffset> _clock;
    private readonly bool _ownsMediaResources;

    private CancellationTokenSource? _streamLoopCts;
    private Task? _streamLoopTask;
    private bool _streaming;
    private bool _disposed;

    public DesktopSessionOrchestrator(
        IScreenCapturer capturer,
        IJpegSnapshotEncoder jpegEncoder,
        IH264VideoEncoder h264Encoder,
        IDesktopEnvironmentProbe? environmentProbe = null,
        IInputSynthesisBackend? inputBackend = null,
        IDesktopUserOperationsDispatcher? userDispatcher = null,
        AdaptiveStreamController? streamController = null,
        ObservationLedger? observations = null,
        HeldInputJournal? heldInputs = null,
        Func<DateTimeOffset>? clock = null,
        int? initialSessionId = null,
        int priorityQueueCapacity = 64,
        bool ownsMediaResources = false)
    {
        _capturer = capturer ?? throw new ArgumentNullException(nameof(capturer));
        _jpegEncoder = jpegEncoder ?? throw new ArgumentNullException(nameof(jpegEncoder));
        _h264Encoder = h264Encoder ?? throw new ArgumentNullException(nameof(h264Encoder));
        _userDispatcher = userDispatcher;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _streamController = streamController ?? new AdaptiveStreamController(_clock());
        _observations = observations ?? new ObservationLedger();
        _heldInputs = heldInputs ?? new HeldInputJournal();
        _inputInjector = new WindowsInputInjector(_observations, _heldInputs, inputBackend);
        _ownsMediaResources = ownsMediaResources;

        _channel = new DesktopPriorityChannel(
            priorityQueueCapacity,
            onKeyframeRequired: () => _h264Encoder.RequestKeyframe());

        _desktopFollower = new WindowsDesktopFollower(
            environmentProbe,
            initialSessionId,
            onGenerationRotated: HandleGenerationRotated);

        var initialMonitors = _capturer.EnumerateMonitors();
        _ = _desktopFollower.Refresh(initialMonitors, _capturer.SelectedMonitor?.Id);
    }

    public DesktopPriorityChannel Channel => _channel;

    public WindowsDesktopFollower DesktopFollower => _desktopFollower;

    public AdaptiveStreamController StreamController => _streamController;

    public ObservationLedger Observations => _observations;

    public HeldInputJournal HeldInputs => _heldInputs;

    public Guid CurrentGeneration => _desktopFollower.Generation;

    public int CurrentSessionId => _desktopFollower.SessionId;

    public bool IsStreaming
    {
        get { lock (_streamGate) { return _streaming; } }
    }

    public bool IsActiveSessionBinding(Guid generation, int sessionId)
    {
        var snapshot = _desktopFollower.CurrentSnapshot;
        return snapshot.Generation == generation && snapshot.SessionId == sessionId;
    }

    /// <summary>
    /// Processes a single incoming request envelope and enqueues the correlated response (plus any
    /// state transition notification) into the high-priority RPC queue of <see cref="Channel"/>.
    /// Also returns the primary correlated response envelope for direct unit-test inspection.
    /// </summary>
    public async ValueTask<DesktopEnvelope> ProcessRequestAsync(
        DesktopEnvelope request,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(request);

        if (request.Kind != "request" || request.Id is null || string.IsNullOrEmpty(request.Operation))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Expected a correlated kind='request' envelope.");
        }

        if (request.Operation is "bindUserSession" || request.Operation.StartsWith("user.", StringComparison.Ordinal))
        {
            DesktopEnvelope userReply;
            if (_userDispatcher is null)
            {
                userReply = DesktopEnvelope.CreateErrorResponse(
                    request.Id,
                    request.Operation,
                    _desktopFollower.Generation,
                    _desktopFollower.SessionId,
                    DesktopErrorCodes.UserSessionUnavailable);
            }
            else
            {
                userReply = await _userDispatcher.DispatchAsync(request, cancellationToken).ConfigureAwait(false);
            }

            await _channel.EnqueuePriorityAsync(userReply, cancellationToken).ConfigureAwait(false);
            return userReply;
        }

        await _rpcGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var transition = RefreshDesktopState();
            if (transition.RotatedGeneration && transition.StateEnvelope is not null
                && !IsReadOnlySessionIndependentOperation(request.Operation))
            {
                await _channel.EnqueuePriorityAsync(transition.StateEnvelope, cancellationToken).ConfigureAwait(false);
            }

            DesktopEnvelope response;
            var startBackgroundStreamAfterEnqueue = false;

            try
            {
                RequireMatchingGenerationWhenNeeded(request);

                switch (request.Operation)
                {
                    case "status":
                    {
                        _streamController.RefreshLease(_clock());
                        var snap = _desktopFollower.CurrentSnapshot;
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            new DesktopWireStateEnvelopeBody(snap.ToWireStateObject()));
                        break;
                    }

                    case "sessions":
                    {
                        var sessions = _desktopFollower.EnumerateSessions();
                        var snap = _desktopFollower.CurrentSnapshot;
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            new
                            {
                                sessions,
                                state = snap.ToWireStateObject(),
                            });
                        break;
                    }

                    case "selectSession":
                    {
                        var targetSessionId = ReadRequiredInt32(request.Body, "sessionId");
                        await StopStreamCoreAsync().ConfigureAwait(false);
                        var monitors = _capturer.EnumerateMonitors();
                        var selected = _desktopFollower.SelectSession(targetSessionId, monitors, _capturer.SelectedMonitor?.Id);
                        var snap = selected.Snapshot;
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            new DesktopWireStateEnvelopeBody(snap.ToWireStateObject()));
                        break;
                    }

                    case "selectMonitor":
                    {
                        var monitorId = ReadRequiredString(request.Body, "monitorID", 128);
                        var chosen = _capturer.SelectMonitor(monitorId);
                        var monitors = _capturer.EnumerateMonitors();
                        var updated = _desktopFollower.Refresh(monitors, chosen.Id);
                        var snap = updated.Snapshot;
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            new DesktopWireStateEnvelopeBody(snap.ToWireStateObject()));
                        break;
                    }

                    case "observe":
                    {
                        _streamController.RefreshLease(_clock());
                        response = CaptureObserveSnapshot(request);
                        break;
                    }

                    case "startStream":
                    {
                        var requestedFps = ReadOptionalInt32(request.Body, "frameRate");
                        var now = _clock();
                        _streamController.ConfigureStream(requestedFps, now);
                        _h264Encoder.UpdateTargetBitrateAndFrameRate(
                            _streamController.TargetBitrateBps,
                            _streamController.TargetFrameRate);

                        await StopStreamLoopOnlyAsync().ConfigureAwait(false);
                        _channel.ResetVideoSlot();
                        _h264Encoder.RequestKeyframe();
                        SetStreamingFlag(true);

                        var snap = _desktopFollower.CurrentSnapshot;
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            new
                            {
                                streaming = true,
                                frameRate = _streamController.TargetFrameRate,
                                bitrateBps = _streamController.TargetBitrateBps,
                                state = snap.ToWireStateObject(),
                            });
                        // Correlated response MUST be enqueued BEFORE starting unsolicited stream frames.
                        startBackgroundStreamAfterEnqueue = true;
                        break;
                    }

                    case "stopStream":
                    {
                        // Stop capture and drain pending source frames BEFORE acknowledging.
                        await StopStreamCoreAsync().ConfigureAwait(false);
                        var snap = _desktopFollower.CurrentSnapshot;
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            new
                            {
                                streaming = false,
                                state = snap.ToWireStateObject(),
                            });
                        break;
                    }

                    case "streamFeedback":
                    {
                        var latencyMs = ReadRequiredInt64(request.Body, "deliveryLatencyMs");
                        var deliveredBytes = ReadRequiredInt64(request.Body, "deliveredBytes");
                        var (bitrate, fps) = _streamController.RecordFeedback(latencyMs, deliveredBytes, _clock());
                        _h264Encoder.UpdateTargetBitrateAndFrameRate(bitrate, fps);
                        var snap = _desktopFollower.CurrentSnapshot;
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            new
                            {
                                targetBitrateBps = bitrate,
                                targetFrameRate = fps,
                                state = snap.ToWireStateObject(),
                            });
                        break;
                    }

                    case "action":
                    {
                        var now = _clock();
                        _streamController.RefreshLease(now);
                        var snap = _desktopFollower.CurrentSnapshot;
                        var actionResult = _inputInjector.ExecuteAction(request.Body, snap.Generation, snap.SessionId, now);
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            actionResult);
                        break;
                    }

                    case "manualInput":
                    {
                        var now = _clock();
                        _streamController.RefreshLease(now);
                        var snap = _desktopFollower.CurrentSnapshot;
                        if (snap.Status == "unavailable")
                        {
                            throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "Desktop output is currently unavailable.");
                        }

                        var selectedMonitor = snap.Monitors.FirstOrDefault(m =>
                            string.Equals(m.Id, snap.SelectedMonitorId, StringComparison.Ordinal))
                            ?? snap.Monitors.FirstOrDefault()
                            ?? throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "No active monitor bounds available.");

                        var manualResult = _inputInjector.ExecuteManualInput(request.Body, selectedMonitor.Bounds);
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            manualResult);
                        break;
                    }

                    case "fillCredential":
                    {
                        var now = _clock();
                        _streamController.RefreshLease(now);
                        var snap = _desktopFollower.CurrentSnapshot;
                        var fillResult = _inputInjector.FillCredential(
                            request.Body,
                            snap.Generation,
                            snap.SessionId,
                            () => RefreshDesktopState().Snapshot.Desktop,
                            now);
                        response = DesktopEnvelope.CreateResponse(
                            request.Id,
                            request.Operation,
                            snap.Generation,
                            snap.SessionId,
                            fillResult);
                        break;
                    }

                    default:
                        throw new DesktopOperationException(
                            DesktopErrorCodes.OperationUnsupported,
                            $"Unsupported desktop operation '{request.Operation}'.");
                }
            }
            catch (DesktopOperationException ex)
            {
                var snap = _desktopFollower.CurrentSnapshot;
                response = DesktopEnvelope.CreateErrorResponse(
                    request.Id,
                    request.Operation,
                    snap.Generation,
                    snap.SessionId,
                    ex.ErrorCode);
            }

            await _channel.EnqueuePriorityAsync(response, cancellationToken).ConfigureAwait(false);
            if (startBackgroundStreamAfterEnqueue)
            {
                StartBackgroundStreamLoop();
            }

            return response;
        }
        finally
        {
            _rpcGate.Release();
        }
    }

    /// <summary>
    /// Executes one deterministic stream tick: checks the 30-second lease and desktop topology,
    /// acquires pre-encode capture credit (skipping encode if the single video slot is congested),
    /// captures and encodes one H.264 frame, and commits it to the video slot.
    /// </summary>
    public bool TryExecuteStreamTick()
    {
        if (_disposed || !IsStreaming)
        {
            return false;
        }

        var now = _clock();
        if (_streamController.IsLeaseExpired(now))
        {
            SetStreamingFlag(false);
            _channel.ResetVideoSlot();
            _inputInjector.ReleaseAllHeldInputs();
            return false;
        }

        var transition = RefreshDesktopState();
        if (transition.RotatedGeneration && transition.StateEnvelope is not null)
        {
            _ = _channel.TryEnqueuePriority(transition.StateEnvelope);
        }

        if (transition.Snapshot.Status == "unavailable")
        {
            var unavailableState = DesktopEnvelope.CreateState(
                transition.Snapshot.Generation,
                transition.Snapshot.SessionId,
                new DesktopWireStateEnvelopeBody(transition.Snapshot.ToWireStateObject()));
            _ = _channel.TryEnqueuePriority(unavailableState);
            return false;
        }

        if (!_channel.TryAcquireVideoCaptureCredit(out var credit))
        {
            // Congested: do NOT encode or drop P-frames; wait for writer to drain current slot.
            return false;
        }

        var encodedOccurred = false;
        try
        {
            if (credit.RequiresKeyframe)
            {
                _h264Encoder.RequestKeyframe();
            }

            var rawFrame = _capturer.CaptureFrame().EnsureEvenDimensions();
            var encoded = _h264Encoder.Encode(rawFrame);
            encodedOccurred = true;

            var postSnap = _desktopFollower.CurrentSnapshot;
            if (postSnap.Generation != transition.Snapshot.Generation || !IsStreaming)
            {
                credit.AbortAfterEncode();
                return false;
            }

            // Viewport stream observationIDs NEVER enter the actionable ObservationLedger (desktop-v1 spec).
            var frameBody = new Dictionary<string, object?>(StringComparer.Ordinal)
            {
                ["frameID"] = Guid.NewGuid().ToString("D"),
                ["observationID"] = Guid.NewGuid().ToString("D"),
                ["codec"] = "h264",
                ["width"] = encoded.Width,
                ["height"] = encoded.Height,
                ["originX"] = rawFrame.OriginX,
                ["originY"] = rawFrame.OriginY,
                ["dpiX"] = rawFrame.DpiX,
                ["dpiY"] = rawFrame.DpiY,
                ["capturedAt"] = FormatIso8601Utc(rawFrame.CapturedAt),
                ["state"] = postSnap.ToWireStateObject(),
            };

            var frameEnvelope = DesktopEnvelope.CreateFrame(
                id: null,
                operation: null,
                generation: postSnap.Generation,
                sessionId: postSnap.SessionId,
                body: frameBody,
                payloadBytes: encoded.AnnexBBytes);

            return credit.Commit(frameEnvelope, encoded.IsKeyframe);
        }
        catch
        {
            if (encodedOccurred)
            {
                credit.AbortAfterEncode();
            }
            else
            {
                credit.Dispose();
            }

            var snap = _desktopFollower.CurrentSnapshot;
            var errorState = snap with { Status = "unavailable", ErrorCode = DesktopErrorCodes.Unavailable };
            _ = _channel.TryEnqueuePriority(DesktopEnvelope.CreateState(
                errorState.Generation,
                errorState.SessionId,
                new DesktopWireStateEnvelopeBody(errorState.ToWireStateObject())));
            return false;
        }
    }

    public async Task RunSessionAsync(Stream transportStream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transportStream);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var writerTask = _channel.PumpToStreamAsync(transportStream, linked.Token);

        try
        {
            while (!linked.IsCancellationRequested)
            {
                var incoming = await DesktopEnvelopeWire.ReadAsync(transportStream, linked.Token).ConfigureAwait(false);
                if (incoming is null)
                {
                    break;
                }

                _ = await ProcessRequestAsync(incoming, linked.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            await DisconnectAsync().ConfigureAwait(false);
            _channel.Complete();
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

    public async ValueTask DisconnectAsync()
    {
        await StopStreamCoreAsync().ConfigureAwait(false);
        _observations.Clear();
        _inputInjector.ReleaseAllHeldInputs();
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        await DisconnectAsync().ConfigureAwait(false);
        Dispose();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CancellationTokenSource? cts;
        lock (_streamGate)
        {
            _streaming = false;
            cts = _streamLoopCts;
            _streamLoopCts = null;
        }

        cts?.Cancel();
        cts?.Dispose();

        _observations.Clear();
        _inputInjector.ReleaseAllHeldInputs();
        _channel.Dispose();
        _rpcGate.Dispose();

        if (_ownsMediaResources)
        {
            _h264Encoder.Dispose();
            _capturer.Dispose();
        }
    }

    private DesktopEnvelope CaptureObserveSnapshot(DesktopEnvelope request)
    {
        var retainObservation = true;
        if (request.Body.ValueKind == JsonValueKind.Object
            && request.Body.TryGetProperty("retainObservation", out var retainProp)
            && retainProp.ValueKind is JsonValueKind.True or JsonValueKind.False)
        {
            retainObservation = retainProp.GetBoolean();
        }

        var snap = _desktopFollower.CurrentSnapshot;
        if (snap.Status == "unavailable")
        {
            throw new DesktopOperationException(DesktopErrorCodes.Unavailable, "Desktop output is currently unavailable.");
        }

        // Uses independent WIC JPEG encoder without touching H.264 encoder state!
        var rawFrame = _capturer.CaptureFrame().EnsureEvenDimensions();
        var jpegBytes = _jpegEncoder.EncodeJpeg(rawFrame);

        var frameId = Guid.NewGuid();
        var observationId = Guid.NewGuid();
        var now = _clock();
        var capturedAt = Math.Abs((rawFrame.CapturedAt - now).TotalSeconds) <= 60
            ? rawFrame.CapturedAt
            : now;

        if (retainObservation)
        {
            _ = _observations.Record(
                observationId,
                frameId,
                snap.Generation,
                snap.SessionId,
                rawFrame.Bounds,
                now);
        }

        var body = new Dictionary<string, object?>(StringComparer.Ordinal)
        {
            ["frameID"] = frameId.ToString("D"),
            ["observationID"] = observationId.ToString("D"),
            ["codec"] = "jpeg",
            ["width"] = rawFrame.Width,
            ["height"] = rawFrame.Height,
            ["originX"] = rawFrame.OriginX,
            ["originY"] = rawFrame.OriginY,
            ["dpiX"] = rawFrame.DpiX,
            ["dpiY"] = rawFrame.DpiY,
            ["capturedAt"] = FormatIso8601Utc(capturedAt),
            ["state"] = snap.ToWireStateObject(),
        };

        return DesktopEnvelope.CreateFrame(
            id: request.Id,
            operation: "observe",
            generation: snap.Generation,
            sessionId: snap.SessionId,
            body: body,
            payloadBytes: jpegBytes);
    }

    private DesktopTransitionResult RefreshDesktopState()
    {
        var monitors = _capturer.EnumerateMonitors();
        return _desktopFollower.Refresh(monitors, _capturer.SelectedMonitor?.Id);
    }

    private void HandleGenerationRotated()
    {
        _observations.Clear();
        _inputInjector.ReleaseAllHeldInputs();
        _channel.ResetVideoSlot();
        _h264Encoder.Reset();
    }

    private void RequireMatchingGenerationWhenNeeded(DesktopEnvelope request)
    {
        if (IsReadOnlySessionIndependentOperation(request.Operation!))
        {
            return;
        }

        var snap = _desktopFollower.CurrentSnapshot;
        if (request.Generation != snap.Generation || request.SessionId != snap.SessionId)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.SessionChanged,
                "Request generation or sessionId does not match the active Windows desktop state.");
        }
    }

    private static bool IsReadOnlySessionIndependentOperation(string operation) =>
        operation is "status" or "observe" or "sessions";

    private void SetStreamingFlag(bool streaming)
    {
        lock (_streamGate)
        {
            _streaming = streaming;
        }

        _desktopFollower.SetStreaming(streaming);
    }

    private void StartBackgroundStreamLoop()
    {
        lock (_streamGate)
        {
            if (_disposed || !_streaming || _streamLoopTask is not null)
            {
                return;
            }

            var cts = new CancellationTokenSource();
            _streamLoopCts = cts;
            var token = cts.Token;
            _streamLoopTask = Task.Run(async () =>
            {
                try
                {
                    while (!token.IsCancellationRequested && IsStreaming)
                    {
                        var startedAt = Stopwatch.GetTimestamp();
                        var produced = TryExecuteStreamTick();
                        var interval = _streamController.FrameInterval;
                        var elapsed = Stopwatch.GetElapsedTime(startedAt);
                        var remaining = interval - elapsed;
                        if (produced)
                        {
                            if (remaining >= TimeSpan.FromMilliseconds(1))
                            {
                                await Task.Delay(remaining, token).ConfigureAwait(false);
                            }
                            else
                            {
                                await Task.Yield();
                            }
                        }
                        else
                        {
                            var backoff = remaining > TimeSpan.FromMilliseconds(4)
                                ? TimeSpan.FromMilliseconds(4)
                                : TimeSpan.FromMilliseconds(1);
                            await Task.Delay(backoff, token).ConfigureAwait(false);
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                }
            }, token);
        }
    }

    private async ValueTask StopStreamLoopOnlyAsync()
    {
        CancellationTokenSource? cts;
        Task? loopTask;
        lock (_streamGate)
        {
            cts = _streamLoopCts;
            loopTask = _streamLoopTask;
            _streamLoopCts = null;
            _streamLoopTask = null;
        }

        if (cts is not null)
        {
            await cts.CancelAsync().ConfigureAwait(false);
            cts.Dispose();
        }

        if (loopTask is not null)
        {
            try
            {
                await loopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    private async ValueTask StopStreamCoreAsync()
    {
        SetStreamingFlag(false);
        await StopStreamLoopOnlyAsync().ConfigureAwait(false);
        _channel.ResetVideoSlot();
    }

    private static string FormatIso8601Utc(DateTimeOffset timestamp) =>
        timestamp.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture);

    private static string ReadRequiredString(JsonElement body, string key, int maxLength)
    {
        if (body.ValueKind != JsonValueKind.Object
            || !body.TryGetProperty(key, out var prop)
            || prop.ValueKind != JsonValueKind.String
            || prop.GetString() is not { Length: > 0 } text
            || text.Length > maxLength
            || text.Contains('\0', StringComparison.Ordinal))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' is invalid.");
        }

        return text;
    }

    private static int ReadRequiredInt32(JsonElement body, string key)
    {
        if (body.ValueKind != JsonValueKind.Object
            || !body.TryGetProperty(key, out var prop)
            || prop.ValueKind != JsonValueKind.Number
            || !prop.TryGetInt32(out var val))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an integer.");
        }

        return val;
    }

    private static int? ReadOptionalInt32(JsonElement body, string key)
    {
        if (body.ValueKind != JsonValueKind.Object
            || !body.TryGetProperty(key, out var prop)
            || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt32(out var val))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an integer.");
        }

        return val;
    }

    private static long ReadRequiredInt64(JsonElement body, string key)
    {
        if (body.ValueKind != JsonValueKind.Object
            || !body.TryGetProperty(key, out var prop)
            || prop.ValueKind != JsonValueKind.Number
            || !prop.TryGetInt64(out var val))
        {
            throw new DesktopOperationException(DesktopErrorCodes.RequestInvalid, $"Property '{key}' must be an integer.");
        }

        return val;
    }
}
