using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Text.Json;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Wire;
using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.DesktopService;

public sealed record DesktopBrokerServiceOptions(
    string AuthoritySid,
    string PipeName = DesktopServiceArguments.DefaultBrokerPipeName,
    string? SharedRootPath = null,
    string ServerOwnerSid = DesktopNamedPipeSecurity.LocalSystemSid,
    int MaxPipeInstances = 32);

/// <summary>
/// Session 0 Named Pipe Broker (\\.\pipe\JTSCompanionDesktopBroker25) accepting verified connections
/// from JTSCompanionAuthority25, routing primary desktop envelopes to per-session --session-host
/// processes, routing secondary bindUserSession / user.* envelopes to WTSQueryUserToken --user-agent
/// processes, and executing atomic revokeAndDrain teardown before acknowledging revocation.
/// </summary>
public sealed class DesktopBrokerServiceHost : IAsyncDisposable
{
    private const int MaximumConcurrentPipesPerOwner = 8;
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan InternalControlTimeout = TimeSpan.FromSeconds(5);

    private readonly DesktopBrokerServiceOptions _options;
    private readonly string _brokerPipeSddl;
    private readonly string _sharedRootPath;
    private readonly IDesktopBrokerCallerVerifier _callerVerifier;
    private readonly IDesktopEnvironmentProbe _environmentProbe;
    private readonly IDesktopChildProcessLauncher _childLauncher;
    private readonly ISelfUpdateBrokerHandler? _selfUpdateHandler;

    private readonly SemaphoreSlim _topologyGate = new(1, 1);
    private readonly SemaphoreSlim _pairingPromptGate = new(1, 1);
    private readonly ConcurrentDictionary<Guid, BrokerClientSession> _clientSessions = new();
    private readonly ConcurrentDictionary<Guid, Task> _connectionTasks = new();
    private readonly Dictionary<int, SupervisedSessionHostProxy> _sessionHosts = new();
    private readonly Dictionary<(string OwnerDeviceId, int SessionId), SupervisedUserAgentProxy> _userAgents = new();

    private string? _activePrimaryOwnerId;
    private int? _selectedWindowsSessionId;
    private bool _disposed;

    public DesktopBrokerServiceHost(
        DesktopBrokerServiceOptions options,
        IDesktopBrokerCallerVerifier callerVerifier,
        IDesktopEnvironmentProbe environmentProbe,
        IDesktopChildProcessLauncher childLauncher,
        ISelfUpdateBrokerHandler? selfUpdateHandler = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!DesktopServiceArguments.IsSafeLocalPipeName(options.PipeName))
        {
            throw new ArgumentException("Invalid broker pipe name.", nameof(options));
        }

        if (options.MaxPipeInstances is < 2 or > 254)
        {
            throw new ArgumentOutOfRangeException(nameof(options), "MaxPipeInstances must be 2..254.");
        }

        _options = options;
        _brokerPipeSddl = DesktopNamedPipeSecurity.BuildBrokerPipeSddl(options.AuthoritySid, options.ServerOwnerSid);
        _sharedRootPath = string.IsNullOrWhiteSpace(options.SharedRootPath)
            ? DesktopAuthorityConfig.GetDefaultSharedRootPath()
            : Path.GetFullPath(options.SharedRootPath);
        _callerVerifier = callerVerifier ?? throw new ArgumentNullException(nameof(callerVerifier));
        _environmentProbe = environmentProbe ?? throw new ArgumentNullException(nameof(environmentProbe));
        _childLauncher = childLauncher ?? throw new ArgumentNullException(nameof(childLauncher));
        _selfUpdateHandler = selfUpdateHandler;
    }

    public string PipeName => _options.PipeName;

    public string BrokerPipeSddl => _brokerPipeSddl;

    public Task RunAsync(CancellationToken cancellationToken) =>
        RunAsync(onListeningReady: null, cancellationToken);

    public async Task RunAsync(Action? onListeningReady, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        // Hold at least one live server instance continuously from firstInstance=true creation until shutdown
        // so the pipe name can never drop to zero handles or be squatted between client connections.
        var listeningPipe = DesktopNamedPipeSecurity.CreateProtectedPipeServer(
            _options.PipeName,
            _brokerPipeSddl,
            _options.MaxPipeInstances,
            firstInstance: true);

        onListeningReady?.Invoke();

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await listeningPipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);
                var connectedPipe = listeningPipe;

                // Pre-create the next server instance BEFORE handing off connectedPipe so handle count stays >= 1.
                listeningPipe = DesktopNamedPipeSecurity.CreateProtectedPipeServer(
                    _options.PipeName,
                    _brokerPipeSddl,
                    _options.MaxPipeInstances,
                    firstInstance: false);

                var taskId = Guid.NewGuid();
                var connectionTask = Task.Run(async () =>
                {
                    try
                    {
                        await HandleConnectedPipeAsync(connectedPipe, cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        _ = _connectionTasks.TryRemove(taskId, out _);
                    }
                }, CancellationToken.None);

                _connectionTasks[taskId] = connectionTask;
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
        finally
        {
            listeningPipe.Dispose();
            await ShutdownAllAsync().ConfigureAwait(false);
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        await ShutdownAllAsync().ConfigureAwait(false);
        _pairingPromptGate.Dispose();
        _topologyGate.Dispose();
    }

    private async Task HandleConnectedPipeAsync(NamedPipeServerStream pipe, CancellationToken serverStoppingToken)
    {
        await using (pipe.ConfigureAwait(false))
        {
            byte[] rawHandshake;
            DesktopBrokerHandshakeRequest handshake;

            using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken))
            {
                handshakeCts.CancelAfter(HandshakeTimeout);
                try
                {
                    // 1. Read bounded initial frame (<= 16 KiB) BEFORE caller verification or JSON parsing.
                    rawHandshake = await DesktopBrokerWire.ReadBoundedFrameAsync(pipe, handshakeCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (serverStoppingToken.IsCancellationRequested)
                {
                    return;
                }
                catch
                {
                    await TryWriteTerminalBrokerReplyAsync(
                        pipe,
                        DesktopBrokerHandshakeResponse.Failure(DesktopBrokerErrorCodes.RequestInvalid),
                        serverStoppingToken).ConfigureAwait(false);
                    return;
                }

                // 2. Verify connecting client matches live SCM JTSCompanionAuthority25 PID & signed executable.
                try
                {
                    _callerVerifier.VerifyCaller(pipe);
                }
                catch
                {
                    await TryWriteTerminalBrokerReplyAsync(
                        pipe,
                        DesktopBrokerHandshakeResponse.Failure(DesktopBrokerErrorCodes.Unauthorized),
                        serverStoppingToken).ConfigureAwait(false);
                    return;
                }

                // 3. Strictly parse handshake command JSON.
                try
                {
                    handshake = DesktopBrokerWire.ParseRequest(rawHandshake);
                }
                catch (DesktopProtocolException ex)
                {
                    await TryWriteTerminalBrokerReplyAsync(
                        pipe,
                        DesktopBrokerHandshakeResponse.Failure(ex.ErrorCode),
                        serverStoppingToken).ConfigureAwait(false);
                    return;
                }
                catch
                {
                    await TryWriteTerminalBrokerReplyAsync(
                        pipe,
                        DesktopBrokerHandshakeResponse.Failure(DesktopBrokerErrorCodes.RequestInvalid),
                        serverStoppingToken).ConfigureAwait(false);
                    return;
                }
            }

            if (handshake.Command == DesktopBrokerWire.RevokeAndDrainCommand && handshake.RevokeAndDrain is not null)
            {
                await ExecuteRevokeAndDrainAsync(
                    handshake.RevokeAndDrain.OwnerDeviceId,
                    handshake.RevokeAndDrain.PairingId,
                    serverStoppingToken).ConfigureAwait(false);

                await TryWriteTerminalBrokerReplyAsync(
                    pipe,
                    DesktopBrokerHandshakeResponse.Success(),
                    serverStoppingToken).ConfigureAwait(false);
                return;
            }

            if (handshake.Command == DesktopBrokerWire.OpenSessionCommand && handshake.OpenSession is not null)
            {
                await ServeOpenSessionAsync(pipe, handshake.OpenSession, serverStoppingToken).ConfigureAwait(false);
                return;
            }

            if (handshake.Command == DesktopBrokerWire.PromptDirectPairingCommand && handshake.PromptDirectPairing is not null)
            {
                await ServePromptDirectPairingAsync(pipe, handshake.PromptDirectPairing, serverStoppingToken).ConfigureAwait(false);
                return;
            }

            if (handshake.Command is DesktopBrokerWire.UpdateCheckCommand or DesktopBrokerWire.UpdateApplyCommand)
            {
                await ServeSelfUpdateCommandAsync(pipe, handshake.Command, serverStoppingToken).ConfigureAwait(false);
            }
        }
    }

    private async Task ServeSelfUpdateCommandAsync(
        NamedPipeServerStream pipe,
        string command,
        CancellationToken serverStoppingToken)
    {
        if (_selfUpdateHandler is null)
        {
            await TryWriteTerminalBrokerReplyAsync(
                pipe,
                DesktopBrokerHandshakeResponse.Failure(SelfUpdateErrorCodes.Unavailable),
                serverStoppingToken).ConfigureAwait(false);
            return;
        }

        SelfUpdateStatusSnapshot snapshot;
        try
        {
            using var opCts = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
            opCts.CancelAfter(TimeSpan.FromSeconds(14));
            snapshot = command == DesktopBrokerWire.UpdateApplyCommand
                ? await _selfUpdateHandler.StartApplyAsync(opCts.Token).ConfigureAwait(false)
                : await _selfUpdateHandler.CheckAsync(opCts.Token).ConfigureAwait(false);
        }
        catch (SelfUpdateException ex)
        {
            await TryWriteTerminalBrokerReplyAsync(
                pipe,
                DesktopBrokerHandshakeResponse.Failure(ex.Code),
                serverStoppingToken).ConfigureAwait(false);
            return;
        }
        catch (OperationCanceledException) when (serverStoppingToken.IsCancellationRequested)
        {
            return;
        }
        catch
        {
            await TryWriteTerminalBrokerReplyAsync(
                pipe,
                DesktopBrokerHandshakeResponse.Failure(SelfUpdateErrorCodes.ApplyFailed),
                serverStoppingToken).ConfigureAwait(false);
            return;
        }

        try
        {
            using var replyTimeout = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
            replyTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            await DesktopBrokerWire.WriteResponseAsync(pipe, DesktopBrokerHandshakeResponse.Success(), replyTimeout.Token).ConfigureAwait(false);
            await DesktopBrokerWire.WriteUpdateStatusResponseAsync(pipe, snapshot, replyTimeout.Token).ConfigureAwait(false);

            using var eofWait = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
            eofWait.CancelAfter(TimeSpan.FromSeconds(2));
            var probe = new byte[1];
            _ = await pipe.ReadAsync(probe, eofWait.Token).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async Task ServePromptDirectPairingAsync(
        NamedPipeServerStream pipe,
        DesktopBrokerPromptDirectPairingRequest promptRequest,
        CancellationToken serverStoppingToken)
    {
        try
        {
            await DesktopBrokerWire.WriteResponseAsync(
                pipe,
                DesktopBrokerHandshakeResponse.Success(),
                serverStoppingToken).ConfigureAwait(false);
        }
        catch
        {
            return;
        }

        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (promptRequest.ExpiresAtUnixSeconds <= nowUnix)
        {
            await TryWriteTerminalDecisionReplyAsync(pipe, DesktopBrokerWire.DecisionExpired, serverStoppingToken).ConfigureAwait(false);
            return;
        }

        int? targetSessionId;
        await _topologyGate.WaitAsync(serverStoppingToken).ConfigureAwait(false);
        try
        {
            var consoleId = _environmentProbe.GetActiveConsoleSessionId();
            var sessions = _environmentProbe.EnumerateSessions();
            if (consoleId >= 1 && (sessions.Count == 0 || sessions.Any(s => s.SessionId == consoleId)))
            {
                targetSessionId = consoleId;
            }
            else
            {
                targetSessionId = sessions.FirstOrDefault(s => s.SessionId >= 1)?.SessionId
                    ?? (consoleId >= 1 ? consoleId : null);
            }
        }
        finally
        {
            _topologyGate.Release();
        }

        if (targetSessionId is null || targetSessionId.Value < 1)
        {
            await TryWriteTerminalDecisionReplyAsync(pipe, DesktopBrokerWire.DecisionUnavailable, serverStoppingToken).ConfigureAwait(false);
            return;
        }

        var remainingSeconds = Math.Clamp(promptRequest.ExpiresAtUnixSeconds - DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 2, 1L, 600L);
        using var promptCts = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
        promptCts.CancelAfter(TimeSpan.FromSeconds(remainingSeconds));

        var acquiredPromptGate = false;
        try
        {
            acquiredPromptGate = await _pairingPromptGate.WaitAsync(TimeSpan.FromSeconds(2), promptCts.Token).ConfigureAwait(false);
            if (!acquiredPromptGate)
            {
                await TryWriteTerminalDecisionReplyAsync(pipe, DesktopBrokerWire.DecisionUnavailable, serverStoppingToken).ConfigureAwait(false);
                return;
            }

            // Watch client pipe for disconnect/EOF so cancelling in AuthorityService (e.g. approved via SetupWindow
            // or revoked) immediately cancels promptCts and closes the desktop popup window!
            var disconnectMonitorTask = MonitorPipeDisconnectAsync(pipe, promptCts);
            string decision;
            try
            {
                decision = await _childLauncher.RunPairingPromptAsync(
                    targetSessionId.Value,
                    promptRequest,
                    promptCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                if (!pipe.IsConnected || serverStoppingToken.IsCancellationRequested)
                    return;

                decision = DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= promptRequest.ExpiresAtUnixSeconds
                    ? DesktopBrokerWire.DecisionExpired
                    : DesktopBrokerWire.DecisionUnavailable;
            }
            finally
            {
                try { await promptCts.CancelAsync().ConfigureAwait(false); } catch { }
                try { await disconnectMonitorTask.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false); } catch { }
            }

            if (!DesktopBrokerWire.IsValidPromptDecision(decision))
                decision = DesktopBrokerWire.DecisionUnavailable;

            if (pipe.IsConnected && !serverStoppingToken.IsCancellationRequested)
            {
                await TryWriteTerminalDecisionReplyAsync(pipe, decision, serverStoppingToken).ConfigureAwait(false);
            }
        }
        finally
        {
            if (acquiredPromptGate)
                _pairingPromptGate.Release();
        }
    }

    private static async Task MonitorPipeDisconnectAsync(NamedPipeServerStream pipe, CancellationTokenSource cancelOnDisconnect)
    {
        var probe = new byte[1];
        try
        {
            while (!cancelOnDisconnect.IsCancellationRequested && pipe.IsConnected)
            {
                var read = await pipe.ReadAsync(probe, cancelOnDisconnect.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    await cancelOnDisconnect.CancelAsync().ConfigureAwait(false);
                    return;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch
        {
            try { await cancelOnDisconnect.CancelAsync().ConfigureAwait(false); } catch { }
        }
    }

    private static async Task TryWriteTerminalDecisionReplyAsync(
        NamedPipeServerStream pipe,
        string decision,
        CancellationToken serverStoppingToken)
    {
        try
        {
            using var replyTimeout = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
            replyTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            await DesktopBrokerWire.WritePromptDecisionResponseAsync(pipe, decision, replyTimeout.Token).ConfigureAwait(false);

            using var eofWait = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
            eofWait.CancelAfter(TimeSpan.FromSeconds(2));
            var probe = new byte[1];
            _ = await pipe.ReadAsync(probe, eofWait.Token).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private async Task ServeOpenSessionAsync(
        NamedPipeServerStream pipe,
        DesktopBrokerOpenSessionRequest openRequest,
        CancellationToken serverStoppingToken)
    {
        using var clientSession = new BrokerClientSession(pipe, openRequest, serverStoppingToken);

        await _topologyGate.WaitAsync(serverStoppingToken).ConfigureAwait(false);
        try
        {
            var ownerCount = _clientSessions.Values.Count(s =>
                string.Equals(s.Request.OwnerDeviceId, openRequest.OwnerDeviceId, StringComparison.Ordinal));
            if (ownerCount >= MaximumConcurrentPipesPerOwner)
            {
                await TryWriteTerminalBrokerReplyAsync(
                    pipe,
                    DesktopBrokerHandshakeResponse.Failure(DesktopBrokerErrorCodes.Busy),
                    serverStoppingToken).ConfigureAwait(false);
                return;
            }

            _clientSessions[clientSession.ConnectionId] = clientSession;
        }
        finally
        {
            _topologyGate.Release();
        }

        var completionTcs = clientSession.Completion;
        try
        {
            await DesktopBrokerWire.WriteResponseAsync(
                pipe,
                DesktopBrokerHandshakeResponse.Success(),
                clientSession.Token).ConfigureAwait(false);

            while (!clientSession.Token.IsCancellationRequested)
            {
                DesktopEnvelope? incoming;
                try
                {
                    incoming = await DesktopEnvelopeWire.ReadAsync(pipe, clientSession.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (clientSession.Token.IsCancellationRequested)
                {
                    break;
                }
                catch (IOException) when (clientSession.Token.IsCancellationRequested)
                {
                    break;
                }

                if (incoming is null)
                {
                    break;
                }

                await RouteIncomingEnvelopeAsync(clientSession, incoming, clientSession.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (clientSession.Token.IsCancellationRequested)
        {
        }
        catch (IOException)
        {
        }
        catch (ObjectDisposedException)
        {
        }
        finally
        {
            await CleanupDisconnectedClientSessionAsync(clientSession).ConfigureAwait(false);
            _ = _clientSessions.TryRemove(clientSession.ConnectionId, out _);
            completionTcs.TrySetResult();
        }
    }

    private async Task RouteIncomingEnvelopeAsync(
        BrokerClientSession clientSession,
        DesktopEnvelope incoming,
        CancellationToken cancellationToken)
    {
        if (incoming.Kind != "request" || incoming.Id is null || string.IsNullOrEmpty(incoming.Operation))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Broker expects correlated kind='request' envelopes.");
        }

        // Forbid external callers from invoking internal --service <-> --session-host control commands!
        if (incoming.Operation.StartsWith("internal.", StringComparison.Ordinal))
        {
            var unsupported = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.OperationUnsupported);
            await clientSession.WriteEnvelopeAsync(unsupported, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (incoming.Operation == "bindUserSession"
            || incoming.Operation.StartsWith("user.", StringComparison.Ordinal))
        {
            await HandleUserLaneEnvelopeAsync(clientSession, incoming, cancellationToken).ConfigureAwait(false);
            return;
        }

        await HandlePrimaryLaneEnvelopeAsync(clientSession, incoming, cancellationToken).ConfigureAwait(false);
    }

    private async Task HandlePrimaryLaneEnvelopeAsync(
        BrokerClientSession clientSession,
        DesktopEnvelope incoming,
        CancellationToken cancellationToken)
    {
        if (clientSession.Role == BrokerLaneRole.UserSession)
        {
            var roleErr = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.OperationUnsupported);
            await clientSession.WriteEnvelopeAsync(roleErr, cancellationToken).ConfigureAwait(false);
            return;
        }

        SupervisedSessionHostProxy? targetHost = null;
        DesktopEnvelope? directBrokerReply = null;

        await _topologyGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_activePrimaryOwnerId is not null
                && !string.Equals(_activePrimaryOwnerId, clientSession.Request.OwnerDeviceId, StringComparison.Ordinal))
            {
                directBrokerReply = DesktopEnvelope.CreateErrorResponse(
                    incoming.Id,
                    incoming.Operation,
                    incoming.Generation,
                    incoming.SessionId,
                    DesktopErrorCodes.Busy);
            }
            else
            {
                _activePrimaryOwnerId = clientSession.Request.OwnerDeviceId;
                clientSession.Role = BrokerLaneRole.Primary;

                try
                {
                    if (incoming.Operation == "selectSession")
                    {
                        directBrokerReply = await HandleSelectSessionLockedAsync(clientSession, incoming, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        var targetSessionId = ResolveOrSelectInitialSessionIdLocked();
                        if (targetSessionId is null)
                        {
                            directBrokerReply = BuildNoInteractiveSessionReply(incoming);
                        }
                        else
                        {
                            targetHost = await GetOrLaunchSessionHostLockedAsync(targetSessionId.Value, cancellationToken).ConfigureAwait(false);
                            clientSession.ActiveSessionId = targetSessionId.Value;

                            if (incoming.Operation == "sessions")
                            {
                                directBrokerReply = await BuildSessionsReplyLockedAsync(targetHost, incoming, cancellationToken).ConfigureAwait(false);
                            }
                            else if (incoming.Operation == "startStream")
                            {
                                targetHost.StreamingSubscriber = clientSession;
                            }
                            else if (incoming.Operation == "stopStream" && ReferenceEquals(targetHost.StreamingSubscriber, clientSession))
                            {
                                targetHost.StreamingSubscriber = null;
                            }
                        }
                    }
                }
                catch (DesktopOperationException ex)
                {
                    targetHost = null;
                    directBrokerReply = DesktopEnvelope.CreateErrorResponse(
                        incoming.Id,
                        incoming.Operation,
                        incoming.Generation,
                        incoming.SessionId,
                        ex.ErrorCode);
                }
            }
        }
        finally
        {
            _topologyGate.Release();
        }

        if (directBrokerReply is not null)
        {
            await clientSession.WriteEnvelopeAsync(directBrokerReply, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (targetHost is not null)
        {
            await targetHost.ForwardPrimaryRequestAsync(clientSession, incoming, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task<DesktopEnvelope> BuildSessionsReplyLockedAsync(
        SupervisedSessionHostProxy host,
        DesktopEnvelope incoming,
        CancellationToken cancellationToken)
    {
        var enumeratedSessions = _environmentProbe.EnumerateSessions();
        var statusProbeId = Guid.NewGuid().ToString("D");
        var statusReply = await host.SendInternalRequestAsync(
            DesktopEnvelope.CreateRequest(statusProbeId, "status", incoming.Generation, incoming.SessionId),
            cancellationToken).ConfigureAwait(false);

        JsonElement stateElement;
        if (statusReply.Body.ValueKind == JsonValueKind.Object
            && statusReply.Body.TryGetProperty("state", out var s))
        {
            stateElement = s.Clone();
        }
        else
        {
            stateElement = DesktopEnvelope.ToBodyElement(
                new DesktopWireStateObject(
                    Status: "unavailable",
                    Desktop: "unavailable",
                    SelectedMonitorId: null,
                    Monitors: [],
                    Streaming: false,
                    Capabilities: new DesktopCapabilitiesInfo(),
                    ErrorCode: DesktopErrorCodes.Unavailable));
        }

        return DesktopEnvelope.CreateResponse(
            incoming.Id,
            "sessions",
            statusReply.Generation,
            statusReply.SessionId,
            new
            {
                sessions = enumeratedSessions,
                state = stateElement,
            });
    }

    private async Task<DesktopEnvelope> HandleSelectSessionLockedAsync(
        BrokerClientSession clientSession,
        DesktopEnvelope incoming,
        CancellationToken cancellationToken)
    {
        if (incoming.Body.ValueKind != JsonValueKind.Object
            || !incoming.Body.TryGetProperty("sessionId", out var sidProp)
            || !TryReadExactInt32(sidProp, out var targetSessionId))
        {
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "selectSession",
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.RequestInvalid);
        }

        var currentSessionId = ResolveOrSelectInitialSessionIdLocked();
        if (currentSessionId is not null)
        {
            var currentHost = await GetOrLaunchSessionHostLockedAsync(currentSessionId.Value, cancellationToken).ConfigureAwait(false);
            var verify = await currentHost.VerifyBindingAsync(incoming.Generation, incoming.SessionId, cancellationToken).ConfigureAwait(false);
            if (!verify.IsValid)
            {
                return DesktopEnvelope.CreateErrorResponse(
                    incoming.Id,
                    "selectSession",
                    verify.CurrentGeneration,
                    verify.CurrentSessionId,
                    DesktopErrorCodes.SessionChanged);
            }
        }

        var availableSessions = _environmentProbe.EnumerateSessions();
        if (targetSessionId < 1 || availableSessions.All(s => s.SessionId != targetSessionId))
        {
            var fallbackGen = currentSessionId.HasValue && _sessionHosts.TryGetValue(currentSessionId.Value, out var h)
                ? h.LatestGeneration
                : incoming.Generation;
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "selectSession",
                fallbackGen,
                currentSessionId ?? incoming.SessionId,
                DesktopErrorCodes.SessionNotFound);
        }

        var nextHost = await GetOrLaunchSessionHostLockedAsync(targetSessionId, cancellationToken).ConfigureAwait(false);

        if (currentSessionId.HasValue && _sessionHosts.TryGetValue(currentSessionId.Value, out var previousHost))
        {
            await previousHost.DrainAsync(cancellationToken).ConfigureAwait(false);
            if (currentSessionId.Value != targetSessionId)
            {
                await TerminateUserAgentsForOwnerAndSessionLockedAsync(
                    clientSession.Request.OwnerDeviceId,
                    currentSessionId.Value).ConfigureAwait(false);
            }
        }

        _selectedWindowsSessionId = targetSessionId;
        clientSession.ActiveSessionId = targetSessionId;

        if (currentSessionId == targetSessionId)
        {
            var sameHostReply = await nextHost.SendInternalRequestAsync(
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "selectSession",
                    incoming.Generation,
                    incoming.SessionId,
                    new { sessionId = targetSessionId }),
                cancellationToken).ConfigureAwait(false);

            return new DesktopEnvelope(
                kind: "response",
                id: incoming.Id,
                operation: "selectSession",
                generation: sameHostReply.Generation,
                sessionId: sameHostReply.SessionId,
                body: sameHostReply.Body);
        }

        var statusReply = await nextHost.SendInternalRequestAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), targetSessionId),
            cancellationToken).ConfigureAwait(false);

        return new DesktopEnvelope(
            kind: "response",
            id: incoming.Id,
            operation: "selectSession",
            generation: statusReply.Generation,
            sessionId: statusReply.SessionId,
            body: statusReply.Body);
    }

    private async Task HandleUserLaneEnvelopeAsync(
        BrokerClientSession clientSession,
        DesktopEnvelope incoming,
        CancellationToken cancellationToken)
    {
        if (clientSession.Role == BrokerLaneRole.Primary)
        {
            var roleErr = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.OperationUnsupported);
            await clientSession.WriteEnvelopeAsync(roleErr, cancellationToken).ConfigureAwait(false);
            return;
        }

        clientSession.Role = BrokerLaneRole.UserSession;

        if (incoming.Operation == "bindUserSession")
        {
            var bindReply = await HandleBindUserSessionAsync(clientSession, incoming, cancellationToken).ConfigureAwait(false);
            await clientSession.WriteEnvelopeAsync(bindReply, cancellationToken).ConfigureAwait(false);
            return;
        }

        // Subsequent user.uia / user.command / user.files requests require prior successful bindUserSession on this lane.
        var boundAgent = clientSession.BoundUserAgent;
        var boundGen = clientSession.BoundGeneration;
        var boundSessionId = clientSession.BoundSessionId;

        if (boundAgent is null || boundGen is null || boundSessionId is null)
        {
            var notBound = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.UserNotBound);
            await clientSession.WriteEnvelopeAsync(notBound, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (incoming.Generation != boundGen.Value || incoming.SessionId != boundSessionId.Value)
        {
            var mismatch = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                boundGen.Value,
                boundSessionId.Value,
                DesktopErrorCodes.SessionChanged);
            await clientSession.WriteEnvelopeAsync(mismatch, cancellationToken).ConfigureAwait(false);
            return;
        }

        // Re-validate (generation, sessionId) is STILL active on the primary --session-host before executing user.*!
        SupervisedSessionHostProxy? activeHost;
        int currentSelectedSessionId;
        Guid currentSelectedGeneration;
        await _topologyGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            currentSelectedSessionId = _selectedWindowsSessionId ?? boundSessionId.Value;
            currentSelectedGeneration = _selectedWindowsSessionId.HasValue
                && _sessionHosts.TryGetValue(_selectedWindowsSessionId.Value, out var selectedHost)
                ? selectedHost.LatestGeneration
                : boundGen.Value;

            if (!string.Equals(_activePrimaryOwnerId, clientSession.Request.OwnerDeviceId, StringComparison.Ordinal)
                || _selectedWindowsSessionId != boundSessionId.Value
                || !_sessionHosts.TryGetValue(boundSessionId.Value, out activeHost)
                || !activeHost.IsAlive)
            {
                activeHost = null;
            }
        }
        finally
        {
            _topologyGate.Release();
        }

        if (activeHost is null)
        {
            var changed = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                currentSelectedGeneration,
                currentSelectedSessionId,
                DesktopErrorCodes.SessionChanged);
            await clientSession.WriteEnvelopeAsync(changed, cancellationToken).ConfigureAwait(false);
            return;
        }

        var verify = await activeHost.VerifyBindingAsync(boundGen.Value, boundSessionId.Value, cancellationToken).ConfigureAwait(false);
        if (!verify.IsValid)
        {
            var changed = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                verify.CurrentGeneration,
                verify.CurrentSessionId,
                DesktopErrorCodes.SessionChanged);
            await clientSession.WriteEnvelopeAsync(changed, cancellationToken).ConfigureAwait(false);
            return;
        }

        if (!boundAgent.IsAlive)
        {
            var unavailable = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                verify.CurrentGeneration,
                verify.CurrentSessionId,
                DesktopErrorCodes.UserSessionUnavailable);
            await clientSession.WriteEnvelopeAsync(unavailable, cancellationToken).ConfigureAwait(false);
            return;
        }

        DesktopEnvelope userResponse;
        try
        {
            userResponse = await boundAgent.SendUserRequestAsync(incoming, cancellationToken).ConfigureAwait(false);
        }
        catch (DesktopOperationException ex)
        {
            userResponse = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                incoming.Generation,
                incoming.SessionId,
                ex.ErrorCode);
        }
        catch (IOException)
        {
            userResponse = DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                incoming.Operation,
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.UserSessionUnavailable);
        }

        await clientSession.WriteEnvelopeAsync(userResponse, cancellationToken).ConfigureAwait(false);
    }

    private async Task<DesktopEnvelope> HandleBindUserSessionAsync(
        BrokerClientSession clientSession,
        DesktopEnvelope incoming,
        CancellationToken cancellationToken)
    {
        if (incoming.Body.ValueKind != JsonValueKind.Object
            || !incoming.Body.TryGetProperty("generation", out var genProp)
            || genProp.ValueKind != JsonValueKind.String
            || !DesktopEnvelopeWire.TryParseLowercaseUuid(genProp.GetString(), out var requestedGeneration)
            || requestedGeneration == Guid.Empty
            || !incoming.Body.TryGetProperty("sessionId", out var sidProp)
            || !TryReadExactInt32(sidProp, out var requestedSessionId))
        {
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "bindUserSession",
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.RequestInvalid);
        }

        if (requestedGeneration != incoming.Generation
            || requestedSessionId != incoming.SessionId
            || requestedSessionId < 1)
        {
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "bindUserSession",
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.SessionChanged);
        }

        SupervisedSessionHostProxy? activeHost;
        await _topologyGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!string.Equals(_activePrimaryOwnerId, clientSession.Request.OwnerDeviceId, StringComparison.Ordinal)
                || _selectedWindowsSessionId != requestedSessionId
                || !_sessionHosts.TryGetValue(requestedSessionId, out activeHost)
                || !activeHost.IsAlive)
            {
                activeHost = null;
            }
        }
        finally
        {
            _topologyGate.Release();
        }

        if (activeHost is null)
        {
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "bindUserSession",
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.SessionChanged);
        }

        var verify = await activeHost.VerifyBindingAsync(requestedGeneration, requestedSessionId, cancellationToken).ConfigureAwait(false);
        if (!verify.IsValid)
        {
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "bindUserSession",
                verify.CurrentGeneration,
                verify.CurrentSessionId,
                DesktopErrorCodes.SessionChanged);
        }

        SupervisedUserAgentProxy? userAgent;
        await _topologyGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var key = (clientSession.Request.OwnerDeviceId, requestedSessionId);
            if (!_userAgents.TryGetValue(key, out userAgent) || !userAgent.IsAlive)
            {
                if (userAgent is not null)
                {
                    _ = _userAgents.Remove(key);
                    await userAgent.DisposeAsync().ConfigureAwait(false);
                }

                UserAgentLaunchAttempt launchAttempt;
                try
                {
                    launchAttempt = await _childLauncher.TryLaunchUserAgentAsync(
                        requestedSessionId,
                        _sharedRootPath,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (DesktopOperationException ex)
                {
                    return DesktopEnvelope.CreateErrorResponse(
                        incoming.Id,
                        "bindUserSession",
                        verify.CurrentGeneration,
                        verify.CurrentSessionId,
                        ex.ErrorCode);
                }

                if (launchAttempt.IsUserSessionUnavailable || launchAttempt.Connection is null)
                {
                    return DesktopEnvelope.CreateErrorResponse(
                        incoming.Id,
                        "bindUserSession",
                        verify.CurrentGeneration,
                        verify.CurrentSessionId,
                        DesktopErrorCodes.UserSessionUnavailable);
                }

                userAgent = new SupervisedUserAgentProxy(launchAttempt.Connection);
                _userAgents[key] = userAgent;
            }
        }
        finally
        {
            _topologyGate.Release();
        }

        DesktopEnvelope agentReply;
        try
        {
            agentReply = await userAgent.SendUserRequestAsync(incoming, cancellationToken).ConfigureAwait(false);
        }
        catch (DesktopOperationException ex)
        {
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "bindUserSession",
                incoming.Generation,
                incoming.SessionId,
                ex.ErrorCode);
        }
        catch (IOException)
        {
            return DesktopEnvelope.CreateErrorResponse(
                incoming.Id,
                "bindUserSession",
                incoming.Generation,
                incoming.SessionId,
                DesktopErrorCodes.UserSessionUnavailable);
        }

        if (agentReply.Body.ValueKind == JsonValueKind.Object
            && agentReply.Body.TryGetProperty("bound", out var boundProp)
            && boundProp.ValueKind == JsonValueKind.True)
        {
            clientSession.BoundUserAgent = userAgent;
            clientSession.BoundGeneration = requestedGeneration;
            clientSession.BoundSessionId = requestedSessionId;
        }

        return agentReply;
    }

    private async Task ExecuteRevokeAndDrainAsync(
        string ownerDeviceId,
        Guid? pairingId,
        CancellationToken cancellationToken)
    {
        // 1. Snapshot and cancel all matching openSession client sessions for ownerDeviceId (and pairingId when specified).
        var matchingSessions = _clientSessions.Values
            .Where(s => string.Equals(s.Request.OwnerDeviceId, ownerDeviceId, StringComparison.Ordinal)
                && (!pairingId.HasValue || s.Request.PairingId == pairingId.Value))
            .ToArray();

        foreach (var session in matchingSessions)
        {
            session.CancelAndInterruptPipe();
        }

        // Wait for all cancelled openSession loops to exit so no racing primary/user envelope can be sent afterwards.
        foreach (var session in matchingSessions)
        {
            try
            {
                await session.Completion.Task.WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
            }
        }

        // 2. Under topology gate, command active --session-host to stop streaming & flush HeldInputJournal,
        //    and terminate/drain any --user-agent processes for that owner!
        await _topologyGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var remainingOwnerSessions = _clientSessions.Values
                .Where(s => string.Equals(s.Request.OwnerDeviceId, ownerDeviceId, StringComparison.Ordinal))
                .ToArray();

            var remainingPrimaryForOwner = remainingOwnerSessions.Any(s => s.Role == BrokerLaneRole.Primary);
            var shouldDrainAllOwnerState = !pairingId.HasValue || matchingSessions.Length > 0 || !remainingPrimaryForOwner;

            if (string.Equals(_activePrimaryOwnerId, ownerDeviceId, StringComparison.Ordinal) && !remainingPrimaryForOwner)
            {
                foreach (var host in _sessionHosts.Values.ToArray())
                {
                    await host.DrainAsync(cancellationToken).ConfigureAwait(false);
                }

                _activePrimaryOwnerId = null;
            }
            else if (shouldDrainAllOwnerState && !remainingPrimaryForOwner)
            {
                foreach (var host in _sessionHosts.Values.ToArray())
                {
                    await host.DrainAsync(cancellationToken).ConfigureAwait(false);
                }
            }
            else
            {
                foreach (var host in _sessionHosts.Values.ToArray())
                {
                    if (matchingSessions.Any(ms => ms.ActiveSessionId == host.SessionId || ReferenceEquals(host.StreamingSubscriber, ms)))
                    {
                        await host.DrainAsync(cancellationToken).ConfigureAwait(false);
                    }
                }
            }

            // Terminate and drain matching --user-agent processes so running user.command / PowerShell trees exit BEFORE reply!
            if (shouldDrainAllOwnerState && !remainingOwnerSessions.Any(s => s.Role == BrokerLaneRole.UserSession))
            {
                var keysToTerminate = _userAgents.Keys
                    .Where(k => string.Equals(k.OwnerDeviceId, ownerDeviceId, StringComparison.Ordinal))
                    .ToArray();

                foreach (var key in keysToTerminate)
                {
                    if (_userAgents.Remove(key, out var agent))
                    {
                        await agent.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
            else
            {
                foreach (var revoked in matchingSessions)
                {
                    if (revoked.BoundSessionId is { } boundSid)
                    {
                        var stillBound = remainingOwnerSessions.Any(s => s.BoundSessionId == boundSid);
                        if (!stillBound && _userAgents.Remove((ownerDeviceId, boundSid), out var agent))
                        {
                            await agent.DisposeAsync().ConfigureAwait(false);
                        }
                    }
                }
            }
        }
        finally
        {
            _topologyGate.Release();
        }
    }

    private async Task CleanupDisconnectedClientSessionAsync(BrokerClientSession disconnected)
    {
        try
        {
            await _topologyGate.WaitAsync().ConfigureAwait(false);
            try
            {
                var ownerId = disconnected.Request.OwnerDeviceId;
                var otherOwnerSessions = _clientSessions.Values
                    .Where(s => s.ConnectionId != disconnected.ConnectionId
                        && string.Equals(s.Request.OwnerDeviceId, ownerId, StringComparison.Ordinal))
                    .ToArray();

                if (disconnected.Role == BrokerLaneRole.Primary)
                {
                    foreach (var host in _sessionHosts.Values)
                    {
                        host.DetachClientSession(disconnected);
                    }

                    var anyRemainingPrimary = otherOwnerSessions.Any(s => s.Role == BrokerLaneRole.Primary);
                    if (!anyRemainingPrimary)
                    {
                        foreach (var host in _sessionHosts.Values.ToArray())
                        {
                            await host.DrainAsync(CancellationToken.None).ConfigureAwait(false);
                        }

                        var ownerUserAgents = _userAgents.Keys
                            .Where(k => string.Equals(k.OwnerDeviceId, ownerId, StringComparison.Ordinal))
                            .ToArray();
                        foreach (var key in ownerUserAgents)
                        {
                            if (_userAgents.Remove(key, out var agent))
                            {
                                await agent.DisposeAsync().ConfigureAwait(false);
                            }
                        }

                        if (string.Equals(_activePrimaryOwnerId, ownerId, StringComparison.Ordinal))
                        {
                            _activePrimaryOwnerId = null;
                        }
                    }
                }

                if (disconnected.Role == BrokerLaneRole.UserSession
                    && disconnected.BoundSessionId is { } boundSid)
                {
                    var anyRemainingBound = otherOwnerSessions.Any(s =>
                        s.Role == BrokerLaneRole.UserSession && s.BoundSessionId == boundSid);
                    if (!anyRemainingBound && _userAgents.Remove((ownerId, boundSid), out var agent))
                    {
                        await agent.DisposeAsync().ConfigureAwait(false);
                    }
                }

                _ = _clientSessions.TryRemove(disconnected.ConnectionId, out _);
            }
            finally
            {
                _topologyGate.Release();
            }
        }
        catch
        {
            _ = _clientSessions.TryRemove(disconnected.ConnectionId, out _);
        }
    }

    private int? ResolveOrSelectInitialSessionIdLocked()
    {
        var sessions = _environmentProbe.EnumerateSessions();
        if (_selectedWindowsSessionId is { } selected
            && selected >= 1
            && sessions.Any(s => s.SessionId == selected))
        {
            return selected;
        }

        var consoleId = _environmentProbe.GetActiveConsoleSessionId();
        if (consoleId >= 1 && sessions.Any(s => s.SessionId == consoleId))
        {
            _selectedWindowsSessionId = consoleId;
            return consoleId;
        }

        var first = sessions.FirstOrDefault(s => s.SessionId >= 1);
        if (first is not null)
        {
            _selectedWindowsSessionId = first.SessionId;
            return first.SessionId;
        }

        if (consoleId >= 1)
        {
            _selectedWindowsSessionId = consoleId;
            return consoleId;
        }

        _selectedWindowsSessionId = null;
        return null;
    }

    private async Task<SupervisedSessionHostProxy> GetOrLaunchSessionHostLockedAsync(
        int sessionId,
        CancellationToken cancellationToken)
    {
        if (_sessionHosts.TryGetValue(sessionId, out var existing))
        {
            if (existing.IsAlive)
            {
                return existing;
            }

            _ = _sessionHosts.Remove(sessionId);
            await existing.DisposeAsync().ConfigureAwait(false);
        }

        var connection = await _childLauncher.LaunchSessionHostAsync(sessionId, cancellationToken).ConfigureAwait(false);
        var proxy = new SupervisedSessionHostProxy(
            sessionId,
            connection,
            getBroadcastTargets: () => _clientSessions.Values
                .Where(s => s.Role == BrokerLaneRole.Primary && s.ActiveSessionId == sessionId)
                .ToArray());
        _sessionHosts[sessionId] = proxy;
        return proxy;
    }

    private async Task TerminateUserAgentsForOwnerAndSessionLockedAsync(string ownerDeviceId, int sessionId)
    {
        if (_userAgents.Remove((ownerDeviceId, sessionId), out var agent))
        {
            await agent.DisposeAsync().ConfigureAwait(false);
        }
    }

    private static DesktopEnvelope BuildNoInteractiveSessionReply(DesktopEnvelope incoming)
    {
        var gen = Guid.NewGuid();
        var unavailableState = new DesktopWireStateObject(
            Status: "unavailable",
            Desktop: "unavailable",
            SelectedMonitorId: null,
            Monitors: [],
            Streaming: false,
            Capabilities: new DesktopCapabilitiesInfo(),
            ErrorCode: DesktopErrorCodes.Unavailable);

        return incoming.Operation switch
        {
            "status" => DesktopEnvelope.CreateResponse(incoming.Id, "status", gen, 0, new DesktopWireStateEnvelopeBody(unavailableState)),
            "sessions" => DesktopEnvelope.CreateResponse(
                incoming.Id,
                "sessions",
                gen,
                0,
                new
                {
                    sessions = Array.Empty<DesktopSessionSummary>(),
                    state = unavailableState,
                }),
            "selectSession" => DesktopEnvelope.CreateErrorResponse(incoming.Id, "selectSession", gen, 0, DesktopErrorCodes.SessionNotFound),
            _ => DesktopEnvelope.CreateErrorResponse(incoming.Id, incoming.Operation, gen, 0, DesktopErrorCodes.Unavailable),
        };
    }

    private async Task ShutdownAllAsync()
    {
        foreach (var session in _clientSessions.Values.ToArray())
        {
            session.CancelAndInterruptPipe();
        }

        var activeTasks = _connectionTasks.Values.ToArray();
        if (activeTasks.Length > 0)
        {
            try
            {
                await Task.WhenAll(activeTasks).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch
            {
            }
        }

        foreach (var agent in _userAgents.Values.ToArray())
        {
            try
            {
                await agent.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        _userAgents.Clear();

        foreach (var host in _sessionHosts.Values.ToArray())
        {
            try
            {
                await host.DrainAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
            }

            try
            {
                await host.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
            }
        }

        _sessionHosts.Clear();
    }

    private static async Task TryWriteTerminalBrokerReplyAsync(
        NamedPipeServerStream pipe,
        DesktopBrokerHandshakeResponse response,
        CancellationToken serverStoppingToken)
    {
        try
        {
            using var replyTimeout = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
            replyTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            await DesktopBrokerWire.WriteResponseAsync(pipe, response, replyTimeout.Token).ConfigureAwait(false);

            // Wait briefly for client EOF after reading the reply so closing/disposing the server pipe
            // never discards unread reply bytes from Windows kernel pipe buffers.
            using var eofWait = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
            eofWait.CancelAfter(TimeSpan.FromSeconds(2));
            var probe = new byte[1];
            _ = await pipe.ReadAsync(probe, eofWait.Token).ConfigureAwait(false);
        }
        catch
        {
        }
    }

    private static bool TryReadExactInt32(JsonElement element, out int value)
    {
        if (element.ValueKind != JsonValueKind.Number)
        {
            value = 0;
            return false;
        }

        var raw = element.GetRawText();
        foreach (var ch in raw)
        {
            if (ch is '.' or 'e' or 'E')
            {
                value = 0;
                return false;
            }
        }

        return element.TryGetInt32(out value);
    }

    private enum BrokerLaneRole
    {
        Unassigned = 0,
        Primary = 1,
        UserSession = 2,
    }

    private sealed class BrokerClientSession : IDisposable
    {
        private readonly NamedPipeServerStream _pipe;
        private readonly SemaphoreSlim _writeGate = new(1, 1);
        private readonly CancellationTokenSource _cts;
        private int _disposed;

        public BrokerClientSession(
            NamedPipeServerStream pipe,
            DesktopBrokerOpenSessionRequest request,
            CancellationToken serverStoppingToken)
        {
            _pipe = pipe;
            Request = request;
            _cts = CancellationTokenSource.CreateLinkedTokenSource(serverStoppingToken);
        }

        public Guid ConnectionId { get; } = Guid.NewGuid();

        public DesktopBrokerOpenSessionRequest Request { get; }

        public CancellationToken Token => _cts.Token;

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public BrokerLaneRole Role { get; set; }

        public int? ActiveSessionId { get; set; }

        public SupervisedUserAgentProxy? BoundUserAgent { get; set; }

        public Guid? BoundGeneration { get; set; }

        public int? BoundSessionId { get; set; }

        public void CancelAndInterruptPipe()
        {
            try
            {
                _cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            try
            {
                _pipe.Dispose();
            }
            catch
            {
            }
        }

        public async ValueTask WriteEnvelopeAsync(DesktopEnvelope envelope, CancellationToken cancellationToken)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (Volatile.Read(ref _disposed) != 0 || !_pipe.IsConnected)
                {
                    return;
                }

                await DesktopEnvelopeWire.WriteAsync(_pipe, envelope, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writeGate.Release();
            }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try
            {
                _cts.Cancel();
            }
            catch
            {
            }

            _cts.Dispose();
            _writeGate.Dispose();
        }
    }

    private sealed record BindingVerificationResult(
        bool IsValid,
        Guid CurrentGeneration,
        int CurrentSessionId,
        string Status,
        string Desktop);

    private sealed class SupervisedSessionHostProxy : IAsyncDisposable
    {
        private readonly IDesktopChildConnection _connection;
        private readonly Func<BrokerClientSession[]> _getBroadcastTargets;
        private readonly SemaphoreSlim _writeGate = new(1, 1);
        private readonly CancellationTokenSource _readerCts = new();
        private readonly Task _readerTask;
        private readonly ConcurrentDictionary<string, TaskCompletionSource<DesktopEnvelope>> _internalWaiters = new(StringComparer.Ordinal);
        private readonly ConcurrentDictionary<string, BrokerClientSession> _primaryCallers = new(StringComparer.Ordinal);

        private volatile BrokerClientSession? _streamingSubscriber;
        private Guid _latestGeneration = Guid.NewGuid();
        private volatile bool _readerFaulted;
        private int _disposed;

        public SupervisedSessionHostProxy(
            int sessionId,
            IDesktopChildConnection connection,
            Func<BrokerClientSession[]> getBroadcastTargets)
        {
            SessionId = sessionId;
            _connection = connection;
            _getBroadcastTargets = getBroadcastTargets;
            _readerTask = Task.Run(() => ReadPumpAsync(_readerCts.Token));
        }

        public int SessionId { get; }

        public Guid LatestGeneration => _latestGeneration;

        public bool IsAlive => Volatile.Read(ref _disposed) == 0 && !_readerFaulted && _connection.IsAlive;

        public BrokerClientSession? StreamingSubscriber
        {
            get => _streamingSubscriber;
            set => _streamingSubscriber = value;
        }

        public void DetachClientSession(BrokerClientSession session)
        {
            if (ReferenceEquals(_streamingSubscriber, session))
            {
                _streamingSubscriber = null;
            }

            foreach (var kvp in _primaryCallers)
            {
                if (ReferenceEquals(kvp.Value, session))
                {
                    _ = _primaryCallers.TryRemove(kvp.Key, out _);
                }
            }
        }

        public async Task ForwardPrimaryRequestAsync(
            BrokerClientSession caller,
            DesktopEnvelope request,
            CancellationToken cancellationToken)
        {
            if (request.Id is not null)
            {
                _primaryCallers[request.Id] = caller;
            }

            try
            {
                await WriteToHostAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                if (request.Id is not null)
                {
                    _ = _primaryCallers.TryRemove(request.Id, out _);
                }

                throw;
            }
        }

        public async Task<DesktopEnvelope> SendInternalRequestAsync(
            DesktopEnvelope request,
            CancellationToken cancellationToken)
        {
            var id = request.Id ?? throw new ArgumentException("Internal request requires an id.", nameof(request));
            var tcs = new TaskCompletionSource<DesktopEnvelope>(TaskCreationOptions.RunContinuationsAsynchronously);
            _internalWaiters[id] = tcs;

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(InternalControlTimeout);

            try
            {
                await WriteToHostAsync(request, timeoutCts.Token).ConfigureAwait(false);
                return await tcs.Task.WaitAsync(timeoutCts.Token).ConfigureAwait(false);
            }
            finally
            {
                _ = _internalWaiters.TryRemove(id, out _);
            }
        }

        public async Task<BindingVerificationResult> VerifyBindingAsync(
            Guid generation,
            int sessionId,
            CancellationToken cancellationToken)
        {
            if (!IsAlive)
            {
                return new BindingVerificationResult(false, _latestGeneration, SessionId, "unavailable", "unavailable");
            }

            try
            {
                var req = DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    SessionHostWorker.InternalVerifyBindingOperation,
                    generation,
                    sessionId,
                    new
                    {
                        generation = generation.ToString("D"),
                        sessionId,
                    });

                var reply = await SendInternalRequestAsync(req, cancellationToken).ConfigureAwait(false);
                var valid = reply.Body.ValueKind == JsonValueKind.Object
                    && reply.Body.TryGetProperty("valid", out var validProp)
                    && validProp.ValueKind == JsonValueKind.True;
                var status = reply.Body.TryGetProperty("status", out var st) && st.ValueKind == JsonValueKind.String
                    ? st.GetString() ?? "unavailable"
                    : "unavailable";
                var desktop = reply.Body.TryGetProperty("desktop", out var dt) && dt.ValueKind == JsonValueKind.String
                    ? dt.GetString() ?? "unavailable"
                    : "unavailable";

                return new BindingVerificationResult(valid, reply.Generation, reply.SessionId, status, desktop);
            }
            catch
            {
                return new BindingVerificationResult(false, _latestGeneration, SessionId, "unavailable", "unavailable");
            }
        }

        public async Task DrainAsync(CancellationToken cancellationToken)
        {
            _streamingSubscriber = null;
            if (!IsAlive)
            {
                await _connection.TerminateAsync().ConfigureAwait(false);
                return;
            }

            try
            {
                var drainReq = DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    SessionHostWorker.InternalDrainOperation,
                    _latestGeneration,
                    SessionId);
                _ = await SendInternalRequestAsync(drainReq, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // Fail-closed fallback: if --session-host did not confirm drain within timeout, kill its Job Object!
                _readerFaulted = true;
                await _connection.TerminateAsync().ConfigureAwait(false);
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            await _readerCts.CancelAsync().ConfigureAwait(false);
            await _connection.DisposeAsync().ConfigureAwait(false);

            try
            {
                await _readerTask.ConfigureAwait(false);
            }
            catch
            {
            }

            foreach (var waiter in _internalWaiters.Values)
            {
                waiter.TrySetCanceled();
            }

            _internalWaiters.Clear();
            _primaryCallers.Clear();
            _readerCts.Dispose();
            _writeGate.Dispose();
        }

        private async Task WriteToHostAsync(DesktopEnvelope envelope, CancellationToken cancellationToken)
        {
            await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await DesktopEnvelopeWire.WriteAsync(_connection.Transport, envelope, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writeGate.Release();
            }
        }

        private async Task ReadPumpAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    var envelope = await DesktopEnvelopeWire.ReadAsync(_connection.Transport, cancellationToken).ConfigureAwait(false);
                    if (envelope is null)
                    {
                        break;
                    }

                    _latestGeneration = envelope.Generation;

                    if (envelope.Id is not null && _internalWaiters.TryRemove(envelope.Id, out var internalWaiter))
                    {
                        internalWaiter.TrySetResult(envelope);
                        continue;
                    }

                    if (envelope.Id is not null && _primaryCallers.TryRemove(envelope.Id, out var caller))
                    {
                        await TryDeliverAsync(caller, envelope, cancellationToken).ConfigureAwait(false);
                        continue;
                    }

                    // Unsolicited pushed H.264 stream frame (kind == "frame", id == null)
                    if (envelope.Kind == "frame" && envelope.Id is null)
                    {
                        var subscriber = _streamingSubscriber;
                        if (subscriber is not null)
                        {
                            await TryDeliverAsync(subscriber, envelope, cancellationToken).ConfigureAwait(false);
                        }

                        continue;
                    }

                    // Unsolicited desktop/topology state notification (kind == "state")
                    if (envelope.Kind == "state")
                    {
                        foreach (var target in _getBroadcastTargets())
                        {
                            await TryDeliverAsync(target, envelope, cancellationToken).ConfigureAwait(false);
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
            }
            catch
            {
            }
            finally
            {
                _readerFaulted = true;
                foreach (var waiter in _internalWaiters.Values)
                {
                    waiter.TrySetException(new IOException("Session host disconnected."));
                }
            }
        }

        private static async ValueTask TryDeliverAsync(
            BrokerClientSession target,
            DesktopEnvelope envelope,
            CancellationToken cancellationToken)
        {
            try
            {
                await target.WriteEnvelopeAsync(envelope, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
            }
        }
    }

    private sealed class SupervisedUserAgentProxy : IAsyncDisposable
    {
        private readonly IDesktopChildConnection _connection;
        private readonly SemaphoreSlim _rpcGate = new(1, 1);
        private volatile bool _faulted;
        private int _disposed;

        public SupervisedUserAgentProxy(IDesktopChildConnection connection)
        {
            _connection = connection;
        }

        public bool IsAlive => Volatile.Read(ref _disposed) == 0 && !_faulted && _connection.IsAlive;

        public async Task<DesktopEnvelope> SendUserRequestAsync(
            DesktopEnvelope request,
            CancellationToken cancellationToken)
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            await _rpcGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (!IsAlive)
                {
                    throw new IOException("User agent process is not alive.");
                }

                await DesktopEnvelopeWire.WriteAsync(_connection.Transport, request, cancellationToken).ConfigureAwait(false);
                var reply = await DesktopEnvelopeWire.ReadAsync(_connection.Transport, cancellationToken).ConfigureAwait(false);
                if (reply is null)
                {
                    _faulted = true;
                    throw new IOException("User agent closed pipe unexpectedly.");
                }

                return reply;
            }
            catch
            {
                if (!cancellationToken.IsCancellationRequested)
                {
                    _faulted = true;
                }

                throw;
            }
            finally
            {
                _rpcGate.Release();
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            _faulted = true;
            await _connection.DisposeAsync().ConfigureAwait(false);
            _rpcGate.Dispose();
        }
    }
}
