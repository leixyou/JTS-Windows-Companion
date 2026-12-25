using System.Diagnostics;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text.Json;

namespace JTS.WindowsCompanion.LanRelay;

/// <summary>
/// Manages device presence, peer listing, 4-lane session slot reservation, single-use 43-char tickets,
/// and 16 KiB bidirectional WebSocket binary streaming with byte pacing and zero ciphertext drops.
/// </summary>
internal sealed class LanSessionCoordinator : IDisposable
{
    private const int TicketLifetimeSeconds = 60;
    private const int MaxConsecutiveEmptyFragments = 8;

    private sealed class RelaySessionRecord : IDisposable
    {
        public required Guid SessionId { get; init; }
        public required string Lane { get; init; }
        public required string ControllerDeviceId { get; init; }
        public required string CompanionDeviceId { get; init; }
        public required string ControllerTicket { get; init; }
        public required string CompanionTicket { get; init; }
        public required long ExpiresAtUnixSeconds { get; init; }

        public bool ControllerClaimed;
        public bool CompanionClaimed;
        public WebSocket? ControllerSocket;
        public WebSocket? CompanionSocket;

        public TaskCompletionSource BothAttached { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource SessionEnded { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationTokenSource AbortCts { get; } = new();

        public int PumpingStarted;
        private int _disposed;

        public void Abort()
        {
            try { AbortCts.Cancel(); } catch (ObjectDisposedException) { }
            BothAttached.TrySetCanceled();
            SessionEnded.TrySetResult();
            try { ControllerSocket?.Abort(); } catch { }
            try { CompanionSocket?.Abort(); } catch { }
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;
            Abort();
            AbortCts.Dispose();
        }
    }

    private sealed class DesktopBytePacer
    {
        private readonly double _bytesPerSecond;
        private readonly double _maxBurstBytes;
        private readonly object _gate = new();
        private double _availableTokens;
        private long _lastTimestamp;

        public DesktopBytePacer(int bytesPerSecond)
        {
            _bytesPerSecond = bytesPerSecond;
            _maxBurstBytes = Math.Max(LanRelayWire.MaximumWebSocketChunkBytes * 4.0, bytesPerSecond * 0.25);
            _availableTokens = _maxBurstBytes;
            _lastTimestamp = Stopwatch.GetTimestamp();
        }

        public async ValueTask PaceAsync(int byteCount, CancellationToken cancellationToken)
        {
            if (byteCount <= 0)
                return;

            TimeSpan delay;
            lock (_gate)
            {
                var now = Stopwatch.GetTimestamp();
                var elapsedSeconds = (now - _lastTimestamp) / (double)Stopwatch.Frequency;
                _lastTimestamp = now;

                if (elapsedSeconds > 0)
                    _availableTokens = Math.Min(_maxBurstBytes, _availableTokens + elapsedSeconds * _bytesPerSecond);

                _availableTokens -= byteCount;
                if (_availableTokens >= 0)
                    return;

                var deficitSeconds = -_availableTokens / _bytesPerSecond;
                delay = TimeSpan.FromSeconds(Math.Min(deficitSeconds, 2.0));
            }

            if (delay > TimeSpan.FromMilliseconds(1))
                await Task.Delay(delay, cancellationToken).ConfigureAwait(false);
        }
    }

    private readonly LanControllerAdmissionStore _admissions;
    private readonly Func<string, string, bool> _hasPendingRevocation;
    private readonly TimeProvider _clock;
    private readonly int _maxSessionsTotal;
    private readonly int _maxSessionsPerDevice;
    private readonly int _desktopBytesPerSecond;
    private readonly object _gate = new();
    private readonly Dictionary<string, long> _lastSeenUnixSeconds = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, RelaySessionRecord> _sessions = [];
    private readonly Dictionary<string, (Guid SessionId, bool IsController)> _ticketIndex = new(StringComparer.Ordinal);
    private bool _disposed;

    internal LanSessionCoordinator(
        LanControllerAdmissionStore admissions,
        Func<string, string, bool> hasPendingRevocation,
        TimeProvider clock,
        int maxSessionsTotal,
        int maxSessionsPerDevice,
        int desktopBytesPerSecond)
    {
        if (maxSessionsTotal < 2 || maxSessionsPerDevice < 2)
            throw new ArgumentOutOfRangeException(nameof(maxSessionsTotal), "Session limits must be at least 2.");

        _admissions = admissions;
        _hasPendingRevocation = hasPendingRevocation;
        _clock = clock;
        _maxSessionsTotal = maxSessionsTotal;
        _maxSessionsPerDevice = maxSessionsPerDevice;
        _desktopBytesPerSecond = desktopBytesPerSecond;
    }

    internal byte[] HandlePresence(VerifiedAuthEnvelope auth)
    {
        using var doc = LanRelayWire.ParseStrictJson(auth.PayloadBytes);
        LanRelayWire.RequireExactProperties(doc.RootElement);

        var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
        lock (_gate)
        {
            _lastSeenUnixSeconds[auth.DeviceId] = nowSeconds;
        }

        return JsonSerializer.SerializeToUtf8Bytes(new { deviceId = auth.DeviceId });
    }

    internal byte[] HandleDevices(VerifiedAuthEnvelope auth)
    {
        using var doc = LanRelayWire.ParseStrictJson(auth.PayloadBytes);
        LanRelayWire.RequireExactProperties(doc.RootElement);

        var peers = _admissions.GetPeers(auth.DeviceId);
        lock (_gate)
        {
            var list = peers
                .Distinct(StringComparer.Ordinal)
                .Where(id => !string.Equals(id, auth.DeviceId, StringComparison.Ordinal))
                .Take(128)
                .Select(id => new
                {
                    deviceId = id,
                    lastSeenAtUnixSeconds = _lastSeenUnixSeconds.TryGetValue(id, out var seen) ? (long?)seen : null,
                })
                .ToArray();

            return JsonSerializer.SerializeToUtf8Bytes(new { devices = list });
        }
    }

    internal byte[] HandleCreateSession(VerifiedAuthEnvelope auth)
    {
        if (!auth.IsController)
            throw new LanRelayException("RELAY_CONTROLLER_REQUIRED", 403);

        using var doc = LanRelayWire.ParseStrictJson(auth.PayloadBytes);
        var root = doc.RootElement;
        LanRelayWire.RequireExactProperties(root, "peerDeviceId", "lane");

        var peerDeviceId = LanRelayWire.GetRequiredString(root, "peerDeviceId", 64);
        var lane = LanRelayWire.GetRequiredString(root, "lane", 16);

        if (!LanRelayWire.IsDeviceId(peerDeviceId) || string.Equals(peerDeviceId, auth.DeviceId, StringComparison.Ordinal))
            throw new LanRelayException("RELAY_PEER_INVALID", 400);

        if (!LanRelayWire.IsLaneName(lane))
            throw new LanRelayException("RELAY_LANE_INVALID", 400);

        if (!_admissions.HasPeerEdge(auth.DeviceId, peerDeviceId))
            throw new LanRelayException("RELAY_PEER_NOT_ADMITTED", 403);

        if (_hasPendingRevocation(auth.DeviceId, peerDeviceId))
            throw new LanRelayException("RELAY_REVOCATION_PENDING", 409);

        var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
        var expiresAtSeconds = nowSeconds + TicketLifetimeSeconds;

        lock (_gate)
        {
            PurgeExpiredWaitingSessionsLocked(nowSeconds);

            var globalReserve = Math.Max(1, _maxSessionsTotal / 4);
            const int deviceReserve = 1;
            var isControl = string.Equals(lane, "control", StringComparison.Ordinal);

            var globalLimit = isControl ? _maxSessionsTotal : _maxSessionsTotal - globalReserve;
            var deviceLimit = isControl ? _maxSessionsPerDevice : _maxSessionsPerDevice - deviceReserve;

            var controllerOccupancy = CountDeviceOccupancyLocked(auth.DeviceId);
            var companionOccupancy = CountDeviceOccupancyLocked(peerDeviceId);

            if (_sessions.Count >= globalLimit
                || controllerOccupancy >= deviceLimit
                || companionOccupancy >= deviceLimit)
            {
                throw new LanRelayException("RELAY_SESSION_LIMIT", 429);
            }

            Guid sessionId;
            do { sessionId = Guid.NewGuid(); }
            while (sessionId == Guid.Empty || _sessions.ContainsKey(sessionId));

            var controllerTicket = GenerateUniqueTicketLocked();
            var companionTicket = GenerateUniqueTicketLocked();
            while (string.Equals(companionTicket, controllerTicket, StringComparison.Ordinal))
                companionTicket = GenerateUniqueTicketLocked();

            var session = new RelaySessionRecord
            {
                SessionId = sessionId,
                Lane = lane,
                ControllerDeviceId = auth.DeviceId,
                CompanionDeviceId = peerDeviceId,
                ControllerTicket = controllerTicket,
                CompanionTicket = companionTicket,
                ExpiresAtUnixSeconds = expiresAtSeconds,
            };

            _sessions[sessionId] = session;
            _ticketIndex[controllerTicket] = (sessionId, true);
            _ticketIndex[companionTicket] = (sessionId, false);

            return JsonSerializer.SerializeToUtf8Bytes(new
            {
                sessionId = sessionId.ToString("D"),
                ticket = controllerTicket,
                expiresAtUnixSeconds = expiresAtSeconds,
                channelPath = "/v1/channel",
            });
        }
    }

    internal byte[] HandlePoll(VerifiedAuthEnvelope auth)
    {
        if (auth.IsController)
            throw new LanRelayException("RELAY_COMPANION_REQUIRED", 403);

        using var doc = LanRelayWire.ParseStrictJson(auth.PayloadBytes);
        LanRelayWire.RequireExactProperties(doc.RootElement);

        var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
        lock (_gate)
        {
            _lastSeenUnixSeconds[auth.DeviceId] = nowSeconds;
            PurgeExpiredWaitingSessionsLocked(nowSeconds);

            var offers = _sessions.Values
                .Where(s => !s.CompanionClaimed
                    && s.ExpiresAtUnixSeconds > nowSeconds
                    && string.Equals(s.CompanionDeviceId, auth.DeviceId, StringComparison.Ordinal)
                    && _admissions.HasPeerEdge(s.ControllerDeviceId, s.CompanionDeviceId))
                .Take(32)
                .Select(static s => new
                {
                    sessionId = s.SessionId.ToString("D"),
                    ticket = s.CompanionTicket,
                    expiresAtUnixSeconds = s.ExpiresAtUnixSeconds,
                    channelPath = "/v1/channel",
                    controllerDeviceId = s.ControllerDeviceId,
                    lane = s.Lane,
                })
                .ToArray();

            return JsonSerializer.SerializeToUtf8Bytes(new { offers });
        }
    }

    internal async Task HandleChannelUpgradeAsync(
        LanHttpConnection connection,
        LanHttpRequest request,
        CancellationToken serverCancellationToken)
    {
        // v1/PROTOCOL.md: "Connect WebSocket /v1/channel with Authorization: Bearer <ticket>, never a query string token."
        if (!string.Equals(request.RawTarget, "/v1/channel", StringComparison.Ordinal))
            throw new LanRelayException("RELAY_CHANNEL_QUERY_FORBIDDEN", 400);

        if (!request.Headers.TryGetValue("Authorization", out var authHeader))
            throw new LanRelayException("RELAY_TICKET_REQUIRED", 401);

        const string bearerPrefix = "Bearer ";
        if (!authHeader.StartsWith(bearerPrefix, StringComparison.OrdinalIgnoreCase))
            throw new LanRelayException("RELAY_TICKET_INVALID", 401);

        var ticket = authHeader[bearerPrefix.Length..].Trim();
        if (!LanRelayWire.IsTicket(ticket))
            throw new LanRelayException("RELAY_TICKET_INVALID", 401);

        var (session, isController) = ClaimTicketOrThrow(ticket);
        Stream? upgradedStream = null;
        WebSocket? socket = null;

        try
        {
            upgradedStream = await connection.CompleteWebSocketUpgradeAsync(request, serverCancellationToken).ConfigureAwait(false);
            socket = WebSocket.CreateFromStream(
                upgradedStream,
                isServer: true,
                subProtocol: null,
                keepAliveInterval: TimeSpan.FromSeconds(15));

            var bothNowReady = AttachSocket(session, isController, socket);

            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(serverCancellationToken, session.AbortCts.Token);
            if (!bothNowReady)
            {
                var remainingSeconds = Math.Max(1, session.ExpiresAtUnixSeconds - _clock.GetUtcNow().ToUnixTimeSeconds());
                using var rendezvousTimeout = CancellationTokenSource.CreateLinkedTokenSource(linkedCts.Token);
                rendezvousTimeout.CancelAfter(TimeSpan.FromSeconds(Math.Min(remainingSeconds + 2, 62)));
                await session.BothAttached.Task.WaitAsync(rendezvousTimeout.Token).ConfigureAwait(false);
            }

            if (Interlocked.CompareExchange(ref session.PumpingStarted, 1, 0) == 0)
            {
                await RunRendezvousPumpAsync(session, linkedCts.Token).ConfigureAwait(false);
            }
            else
            {
                await session.SessionEnded.Task.WaitAsync(linkedCts.Token).ConfigureAwait(false);
            }
        }
        catch
        {
            TerminateAndRemoveSession(session);
        }
        finally
        {
            try { socket?.Dispose(); } catch { }
            if (upgradedStream is not null)
            {
                try { await upgradedStream.DisposeAsync().ConfigureAwait(false); } catch { }
            }
        }
    }

    internal void TerminateSessionsForEdge(string controllerDeviceId, string companionDeviceId)
    {
        List<RelaySessionRecord>? targets = null;
        lock (_gate)
        {
            foreach (var session in _sessions.Values)
            {
                if (string.Equals(session.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal)
                    && string.Equals(session.CompanionDeviceId, companionDeviceId, StringComparison.Ordinal))
                {
                    targets ??= [];
                    targets.Add(session);
                }
            }

            if (targets is not null)
            {
                foreach (var target in targets)
                    RemoveSessionLocked(target);
            }
        }

        if (targets is not null)
        {
            foreach (var target in targets)
                target.Dispose();
        }
    }

    internal void TerminateSessionsForController(string controllerDeviceId)
    {
        List<RelaySessionRecord>? targets = null;
        lock (_gate)
        {
            foreach (var session in _sessions.Values)
            {
                if (string.Equals(session.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal))
                {
                    targets ??= [];
                    targets.Add(session);
                }
            }

            if (targets is not null)
            {
                foreach (var target in targets)
                    RemoveSessionLocked(target);
            }
        }

        if (targets is not null)
        {
            foreach (var target in targets)
                target.Dispose();
        }
    }

    private (RelaySessionRecord Session, bool IsController) ClaimTicketOrThrow(string ticket)
    {
        var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            PurgeExpiredWaitingSessionsLocked(nowSeconds);

            if (!_ticketIndex.Remove(ticket, out var entry) || !_sessions.TryGetValue(entry.SessionId, out var session))
                throw new LanRelayException("RELAY_TICKET_INVALID", 401);

            if (session.ExpiresAtUnixSeconds <= nowSeconds)
            {
                RemoveSessionLocked(session);
                session.Dispose();
                throw new LanRelayException("RELAY_TICKET_EXPIRED", 401);
            }

            if (!_admissions.HasPeerEdge(session.ControllerDeviceId, session.CompanionDeviceId)
                || _hasPendingRevocation(session.ControllerDeviceId, session.CompanionDeviceId))
            {
                RemoveSessionLocked(session);
                session.Dispose();
                throw new LanRelayException("RELAY_PEER_NOT_ADMITTED", 403);
            }

            if (entry.IsController)
            {
                if (session.ControllerClaimed)
                    throw new LanRelayException("RELAY_TICKET_ALREADY_CLAIMED", 401);
                session.ControllerClaimed = true;
            }
            else
            {
                if (session.CompanionClaimed)
                    throw new LanRelayException("RELAY_TICKET_ALREADY_CLAIMED", 401);
                session.CompanionClaimed = true;
            }

            return (session, entry.IsController);
        }
    }

    private bool AttachSocket(RelaySessionRecord session, bool isController, WebSocket socket)
    {
        lock (_gate)
        {
            if (isController)
                session.ControllerSocket = socket;
            else
                session.CompanionSocket = socket;

            if (session.ControllerSocket is not null && session.CompanionSocket is not null)
            {
                session.BothAttached.TrySetResult();
                return true;
            }

            return false;
        }
    }

    private async Task RunRendezvousPumpAsync(RelaySessionRecord session, CancellationToken cancellationToken)
    {
        var controller = session.ControllerSocket;
        var companion = session.CompanionSocket;
        if (controller is null || companion is null)
        {
            TerminateAndRemoveSession(session);
            return;
        }

        try
        {
            var readyBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                ready = true,
                sessionId = session.SessionId.ToString("D"),
                lane = session.Lane,
            });

            await Task.WhenAll(
                controller.SendAsync(readyBytes, WebSocketMessageType.Text, endOfMessage: true, cancellationToken),
                companion.SendAsync(readyBytes, WebSocketMessageType.Text, endOfMessage: true, cancellationToken)).ConfigureAwait(false);

            var isDesktop = string.Equals(session.Lane, "desktop", StringComparison.Ordinal);
            var controllerToCompanionPacer = isDesktop ? new DesktopBytePacer(_desktopBytesPerSecond) : null;
            var companionToControllerPacer = isDesktop ? new DesktopBytePacer(_desktopBytesPerSecond) : null;

            using var pumpCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var forwardA = PumpHalfDuplexAsync(controller, companion, controllerToCompanionPacer, pumpCts.Token);
            var forwardB = PumpHalfDuplexAsync(companion, controller, companionToControllerPacer, pumpCts.Token);

            var firstCompleted = await Task.WhenAny(forwardA, forwardB).ConfigureAwait(false);
            await pumpCts.CancelAsync().ConfigureAwait(false);

            try { await Task.WhenAll(forwardA, forwardB).ConfigureAwait(false); }
            catch { }

            await firstCompleted.ConfigureAwait(false);
        }
        finally
        {
            TerminateAndRemoveSession(session);
        }
    }

    private static async Task PumpHalfDuplexAsync(
        WebSocket source,
        WebSocket target,
        DesktopBytePacer? pacer,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[LanRelayWire.MaximumWebSocketChunkBytes];
        var emptyFragments = 0;

        while (!cancellationToken.IsCancellationRequested)
        {
            var result = await source.ReceiveAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (result.MessageType == WebSocketMessageType.Close)
            {
                if (source.State == WebSocketState.CloseReceived)
                {
                    using var ackDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    try
                    {
                        await source.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, string.Empty, ackDeadline.Token).ConfigureAwait(false);
                    }
                    catch { }
                }
                if (target.State is WebSocketState.Open or WebSocketState.CloseReceived)
                {
                    using var closeDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    try
                    {
                        await target.CloseOutputAsync(WebSocketCloseStatus.NormalClosure, string.Empty, closeDeadline.Token).ConfigureAwait(false);
                    }
                    catch { }
                }
                return;
            }

            if (result.MessageType != WebSocketMessageType.Binary)
                throw new LanRelayException("RELAY_BINARY_REQUIRED", 400);

            if (result.Count == 0)
            {
                if (++emptyFragments > MaxConsecutiveEmptyFragments)
                    throw new LanRelayException("RELAY_EMPTY_FRAGMENT_LIMIT", 400);
                continue;
            }

            emptyFragments = 0;
            if (pacer is not null)
                await pacer.PaceAsync(result.Count, cancellationToken).ConfigureAwait(false);

            await target.SendAsync(
                buffer.AsMemory(0, result.Count),
                WebSocketMessageType.Binary,
                endOfMessage: true,
                cancellationToken).ConfigureAwait(false);
        }
    }

    private void TerminateAndRemoveSession(RelaySessionRecord session)
    {
        lock (_gate)
        {
            RemoveSessionLocked(session);
        }
        session.Dispose();
    }

    private void RemoveSessionLocked(RelaySessionRecord session)
    {
        _sessions.Remove(session.SessionId);
        _ticketIndex.Remove(session.ControllerTicket);
        _ticketIndex.Remove(session.CompanionTicket);
    }

    private void PurgeExpiredWaitingSessionsLocked(long nowSeconds)
    {
        List<RelaySessionRecord>? expired = null;
        foreach (var session in _sessions.Values)
        {
            var bothAttached = session.ControllerSocket is not null && session.CompanionSocket is not null;
            if (!bothAttached && session.ExpiresAtUnixSeconds <= nowSeconds)
            {
                expired ??= [];
                expired.Add(session);
            }
        }

        if (expired is not null)
        {
            foreach (var session in expired)
            {
                RemoveSessionLocked(session);
                session.Dispose();
            }
        }
    }

    private int CountDeviceOccupancyLocked(string deviceId)
    {
        var count = 0;
        foreach (var session in _sessions.Values)
        {
            if (string.Equals(session.ControllerDeviceId, deviceId, StringComparison.Ordinal)
                || string.Equals(session.CompanionDeviceId, deviceId, StringComparison.Ordinal))
            {
                count++;
            }
        }
        return count;
    }

    private string GenerateUniqueTicketLocked()
    {
        Span<byte> random = stackalloc byte[32];
        while (true)
        {
            RandomNumberGenerator.Fill(random);
            var candidate = LanRelayWire.EncodeBase64UrlUnpadded(random);
            if (!_ticketIndex.ContainsKey(candidate))
            {
                CryptographicOperations.ZeroMemory(random);
                return candidate;
            }
        }
    }

    public void Dispose()
    {
        List<RelaySessionRecord> all;
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            all = [.. _sessions.Values];
            _sessions.Clear();
            _ticketIndex.Clear();
        }

        foreach (var session in all)
            session.Dispose();
    }
}
