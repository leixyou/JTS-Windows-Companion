using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record DirectLanServerOptions
{
    public IPAddress BindAddress { get; init; } = IPAddress.Any;
    public int Port { get; init; } = DirectCompanionLimits.DefaultPort;
    public LanSubnetPolicyOptions? SubnetPolicyOptions { get; init; }
    public int MaxTotalLaneSessions { get; init; } = 16;
    public int MaxLaneSessionsPerOwner { get; init; } = CompanionRelayControlService.MaximumSessionsPerOwner;
    public int MaxDesktopSessionsPerOwner { get; init; } = CompanionRelayControlService.MaximumDesktopSessionsPerOwner;
    public bool AllowUnknownInvitationTls12 { get; init; }
    public TimeProvider? Clock { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(BindAddress);
        if (Port is < 0 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(Port), "Port must be 0 (ephemeral) or 1..65535.");
        if (MaxTotalLaneSessions is < 1 or > 256
            || MaxLaneSessionsPerOwner is < 1 or > 64
            || MaxDesktopSessionsPerOwner is < 1 or > 16)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxTotalLaneSessions), "Invalid direct LAN session limits.");
        }
    }
}

/// <summary>
/// Native raw-TCP <c>jts-direct-v1</c> / <c>jts-direct-enroll-v1</c> LAN server matching <c>JTS-Terminal-2.0</c>.
/// Enforces <see cref="LanSubnetPolicy"/> prior to <c>JTSD</c> preamble and TLS, isolates ALPN domains,
/// and dispatches authenticated streams directly to <see cref="CompanionControlHost.ServeDirectAsync"/> and lane handlers.
/// </summary>
public sealed class DirectLanServer : IDisposable, IAsyncDisposable
{
    private static readonly SslApplicationProtocol EnrollApplicationProtocol = new(DirectCompanionLimits.EnrollAlpn);

    private sealed class ActiveDirectSession : IDisposable
    {
        public Guid SessionId { get; }
        public string Owner { get; }
        public Guid PairingId { get; }
        public RelayDevicePairing Pairing { get; }
        public RelayLane Lane { get; }
        public CancellationTokenSource Cancel { get; }
        public TaskCompletionSource Finished { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly CancellationTokenSource _lease;

        public ActiveDirectSession(
            Guid sessionId,
            RelayDevicePairing pairing,
            RelayLane lane,
            CancellationToken serverStop,
            TimeProvider clock)
        {
            SessionId = sessionId;
            Pairing = pairing;
            Owner = pairing.ControllerDeviceId;
            PairingId = pairing.PairingId;
            Lane = lane;
            var remaining = pairing.ExpiresAt - clock.GetUtcNow();
            var duration = remaining <= TimeSpan.Zero
                ? TimeSpan.Zero
                : remaining < TimeSpan.FromDays(1)
                    ? remaining
                    : TimeSpan.FromDays(1);
            _lease = new CancellationTokenSource(duration, clock);
            Cancel = CancellationTokenSource.CreateLinkedTokenSource(serverStop, _lease.Token);
        }

        public void Dispose()
        {
            Cancel.Dispose();
            _lease.Dispose();
        }
    }

    private readonly DirectLanServerOptions _options;
    private readonly RelayEndpointIdentity _identity;
    private readonly DurableRelayPairingStore _pairings;
    private readonly CompanionControlHost _controlHost;
    private readonly DirectEnrollmentCoordinator? _enrollment;
    private readonly IReadOnlyDictionary<RelayLane, ICompanionRelayLaneHandler>? _lanes;
    private readonly DurableDesktopGrantStore? _desktopGrants;
    private readonly IDesktopBrokerClient? _desktopBroker;
    private readonly TimeProvider _clock;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _serverCts = new();
    private readonly SemaphoreSlim _pairingLifecycle = new(1, 1);

    private readonly object _gate = new();
    private readonly HashSet<TcpClient> _activeClients = [];
    private readonly Dictionary<Guid, ActiveDirectSession> _activeSessions = [];
    private readonly HashSet<string> _revokedOwners = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Guid> _activatedEpochs = new(StringComparer.Ordinal);

    private Task? _acceptLoopTask;
    private Task? _reconcileLoopTask;
    private IPEndPoint? _boundEndpoint;
    private bool _started;
    private int _disposed;

    public LanSubnetPolicy SubnetPolicy { get; }
    public DirectEnrollmentCoordinator? Enrollment => _enrollment;
    public IPEndPoint BoundEndpoint => _boundEndpoint ?? throw new InvalidOperationException("DirectLanServer has not been started.");
    public ushort BoundPort => (ushort)BoundEndpoint.Port;

    public DirectLanServer(
        DirectLanServerOptions options,
        RelayEndpointIdentity identity,
        DurableRelayPairingStore pairings,
        CompanionControlHost controlHost,
        DirectEnrollmentCoordinator? enrollment = null,
        IReadOnlyDictionary<RelayLane, ICompanionRelayLaneHandler>? lanes = null,
        DurableDesktopGrantStore? desktopGrants = null,
        IDesktopBrokerClient? desktopBroker = null,
        LanSubnetPolicy? subnetPolicy = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(pairings);
        ArgumentNullException.ThrowIfNull(controlHost);
        options.Validate();

        if (!string.Equals(pairings.LocalDeviceId, identity.DeviceId, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_SERVER_IDENTITY_MISMATCH", 400);

        if (enrollment is not null && !string.Equals(enrollment.CompanionDeviceId, identity.DeviceId, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_SERVER_IDENTITY_MISMATCH", 400);

        _options = options;
        _identity = identity;
        _pairings = pairings;
        _controlHost = controlHost;
        _enrollment = enrollment;
        _lanes = lanes;
        _desktopGrants = desktopGrants;
        _desktopBroker = desktopBroker;
        _clock = options.Clock ?? TimeProvider.System;
        SubnetPolicy = subnetPolicy ?? new LanSubnetPolicy(options.SubnetPolicyOptions, _clock);

        _listener = new TcpListener(options.BindAddress, options.Port);
        if (options.BindAddress.Equals(IPAddress.IPv6Any))
            _listener.Server.DualMode = true;
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (_started)
            throw new InvalidOperationException("DirectLanServer is already started.");

        _listener.Start(backlog: 64);
        _boundEndpoint = (IPEndPoint)_listener.LocalEndpoint;
        _started = true;
        _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_serverCts.Token), CancellationToken.None);
        _reconcileLoopTask = Task.Run(() => ReconcileLoopAsync(_serverCts.Token), CancellationToken.None);
    }

    public async ValueTask ActivatePairingAsync(string owner, Guid pairingId, CancellationToken cancellationToken = default)
    {
        if (!LanRelayWire.IsDeviceId(owner) || pairingId == Guid.Empty)
            throw new LanRelayException("DIRECT_PAIRING_IDENTITY_INVALID", 400);

        await _pairingLifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var pairing = await _pairings.FindAsync(owner, cancellationToken).ConfigureAwait(false);
            if (pairing is null || pairing.PairingId != pairingId || pairing.ExpiresAt <= _clock.GetUtcNow())
                throw new LanRelayException("DIRECT_REBIND_REJECTED", 409);

            Task[] stopped;
            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed != 0, this);
                cancellationToken.ThrowIfCancellationRequested();
                stopped = IsPairingBlockedLocked(owner, pairingId)
                    ? _activeSessions.Values.Where(s => s.Owner == owner).Select(s => s.Finished.Task).ToArray()
                    : [];
            }

            if (stopped.Length > 0)
                await Task.WhenAll(stopped).WaitAsync(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);

            var controlGrants = pairing.GrantsFor(RelayLane.Control);
            if (controlGrants.Count > 0)
                await _controlHost.ActivatePeerGrantsAsync(owner, controlGrants, cancellationToken).ConfigureAwait(false);

            var rechecked = await _pairings.FindAsync(owner, cancellationToken).ConfigureAwait(false);
            if (rechecked is null || rechecked.PairingId != pairingId || rechecked.ExpiresAt <= _clock.GetUtcNow())
                throw new LanRelayException("DIRECT_REBIND_REJECTED", 409);

            lock (_gate)
            {
                ObjectDisposedException.ThrowIf(_disposed != 0, this);
                if (_revokedOwners.Contains(owner))
                    _activatedEpochs[owner] = pairingId;
            }
        }
        finally
        {
            _pairingLifecycle.Release();
        }
    }

    public async ValueTask RevokePairingAsync(string owner, Guid pairingId, CancellationToken cancellationToken = default)
    {
        if (!LanRelayWire.IsDeviceId(owner) || pairingId == Guid.Empty)
            throw new LanRelayException("DIRECT_PAIRING_IDENTITY_INVALID", 400);

        await _pairingLifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            await _pairings.RevokeAsync(owner, pairingId, cancellationToken).ConfigureAwait(false);
            if (_desktopGrants is not null)
                await _desktopGrants.RevokeByOwnerOrPairingAsync(owner, pairingId, CancellationToken.None).ConfigureAwait(false);

            var stoppedTasks = StopPeerCore(owner, pairingId);
            var drainToken = cancellationToken.IsCancellationRequested ? CancellationToken.None : cancellationToken;
            if (stoppedTasks.Length > 0)
            {
                try { await Task.WhenAll(stoppedTasks).WaitAsync(TimeSpan.FromSeconds(5), drainToken).ConfigureAwait(false); }
                catch { }
            }

            if (_desktopBroker is not null)
                await _desktopBroker.RevokeAndDrainOwnerAsync(owner, pairingId, drainToken).ConfigureAwait(false);
        }
        finally
        {
            _pairingLifecycle.Release();
        }
    }

    public async ValueTask RevokeGrantDurablyAsync(string owner, Guid grantId, CancellationToken cancellationToken = default)
    {
        await _controlHost.RevokeGrantDurablyAsync(owner, grantId, cancellationToken).ConfigureAwait(false);
        CancelActiveSessionsForOwner(owner);
    }

    public Task[] StopPeer(string owner, Guid? pairingId = null)
    {
        if (!LanRelayWire.IsDeviceId(owner))
            throw new ArgumentException("An exact 64-hex peer identity is required.", nameof(owner));
        return StopPeerCore(owner, pairingId);
    }

    public async Task StopAsync()
    {
        if (!_started)
            return;

        await _serverCts.CancelAsync().ConfigureAwait(false);
        try { _listener.Stop(); } catch { }

        ActiveDirectSession[] activeSessions;
        TcpClient[] clientsToClose;
        lock (_gate)
        {
            activeSessions = [.. _activeSessions.Values];
            clientsToClose = [.. _activeClients];
            _activeClients.Clear();
        }

        foreach (var session in activeSessions)
        {
            try { session.Cancel.Cancel(); } catch (ObjectDisposedException) { }
        }

        foreach (var client in clientsToClose)
        {
            try { client.Dispose(); } catch { }
        }

        if (activeSessions.Length > 0)
        {
            try { await Task.WhenAll(activeSessions.Select(s => s.Finished.Task)).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false); }
            catch { }
        }

        if (_acceptLoopTask is not null)
        {
            try { await _acceptLoopTask.ConfigureAwait(false); } catch { }
        }

        if (_reconcileLoopTask is not null)
        {
            try { await _reconcileLoopTask.ConfigureAwait(false); } catch { }
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
            {
                if (cancellationToken.IsCancellationRequested)
                    break;
                continue;
            }

            var remoteIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address;
            if (!SubnetPolicy.TryAcquireConnection(remoteIp, out var connectionLease, out _))
            {
                AbortAndDisposeClient(client);
                continue;
            }

            lock (_gate)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    connectionLease!.Dispose();
                    client.Dispose();
                    break;
                }
                _activeClients.Add(client);
            }

            _ = Task.Run(() => ServeClientAsync(client, connectionLease!, cancellationToken), CancellationToken.None);
        }
    }

    private async Task ServeClientAsync(TcpClient client, LanConnectionLease connectionLease, CancellationToken serverToken)
    {
        try
        {
            client.NoDelay = true;
            if (!SubnetPolicy.TryConsumeRequestQuota(connectionLease.NormalizedAddress))
                return;

            await using var networkStream = client.GetStream();
            DirectPreamble preamble;
            using (var preambleDeadline = CancellationTokenSource.CreateLinkedTokenSource(serverToken))
            {
                preambleDeadline.CancelAfter(TimeSpan.FromSeconds(15));
                preamble = await DirectPreamble.ReadAsync(networkStream, preambleDeadline.Token).ConfigureAwait(false);
            }

            if (preamble.Kind == DirectPreambleKind.Enroll && preamble.Enroll is { } enrollPreamble)
            {
                await ServeEnrollmentAsync(networkStream, enrollPreamble, serverToken).ConfigureAwait(false);
            }
            else if (preamble.Kind == DirectPreambleKind.Lane && preamble.Lane is { } lanePreamble)
            {
                await ServeLaneAsync(client, networkStream, lanePreamble, serverToken).ConfigureAwait(false);
            }
        }
        catch
        {
            // Isolate per-connection protocol/TLS/socket failures; never crash the listener or leak secrets.
        }
        finally
        {
            lock (_gate)
            {
                _activeClients.Remove(client);
            }
            connectionLease.Dispose();
            try { client.Dispose(); } catch { }
        }
    }

    private async Task ServeEnrollmentAsync(Stream networkStream, DirectEnrollPreamble preamble, CancellationToken serverToken)
    {
        if (_enrollment is null
            || !string.Equals(preamble.CompanionDeviceId, _identity.DeviceId, StringComparison.Ordinal))
        {
            return;
        }

        var tlsPolicy = _enrollment.GetEnrollmentTlsPolicy(preamble.InvitationId, _options.AllowUnknownInvitationTls12);
        var protocols = tlsPolicy == RelayTlsPolicy.Tls13 ? SslProtocols.Tls13 : SslProtocols.Tls12;

        await using var tls = new SslStream(networkStream, leaveInnerStreamOpen: false);
        using (var handshakeDeadline = CancellationTokenSource.CreateLinkedTokenSource(serverToken))
        {
            handshakeDeadline.CancelAfter(TimeSpan.FromSeconds(15));
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = _identity.Certificate,
                ClientCertificateRequired = false,
                EnabledSslProtocols = protocols,
                ApplicationProtocols = [EnrollApplicationProtocol],
                AllowRenegotiation = false,
                AllowTlsResume = false,
                EncryptionPolicy = EncryptionPolicy.RequireEncryption,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            }, handshakeDeadline.Token).ConfigureAwait(false);
        }

        if (!tls.IsEncrypted
            || tls.NegotiatedApplicationProtocol != EnrollApplicationProtocol
            || !RelaySecureStream.AcceptNegotiatedCipher(tlsPolicy, tls.SslProtocol, tls.NegotiatedCipherSuite))
        {
            throw new RelayProtocolException("RELAY_TLS_POLICY_REJECTED");
        }

        using var exchangeDeadline = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
        exchangeDeadline.CancelAfter(TimeSpan.FromSeconds(15));
        var requestBytes = await DirectEnrollmentWire.ReadFrameAsync(tls, exchangeDeadline.Token).ConfigureAwait(false);
        var responseBytes = _enrollment.HandlePoll(preamble.InvitationId, requestBytes);
        await DirectEnrollmentWire.WriteFrameAsync(tls, responseBytes, exchangeDeadline.Token).ConfigureAwait(false);
        try { await tls.ShutdownAsync().WaitAsync(TimeSpan.FromMilliseconds(250), exchangeDeadline.Token).ConfigureAwait(false); }
        catch { }
    }

    private async Task ServeLaneAsync(TcpClient client, Stream networkStream, DirectLanePreamble preamble, CancellationToken serverToken)
    {
        if (!string.Equals(preamble.CompanionDeviceId, _identity.DeviceId, StringComparison.Ordinal))
            return;

        if (preamble.Lane != RelayLane.Control && (_lanes is null || !_lanes.ContainsKey(preamble.Lane)))
            return;

        var pairing = await _pairings.FindAsync(preamble.ControllerDeviceId, serverToken).ConfigureAwait(false);
        if (pairing is null || pairing.ExpiresAt <= _clock.GetUtcNow())
            return;

        RelayPeerTrust sessionTrust;
        if (preamble.Lane == RelayLane.Desktop)
        {
            if (_desktopGrants is null)
                return;

            var controlGrants = pairing.GrantsFor(RelayLane.Control);
            var activeDesktopGrant = await _desktopGrants.FindAnyActiveForPairingAsync(
                preamble.ControllerDeviceId,
                pairing.PairingId,
                controlGrants.Count > 0 ? controlGrants : null,
                serverToken).ConfigureAwait(false);
            if (activeDesktopGrant is null)
                return;

            var allowedLanes = Enum.GetValues<RelayLane>()
                .Where(lane => lane == RelayLane.Desktop || pairing.PeerTrust.Allows(lane))
                .ToArray();
            sessionTrust = new RelayPeerTrust(pairing.ControllerDeviceId, pairing.TlsPolicy, allowedLanes);
        }
        else
        {
            if (!pairing.AllowedLanes.Contains(preamble.Lane))
                return;
            sessionTrust = pairing.PeerTrust;
        }

        ActiveDirectSession session;
        lock (_gate)
        {
            serverToken.ThrowIfCancellationRequested();
            if (IsPairingBlockedLocked(preamble.ControllerDeviceId, pairing.PairingId)
                || _activeSessions.ContainsKey(preamble.SessionId)
                || _activeSessions.Count >= _options.MaxTotalLaneSessions
                || _activeSessions.Values.Count(s => s.Owner == preamble.ControllerDeviceId) >= _options.MaxLaneSessionsPerOwner
                || (preamble.Lane == RelayLane.Rdp && _activeSessions.Values.Any(s => s.Owner == preamble.ControllerDeviceId && s.Lane == RelayLane.Rdp))
                || (preamble.Lane == RelayLane.Desktop && _activeSessions.Values.Count(s => s.Owner == preamble.ControllerDeviceId && s.Lane == RelayLane.Desktop) >= _options.MaxDesktopSessionsPerOwner))
            {
                return;
            }

            session = new ActiveDirectSession(preamble.SessionId, pairing, preamble.Lane, serverToken, _clock);
            _activeSessions.Add(preamble.SessionId, session);
        }

        using var closeSocketOnCancel = session.Cancel.Token.Register(() =>
        {
            try { client.Dispose(); } catch { }
        });

        try
        {
            var binding = preamble.ToRelayBinding();
            if (preamble.Lane == RelayLane.Control)
            {
                await _controlHost.ServeDirectAsync(networkStream, _identity, sessionTrust, binding, session.Cancel.Token).ConfigureAwait(false);
            }
            else
            {
                var handler = _lanes![preamble.Lane];
                await using var tls = await RelaySecureStream.AuthenticateAsync(
                    networkStream,
                    _identity,
                    sessionTrust,
                    binding,
                    controller: false,
                    session.Cancel.Token,
                    RelaySecureStream.DirectApplicationProtocol).ConfigureAwait(false);
                using var closeTlsOnCancel = session.Cancel.Token.Register(tls.Dispose);

                lock (_gate)
                {
                    if (IsPairingBlockedLocked(preamble.ControllerDeviceId, pairing.PairingId))
                        return;
                }

                await handler.ServeAsync(tls, binding.ControllerDeviceId, session.Cancel.Token).ConfigureAwait(false);
            }
        }
        finally
        {
            lock (_gate)
            {
                _activeSessions.Remove(preamble.SessionId);
            }
            session.Dispose();
            session.Finished.TrySetResult();
        }
    }

    private async Task ReconcileLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(2), _clock, cancellationToken).ConfigureAwait(false);
                await ReconcileActivePairingsAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private async Task ReconcileActivePairingsAsync(CancellationToken cancellationToken)
    {
        await _pairingLifecycle.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ActiveDirectSession[] snapshot;
            lock (_gate)
            {
                if (_activeSessions.Count == 0)
                    return;
                snapshot = [.. _activeSessions.Values];
            }

            foreach (var group in snapshot.GroupBy(s => s.Owner, StringComparer.Ordinal))
            {
                var current = await _pairings.FindAsync(group.Key, cancellationToken).ConfigureAwait(false);
                var now = _clock.GetUtcNow();
                if (current is null
                    || current.ExpiresAt <= now
                    || group.Any(s => s.PairingId != current.PairingId))
                {
                    Guid? revokedId = current is null ? group.First().PairingId : null;
                    _ = StopPeerCore(group.Key, revokedId);
                    if (_desktopBroker is not null)
                    {
                        try { await _desktopBroker.RevokeAndDrainOwnerAsync(group.Key, revokedId, cancellationToken).ConfigureAwait(false); }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { throw; }
                        catch { }
                    }
                }
            }
        }
        finally
        {
            _pairingLifecycle.Release();
        }
    }

    private Task[] StopPeerCore(string owner, Guid? pairingId)
    {
        if (_desktopGrants is not null)
            _desktopGrants.RevokeByOwnerOrPairing(owner, pairingId);

        ActiveDirectSession[] affected;
        lock (_gate)
        {
            if (!_revokedOwners.Contains(owner) && _revokedOwners.Count >= 4096)
            {
                _serverCts.Cancel();
                throw new LanRelayException("DIRECT_PAIRING_CAPACITY_EXCEEDED", 500);
            }
            _revokedOwners.Add(owner);
            _activatedEpochs.Remove(owner);
            affected = _activeSessions.Values.Where(s => s.Owner == owner).ToArray();
        }

        try
        {
            _controlHost.RevokePeer(owner);
        }
        finally
        {
            foreach (var session in affected)
            {
                try { session.Cancel.Cancel(); } catch (ObjectDisposedException) { }
            }
        }

        return affected.Select(s => s.Finished.Task).ToArray();
    }

    private void CancelActiveSessionsForOwner(string owner)
    {
        ActiveDirectSession[] affected;
        lock (_gate)
        {
            affected = _activeSessions.Values.Where(s => s.Owner == owner).ToArray();
        }
        foreach (var session in affected)
        {
            try { session.Cancel.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    private bool IsPairingBlockedLocked(string owner, Guid pairingId)
        => _revokedOwners.Contains(owner)
            && (!_activatedEpochs.TryGetValue(owner, out var activeEpoch) || activeEpoch != pairingId);

    private static void AbortAndDisposeClient(TcpClient client)
    {
        try { client.Client.LingerState = new LingerOption(enable: true, seconds: 0); } catch { }
        try { client.Dispose(); } catch { }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        await StopAsync().ConfigureAwait(false);
        _pairingLifecycle.Dispose();
        _serverCts.Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        StopAsync().GetAwaiter().GetResult();
        _pairingLifecycle.Dispose();
        _serverCts.Dispose();
    }
}
