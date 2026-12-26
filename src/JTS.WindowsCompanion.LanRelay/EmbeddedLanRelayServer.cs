using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record EmbeddedLanRelayOptions
{
    public IPAddress BindAddress { get; init; } = IPAddress.Any;
    public int Port { get; init; } = WindowsLanFirewallManager.DefaultPort;
    public string? PublicHost { get; init; }
    public required string StateDirectory { get; init; }
    public required ITaskPayloadProtector Protector { get; init; }
    public string? LocalCompanionSpkiBase64 { get; init; }
    public LanSubnetPolicyOptions? SubnetPolicyOptions { get; init; }
    public int DesktopBytesPerSecond { get; init; } = 4 * 1024 * 1024;
    public int MaxSessionsTotal { get; init; } = 32;
    public int MaxSessionsPerDevice { get; init; } = 16;
    public Action<string>? VerifyPathAccess { get; init; }
    public TimeProvider? Clock { get; init; }

    internal void Validate()
    {
        ArgumentNullException.ThrowIfNull(BindAddress);
        ArgumentNullException.ThrowIfNull(Protector);
        if (string.IsNullOrWhiteSpace(StateDirectory) || !Path.IsPathFullyQualified(StateDirectory))
            throw new ArgumentException("A fully-qualified StateDirectory is required.", nameof(StateDirectory));

        if (Port is < 0 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(Port), "Port must be 0 (ephemeral) or 1..65535.");

        if (DesktopBytesPerSecond is < 16384 or > 1_073_741_824)
            throw new ArgumentOutOfRangeException(nameof(DesktopBytesPerSecond));

        if (MaxSessionsTotal < 2 || MaxSessionsPerDevice < 2)
            throw new ArgumentOutOfRangeException(nameof(MaxSessionsTotal), "Session limits must be at least 2.");
    }
}

/// <summary>
/// Pure standard-library (<see cref="TcpListener"/> + <see cref="SslStream"/> + bounded HTTP/1.1 + <see cref="System.Net.WebSockets.WebSocket"/>)
/// single-host LAN direct self-relay compatible with <c>JTS-Terminal-2.0</c>.
/// </summary>
public sealed class EmbeddedLanRelayServer : IDisposable, IAsyncDisposable
{
    public const int DesktopMaximumBufferedBytes = 16384;

    private static readonly byte[] HealthzBody = Encoding.UTF8.GetBytes("{\"status\":\"ok\"}");
    private static readonly byte[] InfoBody = Encoding.UTF8.GetBytes("{\"protocolVersion\":1,\"lanes\":[\"control\",\"file\",\"rdp\"]}");

    private readonly EmbeddedLanRelayOptions _options;
    private readonly TimeProvider _clock;
    private readonly byte[] _capabilitiesBody;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _serverCts = new();
    private readonly object _activeClientsGate = new();
    private readonly HashSet<TcpClient> _activeClients = [];

    private LanChallengeService? _challenges;
    private LanEnrollmentRegistry? _enrollment;
    private LanSessionCoordinator? _sessions;
    private Task? _acceptLoopTask;
    private IPEndPoint? _boundEndpoint;
    private Uri? _publicOrigin;
    private string? _canonicalOrigin;
    private bool _started;
    private int _disposed;

    public EmbeddedLanRelayServer(
        EmbeddedLanRelayOptions options,
        LanTlsCertificateStore? certificateStore = null,
        LanControllerAdmissionStore? admissionStore = null,
        LanSubnetPolicy? subnetPolicy = null)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        _options = options;
        _clock = options.Clock ?? TimeProvider.System;
        Directory.CreateDirectory(options.StateDirectory);

        SubnetPolicy = subnetPolicy ?? new LanSubnetPolicy(options.SubnetPolicyOptions, _clock);
        CertificateStore = certificateStore ?? new LanTlsCertificateStore(
            Path.Combine(options.StateDirectory, LanTlsCertificateStore.DefaultFileName),
            options.Protector,
            _clock,
            options.VerifyPathAccess);
        AdmissionStore = admissionStore ?? new LanControllerAdmissionStore(
            Path.Combine(options.StateDirectory, LanControllerAdmissionStore.DefaultFileName),
            options.Protector,
            _clock,
            options.VerifyPathAccess);

        _ownsCertificateStore = certificateStore is null;
        _ownsAdmissionStore = admissionStore is null;

        if (!string.IsNullOrWhiteSpace(options.LocalCompanionSpkiBase64))
            LocalCompanionDeviceId = AdmissionStore.RegisterLocalCompanion(options.LocalCompanionSpkiBase64);

        _capabilitiesBody = JsonSerializer.SerializeToUtf8Bytes(new
        {
            protocolVersion = 1,
            extensions = new[] { "desktop-v1" },
            lanes = new[] { "control", "file", "rdp", "desktop" },
            desktopMaximumBufferedBytes = DesktopMaximumBufferedBytes,
            desktopBytesPerSecond = options.DesktopBytesPerSecond,
        });

        _listener = new TcpListener(options.BindAddress, options.Port);
        if (options.BindAddress.Equals(IPAddress.IPv6Any))
            _listener.Server.DualMode = true;
    }

    private readonly bool _ownsCertificateStore;
    private readonly bool _ownsAdmissionStore;

    public LanTlsCertificateStore CertificateStore { get; }
    public LanControllerAdmissionStore AdmissionStore { get; }
    public LanSubnetPolicy SubnetPolicy { get; }
    public string? LocalCompanionDeviceId { get; }

    public IPEndPoint BoundEndpoint => _boundEndpoint ?? throw new InvalidOperationException("Server has not been started.");
    public Uri PublicOrigin => _publicOrigin ?? throw new InvalidOperationException("Server has not been started.");
    public string CanonicalOrigin => _canonicalOrigin ?? throw new InvalidOperationException("Server has not been started.");

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed != 0, this);
        if (_started)
            throw new InvalidOperationException("EmbeddedLanRelayServer is already started.");

        var hostForOrigin = ResolvePublicHost(_options.BindAddress, _options.PublicHost);
        var extraIps = IPAddress.TryParse(hostForOrigin, out var parsedOriginIp) ? new[] { parsedOriginIp } : null;
        var extraDns = extraIps is null ? new[] { hostForOrigin } : null;
        _ = CertificateStore.GetOrCreateServerCertificate(extraIps, extraDns);

        _listener.Start(backlog: 64);
        _boundEndpoint = (IPEndPoint)_listener.LocalEndpoint;

        var formattedHost = IPAddress.TryParse(hostForOrigin, out var hostIp) && hostIp.AddressFamily == AddressFamily.InterNetworkV6
            ? $"[{hostIp}]"
            : hostForOrigin.ToLowerInvariant();
        var portPart = _boundEndpoint.Port == 443
            ? string.Empty
            : ":" + _boundEndpoint.Port.ToString(CultureInfo.InvariantCulture);
        var rawOrigin = $"https://{formattedHost}{portPart}";
        _canonicalOrigin = LanRelayWire.CanonicalizeOrigin(rawOrigin);
        _publicOrigin = new Uri(_canonicalOrigin + "/");

        _challenges = new LanChallengeService(_canonicalOrigin, AdmissionStore, _clock);

        _enrollment = new LanEnrollmentRegistry(
            _canonicalOrigin,
            AdmissionStore,
            _clock,
            onEdgeRevoked: (controllerId, companionId) => _sessions?.TerminateSessionsForEdge(controllerId, companionId),
            expectedLocalCompanionDeviceId: LocalCompanionDeviceId,
            storagePath: Path.Combine(_options.StateDirectory, LanEnrollmentRegistry.DefaultFileName),
            protector: _options.Protector,
            verifyPathAccess: _options.VerifyPathAccess);

        _sessions = new LanSessionCoordinator(
            AdmissionStore,
            hasPendingRevocation: (controllerId, companionId) => _enrollment.HasPendingRevocationsForPair(controllerId, companionId),
            clock: _clock,
            maxSessionsTotal: _options.MaxSessionsTotal,
            maxSessionsPerDevice: _options.MaxSessionsPerDevice,
            desktopBytesPerSecond: _options.DesktopBytesPerSecond);

        _started = true;
        _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_serverCts.Token));
    }

    public string PromoteQuarantinedController(Guid invitationId, string controllerSpkiBase64)
    {
        if (!_started || _enrollment is null)
            throw new InvalidOperationException("EmbeddedLanRelayServer has not been started.");
        return _enrollment.PromoteQuarantinedController(invitationId, controllerSpkiBase64);
    }

    public string PromoteQuarantinedWithEnrollmentCode(string enrollmentCodeUri)
    {
        if (!_started || _enrollment is null)
            throw new InvalidOperationException("EmbeddedLanRelayServer has not been started.");
        return _enrollment.PromoteQuarantinedWithEnrollmentCode(enrollmentCodeUri);
    }

    public bool RemoveAdmittedController(string controllerDeviceId)
    {
        var removed = AdmissionStore.RemoveController(controllerDeviceId);
        if (removed)
            _sessions?.TerminateSessionsForController(controllerDeviceId);
        return removed;
    }

    public async Task StopAsync()
    {
        if (Interlocked.CompareExchange(ref _disposed, 0, 0) != 0 && !_started)
            return;

        await _serverCts.CancelAsync().ConfigureAwait(false);
        try { _listener.Stop(); } catch { }

        TcpClient[] clientsToClose;
        lock (_activeClientsGate)
        {
            clientsToClose = [.. _activeClients];
            _activeClients.Clear();
        }

        foreach (var client in clientsToClose)
        {
            try { client.Dispose(); } catch { }
        }

        _sessions?.Dispose();

        if (_acceptLoopTask is not null)
        {
            try { await _acceptLoopTask.ConfigureAwait(false); }
            catch { }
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
                try { client.Client.LingerState = new LingerOption(enable: true, seconds: 0); } catch { }
                client.Dispose();
                continue;
            }

            lock (_activeClientsGate)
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

    private async Task ServeClientAsync(TcpClient client, LanConnectionLease connectionLease, CancellationToken serverCancellationToken)
    {
        try
        {
            client.NoDelay = true;
            await using var networkStream = client.GetStream();
            await using var sslStream = new SslStream(networkStream, leaveInnerStreamOpen: false);

            var certificate = CertificateStore.GetOrCreateServerCertificate();
            using (var handshakeTimeout = CancellationTokenSource.CreateLinkedTokenSource(serverCancellationToken))
            {
                handshakeTimeout.CancelAfter(TimeSpan.FromSeconds(10));
                await sslStream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12,
                    AllowRenegotiation = false,
                    EncryptionPolicy = EncryptionPolicy.RequireEncryption,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                }, handshakeTimeout.Token).ConfigureAwait(false);
            }

            var http = new LanHttpConnection(sslStream);
            while (!serverCancellationToken.IsCancellationRequested)
            {
                LanHttpRequest? request;
                using (var readTimeout = CancellationTokenSource.CreateLinkedTokenSource(serverCancellationToken))
                {
                    readTimeout.CancelAfter(TimeSpan.FromSeconds(30));
                    try
                    {
                        request = await http.ReadRequestAsync(readTimeout.Token).ConfigureAwait(false);
                    }
                    catch (LanRelayException ex)
                    {
                        await SafeWriteErrorAsync(http, ex.HttpStatusCode, ex.Code, keepAlive: false, serverCancellationToken).ConfigureAwait(false);
                        await GracefulCloseAfterEarlyErrorAsync(sslStream, networkStream, client, serverCancellationToken).ConfigureAwait(false);
                        break;
                    }
                }

                if (request is null)
                    break;

                if (!SubnetPolicy.TryConsumeRequestQuota(connectionLease.NormalizedAddress))
                {
                    await SafeWriteErrorAsync(http, 429, "LAN_IP_RATE_LIMITED", keepAlive: false, serverCancellationToken).ConfigureAwait(false);
                    break;
                }

                if (string.Equals(request.Method, "GET", StringComparison.Ordinal)
                    && string.Equals(request.Path, "/v1/channel", StringComparison.Ordinal))
                {
                    try
                    {
                        await _sessions!.HandleChannelUpgradeAsync(http, request, serverCancellationToken).ConfigureAwait(false);
                    }
                    catch (LanRelayException ex)
                    {
                        await SafeWriteErrorAsync(http, ex.HttpStatusCode, ex.Code, keepAlive: false, serverCancellationToken).ConfigureAwait(false);
                    }
                    // WebSocket upgrade takes ownership of the underlying stream for the rest of the connection.
                    break;
                }

                bool keepAlive = request.KeepAlive;
                try
                {
                    var (statusCode, bodyBytes) = DispatchHttpRequest(request);
                    await http.WriteJsonResponseAsync(statusCode, bodyBytes, keepAlive, serverCancellationToken).ConfigureAwait(false);
                }
                catch (LanRelayException ex)
                {
                    if (ex.HttpStatusCode is 413 or 429 or 431)
                        keepAlive = false;
                    await SafeWriteErrorAsync(http, ex.HttpStatusCode, ex.Code, keepAlive, serverCancellationToken).ConfigureAwait(false);
                }

                if (!keepAlive)
                    break;
            }
        }
        catch
        {
            // Isolate per-connection TLS/socket errors; never crash the accept loop or log credentials.
        }
        finally
        {
            lock (_activeClientsGate)
            {
                _activeClients.Remove(client);
            }
            connectionLease.Dispose();
            try { client.Dispose(); } catch { }
        }
    }

    private (int StatusCode, byte[] Body) DispatchHttpRequest(LanHttpRequest request)
    {
        // Reject unexpected query parameters on all HTTP API endpoints.
        if (!string.Equals(request.RawTarget, request.Path, StringComparison.Ordinal))
            throw new LanRelayException("HTTP_QUERY_NOT_ALLOWED", 400);

        if (string.Equals(request.Method, "GET", StringComparison.Ordinal))
        {
            if (request.Body.Length != 0)
                throw new LanRelayException("HTTP_GET_BODY_FORBIDDEN", 400);

            return request.Path switch
            {
                "/healthz" => (200, HealthzBody),
                "/v1/info" => (200, InfoBody),
                "/v1/capabilities" => (200, _capabilitiesBody),
                _ => throw new LanRelayException("RELAY_ENDPOINT_NOT_FOUND", 404),
            };
        }

        if (string.Equals(request.Method, "POST", StringComparison.Ordinal))
        {
            return request.Path switch
            {
                "/v1/challenges" => (200, SerializeChallenge(_challenges!.IssueChallenge(request.Body))),
                "/v1/presence" => (200, _sessions!.HandlePresence(_challenges!.VerifyAndConsume("presence", request.Body))),
                "/v1/devices" => (200, _sessions!.HandleDevices(_challenges!.VerifyAndConsume("devices", request.Body))),
                "/v1/sessions" => (200, _sessions!.HandleCreateSession(_challenges!.VerifyAndConsume("sessions", request.Body))),
                "/v1/poll" => (200, _sessions!.HandlePoll(_challenges!.VerifyAndConsume("poll", request.Body))),
                "/v1/enrollment" => (200, _enrollment!.HandleControllerEnrollment(_challenges!.VerifyAndConsume("enrollment", request.Body))),
                "/v1/enrollment/offer" => (200, _enrollment!.HandleTokenOffer(request.Body)),
                "/v1/enrollment/claim" => (200, _enrollment!.HandleTokenClaim(request.Body)),
                "/v1/enrollment/receipt" => (200, _enrollment!.HandleTokenReceipt(request.Body)),
                "/v1/revocations" => (200, _enrollment!.HandleRevocations(_challenges!.VerifyAndConsume("revocations", request.Body))),
                _ => throw new LanRelayException("RELAY_ENDPOINT_NOT_FOUND", 404),
            };
        }

        throw new LanRelayException("HTTP_METHOD_NOT_ALLOWED", 405);
    }

    private static byte[] SerializeChallenge(ChallengeResponsePayload payload)
        => JsonSerializer.SerializeToUtf8Bytes(new
        {
            challengeId = payload.ChallengeId,
            nonceBase64 = payload.NonceBase64,
            expiresAtUnixSeconds = payload.ExpiresAtUnixSeconds,
        });

    private static async Task SafeWriteErrorAsync(
        LanHttpConnection http,
        int statusCode,
        string code,
        bool keepAlive,
        CancellationToken cancellationToken)
    {
        try
        {
            var body = JsonSerializer.SerializeToUtf8Bytes(new { code });
            using var writeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            writeTimeout.CancelAfter(TimeSpan.FromSeconds(5));
            await http.WriteJsonResponseAsync(statusCode, body, keepAlive, writeTimeout.Token).ConfigureAwait(false);
        }
        catch
        {
            // Ignore broken pipe when peer closed first.
        }
    }

    /// <summary>
    /// RFC 9112 §9.6 graceful tear-down when rejecting a request (e.g. 413 Payload Too Large) before
    /// draining the request body: sends TLS close_notify + TCP FIN half-close and drains up to 64 KiB
    /// briefly so Windows Winsock does not emit a TCP RST that clobbers the HTTP error response.
    /// </summary>
    private static async Task GracefulCloseAfterEarlyErrorAsync(
        SslStream sslStream,
        Stream networkStream,
        TcpClient client,
        CancellationToken cancellationToken)
    {
        try
        {
            using var closeTimeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            closeTimeout.CancelAfter(TimeSpan.FromMilliseconds(250));
            try
            {
                await sslStream.ShutdownAsync().WaitAsync(closeTimeout.Token).ConfigureAwait(false);
            }
            catch
            {
            }

            try
            {
                client.Client.Shutdown(SocketShutdown.Send);
            }
            catch
            {
            }

            var scratch = new byte[4096];
            var drained = 0;
            while (drained < 65536 && !closeTimeout.IsCancellationRequested)
            {
                var read = await networkStream.ReadAsync(scratch, closeTimeout.Token).ConfigureAwait(false);
                if (read == 0)
                    break;
                drained += read;
            }
        }
        catch
        {
        }
    }

    private static string ResolvePublicHost(IPAddress bindAddress, string? configuredHost)
    {
        if (!string.IsNullOrWhiteSpace(configuredHost))
            return configuredHost.Trim();

        if (!bindAddress.Equals(IPAddress.Any) && !bindAddress.Equals(IPAddress.IPv6Any))
            return LanSubnetPolicy.Normalize(bindAddress).ToString();

        Span<byte> b = stackalloc byte[4];
        foreach (var candidate in LanTlsCertificateStore.DiscoverLocalLanAddresses())
        {
            if (candidate.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(candidate))
            {
                if (candidate.TryWriteBytes(b, out _) && !(b[0] == 169 && b[1] == 254))
                    return candidate.ToString();
            }
        }

        return IPAddress.Loopback.ToString();
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        await StopAsync().ConfigureAwait(false);
        DisposeCore();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        StopAsync().GetAwaiter().GetResult();
        DisposeCore();
    }

    private void DisposeCore()
    {
        _sessions?.Dispose();
        _enrollment?.Dispose();
        _challenges?.Dispose();
        if (_ownsAdmissionStore)
            AdmissionStore.Dispose();
        if (_ownsCertificateStore)
            CertificateStore.Dispose();
        _serverCts.Dispose();
    }
}
