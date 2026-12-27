using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using Xunit;

namespace JTS.WindowsCompanion.AuthorityService.Tests;

public sealed class AuthorityDirectLanEndToEndTests
{
    [Fact]
    public async Task DirectLanAuthorityHostsJtsdWithoutSelfPollingApprovesMacAuthorizesDirectLocalDesktopAndCascadesRevoke()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        var tempRoot = Directory.CreateTempSubdirectory("jts-authority-direct-v1-");
        try
        {
            var authorityDir = Path.Combine(tempRoot.FullName, "authority");
            var sharedDir = Path.Combine(tempRoot.FullName, "shared");
            Directory.CreateDirectory(authorityDir);
            Directory.CreateDirectory(sharedDir);

            using var companion = new DirectEndpointKeyFixture("Authority-Direct-Companion");
            using var mac = new DirectEndpointKeyFixture("Mac-Direct-Controller");
            var protector = new DirectTestProtector();
            InitializeProvisionedStores(authorityDir, companion.DeviceId, protector);

            var enrollmentId = Guid.NewGuid();
            var port = ReserveLoopbackPort();
            var relayOriginText = $"https://127.0.0.1:{port}/";
            var configJson = $$"""
                {
                  "schemaVersion": 2,
                  "enabled": true,
                  "enrollmentId": "{{enrollmentId:D}}",
                  "deviceId": "{{companion.DeviceId}}",
                  "authoritySid": "S-1-5-21-111111111-222222222-333333333-1001",
                  "relayOrigin": "{{relayOriginText}}",
                  "worker": {
                    "accountName": ".\\JTS25W_testworker",
                    "accountSid": "S-1-5-21-111111111-222222222-333333333-1002",
                    "executablePath": "C:\\Program Files\\JTS Terminal\\Companion25\\JTS.WindowsCompanion.WorkerRunner.exe"
                  },
                  "desktopBrokerPipe": "JTSCompanionDesktopBroker25_DirectTest",
                  "lanDirect": {
                    "enabled": true,
                    "bindAddress": "127.0.0.1",
                    "port": {{port}},
                    "allowPublicInterfaces": false,
                    "admittedControllerSpkis": []
                  }
                }
                """;
            var config = AuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(configJson));
            var desktopBroker = new EchoDirectDesktopBroker();
            WindowsEnrollmentManagementServer? managementServer = null;

            using var runtimeStop = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            var runtime = AuthorityRuntime.OpenHosted(
                root: authorityDir,
                sharedRoot: sharedDir,
                config: config,
                endpointIdentity: companion.Identity,
                identityDescription: companion.Description,
                protector: protector,
                checkPath: _ => { },
                createExecutor: () => new EchoDirectJobExecutor(),
                desktopBrokerOverride: desktopBroker,
                createDirectManagementLoop: (enrollment, onStatus, onEnroll, onRevoke, direct) =>
                {
                    managementServer = new WindowsEnrollmentManagementServer(
                        config.AuthoritySid,
                        enrollment,
                        onStatus,
                        onEnroll,
                        onRevoke,
                        direct);
                    return null;
                },
                stop: runtimeStop.Token);

            // Production default hosts DirectLanServer (raw JTSD) and suppresses outbound relay HTTPS self-polling!
            Assert.NotNull(runtime.DirectLan);
            Assert.Null(runtime.LanRelay);
            Assert.False(runtime.RelayLoopsEnabled);
            Assert.Equal(port, runtime.DirectLan!.BoundPort);

            var runTask = runtime.RunAsync(runtimeStop.Token);
            try
            {
                Assert.NotNull(managementServer);

                // Let the runtime stay up briefly to verify no background relay loop faults or self-polls the raw JTSD socket.
                await Task.Delay(300, cts.Token);
                Assert.False(runTask.IsCompleted);

                // 1. Reject path: mint invitation #1, Mac polls (pending), Windows rejects -> Mac receives "rejected"
                var inv1Result = await managementServer!.CreateDirectInvitationAsync(
                    host: "127.0.0.1",
                    port: null,
                    allowWindows10Tls12: false,
                    displayName: "Win11-Workstation",
                    token: cts.Token);
                Assert.DoesNotContain("jtswin://pair/", inv1Result.ToString(), StringComparison.Ordinal);
                var inv1 = DirectPairingInvitation.Parse(inv1Result.InvitationCode);
                Assert.Equal(port, inv1.Port);
                Assert.Equal("Win11-Workstation", inv1.Name);

                var rejectedPoll1 = await PollDirectEnrollmentAsync(
                    inv1, mac, "MacBook Pro", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), cts.Token);
                Assert.Equal("pending", rejectedPoll1.Status);

                var pendingStatus1 = await managementServer.DirectStatusAsync(cts.Token);
                Assert.Equal(DirectManagementStatus.Pending, pendingStatus1.State);
                Assert.Equal(inv1.InvitationUuid, pendingStatus1.PendingInvitationId);
                Assert.Equal("MacBook Pro", pendingStatus1.PendingControllerName);
                Assert.Equal(mac.DeviceId, pendingStatus1.PendingControllerDeviceId);

                var afterRejectStatus = await managementServer.RejectDirectPairingAsync(inv1.InvitationUuid, cts.Token);
                Assert.Equal(DirectManagementStatus.Idle, afterRejectStatus.State);
                Assert.Null(afterRejectStatus.PendingInvitationId);

                // 2. Approve path: mint invitation #2, Mac polls -> pending -> Windows approves -> Mac polls -> bound with signed ack!
                var inv2Result = await managementServer.CreateDirectInvitationAsync(
                    host: "127.0.0.1",
                    port: port,
                    allowWindows10Tls12: false,
                    displayName: "Win11-Workstation",
                    token: cts.Token);
                var inv2 = DirectPairingInvitation.Parse(inv2Result.InvitationCode);

                var waitingStatus = await managementServer.DirectStatusAsync(cts.Token);
                Assert.Equal(DirectManagementStatus.Waiting, waitingStatus.State);
                Assert.Equal(inv2.InvitationUuid, waitingStatus.InvitationId);
                Assert.Equal("127.0.0.1", waitingStatus.InvitationHost);
                Assert.Equal(port, waitingStatus.InvitationPort);

                var pairingId = Guid.NewGuid();
                var controlGrantId = Guid.NewGuid();
                var fileGrantId = Guid.NewGuid();
                var rdpGrantId = Guid.NewGuid();

                var pendingPoll = await PollDirectEnrollmentAsync(
                    inv2, mac, "MacBook Pro", pairingId, controlGrantId, fileGrantId, rdpGrantId, cts.Token);
                Assert.Equal("pending", pendingPoll.Status);

                var pendingStatus2 = await managementServer.DirectStatusAsync(cts.Token);
                Assert.Equal(DirectManagementStatus.Pending, pendingStatus2.State);
                Assert.Equal("MacBook Pro", pendingStatus2.PendingControllerName);
                Assert.Equal(mac.DeviceId, pendingStatus2.PendingControllerDeviceId);

                var boundStatus = await managementServer.ApproveDirectPairingAsync(inv2.InvitationUuid, cts.Token);
                Assert.Equal(DirectManagementStatus.Bound, boundStatus.State);
                Assert.Equal("MacBook Pro", boundStatus.PairedControllerName);
                Assert.Equal(mac.DeviceId, boundStatus.PairedControllerDeviceId);

                var boundPoll = await PollDirectEnrollmentAsync(
                    inv2, mac, "MacBook Pro", pairingId, controlGrantId, fileGrantId, rdpGrantId, cts.Token);
                Assert.Equal("bound", boundPoll.Status);
                Assert.NotNull(boundPoll.BoundAtUnixSeconds);
                Assert.NotNull(boundPoll.ExpiresAtUnixSeconds);
                Assert.NotNull(boundPoll.CompanionSignatureBase64);

                var ackTranscript = DirectEnrollmentWire.BuildAckTranscript(
                    inv2.InvitationUuid,
                    companion.DeviceId,
                    mac.DeviceId,
                    pairingId,
                    controlGrantId,
                    fileGrantId,
                    rdpGrantId,
                    boundPoll.BoundAtUnixSeconds!.Value,
                    boundPoll.ExpiresAtUnixSeconds!.Value);
                Assert.True(companion.VerifyP1363(ackTranscript, Convert.FromBase64String(boundPoll.CompanionSignatureBase64!)));

                // 3. Open JTSD Kind 1 control lane (ALPN = jts-direct-v1) -> device.status + desktop.authorize ("direct://local")
                await using var controlConn = await OpenDirectLaneAsync(port, companion.DeviceId, mac, RelayLane.Control, cts.Token);
                using (var statusDoc = await CallRpcAsync(controlConn.Tls, controlGrantId, "device.status", new { }, cts.Token))
                {
                    Assert.True(statusDoc.RootElement.GetProperty("ok").GetBoolean());
                    var caps = statusDoc.RootElement.GetProperty("result").GetProperty("capabilities")
                        .EnumerateArray().Select(static x => x.GetString()!).ToArray();
                    Assert.Contains("desktop.authorize", caps);
                }

                var desktopGrantId = Guid.NewGuid();
                var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var targetBinding = new string('b', 64);
                var desktopTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
                    "jts-desktop-grant-v1",
                    "1",
                    DirectCompanionLimits.AuthorityOrigin, // "direct://local"
                    targetBinding,
                    companion.DeviceId,
                    mac.DeviceId,
                    pairingId.ToString("D"),
                    controlGrantId.ToString("D"),
                    desktopGrantId.ToString("D"),
                    nowUnix.ToString(CultureInfo.InvariantCulture),
                    (nowUnix + 1800).ToString(CultureInfo.InvariantCulture),
                    mac.SpkiBase64));
                var desktopSig = Convert.ToBase64String(mac.SignP1363(desktopTranscript));

                using (var authDoc = await CallRpcAsync(controlConn.Tls, controlGrantId, "desktop.authorize", new
                {
                    version = 1,
                    relayOrigin = DirectCompanionLimits.AuthorityOrigin,
                    targetBinding,
                    companionDeviceId = companion.DeviceId,
                    controllerDeviceId = mac.DeviceId,
                    pairingId = pairingId.ToString("D"),
                    controlGrantId = controlGrantId.ToString("D"),
                    desktopGrantId = desktopGrantId.ToString("D"),
                    issuedAtUnixSeconds = nowUnix,
                    expiresAtUnixSeconds = nowUnix + 1800,
                    controllerSpkiBase64 = mac.SpkiBase64,
                    signatureBase64 = desktopSig,
                }, cts.Token))
                {
                    Assert.True(authDoc.RootElement.GetProperty("ok").GetBoolean());
                    var ack = DesktopGrantAcknowledgement.ParseAndVerify(authDoc.RootElement.GetProperty("result"), companion.SpkiBase64);
                    Assert.Equal(desktopGrantId, ack.DesktopGrantId);
                }

                // 4. Open JTSD Kind 1 desktop lane & file lane over jts-direct-v1
                await using (var fileConn = await OpenDirectLaneAsync(port, companion.DeviceId, mac, RelayLane.File, cts.Token))
                {
                    using var fileOpen = await CallRpcAsync(fileConn.Tls, fileGrantId, "file.open", new { }, cts.Token);
                    Assert.True(fileOpen.RootElement.GetProperty("ok").GetBoolean());
                }

                await using var desktopConn = await OpenDirectLaneAsync(port, companion.DeviceId, mac, RelayLane.Desktop, cts.Token);
                using (var desktopOpen = await CallRpcAsync(desktopConn.Tls, desktopGrantId, "desktop.open", new { }, cts.Token))
                {
                    Assert.True(desktopOpen.RootElement.GetProperty("ok").GetBoolean());
                }

                var frame = "direct-desktop-frame-49872"u8.ToArray();
                await desktopConn.Tls.WriteAsync(frame, cts.Token);
                await desktopConn.Tls.FlushAsync(cts.Token);
                var echoed = new byte[frame.Length];
                await desktopConn.Tls.ReadExactlyAsync(echoed, cts.Token);
                Assert.Equal(frame, echoed);

                // 5. Local management revoke cascades across desktopGrants -> desktopBroker -> controlGrants -> pairings -> cuts sockets!
                _ = await managementServer.RevokeAsync(invitationId: null, cts.Token);
                Assert.True(desktopBroker.RevokeDrainCount >= 1);

                using (var cutDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(5)))
                {
                    await AssertStreamClosedAsync(desktopConn.Tls, cutDeadline.Token);
                    await AssertStreamClosedAsync(controlConn.Tls, cutDeadline.Token);
                }

                var postRevokeStatus = await managementServer.DirectStatusAsync(cts.Token);
                Assert.Equal(DirectManagementStatus.Idle, postRevokeStatus.State);
                Assert.Null(postRevokeStatus.PairedControllerDeviceId);

                // 6. Re-pairing the same Mac after revoke succeeds and reactivates control host!
                var inv3Result = await managementServer.CreateDirectInvitationAsync("127.0.0.1", port, false, "Win11-Workstation", cts.Token);
                var inv3 = DirectPairingInvitation.Parse(inv3Result.InvitationCode);
                var pairing2 = Guid.NewGuid();
                var control2 = Guid.NewGuid();
                var file2 = Guid.NewGuid();
                var rdp2 = Guid.NewGuid();
                Assert.Equal("pending", (await PollDirectEnrollmentAsync(
                    inv3, mac, "MacBook Pro", pairing2, control2, file2, rdp2, cts.Token)).Status);
                _ = await managementServer.ApproveDirectPairingAsync(inv3.InvitationUuid, cts.Token);
                Assert.Equal("bound", (await PollDirectEnrollmentAsync(
                    inv3, mac, "MacBook Pro", pairing2, control2, file2, rdp2, cts.Token)).Status);

                await using var reactivatedControl = await OpenDirectLaneAsync(port, companion.DeviceId, mac, RelayLane.Control, cts.Token);
                using var reactivatedStatus = await CallRpcAsync(reactivatedControl.Tls, control2, "device.status", new { }, cts.Token);
                Assert.True(reactivatedStatus.RootElement.GetProperty("ok").GetBoolean());
            }
            finally
            {
                await runtimeStop.CancelAsync();
                try { await runTask; }
                catch (OperationCanceledException) { }
                await runtime.DisposeAsync();
            }
        }
        finally
        {
            try { tempRoot.Delete(recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task DistinctExternalRelayOriginKeepsRelayLoopsEnabledAlongsideDirectLanServer()
    {
        var tempRoot = Directory.CreateTempSubdirectory("jts-authority-hybrid-");
        try
        {
            var authorityDir = Path.Combine(tempRoot.FullName, "authority");
            var sharedDir = Path.Combine(tempRoot.FullName, "shared");
            Directory.CreateDirectory(authorityDir);
            Directory.CreateDirectory(sharedDir);

            using var companion = new DirectEndpointKeyFixture("Authority-Hybrid-Companion");
            var protector = new DirectTestProtector();
            InitializeProvisionedStores(authorityDir, companion.DeviceId, protector);
            var port = ReserveLoopbackPort();
            var configJson = $$"""
                {
                  "schemaVersion": 2,
                  "enabled": true,
                  "enrollmentId": "{{Guid.NewGuid():D}}",
                  "deviceId": "{{companion.DeviceId}}",
                  "authoritySid": "S-1-5-21-111111111-222222222-333333333-1001",
                  "relayOrigin": "https://relay.example.invalid:8443/",
                  "worker": {
                    "accountName": ".\\JTS25W_testworker",
                    "accountSid": "S-1-5-21-111111111-222222222-333333333-1002",
                    "executablePath": "C:\\Program Files\\JTS Terminal\\Companion25\\JTS.WindowsCompanion.WorkerRunner.exe"
                  },
                  "desktopBrokerPipe": "JTSCompanionDesktopBroker25_HybridTest",
                  "lanDirect": {
                    "enabled": true,
                    "bindAddress": "127.0.0.1",
                    "port": {{port}},
                    "allowPublicInterfaces": false,
                    "admittedControllerSpkis": []
                  }
                }
                """;
            var config = AuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(configJson));
            var runtime = AuthorityRuntime.OpenHosted(
                root: authorityDir,
                sharedRoot: sharedDir,
                config: config,
                endpointIdentity: companion.Identity,
                identityDescription: companion.Description,
                protector: protector,
                checkPath: _ => { },
                createExecutor: () => new EchoDirectJobExecutor(),
                desktopBrokerOverride: new EchoDirectDesktopBroker());
            try
            {
                Assert.NotNull(runtime.DirectLan);
                Assert.True(runtime.RelayLoopsEnabled);
            }
            finally
            {
                await runtime.DisposeAsync();
            }
        }
        finally
        {
            try { tempRoot.Delete(recursive: true); } catch { }
        }
    }

    private static void InitializeProvisionedStores(string authorityDir, string deviceId, ITaskPayloadProtector protector)
    {
        using (DurableRelayPairingStore.CreateNew(Path.Combine(authorityDir, "pairings.sqlite"), deviceId, protector)) { }
        using (DurableControlGrantStore.CreateNew(Path.Combine(authorityDir, "control-grants.sqlite"), protector)) { }
        using (DurableDesktopGrantStore.CreateNew(Path.Combine(authorityDir, "desktop-grants.sqlite"), protector)) { }
        using (DurableJobStore.CreateNew(Path.Combine(authorityDir, "jobs.sqlite"), protector)) { }
    }

    private static int ReserveLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static async Task<DirectEnrollmentResponse> PollDirectEnrollmentAsync(
        DirectPairingInvitation invitation,
        DirectEndpointKeyFixture controller,
        string controllerName,
        Guid pairingId,
        Guid grantId,
        Guid fileGrantId,
        Guid rdpGrantId,
        CancellationToken cancellationToken)
    {
        var expectedSpki = invitation.DecodeCompanionSpkiBytes();
        var secret = invitation.DecodeSecretBytes();
        var transcript = DirectEnrollmentWire.BuildRequestTranscript(
            invitation.InvitationUuid,
            invitation.CompanionDeviceId,
            controller.DeviceId,
            controllerName,
            pairingId,
            grantId,
            fileGrantId,
            rdpGrantId,
            invitation.AllowWindows10TLS12);
        var hmacBase64 = DirectEnrollmentWire.ComputeHmacBase64(secret, transcript);
        var sigBase64 = Convert.ToBase64String(controller.SignP1363(transcript));

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, invitation.Port, cancellationToken);
        await using var netStream = tcp.GetStream();

        var preamble = DirectPreamble.ForEnroll(new DirectEnrollPreamble(invitation.InvitationUuid, invitation.CompanionDeviceId));
        await preamble.WriteAsync(netStream, cancellationToken);

        await using var tls = new SslStream(netStream, leaveInnerStreamOpen: false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            using var x509 = new X509Certificate2(cert);
            using var ecdsa = x509.GetECDsaPublicKey();
            return ecdsa is not null && CryptographicOperations.FixedTimeEquals(ecdsa.ExportSubjectPublicKeyInfo(), expectedSpki);
        });

        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "direct-enroll.jts.invalid",
            EnabledSslProtocols = invitation.AllowWindows10TLS12 ? SslProtocols.Tls12 : SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol(DirectCompanionLimits.EnrollAlpn)],
            AllowRenegotiation = false,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        }, cancellationToken);

        var reqBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            invitationId = invitation.InvitationId,
            proofHmacBase64 = hmacBase64,
            controllerName,
            controllerDeviceId = controller.DeviceId,
            controllerSpkiBase64 = controller.SpkiBase64,
            pairingId = pairingId.ToString("D"),
            grantId = grantId.ToString("D"),
            fileGrantId = fileGrantId.ToString("D"),
            rdpGrantId = rdpGrantId.ToString("D"),
            allowWindows10TLS12 = invitation.AllowWindows10TLS12,
            controllerSignatureBase64 = sigBase64,
        });

        await DirectEnrollmentWire.WriteFrameAsync(tls, reqBytes, cancellationToken);
        var respBytes = await DirectEnrollmentWire.ReadFrameAsync(tls, cancellationToken);
        return DirectEnrollmentWire.ParseResponse(respBytes);
    }

    private static async Task<DirectLaneConn> OpenDirectLaneAsync(
        int port,
        string companionDeviceId,
        DirectEndpointKeyFixture controller,
        RelayLane lane,
        CancellationToken cancellationToken)
    {
        var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
        var netStream = tcp.GetStream();
        var preamble = new DirectLanePreamble(Guid.NewGuid(), lane, controller.DeviceId, companionDeviceId);
        await DirectPreamble.ForLane(preamble).WriteAsync(netStream, cancellationToken);
        var tls = await RelaySecureStream.AuthenticateAsync(
            netStream,
            controller.Identity,
            new RelayPeerTrust(companionDeviceId, RelayTlsPolicy.Tls13, [lane]),
            preamble.ToRelayBinding(),
            controller: true,
            cancellationToken,
            RelaySecureStream.DirectApplicationProtocol);
        return new DirectLaneConn(tcp, tls);
    }

    private static async Task<JsonDocument> CallRpcAsync(
        Stream tls,
        Guid grantId,
        string operation,
        object parameters,
        CancellationToken cancellationToken)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            id = Guid.NewGuid().ToString("D"),
            operation,
            grantId = grantId.ToString("D"),
            parameters,
        });
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)payload.Length);
        await tls.WriteAsync(header, cancellationToken);
        await tls.WriteAsync(payload, cancellationToken);
        await tls.FlushAsync(cancellationToken);

        await tls.ReadExactlyAsync(header, cancellationToken);
        var replyBytes = new byte[BinaryPrimitives.ReadUInt32BigEndian(header)];
        await tls.ReadExactlyAsync(replyBytes, cancellationToken);
        return JsonDocument.Parse(replyBytes);
    }

    private static async Task AssertStreamClosedAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buf = new byte[16];
        try
        {
            var read = await stream.ReadAsync(buf, cancellationToken);
            Assert.Equal(0, read);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException)
        {
        }
    }

    private sealed class DirectLaneConn(TcpClient tcp, SslStream tls) : IAsyncDisposable
    {
        public SslStream Tls => tls;
        public async ValueTask DisposeAsync()
        {
            await tls.DisposeAsync();
            tcp.Dispose();
        }
    }

    private sealed class EchoDirectDesktopBroker : IDesktopBrokerClient
    {
        private int _revokeCount;
        public int RevokeDrainCount => Volatile.Read(ref _revokeCount);
        public Func<DirectPairingPromptRequest, CancellationToken, Task<string>>? PairingPromptHandler { get; set; }

        public async Task ServeSessionAsync(Stream laneStream, DesktopBrokerSessionContext context, CancellationToken cancellationToken)
        {
            var buf = new byte[1024];
            while (!cancellationToken.IsCancellationRequested)
            {
                var read = await laneStream.ReadAsync(buf, cancellationToken);
                if (read == 0)
                    break;
                await laneStream.WriteAsync(buf.AsMemory(0, read), cancellationToken);
                await laneStream.FlushAsync(cancellationToken);
            }
        }

        public ValueTask RevokeAndDrainOwnerAsync(string ownerDeviceId, Guid? pairingId, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _revokeCount);
            return ValueTask.CompletedTask;
        }

        public Task<string> PromptDirectPairingApprovalAsync(
            DirectPairingPromptRequest request,
            CancellationToken cancellationToken = default)
            => PairingPromptHandler is { } handler
                ? handler(request, cancellationToken)
                : Task.FromResult(DirectPairingPromptDecisions.Unavailable);
    }

    private sealed class EchoDirectJobExecutor : IJobExecutor
    {
        public ValueTask<JobExecutionResult> ExecuteAsync(JobBinding binding, ReadOnlyMemory<byte> payload, IJobOutputSink output, CancellationToken cancellationToken)
            => ValueTask.FromResult(new JobExecutionResult(true, "OK"));
    }

    private sealed class DirectTestProtector : ITaskPayloadProtector
    {
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

        public byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> purpose)
        {
            var outBytes = new byte[12 + plaintext.Length + 16];
            RandomNumberGenerator.Fill(outBytes.AsSpan(0, 12));
            using var aes = new AesGcm(_key, 16);
            aes.Encrypt(outBytes.AsSpan(0, 12), plaintext, outBytes.AsSpan(12, plaintext.Length), outBytes.AsSpan(12 + plaintext.Length, 16), purpose);
            return outBytes;
        }

        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> purpose)
        {
            var clear = new byte[ciphertext.Length - 28];
            using var aes = new AesGcm(_key, 16);
            aes.Decrypt(ciphertext[..12], ciphertext.Slice(12, clear.Length), ciphertext.Slice(12 + clear.Length, 16), clear, purpose);
            return clear;
        }
    }

    private sealed class DirectEndpointKeyFixture : IDisposable
    {
        public X509Certificate2 Certificate { get; }
        public RelayEndpointIdentity Identity { get; }
        public RelayIdentityDescription Description { get; }
        public string SpkiBase64 { get; }
        public string DeviceId => Identity.DeviceId;

        public DirectEndpointKeyFixture(string cn)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            SpkiBase64 = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
            var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new("1.3.6.1.5.5.7.3.1"), new("1.3.6.1.5.5.7.3.2") }, true));

            var raw = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
            if (OperatingSystem.IsWindows())
            {
                using (raw)
                {
                    var pfx = raw.Export(X509ContentType.Pkcs12);
                    Certificate = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet);
                }
            }
            else
            {
                Certificate = raw;
            }

            Identity = new RelayEndpointIdentity(Certificate);
            Description = new RelayIdentityDescription(
                Identity.DeviceId,
                SpkiBase64,
                Convert.ToBase64String(Certificate.RawData),
                new DateTimeOffset(Certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero));
        }

        public byte[] SignP1363(ReadOnlySpan<byte> transcript)
        {
            using var key = Certificate.GetECDsaPrivateKey()!;
            return key.SignData(transcript, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        public bool VerifyP1363(ReadOnlySpan<byte> transcript, ReadOnlySpan<byte> signature)
        {
            using var key = Certificate.GetECDsaPublicKey()!;
            return key.VerifyData(transcript, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        public void Dispose() => Certificate.Dispose();
    }

    [Fact]
    public async Task OpenHostedVerifiesAllProtectedPathsCreatesTransfersAndDesktopGrantsAndLeavesNoWalSidecarsOnDispose()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var tempRoot = Directory.CreateTempSubdirectory("jts-authority-openhosted-paths-");
        try
        {
            var authorityDir = Path.Combine(tempRoot.FullName, "authority");
            var sharedDir = Path.Combine(tempRoot.FullName, "shared");
            Directory.CreateDirectory(authorityDir);
            Directory.CreateDirectory(sharedDir);

            using var companion = new DirectEndpointKeyFixture("Authority-PathCheck-Companion");
            var protector = new DirectTestProtector();

            // Provision legacy 3 stores (without desktop-grants.sqlite or transfers directory yet) to exercise first-start creation too.
            using (DurableRelayPairingStore.CreateNew(Path.Combine(authorityDir, "pairings.sqlite"), companion.DeviceId, protector)) { }
            using (DurableControlGrantStore.CreateNew(Path.Combine(authorityDir, "control-grants.sqlite"), protector)) { }
            using (DurableJobStore.CreateNew(Path.Combine(authorityDir, "jobs.sqlite"), protector)) { }

            var enrollmentId = Guid.NewGuid();
            var port = ReserveLoopbackPort();
            var configJson = $$"""
                {
                  "schemaVersion": 2,
                  "enabled": true,
                  "enrollmentId": "{{enrollmentId:D}}",
                  "deviceId": "{{companion.DeviceId}}",
                  "authoritySid": "S-1-5-21-111111111-222222222-333333333-1001",
                  "relayOrigin": "https://127.0.0.1:{{port}}/",
                  "worker": {
                    "accountName": ".\\JTS25W_testworker",
                    "accountSid": "S-1-5-21-111111111-222222222-333333333-1002",
                    "executablePath": "C:\\Program Files\\JTS Terminal\\Companion25\\JTS.WindowsCompanion.WorkerRunner.exe"
                  },
                  "desktopBrokerPipe": "JTSCompanionDesktopBroker25_PathCheckTest",
                  "lanDirect": {
                    "enabled": true,
                    "bindAddress": "127.0.0.1",
                    "port": {{port}},
                    "allowPublicInterfaces": false,
                    "admittedControllerSpkis": []
                  }
                }
                """;
            var config = AuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(configJson));
            var checkedSnapshots = new List<(string Name, bool ExistsAsFile, bool ExistsAsDir)>();

            var runtime = AuthorityRuntime.OpenHosted(
                root: authorityDir,
                sharedRoot: sharedDir,
                config: config,
                endpointIdentity: companion.Identity,
                identityDescription: companion.Description,
                protector: protector,
                checkPath: p => checkedSnapshots.Add((Path.GetFileName(p), File.Exists(p), Directory.Exists(p))),
                createExecutor: () => new EchoDirectJobExecutor(),
                desktopBrokerOverride: new EchoDirectDesktopBroker(),
                createDirectManagementLoop: static (_, _, _, _, _) => null,
                stop: cts.Token);

            await runtime.DisposeAsync();

            // Verify transfers directory was checked before creation (false) and after creation (true).
            var transfersChecks = checkedSnapshots.Where(c => c.Name == "transfers").ToArray();
            Assert.Equal(2, transfersChecks.Length);
            Assert.False(transfersChecks[0].ExistsAsDir);
            Assert.True(transfersChecks[1].ExistsAsDir);

            // Verify desktop-grants.sqlite was created and verified after creation alongside the other three SQLite stores.
            Assert.Contains(checkedSnapshots, static c => c.Name == "desktop-grants.sqlite" && c.ExistsAsFile);
            Assert.Contains(checkedSnapshots, static c => c.Name == "pairings.sqlite" && c.ExistsAsFile);
            Assert.Contains(checkedSnapshots, static c => c.Name == "control-grants.sqlite" && c.ExistsAsFile);
            Assert.Contains(checkedSnapshots, static c => c.Name == "jobs.sqlite" && c.ExistsAsFile);

            var afterDisposeFiles = Directory.GetFiles(authorityDir).Select(Path.GetFileName).ToArray();
            Assert.DoesNotContain(afterDisposeFiles, static n => n!.EndsWith("-wal", StringComparison.OrdinalIgnoreCase) || n.EndsWith("-shm", StringComparison.OrdinalIgnoreCase));
        }
        finally
        {
            try { tempRoot.Delete(recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task ZeroPasteDiscoveryPairingBindsViaBackgroundDesktopPopupWithoutSetupWindowAndCancelsPopupOnSetupAction()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var tempRoot = Directory.CreateTempSubdirectory("jts-authority-zeropaste-");
        try
        {
            var authorityDir = Path.Combine(tempRoot.FullName, "authority");
            var sharedDir = Path.Combine(tempRoot.FullName, "shared");
            Directory.CreateDirectory(authorityDir);
            Directory.CreateDirectory(sharedDir);

            using var companion = new DirectEndpointKeyFixture("DESKTOP-ST4DK9Q");
            using var mac = new DirectEndpointKeyFixture("ZeroPaste-MacBook-Pro");
            var protector = new DirectTestProtector();
            InitializeProvisionedStores(authorityDir, companion.DeviceId, protector);

            var port = ReserveLoopbackPort();
            var configJson = $$"""
                {
                  "schemaVersion": 2,
                  "enabled": true,
                  "enrollmentId": "{{Guid.NewGuid():D}}",
                  "deviceId": "{{companion.DeviceId}}",
                  "authoritySid": "S-1-5-21-111111111-222222222-333333333-1001",
                  "relayOrigin": "https://127.0.0.1:{{port}}/",
                  "worker": {
                    "accountName": ".\\JTS25W_testworker",
                    "accountSid": "S-1-5-21-111111111-222222222-333333333-1002",
                    "executablePath": "C:\\Program Files\\JTS Terminal\\Companion25\\JTS.WindowsCompanion.WorkerRunner.exe"
                  },
                  "desktopBrokerPipe": "JTSCompanionDesktopBroker25_ZeroPasteTest",
                  "lanDirect": {
                    "enabled": true,
                    "bindAddress": "127.0.0.1",
                    "port": {{port}},
                    "allowPublicInterfaces": false,
                    "admittedControllerSpkis": []
                  }
                }
                """;
            var config = AuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(configJson));
            var desktopBroker = new EchoDirectDesktopBroker();
            WindowsEnrollmentManagementServer? managementServer = null;

            var popupPromptReceived = new TaskCompletionSource<DirectPairingPromptRequest>(TaskCreationOptions.RunContinuationsAsynchronously);
            var popupDecisionSource = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            desktopBroker.PairingPromptHandler = async (req, token) =>
            {
                popupPromptReceived.TrySetResult(req);
                return await popupDecisionSource.Task.WaitAsync(token);
            };

            using var runtimeStop = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            var runtime = AuthorityRuntime.OpenHosted(
                root: authorityDir,
                sharedRoot: sharedDir,
                config: config,
                endpointIdentity: companion.Identity,
                identityDescription: companion.Description,
                protector: protector,
                checkPath: _ => { },
                createExecutor: () => new EchoDirectJobExecutor(),
                desktopBrokerOverride: desktopBroker,
                createDirectManagementLoop: (enrollment, onStatus, onEnroll, onRevoke, direct) =>
                {
                    managementServer = new WindowsEnrollmentManagementServer(
                        config.AuthoritySid,
                        enrollment,
                        onStatus,
                        onEnroll,
                        onRevoke,
                        direct);
                    return null;
                },
                stop: runtimeStop.Token);

            Assert.NotNull(runtime.DirectMdns);
            var runTask = runtime.RunAsync(runtimeStop.Token);
            try
            {
                // 1. Discovery-initiated pairing (no CreateDirectInvitationAsync, no SetupWindow!):
                var discoveryInvId = Guid.NewGuid();
                var pairingId = Guid.NewGuid();
                var controlGrantId = Guid.NewGuid();
                var fileGrantId = Guid.NewGuid();
                var rdpGrantId = Guid.NewGuid();

                var discoverySecret = DirectEnrollmentWire.DeriveDiscoverySecret(companion.DeviceId, discoveryInvId);
                var syntheticDiscoveryTarget = DirectPairingInvitation.Create(
                    name: "DESKTOP-ST4DK9Q",
                    host: "127.0.0.1",
                    companionDeviceId: companion.DeviceId,
                    companionSpkiBase64: companion.SpkiBase64,
                    port: (ushort)port,
                    invitationId: discoveryInvId,
                    secret: discoverySecret);

                var expectedTranscript = DirectEnrollmentWire.BuildRequestTranscript(
                    discoveryInvId,
                    companion.DeviceId,
                    mac.DeviceId,
                    "MacBook Pro M4",
                    pairingId,
                    controlGrantId,
                    fileGrantId,
                    rdpGrantId,
                    allowWindows10Tls12: false);
                var expectedSas = DirectEnrollmentWire.ComputeSasCode(companion.SpkiBase64, mac.SpkiBase64, expectedTranscript);

                var poll1 = await PollDirectEnrollmentAsync(
                    syntheticDiscoveryTarget, mac, "MacBook Pro M4", pairingId, controlGrantId, fileGrantId, rdpGrantId, cts.Token);
                Assert.Equal("pending", poll1.Status);

                // Verify background desktop popup received the exact SAS code and controller identity!
                var observedPrompt = await popupPromptReceived.Task.WaitAsync(cts.Token);
                Assert.Equal(discoveryInvId, observedPrompt.InvitationId);
                Assert.Equal("MacBook Pro M4", observedPrompt.ControllerName);
                Assert.Equal(mac.DeviceId, observedPrompt.ControllerDeviceId);
                Assert.Equal(expectedSas, observedPrompt.SasCode);

                // Also verify SetupWindow status snapshot carries PendingSasCode
                var pendingStatus = await managementServer!.DirectStatusAsync(cts.Token);
                Assert.Equal(DirectManagementStatus.Pending, pendingStatus.State);
                Assert.Equal(expectedSas, pendingStatus.PendingSasCode);

                // Operator clicks Approve on background desktop popup -> AuthorityService binds automatically!
                popupDecisionSource.TrySetResult(DirectPairingPromptDecisions.Approved);

                DirectEnrollmentResponse? boundPoll = null;
                for (var attempt = 0; attempt < 30; attempt++)
                {
                    var next = await PollDirectEnrollmentAsync(
                        syntheticDiscoveryTarget, mac, "MacBook Pro M4", pairingId, controlGrantId, fileGrantId, rdpGrantId, cts.Token);
                    if (next.Status == "bound")
                    {
                        boundPoll = next;
                        break;
                    }
                    await Task.Delay(40, cts.Token);
                }

                Assert.NotNull(boundPoll);
                Assert.Equal("bound", boundPoll!.Status);

                await using (var controlConn = await OpenDirectLaneAsync(port, companion.DeviceId, mac, RelayLane.Control, cts.Token))
                {
                    using var statusDoc = await CallRpcAsync(controlConn.Tls, controlGrantId, "device.status", new { }, cts.Token);
                    Assert.True(statusDoc.RootElement.GetProperty("ok").GetBoolean());
                }

                // 2. Revoke all, then start a second discovery request and verify SetupWindow Reject cancels the popup!
                _ = await managementServer.RevokeAsync(invitationId: null, cts.Token);

                var popup2Started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var popup2Cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                desktopBroker.PairingPromptHandler = async (_, token) =>
                {
                    popup2Started.TrySetResult();
                    try
                    {
                        await Task.Delay(Timeout.Infinite, token);
                        return DirectPairingPromptDecisions.Unavailable;
                    }
                    catch (OperationCanceledException)
                    {
                        popup2Cancelled.TrySetResult();
                        throw;
                    }
                };

                var inv2 = Guid.NewGuid();
                var target2 = DirectPairingInvitation.Create(
                    name: "DESKTOP-ST4DK9Q",
                    host: "127.0.0.1",
                    companionDeviceId: companion.DeviceId,
                    companionSpkiBase64: companion.SpkiBase64,
                    port: (ushort)port,
                    invitationId: inv2,
                    secret: DirectEnrollmentWire.DeriveDiscoverySecret(companion.DeviceId, inv2));

                var poll2 = await PollDirectEnrollmentAsync(
                    target2, mac, "MacBook Pro M4", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), cts.Token);
                Assert.Equal("pending", poll2.Status);
                await popup2Started.Task.WaitAsync(cts.Token);

                _ = await managementServer.RejectDirectPairingAsync(inv2, cts.Token);
                await popup2Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(3));
            }
            finally
            {
                await runtimeStop.CancelAsync();
                try { await runTask; }
                catch (OperationCanceledException) { }
                await runtime.DisposeAsync();
            }
        }
        finally
        {
            try { tempRoot.Delete(recursive: true); } catch { }
        }
    }
}
