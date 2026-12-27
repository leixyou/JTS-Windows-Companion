using System.Buffers.Binary;
using System.Diagnostics;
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
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using Xunit;

namespace JTS.WindowsCompanion.LanRelay.Tests;

public sealed class DirectProtocolTests
{
    [Fact]
    public void DirectPairingInvitationSortedJsonBase64UrlValidationAndRedactionMatchUpstreamSpec()
    {
        using var companion = new TestEndpointFixture("Studio Windows");
        var invitationId = Guid.Parse("11111111-2222-4333-8444-555555555555");
        var secret = Enumerable.Range(0, 32).Select(static i => (byte)(i + 1)).ToArray();
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));

        var invitation = DirectPairingInvitation.Create(
            name: "Studio Windows",
            host: "192.168.10.20",
            companionDeviceId: companion.DeviceId,
            companionSpkiBase64: companion.SpkiBase64,
            invitationId: invitationId,
            secret: secret,
            clock: clock);

        Assert.Equal((ushort)49872, invitation.Port);
        Assert.Equal(1_800_000_300L, invitation.ExpiresAtUnixSeconds);
        Assert.Equal("direct://192.168.10.20:49872", invitation.DirectUrl);
        Assert.Equal("DirectPairingInvitation (secret redacted)", invitation.ToString());
        Assert.DoesNotContain(invitation.SecretBase64, invitation.ToString(), StringComparison.Ordinal);

        var code = invitation.EncodeCode();
        Assert.StartsWith("jtswin://pair/", code, StringComparison.Ordinal);
        var b64UrlPayload = code["jtswin://pair/".Length..];
        Assert.DoesNotContain("=", b64UrlPayload, StringComparison.Ordinal);
        Assert.DoesNotContain("+", b64UrlPayload, StringComparison.Ordinal);
        Assert.DoesNotContain("/", b64UrlPayload, StringComparison.Ordinal);

        // Verify exact alphabetical key ordering and unescaped standard Base64 inside JSON
        var rawJsonBytes = DirectPairingInvitation.DecodeBase64UrlUnpaddedVariable(b64UrlPayload, 4096, "TEST");
        var rawJson = Encoding.UTF8.GetString(rawJsonBytes);
        Assert.DoesNotContain("\\u002B", rawJson, StringComparison.OrdinalIgnoreCase);
        using (var doc = JsonDocument.Parse(rawJsonBytes))
        {
            var keys = doc.RootElement.EnumerateObject().Select(static p => p.Name).ToArray();
            Assert.Equal(
                [
                    "allowWindows10TLS12",
                    "companionDeviceId",
                    "companionSpkiBase64",
                    "expiresAtUnixSeconds",
                    "host",
                    "invitationId",
                    "name",
                    "port",
                    "secretBase64",
                    "version",
                ],
                keys);
        }

        var parsed = DirectPairingInvitation.Parse("  " + code + "\r\n", now: clock.GetUtcNow());
        Assert.Equal(invitation, parsed);

        // IPv6 host round-trip
        var ipv6Invitation = DirectPairingInvitation.Create(
            name: "IPv6 Workstation",
            host: "::1",
            companionDeviceId: companion.DeviceId,
            companionSpkiBase64: companion.SpkiBase64,
            clock: clock);
        Assert.Equal("direct://[::1]:49872", ipv6Invitation.DirectUrl);
        Assert.Equal(ipv6Invitation, DirectPairingInvitation.Parse(ipv6Invitation.EncodeCode()));

        // Expiry check when now >= expiresAtUnixSeconds
        Assert.Throws<LanRelayException>(() =>
            DirectPairingInvitation.Parse(code, now: DateTimeOffset.FromUnixTimeSeconds(1_800_000_300)));

        // Reject jtsmac:// prefix, wrong SPKI hash, zero UUID, control chars in name, bad endpoint URLs
        Assert.Throws<LanRelayException>(() => DirectPairingInvitation.Parse("jtsmac://pair/" + b64UrlPayload));
        Assert.Throws<LanRelayException>(() => new DirectPairingInvitation(
            "Bad\nName", "192.168.10.20", companion.DeviceId, companion.SpkiBase64,
            invitationId.ToString("D"), Convert.ToBase64String(secret), 1_800_000_300));
        Assert.Throws<LanRelayException>(() => new DirectPairingInvitation(
            "Workstation", "192.168.10.20", new string('0', 64), companion.SpkiBase64,
            invitationId.ToString("D"), Convert.ToBase64String(secret), 1_800_000_300));
        Assert.Throws<LanRelayException>(() => new DirectPairingInvitation(
            "Workstation", "192.168.10.20", companion.DeviceId, companion.SpkiBase64,
            Guid.Empty.ToString("D"), Convert.ToBase64String(secret), 1_800_000_300));

        foreach (var badUrl in new[]
        {
            "direct://192.168.10.20",
            "direct://192.168.10.20:0",
            "direct://user@192.168.10.20:49872",
            "direct://192.168.10.20:49872/path",
            "direct://192.168.10.20:49872?a=1",
            "direct://:49872",
            "https://192.168.10.20:49872",
        })
        {
            Assert.Throws<LanRelayException>(() => DirectEndpoint.Parse(badUrl));
        }
    }

    [Fact]
    public async Task DirectPreambleKind1AndKind2RoundTripAndStrictBounds()
    {
        var controllerId = new string('a', 64);
        var companionId = new string('b', 64);
        var sessionId = Guid.NewGuid();
        var invitationId = Guid.NewGuid();

        foreach (var lane in Enum.GetValues<RelayLane>())
        {
            var lanePreamble = DirectPreamble.ForLane(new DirectLanePreamble(sessionId, lane, controllerId, companionId));
            var encoded = lanePreamble.Encode();
            Assert.Equal((byte)'J', encoded[0]);
            Assert.Equal((byte)'T', encoded[1]);
            Assert.Equal((byte)'S', encoded[2]);
            Assert.Equal((byte)'D', encoded[3]);
            Assert.Equal(1, encoded[4]);
            Assert.Equal(1, encoded[5]);
            Assert.Equal(encoded.Length - 8, BinaryPrimitives.ReadUInt16BigEndian(encoded.AsSpan(6, 2)));

            using var ms = new MemoryStream(encoded);
            var decoded = await DirectPreamble.ReadAsync(ms);
            Assert.Equal(DirectPreambleKind.Lane, decoded.Kind);
            Assert.Equal(lanePreamble.Lane, decoded.Lane);
        }

        var enrollPreamble = DirectPreamble.ForEnroll(new DirectEnrollPreamble(invitationId, companionId));
        var encodedEnroll = enrollPreamble.Encode();
        Assert.Equal(2, encodedEnroll[5]);
        using (var ms = new MemoryStream(encodedEnroll))
        {
            var decodedEnroll = await DirectPreamble.ReadAsync(ms);
            Assert.Equal(DirectPreambleKind.Enroll, decodedEnroll.Kind);
            Assert.Equal(enrollPreamble.Enroll, decodedEnroll.Enroll);
        }

        // Reject bad magic, bad version, bad kind, 0 length, >1024 length, extra JSON field, same controller & companion
        Assert.Throws<LanRelayException>(() => new DirectLanePreamble(sessionId, RelayLane.Control, controllerId, controllerId));
        Assert.Throws<LanRelayException>(() => new DirectEnrollPreamble(Guid.Empty, companionId));

        byte[][] invalidFrames =
        [
            [0x4A, 0x54, 0x53, 0x58, 0x01, 0x01, 0x00, 0x02, (byte)'{', (byte)'}'],
            [0x4A, 0x54, 0x53, 0x44, 0x02, 0x01, 0x00, 0x02, (byte)'{', (byte)'}'],
            [0x4A, 0x54, 0x53, 0x44, 0x01, 0x03, 0x00, 0x02, (byte)'{', (byte)'}'],
            [0x4A, 0x54, 0x53, 0x44, 0x01, 0x02, 0x00, 0x00],
            [0x4A, 0x54, 0x53, 0x44, 0x01, 0x02, 0x04, 0x01],
        ];
        foreach (var bad in invalidFrames)
        {
            using var badStream = new MemoryStream(bad);
            await Assert.ThrowsAsync<LanRelayException>(() => DirectPreamble.ReadAsync(badStream));
        }

        var extraKeyJson = Encoding.UTF8.GetBytes($"{{\"invitationId\":\"{invitationId:D}\",\"companionDeviceId\":\"{companionId}\",\"extra\":1}}");
        var extraKeyFrame = new byte[8 + extraKeyJson.Length];
        "JTSD"u8.CopyTo(extraKeyFrame);
        extraKeyFrame[4] = 1;
        extraKeyFrame[5] = 2;
        BinaryPrimitives.WriteUInt16BigEndian(extraKeyFrame.AsSpan(6, 2), (ushort)extraKeyJson.Length);
        extraKeyJson.CopyTo(extraKeyFrame.AsSpan(8));
        using var extraStream = new MemoryStream(extraKeyFrame);
        await Assert.ThrowsAsync<LanRelayException>(() => DirectPreamble.ReadAsync(extraStream));
    }

    [Fact]
    public async Task DirectEnrollmentPendingRejectExpiredParameterLockingAndAlpnIsolationWorkOverRealTcp()
    {
        await using var env = new DirectServerTestHarness();
        using var mac = new TestEndpointFixture("Studio MacBook Pro");
        using var impostorMac = new TestEndpointFixture("Impostor MacBook");

        // 1. Unknown invitationId with non-discovery secret -> fails closed under default AllowDiscoveryPairing=true,
        //    and returns exact 5-key "expired" response when AllowDiscoveryPairing=false.
        var fakeInvitation = DirectPairingInvitation.Create(
            "GhostPC", "127.0.0.1", env.Companion.DeviceId, env.Companion.SpkiBase64,
            port: env.Server.BoundPort, clock: env.Clock);
        await Assert.ThrowsAnyAsync<Exception>(() => PollDirectEnrollmentAsync(
            fakeInvitation, mac, "Mac 1", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid()));

        await using (var noDiscoveryEnv = new DirectServerTestHarness(allowDiscoveryPairing: false))
        {
            var disabledUnknownInv = DirectPairingInvitation.Create(
                "GhostPC", "127.0.0.1", noDiscoveryEnv.Companion.DeviceId, noDiscoveryEnv.Companion.SpkiBase64,
                port: noDiscoveryEnv.Server.BoundPort, clock: noDiscoveryEnv.Clock);
            var unknownReply = await PollDirectEnrollmentAsync(
                disabledUnknownInv, mac, "Mac 1", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid());
            Assert.Equal("expired", unknownReply.Status);
            Assert.Null(unknownReply.BoundAtUnixSeconds);
            Assert.Null(unknownReply.ExpiresAtUnixSeconds);
            Assert.Null(unknownReply.CompanionSignatureBase64);
        }

        // 2. Active invitation -> pending -> reject -> rejected
        var rejInvitation = env.Enrollment.CreateInvitation("WinWorkstation", "127.0.0.1", env.Server.BoundPort);
        var rejPairing = Guid.NewGuid();
        var rejControlGrant = Guid.NewGuid();
        var rejFileGrant = Guid.NewGuid();
        var rejRdpGrant = Guid.NewGuid();

        var firstPending = await PollDirectEnrollmentAsync(
            rejInvitation, mac, "My MacBook Pro", rejPairing, rejControlGrant, rejFileGrant, rejRdpGrant);
        Assert.Equal("pending", firstPending.Status);
        Assert.Single(env.Enrollment.ListPendingApprovals());
        Assert.Equal("My MacBook Pro", env.Enrollment.ListPendingApprovals()[0].ControllerName);

        // Different controller or changed grantId on locked invitation must fail closed!
        await Assert.ThrowsAnyAsync<Exception>(() => PollDirectEnrollmentAsync(
            rejInvitation, impostorMac, "Impostor", Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid()));
        await Assert.ThrowsAnyAsync<Exception>(() => PollDirectEnrollmentAsync(
            rejInvitation, mac, "My MacBook Pro", rejPairing, Guid.NewGuid(), rejFileGrant, rejRdpGrant));

        // Wrong HMAC secret fails closed!
        var wrongSecretInv = new DirectPairingInvitation(
            rejInvitation.Name, rejInvitation.Host, rejInvitation.CompanionDeviceId, rejInvitation.CompanionSpkiBase64,
            rejInvitation.InvitationId, Convert.ToBase64String(new byte[32]), rejInvitation.ExpiresAtUnixSeconds, rejInvitation.Port);
        await Assert.ThrowsAnyAsync<Exception>(() => PollDirectEnrollmentAsync(
            wrongSecretInv, mac, "My MacBook Pro", rejPairing, rejControlGrant, rejFileGrant, rejRdpGrant));

        // Operator clicks Reject -> Mac receives "rejected"
        env.Enrollment.Reject(rejInvitation.InvitationUuid);
        var rejectedReply = await PollDirectEnrollmentAsync(
            rejInvitation, mac, "My MacBook Pro", rejPairing, rejControlGrant, rejFileGrant, rejRdpGrant);
        Assert.Equal("rejected", rejectedReply.Status);
        Assert.Null(rejectedReply.CompanionSignatureBase64);

        // 3. Time expiry flow: invitation expires after 5 minutes -> "expired"
        var expInvitation = env.Enrollment.CreateInvitation("WinWorkstation", "127.0.0.1", env.Server.BoundPort);
        var expPairing = Guid.NewGuid();
        var expControl = Guid.NewGuid();
        var expFile = Guid.NewGuid();
        var expRdp = Guid.NewGuid();
        Assert.Equal("pending", (await PollDirectEnrollmentAsync(
            expInvitation, mac, "My MacBook Pro", expPairing, expControl, expFile, expRdp)).Status);

        env.Clock.Advance(TimeSpan.FromSeconds(301));
        var expiredReply = await PollDirectEnrollmentAsync(
            expInvitation, mac, "My MacBook Pro", expPairing, expControl, expFile, expRdp);
        Assert.Equal("expired", expiredReply.Status);

        // 4. Cross-ALPN rejection on enrollment preamble (client attempts jts-direct-v1 on Kind 2 preamble)
        var alpnInvitation = env.Enrollment.CreateInvitation("WinWorkstation", "127.0.0.1", env.Server.BoundPort);
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, env.Server.BoundPort);
        var netStream = tcp.GetStream();
        await DirectPreamble.ForEnroll(new DirectEnrollPreamble(alpnInvitation.InvitationUuid, env.Companion.DeviceId))
            .WriteAsync(netStream);
        await using var badAlpnTls = new SslStream(netStream, false, (_, _, _, _) => true);
        await Assert.ThrowsAnyAsync<Exception>(() => badAlpnTls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "direct.jts.invalid",
            EnabledSslProtocols = SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol(DirectCompanionLimits.LaneAlpn)],
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        }));
    }

    [Fact]
    public async Task FullDirectEnrollmentApprovalControlFileDesktopLocalAndRevocationCutoverFlow()
    {
        await using var env = new DirectServerTestHarness();
        using var mac = new TestEndpointFixture("Studio MacBook Pro");

        var invitation = env.Enrollment.CreateInvitation("StudioWin11", "127.0.0.1", env.Server.BoundPort);
        var pairingId = Guid.NewGuid();
        var controlGrantId = Guid.NewGuid();
        var fileGrantId = Guid.NewGuid();
        var rdpGrantId = Guid.NewGuid();

        // 1. First poll -> pending (client presents NO TLS client certificate on jts-direct-enroll-v1)
        var pending = await PollDirectEnrollmentAsync(
            invitation, mac, "Studio Mac", pairingId, controlGrantId, fileGrantId, rdpGrantId);
        Assert.Equal("pending", pending.Status);

        // 2. Windows operator approves -> durable ControlGrant + RelayDevicePairing persisted & signed ack cached
        var receipt = await env.Enrollment.ApproveAsync(invitation.InvitationUuid);
        Assert.Equal(pairingId, receipt.PairingId);
        Assert.Equal(controlGrantId, receipt.ControlGrantId);

        // 3. Second & third polls -> idempotent "bound" with verified 64-byte P-256 signature over jts-direct-enroll-ack-v1
        var bound1 = await PollDirectEnrollmentAsync(
            invitation, mac, "Studio Mac", pairingId, controlGrantId, fileGrantId, rdpGrantId);
        var bound2 = await PollDirectEnrollmentAsync(
            invitation, mac, "Studio Mac", pairingId, controlGrantId, fileGrantId, rdpGrantId);
        Assert.Equal("bound", bound1.Status);
        Assert.Equal(bound1, bound2);
        Assert.NotNull(bound1.BoundAtUnixSeconds);
        Assert.NotNull(bound1.ExpiresAtUnixSeconds);
        Assert.NotNull(bound1.CompanionSignatureBase64);

        var ackTranscript = DirectEnrollmentWire.BuildAckTranscript(
            invitation.InvitationUuid,
            env.Companion.DeviceId,
            mac.DeviceId,
            pairingId,
            controlGrantId,
            fileGrantId,
            rdpGrantId,
            bound1.BoundAtUnixSeconds!.Value,
            bound1.ExpiresAtUnixSeconds!.Value);
        Assert.True(LanRelayWire.VerifyP256Signature(
            env.Companion.SpkiBytes,
            ackTranscript,
            Convert.FromBase64String(bound1.CompanionSignatureBase64!)));

        // 4. Cross-protocol jts-relay-v1 handshake on Kind 1 lane is strictly rejected
        using (var crossTcp = new TcpClient())
        {
            await crossTcp.ConnectAsync(IPAddress.Loopback, env.Server.BoundPort);
            var crossStream = crossTcp.GetStream();
            var crossPreamble = new DirectLanePreamble(Guid.NewGuid(), RelayLane.Control, mac.DeviceId, env.Companion.DeviceId);
            await DirectPreamble.ForLane(crossPreamble).WriteAsync(crossStream);
            await Assert.ThrowsAnyAsync<Exception>(() => RelaySecureStream.AuthenticateAsync(
                crossStream,
                mac.Identity,
                new RelayPeerTrust(env.Companion.DeviceId, RelayTlsPolicy.Tls13, [RelayLane.Control]),
                crossPreamble.ToRelayBinding(),
                controller: true,
                applicationProtocol: RelaySecureStream.RelayApplicationProtocol));
        }

        // 5. Connect direct control lane (ALPN = jts-direct-v1) -> device.status, job.submit, and desktop.authorize ("direct://local")
        await using var controlConn = await env.OpenDirectLaneAsync(mac, RelayLane.Control);
        using (var statusDoc = await CallRpcAsync(controlConn.Tls, controlGrantId, "device.status", new { }))
        {
            Assert.True(statusDoc.RootElement.GetProperty("ok").GetBoolean());
            var caps = statusDoc.RootElement.GetProperty("result").GetProperty("capabilities")
                .EnumerateArray().Select(static x => x.GetString()!).ToArray();
            Assert.Contains("desktop.authorize", caps);
            Assert.Contains("job.submit", caps);
        }

        // Authorize desktop with relayOrigin = "direct://local"
        var desktopGrantId = Guid.NewGuid();
        var nowUnix = env.Clock.GetUtcNow().ToUnixTimeSeconds();
        var targetBinding = new string('d', 64);
        var desktopTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
            "jts-desktop-grant-v1",
            "1",
            DirectCompanionLimits.AuthorityOrigin,
            targetBinding,
            env.Companion.DeviceId,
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
            relayOrigin = "direct://local",
            targetBinding,
            companionDeviceId = env.Companion.DeviceId,
            controllerDeviceId = mac.DeviceId,
            pairingId = pairingId.ToString("D"),
            controlGrantId = controlGrantId.ToString("D"),
            desktopGrantId = desktopGrantId.ToString("D"),
            issuedAtUnixSeconds = nowUnix,
            expiresAtUnixSeconds = nowUnix + 1800,
            controllerSpkiBase64 = mac.SpkiBase64,
            signatureBase64 = desktopSig,
        }))
        {
            Assert.True(authDoc.RootElement.GetProperty("ok").GetBoolean());
            var ack = DesktopGrantAcknowledgement.ParseAndVerify(authDoc.RootElement.GetProperty("result"), env.Companion.SpkiBase64);
            Assert.Equal(desktopGrantId, ack.DesktopGrantId);
        }

        // 6. Open direct file lane (file.open) & direct desktop lane (desktop.open) over jts-direct-v1
        await using (var fileConn = await env.OpenDirectLaneAsync(mac, RelayLane.File))
        {
            using var fileOpen = await CallRpcAsync(fileConn.Tls, fileGrantId, "file.open", new { });
            Assert.True(fileOpen.RootElement.GetProperty("ok").GetBoolean());
            Assert.True(fileOpen.RootElement.GetProperty("result").GetProperty("ready").GetBoolean());
        }

        await using var desktopConn = await env.OpenDirectLaneAsync(mac, RelayLane.Desktop);
        using (var desktopOpen = await CallRpcAsync(desktopConn.Tls, desktopGrantId, "desktop.open", new { }))
        {
            Assert.True(desktopOpen.RootElement.GetProperty("ok").GetBoolean());
            Assert.True(desktopOpen.RootElement.GetProperty("result").GetProperty("ready").GetBoolean());
        }

        // Bidirectional streaming over direct desktop lane through IDesktopBrokerClient
        var pingBytes = "desktop-frame-over-direct-lan"u8.ToArray();
        await desktopConn.Tls.WriteAsync(pingBytes);
        await desktopConn.Tls.FlushAsync();
        var echoedDesktop = new byte[pingBytes.Length];
        await desktopConn.Tls.ReadExactlyAsync(echoedDesktop);
        Assert.Equal(pingBytes, echoedDesktop);

        // 7. RevokePairingAsync immediately cuts BOTH active direct control and direct desktop streams and drains broker!
        await env.Server.RevokePairingAsync(mac.DeviceId, pairingId);
        Assert.Equal(1, env.Broker.RevokeDrainCount);

        using var cutDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await AssertStreamClosedOrFaultedAsync(desktopConn.Tls, cutDeadline.Token);
        await AssertStreamClosedOrFaultedAsync(controlConn.Tls, cutDeadline.Token);

        // 8. Re-enrollment of previously revoked Mac reactivates cleanly after new operator approval!
        var secondInv = env.Enrollment.CreateInvitation("StudioWin11", "127.0.0.1", env.Server.BoundPort);
        var pairing2 = Guid.NewGuid();
        var control2 = Guid.NewGuid();
        var file2 = Guid.NewGuid();
        var rdp2 = Guid.NewGuid();
        Assert.Equal("pending", (await PollDirectEnrollmentAsync(
            secondInv, mac, "Studio Mac", pairing2, control2, file2, rdp2)).Status);
        await env.Enrollment.ApproveAsync(secondInv.InvitationUuid);
        Assert.Equal("bound", (await PollDirectEnrollmentAsync(
            secondInv, mac, "Studio Mac", pairing2, control2, file2, rdp2)).Status);

        await using var reactivatedControl = await env.OpenDirectLaneAsync(mac, RelayLane.Control);
        using var reactivatedStatus = await CallRpcAsync(reactivatedControl.Tls, control2, "device.status", new { });
        Assert.True(reactivatedStatus.RootElement.GetProperty("ok").GetBoolean());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MacInteropHostSubprocessMatchesSwiftDirectTransportTestsProtocol(bool passExplicitCliFlag)
    {
        var repoRoot = FindRepoRoot();
        var dotnetExe = ResolveDotnetExecutable();
        var interopDll = FindBuiltInteropHostDll(repoRoot);

        var psi = new ProcessStartInfo(dotnetExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = repoRoot,
        };
        psi.ArgumentList.Add(interopDll);
        if (passExplicitCliFlag)
            psi.ArgumentList.Add("--direct-interop-fixture");

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start MacInteropHost.");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        try
        {
            var line1 = await proc.StandardOutput.ReadLineAsync(timeout.Token);
            Assert.NotNull(line1);
            using var startDoc = JsonDocument.Parse(line1!);
            var code = startDoc.RootElement.GetProperty("invitationCode").GetString()!;
            var invitation = DirectPairingInvitation.Parse(code);
            Assert.Equal("InteropWinPC", invitation.Name);

            using var mac = new TestEndpointFixture("Swift Mac Client");
            var pairingId = Guid.NewGuid();
            var grantId = Guid.NewGuid();
            var fileGrantId = Guid.NewGuid();
            var rdpGrantId = Guid.NewGuid();

            // 1. Poll before approval -> pending
            var pending = await PollDirectEnrollmentAsync(
                invitation, mac, "Swift Mac Client", pairingId, grantId, fileGrantId, rdpGrantId);
            Assert.Equal("pending", pending.Status);

            // 2. Write "approve\n" -> read {"state":"bound"}
            await proc.StandardInput.WriteLineAsync("approve");
            await proc.StandardInput.FlushAsync(timeout.Token);
            var line2 = await proc.StandardOutput.ReadLineAsync(timeout.Token);
            Assert.NotNull(line2);
            using var approvedDoc = JsonDocument.Parse(line2!);
            Assert.Equal("bound", approvedDoc.RootElement.GetProperty("state").GetString());

            // 3. Poll after approval -> bound with verified signature
            var bound = await PollDirectEnrollmentAsync(
                invitation, mac, "Swift Mac Client", pairingId, grantId, fileGrantId, rdpGrantId);
            Assert.Equal("bound", bound.Status);

            // 4. Open jts-direct-v1 Control channel & submit powershell.v1 job -> "ECHO-WIN-DIRECT:ping-from-mac"
            var tlsPolicy = invitation.AllowWindows10TLS12 ? RelayTlsPolicy.ExplicitWindows10Tls12 : RelayTlsPolicy.Tls13;
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, invitation.Port, timeout.Token);
            var stream = tcp.GetStream();
            var preamble = new DirectLanePreamble(Guid.NewGuid(), RelayLane.Control, mac.DeviceId, invitation.CompanionDeviceId);
            await DirectPreamble.ForLane(preamble).WriteAsync(stream, timeout.Token);
            await using var tls = await RelaySecureStream.AuthenticateAsync(
                stream,
                mac.Identity,
                new RelayPeerTrust(invitation.CompanionDeviceId, tlsPolicy, [RelayLane.Control]),
                preamble.ToRelayBinding(),
                controller: true,
                timeout.Token,
                RelaySecureStream.DirectApplicationProtocol);

            using (var statusDoc = await CallRpcAsync(tls, grantId, "device.status", new { }, timeout.Token))
            {
                Assert.True(statusDoc.RootElement.GetProperty("ok").GetBoolean());
            }

            var jobId = Guid.NewGuid();
            var deadlineMs = DateTimeOffset.UtcNow.AddSeconds(60).ToUnixTimeMilliseconds();
            using (var submitDoc = await CallRpcAsync(tls, grantId, "job.submit", new
            {
                jobId = jobId.ToString("D"),
                kind = "powershell.v1",
                deadlineUnixMilliseconds = deadlineMs,
                allowDisconnected = false,
                payloadBase64 = Convert.ToBase64String("ping-from-mac"u8),
            }, timeout.Token))
            {
                Assert.True(submitDoc.RootElement.GetProperty("ok").GetBoolean());
            }

            var succeeded = false;
            for (var i = 0; i < 30; i++)
            {
                using var getDoc = await CallRpcAsync(tls, grantId, "job.get", new { jobId = jobId.ToString("D") }, timeout.Token);
                Assert.True(getDoc.RootElement.GetProperty("ok").GetBoolean());
                if (getDoc.RootElement.GetProperty("result").GetProperty("state").GetString() == "succeeded")
                {
                    succeeded = true;
                    break;
                }
                await Task.Delay(50, timeout.Token);
            }
            Assert.True(succeeded);

            using (var outDoc = await CallRpcAsync(tls, grantId, "job.output", new
            {
                jobId = jobId.ToString("D"),
                offset = 0,
                maximumBytes = 4096,
            }, timeout.Token))
            {
                Assert.True(outDoc.RootElement.GetProperty("ok").GetBoolean());
                var dataB64 = outDoc.RootElement.GetProperty("result").GetProperty("dataBase64").GetString()!;
                Assert.Equal("ECHO-WIN-DIRECT:ping-from-mac", Encoding.UTF8.GetString(Convert.FromBase64String(dataB64)));
            }

            await proc.StandardInput.WriteLineAsync("quit");
            proc.StandardInput.Close();
            await proc.WaitForExitAsync(timeout.Token);
            Assert.Equal(0, proc.ExitCode);
        }
        finally
        {
            if (!proc.HasExited)
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
            }
        }
    }

    private static string ResolveDotnetExecutable()
    {
        var hostPath = Environment.GetEnvironmentVariable("DOTNET_HOST_PATH");
        if (!string.IsNullOrWhiteSpace(hostPath) && File.Exists(hostPath))
            return hostPath;

        var procPath = Environment.ProcessPath;
        if (!string.IsNullOrWhiteSpace(procPath))
        {
            var name = Path.GetFileNameWithoutExtension(procPath);
            if (string.Equals(name, "dotnet", StringComparison.OrdinalIgnoreCase))
                return procPath;
        }

        var localDotnet = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Microsoft",
            "dotnet",
            OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
        if (File.Exists(localDotnet))
            return localDotnet;

        return "dotnet";
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Protocols", "JTSCompanion", "direct-v1.md")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new DirectoryNotFoundException("Could not find repository root.");
    }

    private static string FindBuiltInteropHostDll(string repoRoot)
    {
        var candidates = new[]
        {
            Path.Combine(repoRoot, "tests", "MacInteropHost", "bin", "Release", "net10.0", "InteropHost.dll"),
            Path.Combine(repoRoot, "tests", "MacInteropHost", "bin", "Debug", "net10.0", "InteropHost.dll"),
        };
        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
                return candidate;
        }

        // Build MacInteropHost on demand if test runner only built LanRelay.Tests so far.
        var dotnetExe = ResolveDotnetExecutable();
        var csproj = Path.Combine(repoRoot, "tests", "MacInteropHost", "InteropHost.csproj");
        var psi = new ProcessStartInfo(dotnetExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = repoRoot,
        };
        psi.ArgumentList.Add("build");
        psi.ArgumentList.Add(csproj);
        psi.ArgumentList.Add("-c");
        psi.ArgumentList.Add("Release");
        psi.ArgumentList.Add("--no-restore");
        using var build = Process.Start(psi)!;
        build.WaitForExit(30_000);
        if (build.ExitCode == 0 && File.Exists(candidates[0]))
            return candidates[0];

        throw new FileNotFoundException("InteropHost.dll not found.");
    }

    private static async Task<DirectEnrollmentResponse> PollDirectEnrollmentAsync(
        DirectPairingInvitation invitation,
        TestEndpointFixture controller,
        string controllerName,
        Guid pairingId,
        Guid grantId,
        Guid fileGrantId,
        Guid rdpGrantId)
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
        await tcp.ConnectAsync(IPAddress.Loopback, invitation.Port);
        await using var netStream = tcp.GetStream();

        var preamble = DirectPreamble.ForEnroll(new DirectEnrollPreamble(invitation.InvitationUuid, invitation.CompanionDeviceId));
        await preamble.WriteAsync(netStream);

        // Client presents NO client certificate (verifying server ClientCertificateRequired = false) and pins server SPKI!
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
        });
        Assert.Equal(new SslApplicationProtocol(DirectCompanionLimits.EnrollAlpn), tls.NegotiatedApplicationProtocol);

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

        await DirectEnrollmentWire.WriteFrameAsync(tls, reqBytes);
        var respBytes = await DirectEnrollmentWire.ReadFrameAsync(tls);
        return DirectEnrollmentWire.ParseResponse(respBytes);
    }

    private static async Task<JsonDocument> CallRpcAsync(
        Stream tls,
        Guid grantId,
        string operation,
        object parameters,
        CancellationToken cancellationToken = default)
    {
        var reqId = Guid.NewGuid();
        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            id = reqId.ToString("D"),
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
        var replyLen = BinaryPrimitives.ReadUInt32BigEndian(header);
        var replyBytes = new byte[replyLen];
        await tls.ReadExactlyAsync(replyBytes, cancellationToken);
        return JsonDocument.Parse(replyBytes);
    }

    private static async Task AssertStreamClosedOrFaultedAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buf = new byte[16];
        try
        {
            var read = await stream.ReadAsync(buf, cancellationToken);
            Assert.Equal(0, read);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or SocketException)
        {
            // Expected abrupt socket/TLS cut on revocation
        }
    }

    private sealed class EchoDesktopBroker : IDesktopBrokerClient
    {
        private int _revokeDrainCount;
        public int RevokeDrainCount => Volatile.Read(ref _revokeDrainCount);

        public async Task ServeSessionAsync(Stream laneStream, DesktopBrokerSessionContext context, CancellationToken cancellationToken)
        {
            var buf = new byte[4096];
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
            Interlocked.Increment(ref _revokeDrainCount);
            return ValueTask.CompletedTask;
        }
    }

    private sealed class SimpleEchoExecutor : IJobExecutor
    {
        public async ValueTask<JobExecutionResult> ExecuteAsync(
            JobBinding binding,
            ReadOnlyMemory<byte> payload,
            IJobOutputSink output,
            CancellationToken cancellationToken)
        {
            await output.AppendAsync(payload, cancellationToken);
            return new JobExecutionResult(true, "OK");
        }
    }

    private sealed class DirectClientLaneConnection(TcpClient tcp, SslStream tls) : IAsyncDisposable
    {
        public TcpClient Tcp { get; } = tcp;
        public SslStream Tls { get; } = tls;

        public async ValueTask DisposeAsync()
        {
            try { await Tls.DisposeAsync(); } catch { }
            try { Tcp.Dispose(); } catch { }
        }
    }

    private sealed class DirectServerTestHarness : IAsyncDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("jts-direct-lan-tests-");
        private readonly TestAeadPayloadProtector _protector = new();
        private readonly RelayFileLane _fileLane;

        public FakeTimeProvider Clock { get; } = new(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));
        public TestEndpointFixture Companion { get; } = new("StudioWin11");
        public EchoDesktopBroker Broker { get; } = new();
        public DurableRelayPairingStore Pairings { get; }
        public DurableControlGrantStore ControlGrants { get; }
        public DurableDesktopGrantStore DesktopGrants { get; }
        public DurableJobStore Jobs { get; }
        public CompanionControlHost ControlHost { get; }
        public DirectEnrollmentCoordinator Enrollment { get; }
        public DirectLanServer Server { get; }

        public DirectServerTestHarness(bool allowDiscoveryPairing = true)
        {
            Pairings = DurableRelayPairingStore.CreateNew(Path.Combine(_dir.FullName, "pairings.sqlite"), Companion.DeviceId, _protector, clock: Clock);
            ControlGrants = DurableControlGrantStore.CreateNew(Path.Combine(_dir.FullName, "control-grants.sqlite"), _protector, clock: Clock);
            DesktopGrants = DurableDesktopGrantStore.CreateNew(Path.Combine(_dir.FullName, "desktop-grants.sqlite"), _protector, clock: Clock);
            Jobs = DurableJobStore.CreateNew(Path.Combine(_dir.FullName, "jobs.sqlite"), _protector, clock: Clock);

            var sharedDir = Directory.CreateDirectory(Path.Combine(_dir.FullName, "shared")).FullName;
            var spoolDir = Directory.CreateDirectory(Path.Combine(_dir.FullName, "spool")).FullName;
            _fileLane = new RelayFileLane(Pairings, sharedDir, spoolDir);

            var boundGrants = new DurableControlRelayPairings(Pairings).BindGrants(ControlGrants, Clock);
            var desktopAuth = new DesktopAuthorizationHandler(
                relayOrigin: null,
                Companion.Identity,
                Pairings,
                boundGrants,
                DesktopGrants,
                Clock,
                allowDirectLocalOrigin: true);
            ControlHost = new CompanionControlHost(Jobs, boundGrants, new SimpleEchoExecutor(), Clock, desktopAuth);

            var desktopLane = new RelayDesktopLane(Pairings, boundGrants, DesktopGrants, Broker, Clock);
            DirectLanServer? serverRef = null;
            Enrollment = new DirectEnrollmentCoordinator(
                Companion.Identity,
                Pairings,
                ControlGrants,
                DesktopGrants,
                activatePairing: (owner, pid, token) =>
                    serverRef is not null ? serverRef.ActivatePairingAsync(owner, pid, token) : ValueTask.CompletedTask,
                companionSpkiBase64: Companion.SpkiBase64,
                clock: Clock)
            {
                AllowDiscoveryPairing = allowDiscoveryPairing,
            };

            Server = new DirectLanServer(
                new DirectLanServerOptions
                {
                    BindAddress = IPAddress.Loopback,
                    Port = 0,
                    Clock = Clock,
                },
                Companion.Identity,
                Pairings,
                ControlHost,
                Enrollment,
                new Dictionary<RelayLane, ICompanionRelayLaneHandler>
                {
                    [RelayLane.File] = _fileLane,
                    [RelayLane.Rdp] = new RelayRdpLane(Pairings),
                    [RelayLane.Desktop] = desktopLane,
                },
                DesktopGrants,
                Broker);
            serverRef = Server;
            Server.Start();
        }

        public async Task<DirectClientLaneConnection> OpenDirectLaneAsync(TestEndpointFixture controller, RelayLane lane)
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, Server.BoundPort);
            var netStream = tcp.GetStream();
            var preamble = new DirectLanePreamble(Guid.NewGuid(), lane, controller.DeviceId, Companion.DeviceId);
            await DirectPreamble.ForLane(preamble).WriteAsync(netStream);
            var tls = await RelaySecureStream.AuthenticateAsync(
                netStream,
                controller.Identity,
                new RelayPeerTrust(Companion.DeviceId, RelayTlsPolicy.Tls13, [lane]),
                preamble.ToRelayBinding(),
                controller: true,
                applicationProtocol: RelaySecureStream.DirectApplicationProtocol);
            return new DirectClientLaneConnection(tcp, tls);
        }

        public async ValueTask DisposeAsync()
        {
            await Server.DisposeAsync();
            Enrollment.Dispose();
            await ControlHost.DisposeAsync();
            await _fileLane.DisposeAsync();
            Jobs.Dispose();
            DesktopGrants.Dispose();
            ControlGrants.Dispose();
            Pairings.Dispose();
            Companion.Dispose();
            try { _dir.Delete(recursive: true); } catch { }
        }
    }
}
