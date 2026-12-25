using System.Globalization;
using System.Net;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Relay;
using Xunit;

namespace JTS.WindowsCompanion.LanRelay.Tests;

public sealed class EmbeddedLanRelayServerTests : IDisposable
{
    private readonly DirectoryInfo _tempDir = Directory.CreateTempSubdirectory("jts-lan-server-tests-");

    private EmbeddedLanRelayServer CreateAndStartServer(
        string? companionSpkiBase64 = null,
        FakeTimeProvider? clock = null,
        int maxSessionsTotal = 32,
        int maxSessionsPerDevice = 16,
        LanSubnetPolicyOptions? subnetOptions = null)
    {
        var stateDir = Path.Combine(_tempDir.FullName, Guid.NewGuid().ToString("N"));
        var server = new EmbeddedLanRelayServer(new EmbeddedLanRelayOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            StateDirectory = stateDir,
            Protector = new TestAeadPayloadProtector(),
            LocalCompanionSpkiBase64 = companionSpkiBase64,
            SubnetPolicyOptions = subnetOptions,
            MaxSessionsTotal = maxSessionsTotal,
            MaxSessionsPerDevice = maxSessionsPerDevice,
            Clock = clock,
        });
        server.Start();
        return server;
    }

    [Fact]
    public async Task DiscoveryEndpointsReturnExactInfoAndDesktopCapabilities()
    {
        using var companion = new TestEndpointFixture("companion");
        await using var server = CreateAndStartServer(companion.SpkiBase64);
        using var http = LanTestHttpHelper.CreateInsecureHttpsClient(server.PublicOrigin);

        var health = await http.GetStringAsync("healthz");
        Assert.Equal("{\"status\":\"ok\"}", health);

        // /v1/info remains frozen at 3 lanes so RelayControlClient.ProbeAsync() passes cleanly
        using var probeClient = new RelayControlClient(server.PublicOrigin, companion.Identity, validateOuterCertificate: false);
        await probeClient.ProbeAsync();

        using var infoJson = JsonDocument.Parse(await http.GetByteArrayAsync("v1/info"));
        Assert.Equal(1, infoJson.RootElement.GetProperty("protocolVersion").GetInt32());
        var infoLanes = infoJson.RootElement.GetProperty("lanes").EnumerateArray().Select(static e => e.GetString()!).ToArray();
        Assert.Equal(new[] { "control", "file", "rdp" }, infoLanes);

        // /v1/capabilities exposes desktop-v1 and all 4 lanes
        using var capJson = JsonDocument.Parse(await http.GetByteArrayAsync("v1/capabilities"));
        Assert.Equal(1, capJson.RootElement.GetProperty("protocolVersion").GetInt32());
        Assert.Equal(new[] { "desktop-v1" }, capJson.RootElement.GetProperty("extensions").EnumerateArray().Select(static e => e.GetString()!).ToArray());
        Assert.Equal(new[] { "control", "file", "rdp", "desktop" }, capJson.RootElement.GetProperty("lanes").EnumerateArray().Select(static e => e.GetString()!).ToArray());
        Assert.Equal(16384, capJson.RootElement.GetProperty("desktopMaximumBufferedBytes").GetInt32());
        Assert.Equal(4194304, capJson.RootElement.GetProperty("desktopBytesPerSecond").GetInt32());
    }

    [Fact]
    public async Task UnadmittedDeviceFailsClosed403AndAuthV2BindsCanonicalOriginAndRejectsReplay()
    {
        using var admittedMac = new TestEndpointFixture("admitted-mac");
        using var strangerMac = new TestEndpointFixture("stranger-mac");
        using var companion = new TestEndpointFixture("companion");

        await using var server = CreateAndStartServer(companion.SpkiBase64);
        _ = server.AdmissionStore.AdmitController(admittedMac.SpkiBase64, companion.DeviceId);

        using var http = LanTestHttpHelper.CreateInsecureHttpsClient(server.PublicOrigin);

        // 1. Stranger fails closed with 403 on /v1/challenges across all operations
        foreach (var op in new[] { "presence", "devices", "sessions", "poll", "enrollment", "revocations" })
        {
            var (status, doc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/challenges", new { deviceId = strangerMac.DeviceId, operation = op });
            using (doc)
            {
                Assert.Equal(403, status);
            }
        }

        // 2. Admitted Mac gets a challenge; wrong origin in JTS-RELAY-AUTH-V2 fails 401 WITHOUT consuming challenge!
        var (chStatus, chDoc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/challenges", new { deviceId = admittedMac.DeviceId, operation = "presence" });
        Assert.Equal(200, chStatus);
        string challengeId;
        string nonceBase64;
        using (chDoc)
        {
            challengeId = chDoc.RootElement.GetProperty("challengeId").GetString()!;
            nonceBase64 = chDoc.RootElement.GetProperty("nonceBase64").GetString()!;
        }

        var emptyPayload = Encoding.UTF8.GetBytes("{}");
        var payloadB64 = Convert.ToBase64String(emptyPayload);
        var payloadHash = LanRelayWire.Sha256Hex(emptyPayload);

        var wrongOriginTranscript = LanChallengeService.BuildAuthV2Transcript(
            "https://127.0.0.1:9999", // wrong port!
            admittedMac.DeviceId,
            "presence",
            challengeId,
            nonceBase64,
            payloadHash);
        var wrongOriginSig = Convert.ToBase64String(admittedMac.SignP1363(wrongOriginTranscript));

        var (wrongStatus, wrongDoc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/presence", new
        {
            deviceId = admittedMac.DeviceId,
            challengeId,
            payloadBase64 = payloadB64,
            signatureBase64 = wrongOriginSig,
        });
        wrongDoc.Dispose();
        Assert.Equal(401, wrongStatus);

        // 3. Using exact canonical origin with that SAME unconsumed challenge succeeds!
        var validTranscript = LanChallengeService.BuildAuthV2Transcript(
            server.CanonicalOrigin,
            admittedMac.DeviceId,
            "presence",
            challengeId,
            nonceBase64,
            payloadHash);
        var validSig = Convert.ToBase64String(admittedMac.SignP1363(validTranscript));

        var (okStatus, okDoc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/presence", new
        {
            deviceId = admittedMac.DeviceId,
            challengeId,
            payloadBase64 = payloadB64,
            signatureBase64 = validSig,
        });
        okDoc.Dispose();
        Assert.Equal(200, okStatus);

        // 4. Replaying that exact valid proof a second time fails closed 401 RELAY_CHALLENGE_REPLAYED!
        var (replayStatus, replayDoc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/presence", new
        {
            deviceId = admittedMac.DeviceId,
            challengeId,
            payloadBase64 = payloadB64,
            signatureBase64 = validSig,
        });
        using (replayDoc)
        {
            Assert.Equal(401, replayStatus);
            Assert.Equal("RELAY_CHALLENGE_REPLAYED", replayDoc.RootElement.GetProperty("code").GetString());
        }
    }

    [Fact]
    public async Task PairingWindowQuarantinedCreateVerifiesSavedAuthV2SignatureCompletesEnrollmentAndRevokes()
    {
        var clock = new FakeTimeProvider(DateTimeOffset.UtcNow);
        using var mac = new TestEndpointFixture("new-mac");
        using var forgedMac = new TestEndpointFixture("forged-mac");
        using var companion = new TestEndpointFixture("win-companion");

        await using var server = CreateAndStartServer(companion.SpkiBase64, clock);
        using var http = LanTestHttpHelper.CreateInsecureHttpsClient(server.PublicOrigin);

        // Enable 10-minute Pairing Window
        _ = server.AdmissionStore.EnablePairingWindow(TimeSpan.FromMinutes(10));

        // 1. Forged signature during Pairing Window stages in quarantine, then FAILS promotion!
        var forgedInvId = Guid.NewGuid();
        var (forgedUri, _, _, forgedTokenHash, forgedOfferB64) =
            LanTestHttpHelper.CreateEncryptedEnrollmentOffer(server.CanonicalOrigin, forgedInvId, forgedMac, clock.GetUtcNow());
        var badSig = new byte[64];
        RandomNumberGenerator.Fill(badSig);

        var (forgedCreateStatus, forgedCreateDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http,
            server.CanonicalOrigin,
            forgedMac,
            "enrollment",
            new
            {
                action = "create",
                invitationId = forgedInvId.ToString("D"),
                claimTokenHash = forgedTokenHash,
                offerBase64 = forgedOfferB64,
                expiresAtUnixSeconds = clock.GetUtcNow().AddMinutes(10).ToUnixTimeSeconds(),
            },
            overrideSignature: badSig);
        forgedCreateDoc.Dispose();
        Assert.Equal(200, forgedCreateStatus);
        Assert.False(server.AdmissionStore.IsAdmittedController(forgedMac.DeviceId));

        var promoteForgedEx = Assert.Throws<LanRelayException>(() => server.PromoteQuarantinedWithEnrollmentCode(forgedUri));
        Assert.Equal("LAN_QUARANTINE_SIGNATURE_INVALID", promoteForgedEx.Code);
        Assert.False(server.AdmissionStore.IsAdmittedController(forgedMac.DeviceId));

        // 2. Genuine unadmitted Mac creates invitation during Pairing Window
        var invId = Guid.NewGuid();
        var expiresAt = clock.GetUtcNow().AddMinutes(10).ToUnixTimeSeconds();
        var (enrollUri, _, claimToken, claimTokenHash, offerBase64) =
            LanTestHttpHelper.CreateEncryptedEnrollmentOffer(server.CanonicalOrigin, invId, mac, clock.GetUtcNow());

        var (createStatus, createDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http,
            server.CanonicalOrigin,
            mac,
            "enrollment",
            new
            {
                action = "create",
                invitationId = invId.ToString("D"),
                claimTokenHash,
                offerBase64,
                expiresAtUnixSeconds = expiresAt,
            });
        using (createDoc)
        {
            Assert.Equal(200, createStatus);
            Assert.Equal("pending", createDoc.RootElement.GetProperty("state").GetString());
        }

        // While user is copying jts-pair://enroll to Windows, Mac background poll of "status" stays 200 "pending",
        // whereas mutating actions ("cancel", "revoke") or non-enrollment operations ("devices") fail closed with 403!
        var (preStatusCode, preStatusDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http, server.CanonicalOrigin, mac, "enrollment", new { action = "status", invitationId = invId.ToString("D") });
        using (preStatusDoc)
        {
            Assert.Equal(200, preStatusCode);
            Assert.Equal("pending", preStatusDoc.RootElement.GetProperty("state").GetString());
        }

        var (preCancelCode, preCancelDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http, server.CanonicalOrigin, mac, "enrollment", new { action = "cancel", invitationId = invId.ToString("D") });
        preCancelDoc.Dispose();
        Assert.Equal(403, preCancelCode);

        var (preDevicesCode, preDevicesDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http, server.CanonicalOrigin, mac, "devices", new { });
        preDevicesDoc.Dispose();
        Assert.Equal(403, preDevicesCode);

        // Before promotion, /v1/enrollment/claim fails closed with 403!
        var dummyResponse = new byte[48];
        RandomNumberGenerator.Fill(dummyResponse);
        var dummyResponseB64 = Convert.ToBase64String(dummyResponse);
        var offerBytes = Convert.FromBase64String(offerBase64);
        var claimTranscript = LanEnrollmentRegistry.BuildClaimTranscript(invId, mac.DeviceId, offerBytes, dummyResponse, companion.DeviceId);
        var claimSigB64 = Convert.ToBase64String(companion.Identity.SignEnrollmentTranscript(claimTranscript));
        var claimTokenB64 = Convert.ToBase64String(claimToken);

        var (prematureClaimStatus, prematureClaimDoc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/enrollment/claim", new
        {
            invitationId = invId.ToString("D"),
            claimTokenBase64 = claimTokenB64,
            peerSPKIBase64 = companion.SpkiBase64,
            responseBase64 = dummyResponseB64,
            signatureBase64 = claimSigB64,
        });
        prematureClaimDoc.Dispose();
        Assert.Equal(403, prematureClaimStatus);

        // Local Windows Authority promotes using out-of-band jts-pair://enroll code -> verifies SPKI + saved Auth V2 signature!
        var promotedId = server.PromoteQuarantinedWithEnrollmentCode(enrollUri);
        Assert.Equal(mac.DeviceId, promotedId);
        Assert.True(server.AdmissionStore.IsAdmittedController(mac.DeviceId));

        // Close Pairing Window -> promoted Mac continues enrollment seamlessly!
        server.AdmissionStore.DisablePairingWindow();

        // Windows claims invitation
        var (claimStatus, claimDoc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/enrollment/claim", new
        {
            invitationId = invId.ToString("D"),
            claimTokenBase64 = claimTokenB64,
            peerSPKIBase64 = companion.SpkiBase64,
            responseBase64 = dummyResponseB64,
            signatureBase64 = claimSigB64,
        });
        string claimHash;
        using (claimDoc)
        {
            Assert.Equal(200, claimStatus);
            Assert.Equal("claimed", claimDoc.RootElement.GetProperty("state").GetString());
            claimHash = claimDoc.RootElement.GetProperty("claim").GetProperty("claimHash").GetString()!;
        }

        // Mac confirms with signed JTS-PAIR-CONFIRM-2
        var confirmedAt = clock.GetUtcNow().ToUnixTimeSeconds();
        var confirmTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-PAIR-CONFIRM-2",
            server.CanonicalOrigin,
            invId.ToString("D"),
            mac.DeviceId,
            companion.DeviceId,
            claimHash,
            confirmedAt.ToString(CultureInfo.InvariantCulture),
            expiresAt.ToString(CultureInfo.InvariantCulture)));
        var confirmSigB64 = Convert.ToBase64String(mac.SignP1363(confirmTranscript));

        var confirmationObj = new
        {
            version = 2,
            relayOrigin = server.CanonicalOrigin,
            invitationId = invId.ToString("D"),
            controllerDeviceId = mac.DeviceId,
            peerDeviceId = companion.DeviceId,
            claimHash,
            confirmedAtUnixSeconds = confirmedAt,
            expiresAtUnixSeconds = expiresAt,
            signatureBase64 = confirmSigB64,
        };

        var (confirmStatus, confirmDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http,
            server.CanonicalOrigin,
            mac,
            "enrollment",
            new
            {
                action = "confirm",
                invitationId = invId.ToString("D"),
                claimHash,
                confirmation = confirmationObj,
            });
        using (confirmDoc)
        {
            Assert.Equal(200, confirmStatus);
            Assert.Equal("bound", confirmDoc.RootElement.GetProperty("state").GetString());
        }

        Assert.True(server.AdmissionStore.HasPeerEdge(mac.DeviceId, companion.DeviceId));

        // 3. Signed Revocation Mailbox (JTS-PAIR-REVOKE-2 -> poll -> complete JTS-PAIR-REVOKED-2)
        var revocationId = Guid.NewGuid().ToString("D");
        var pairingId = Guid.NewGuid().ToString("D");
        var grantId = Guid.NewGuid().ToString("D");
        var fileGrantId = Guid.NewGuid().ToString("D");
        var rdpGrantId = Guid.NewGuid().ToString("D");
        var requestedAt = clock.GetUtcNow().ToUnixTimeSeconds();

        var revokeTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-PAIR-REVOKE-2",
            revocationId,
            server.CanonicalOrigin,
            mac.DeviceId,
            companion.DeviceId,
            pairingId,
            grantId,
            fileGrantId,
            rdpGrantId,
            requestedAt.ToString(CultureInfo.InvariantCulture)));
        var revokeSig = mac.SignP1363(revokeTranscript);
        var revokeSigB64 = Convert.ToBase64String(revokeSig);

        var (revSubmitStatus, revSubmitDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http,
            server.CanonicalOrigin,
            mac,
            "revocations",
            new
            {
                action = "submit",
                revocation = new
                {
                    version = 2,
                    revocationId,
                    relayOrigin = server.CanonicalOrigin,
                    controllerDeviceId = mac.DeviceId,
                    peerDeviceId = companion.DeviceId,
                    pairingId,
                    grantId,
                    fileGrantId,
                    rdpGrantId,
                    requestedAtUnixSeconds = requestedAt,
                    signatureBase64 = revokeSigB64,
                },
            });
        string requestHash;
        using (revSubmitDoc)
        {
            Assert.Equal(200, revSubmitStatus);
            Assert.Equal("pending", revSubmitDoc.RootElement.GetProperty("state").GetString());
            requestHash = revSubmitDoc.RootElement.GetProperty("requestHash").GetString()!;
        }

        // Edge was cut immediately on submit!
        Assert.False(server.AdmissionStore.HasPeerEdge(mac.DeviceId, companion.DeviceId));

        // Companion polls pending revocations via RelayControlClient.ExchangeRevocationsAsync
        using var companionClient = new RelayControlClient(server.PublicOrigin, companion.Identity, validateOuterCertificate: false);
        using (var pollRevDoc = await companionClient.ExchangeRevocationsAsync(new { action = "poll" }))
        {
            var single = Assert.Single(pollRevDoc.RootElement.GetProperty("revocations").EnumerateArray());
            Assert.Equal(revocationId, single.GetProperty("revocationId").GetString());
        }

        // Companion signs JTS-PAIR-REVOKED-2 completion receipt
        var revokedAt = clock.GetUtcNow().ToUnixTimeSeconds() + 1;
        var completionTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-PAIR-REVOKED-2",
            revocationId,
            requestHash,
            mac.DeviceId,
            companion.DeviceId,
            revokedAt.ToString(CultureInfo.InvariantCulture)));
        var completionSigB64 = Convert.ToBase64String(companion.Identity.SignRevocationReceipt(completionTranscript));

        using (var completeDoc = await companionClient.ExchangeRevocationsAsync(new
        {
            action = "complete",
            receipt = new
            {
                version = 2,
                revocationId,
                requestHash,
                controllerDeviceId = mac.DeviceId,
                peerDeviceId = companion.DeviceId,
                revokedAtUnixSeconds = revokedAt,
                signatureBase64 = completionSigB64,
            },
        }))
        {
            Assert.Equal("complete", completeDoc.RootElement.GetProperty("state").GetString());
        }

        // 4. Even after original expiry (+30m), bound receipt remains recoverable with claimToken!
        clock.Advance(TimeSpan.FromMinutes(30));
        var (receiptStatus, receiptDoc) = await LanTestHttpHelper.PostJsonAsync(http, "v1/enrollment/receipt", new
        {
            invitationId = invId.ToString("D"),
            claimTokenBase64 = claimTokenB64,
        });
        using (receiptDoc)
        {
            Assert.Equal(200, receiptStatus);
            Assert.Equal("bound", receiptDoc.RootElement.GetProperty("state").GetString());
            Assert.Equal(confirmSigB64, receiptDoc.RootElement.GetProperty("confirmation").GetProperty("signatureBase64").GetString());
        }
    }

    [Fact]
    public async Task WebSocketChannelForwards16KiBChunksWithInnerRelaySecureStreamMtlsAndDesktopLaneAndSlotReservation()
    {
        using var controller = new TestEndpointFixture("mac-controller");
        using var companion = new TestEndpointFixture("win-companion");

        // MaxSessionsTotal = 4 => globalReserve = max(1, 4/4) = 1 => non-control limit = 3, control limit = 4
        await using var server = CreateAndStartServer(
            companion.SpkiBase64,
            maxSessionsTotal: 4,
            maxSessionsPerDevice: 4);
        _ = server.AdmissionStore.AdmitController(controller.SpkiBase64, companion.DeviceId);

        using var controllerClient = new RelayControlClient(server.PublicOrigin, controller.Identity, validateOuterCertificate: false);
        using var companionClient = new RelayControlClient(server.PublicOrigin, companion.Identity, validateOuterCertificate: false);
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(30));

        await controllerClient.TouchPresenceAsync(deadline.Token);
        await companionClient.TouchPresenceAsync(deadline.Token);
        var peers = await controllerClient.ListPeersAsync(deadline.Token);
        Assert.Equal(companion.DeviceId, Assert.Single(peers).DeviceId);

        var controllerTrust = new RelayPeerTrust(companion.DeviceId, RelayTlsPolicy.Tls13, [RelayLane.Control, RelayLane.File, RelayLane.Rdp]);
        var companionTrust = new RelayPeerTrust(controller.DeviceId, RelayTlsPolicy.Tls13, [RelayLane.Control, RelayLane.File, RelayLane.Rdp]);

        // 1. Full inner RelaySecureStream pinned mTLS + 100 KiB multi-16KiB-chunk roundtrip across Control, File, Rdp
        foreach (var lane in new[] { RelayLane.Control, RelayLane.File, RelayLane.Rdp })
        {
            var offer = await controllerClient.RequestSessionAsync(companion.DeviceId, lane, deadline.Token);
            var polled = Assert.Single(await companionClient.PollAsync(deadline.Token), o => o.Binding.SessionId == offer.Binding.SessionId);

            var streams = await Task.WhenAll(
                controllerClient.OpenSecureChannelAsync(offer, controllerTrust, deadline.Token),
                companionClient.OpenSecureChannelAsync(polled, companionTrust, deadline.Token));

            await using var controllerTls = streams[0];
            await using var companionTls = streams[1];

            // 100 KiB payload (> 6 x 16 KiB WebSocket chunks) in both directions
            var outbound = new byte[100 * 1024];
            var inbound = new byte[100 * 1024];
            RandomNumberGenerator.Fill(outbound);
            RandomNumberGenerator.Fill(inbound);

            var receivedAtCompanion = new byte[outbound.Length];
            var receivedAtController = new byte[inbound.Length];

            await Task.WhenAll(
                Task.Run(async () =>
                {
                    await controllerTls.WriteAsync(outbound, deadline.Token);
                    await controllerTls.FlushAsync(deadline.Token);
                    await controllerTls.ReadExactlyAsync(receivedAtController, deadline.Token);
                }, deadline.Token),
                Task.Run(async () =>
                {
                    await companionTls.ReadExactlyAsync(receivedAtCompanion, deadline.Token);
                    await companionTls.WriteAsync(inbound, deadline.Token);
                    await companionTls.FlushAsync(deadline.Token);
                }, deadline.Token));

            Assert.Equal(outbound, receivedAtCompanion);
            Assert.Equal(inbound, receivedAtController);
        }

        // 2. Test 4th "desktop" lane session + WebSocket /v1/channel 16 KiB binary chunk forwarding + query-token rejection
        using var http = LanTestHttpHelper.CreateInsecureHttpsClient(server.PublicOrigin);
        var (deskStatus, deskDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http,
            server.CanonicalOrigin,
            controller,
            "sessions",
            new { peerDeviceId = companion.DeviceId, lane = "desktop" },
            cancellationToken: deadline.Token);
        Assert.Equal(200, deskStatus);

        string desktopSessionId;
        string controllerTicket;
        using (deskDoc)
        {
            desktopSessionId = deskDoc.RootElement.GetProperty("sessionId").GetString()!;
            controllerTicket = deskDoc.RootElement.GetProperty("ticket").GetString()!;
        }

        var (pollStatus, pollDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http,
            server.CanonicalOrigin,
            companion,
            "poll",
            new { },
            cancellationToken: deadline.Token);
        Assert.Equal(200, pollStatus);

        string companionTicket;
        using (pollDoc)
        {
            var offerElem = Assert.Single(
                pollDoc.RootElement.GetProperty("offers").EnumerateArray(),
                e => e.GetProperty("sessionId").GetString() == desktopSessionId);
            Assert.Equal("desktop", offerElem.GetProperty("lane").GetString());
            companionTicket = offerElem.GetProperty("ticket").GetString()!;
        }

        // Query-string token on /v1/channel must be rejected before consuming bearer ticket
        var wsUriWithQuery = new UriBuilder(server.PublicOrigin)
        {
            Scheme = "wss",
            Path = "/v1/channel",
            Query = "ticket=" + controllerTicket,
        }.Uri;
        using (var badWs = new ClientWebSocket())
        {
            badWs.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
            badWs.Options.SetRequestHeader("Authorization", "Bearer " + controllerTicket);
            await Assert.ThrowsAnyAsync<WebSocketException>(() => badWs.ConnectAsync(wsUriWithQuery, deadline.Token));
        }

        var wsUri = new UriBuilder(server.PublicOrigin) { Scheme = "wss", Path = "/v1/channel" }.Uri;
        using var controllerWs = new ClientWebSocket();
        using var companionWs = new ClientWebSocket();
        controllerWs.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        companionWs.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        controllerWs.Options.SetRequestHeader("Authorization", "Bearer " + controllerTicket);
        companionWs.Options.SetRequestHeader("Authorization", "Bearer " + companionTicket);

        await Task.WhenAll(
            controllerWs.ConnectAsync(wsUri, deadline.Token),
            companionWs.ConnectAsync(wsUri, deadline.Token));

        await AssertDesktopReadyFrameAsync(controllerWs, desktopSessionId, deadline.Token);
        await AssertDesktopReadyFrameAsync(companionWs, desktopSessionId, deadline.Token);

        // Send a 128 KiB desktop frame (> 8 x 16 KiB chunks) and verify every chunk <= 16384 bytes and 0 bytes dropped!
        var desktopPayload = new byte[128 * 1024];
        RandomNumberGenerator.Fill(desktopPayload);

        var sendTask = Task.Run(async () =>
        {
            for (var offset = 0; offset < desktopPayload.Length; offset += 32768)
            {
                await controllerWs.SendAsync(
                    desktopPayload.AsMemory(offset, 32768),
                    WebSocketMessageType.Binary,
                    endOfMessage: true,
                    deadline.Token);
            }
        }, deadline.Token);

        using var receivedDesktop = new MemoryStream();
        var chunkBuf = new byte[64 * 1024];
        while (receivedDesktop.Length < desktopPayload.Length)
        {
            var res = await companionWs.ReceiveAsync(chunkBuf, deadline.Token);
            Assert.Equal(WebSocketMessageType.Binary, res.MessageType);
            Assert.InRange(res.Count, 1, 16384);
            receivedDesktop.Write(chunkBuf, 0, res.Count);
        }
        await sendTask;
        Assert.Equal(desktopPayload, receivedDesktop.ToArray());

        await controllerWs.CloseAsync(WebSocketCloseStatus.NormalClosure, "done", deadline.Token);
        await Task.Delay(50, deadline.Token);

        // 3. Control slot reservation: 3 waiting "desktop"/"file" offers fill non-control slots (4 - 1 = 3);
        //    a 4th "desktop" offer is rejected 429, while a "control" offer still succeeds in the reserved slot!
        for (var i = 0; i < 3; i++)
        {
            var (st, d) = await LanTestHttpHelper.PostAuthenticatedAsync(
                http, server.CanonicalOrigin, controller, "sessions",
                new { peerDeviceId = companion.DeviceId, lane = "desktop" }, cancellationToken: deadline.Token);
            d.Dispose();
            Assert.Equal(200, st);
        }

        var (fourthDesktopStatus, fourthDesktopDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http, server.CanonicalOrigin, controller, "sessions",
            new { peerDeviceId = companion.DeviceId, lane = "desktop" }, cancellationToken: deadline.Token);
        fourthDesktopDoc.Dispose();
        Assert.Equal(429, fourthDesktopStatus);

        var (reservedControlStatus, reservedControlDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
            http, server.CanonicalOrigin, controller, "sessions",
            new { peerDeviceId = companion.DeviceId, lane = "control" }, cancellationToken: deadline.Token);
        reservedControlDoc.Dispose();
        Assert.Equal(200, reservedControlStatus);
    }

    [Fact]
    public async Task DisallowedConnectionPolicyClosesSocketBeforeTlsHandshake()
    {
        // MaxConnectionsPerIpPerWindow = 1: first connection succeeds, second connection is rejected at TCP accept before TLS
        await using var server = CreateAndStartServer(subnetOptions: new LanSubnetPolicyOptions
        {
            MaxConcurrentConnectionsPerIp = 4,
            MaxTotalConcurrentConnections = 8,
            MaxConnectionsPerIpPerWindow = 1,
        });

        using (var http1 = LanTestHttpHelper.CreateInsecureHttpsClient(server.PublicOrigin))
        {
            var ok = await http1.GetStringAsync("healthz");
            Assert.Equal("{\"status\":\"ok\"}", ok);
        }

        using var http2 = LanTestHttpHelper.CreateInsecureHttpsClient(server.PublicOrigin);
        await Assert.ThrowsAnyAsync<HttpRequestException>(() => http2.GetStringAsync("healthz"));
    }

    [Fact]
    public async Task ServerRestartPersistsTlsAndAdmissionsWithoutResurrectingRevokedEdgesOrStaleTickets()
    {
        var stateDir = Path.Combine(_tempDir.FullName, "restart-" + Guid.NewGuid().ToString("N"));
        var protector = new TestAeadPayloadProtector();
        using var macKept = new TestEndpointFixture("mac-kept");
        using var macRevoked = new TestEndpointFixture("mac-revoked");
        using var companion = new TestEndpointFixture("companion");

        string firstCertThumbprint;
        string staleTicket;

        await using (var server1 = new EmbeddedLanRelayServer(new EmbeddedLanRelayOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            StateDirectory = stateDir,
            Protector = protector,
            LocalCompanionSpkiBase64 = companion.SpkiBase64,
        }))
        {
            server1.Start();
            firstCertThumbprint = server1.CertificateStore.GetOrCreateServerCertificate().Thumbprint;
            _ = server1.AdmissionStore.AdmitController(macKept.SpkiBase64, companion.DeviceId);
            _ = server1.AdmissionStore.AdmitController(macRevoked.SpkiBase64, companion.DeviceId);

            using var http1 = LanTestHttpHelper.CreateInsecureHttpsClient(server1.PublicOrigin);
            var (sessStatus, sessDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
                http1,
                server1.CanonicalOrigin,
                macKept,
                "sessions",
                new { peerDeviceId = companion.DeviceId, lane = "control" });
            Assert.Equal(200, sessStatus);
            using (sessDoc)
            {
                staleTicket = sessDoc.RootElement.GetProperty("ticket").GetString()!;
            }

            // Revoke macRevoked edge via legacy revoke before restart
            var (revStatus, revDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
                http1,
                server1.CanonicalOrigin,
                macRevoked,
                "enrollment",
                new { action = "revoke", peerDeviceId = companion.DeviceId });
            revDoc.Dispose();
            Assert.Equal(200, revStatus);
            Assert.False(server1.AdmissionStore.HasPeerEdge(macRevoked.DeviceId, companion.DeviceId));
        }

        await using (var server2 = new EmbeddedLanRelayServer(new EmbeddedLanRelayOptions
        {
            BindAddress = IPAddress.Loopback,
            Port = 0,
            StateDirectory = stateDir,
            Protector = protector,
            LocalCompanionSpkiBase64 = companion.SpkiBase64,
        }))
        {
            server2.Start();
            Assert.Equal(firstCertThumbprint, server2.CertificateStore.GetOrCreateServerCertificate().Thumbprint);
            Assert.True(server2.AdmissionStore.HasPeerEdge(macKept.DeviceId, companion.DeviceId));
            Assert.False(server2.AdmissionStore.HasPeerEdge(macRevoked.DeviceId, companion.DeviceId));

            using var http2 = LanTestHttpHelper.CreateInsecureHttpsClient(server2.PublicOrigin);

            // Revoked peer edge stays revoked after restart (403)
            var (revokedSessionStatus, revokedSessionDoc) = await LanTestHttpHelper.PostAuthenticatedAsync(
                http2,
                server2.CanonicalOrigin,
                macRevoked,
                "sessions",
                new { peerDeviceId = companion.DeviceId, lane = "control" });
            revokedSessionDoc.Dispose();
            Assert.Equal(403, revokedSessionStatus);

            // Stale ticket from previous server process is rejected
            var wsUri = new UriBuilder(server2.PublicOrigin) { Scheme = "wss", Path = "/v1/channel" }.Uri;
            using var ws = new ClientWebSocket();
            ws.Options.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
            ws.Options.SetRequestHeader("Authorization", "Bearer " + staleTicket);
            await Assert.ThrowsAnyAsync<WebSocketException>(() => ws.ConnectAsync(wsUri, CancellationToken.None));
        }
    }

    [Fact]
    public async Task OversizedBodyDuplicateJsonKeysAndUtf8BomFailClosed()
    {
        await using var server = CreateAndStartServer();
        using var http = LanTestHttpHelper.CreateInsecureHttpsClient(server.PublicOrigin);

        // 1. > 32 KiB body -> 413 Payload Too Large
        var oversized = new byte[33 * 1024];
        Array.Fill(oversized, (byte)'a');
        using (var resp413 = await http.PostAsync("v1/challenges", new ByteArrayContent(oversized)))
        {
            Assert.Equal((HttpStatusCode)413, resp413.StatusCode);
        }

        // 2. Duplicate JSON keys -> 400 Bad Request
        var dupJson = Encoding.UTF8.GetBytes("{\"deviceId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"deviceId\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"operation\":\"presence\"}");
        using (var respDup = await http.PostAsync("v1/challenges", new ByteArrayContent(dupJson)))
        {
            Assert.Equal(HttpStatusCode.BadRequest, respDup.StatusCode);
        }

        // 3. UTF-8 BOM -> 400 Bad Request
        byte[] bomJson = [0xEF, 0xBB, 0xBF, .. Encoding.UTF8.GetBytes("{\"deviceId\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"operation\":\"presence\"}")];
        using (var respBom = await http.PostAsync("v1/challenges", new ByteArrayContent(bomJson)))
        {
            Assert.Equal(HttpStatusCode.BadRequest, respBom.StatusCode);
        }

        // Server remains completely healthy
        Assert.Equal("{\"status\":\"ok\"}", await http.GetStringAsync("healthz"));
    }

    private static async Task AssertDesktopReadyFrameAsync(WebSocket ws, string expectedSessionId, CancellationToken token)
    {
        var buffer = new byte[512];
        var result = await ws.ReceiveAsync(buffer, token);
        Assert.Equal(WebSocketMessageType.Text, result.MessageType);
        Assert.True(result.EndOfMessage);
        using var doc = JsonDocument.Parse(buffer.AsMemory(0, result.Count));
        Assert.True(doc.RootElement.GetProperty("ready").GetBoolean());
        Assert.Equal(expectedSessionId, doc.RootElement.GetProperty("sessionId").GetString());
        Assert.Equal("desktop", doc.RootElement.GetProperty("lane").GetString());
    }

    public void Dispose()
    {
        try { _tempDir.Delete(recursive: true); } catch { }
    }
}
