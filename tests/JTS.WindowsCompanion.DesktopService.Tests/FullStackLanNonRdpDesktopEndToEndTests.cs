using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using JTS.WindowsCompanion.AuthorityService;
using JTS.WindowsCompanion.Automation;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Encoding;
using JTS.WindowsCompanion.Desktop.Input;
using JTS.WindowsCompanion.Desktop.UserSession;
using JTS.WindowsCompanion.Desktop.Wire;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.Files;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using JTS.WindowsCompanion.Shell;
using Xunit;

namespace JTS.WindowsCompanion.DesktopService.Tests;

/// <summary>
/// Full-stack cross-module end-to-end integration test exercising the complete non-RDP desktop-v1
/// architecture over loopback in one integrated pipeline:
/// EmbeddedLanRelayServer (HTTPS/WSS) + AuthorityRuntime + NamedPipeDesktopBrokerClient +
/// DesktopBrokerServiceHost (real Windows Named Pipe DACL) + SessionHostWorker +
/// DesktopSessionOrchestrator (real Windows WIC JPEG + real Windows Media Foundation H.264 +
/// ObservationLedger + HeldInputJournal) + UserAgentWorker + InteractiveUserOperationsHost
/// (real PowerShell + SandboxedFileService + UIA) + signed JTS-PAIR-REVOKE-2 remote revocation drain.
/// </summary>
public sealed class FullStackLanNonRdpDesktopEndToEndTests : IDisposable
{
    private static readonly string CurrentProcessUserSid = WindowsIdentity.GetCurrent().User!.Value;
    private readonly DirectoryInfo _tempRoot = Directory.CreateTempSubdirectory("jts-fullstack-lan-desktop-e2e-");

    [Fact]
    public async Task FullStackLanNonRdpDesktop_OneCodeEnrollAuthorizeObserveH264StreamInputUserOpsAndSignedRevocationCascade()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        using var companion = new EndpointKeyFixture("win-companion-fullstack");
        using var mac = new EndpointKeyFixture("mac-controller-fullstack");
        var protector = new AeadProtector();

        var rootDir = Path.Combine(_tempRoot.FullName, "companion");
        var authorityDir = Path.Combine(rootDir, "authority");
        var sharedDir = Path.Combine(rootDir, "shared");
        Directory.CreateDirectory(authorityDir);
        Directory.CreateDirectory(sharedDir);

        // 1. Initialize provisioned authority SQLite state stores (matching AuthorityProvisioner 5-file inventory).
        using (DurableRelayPairingStore.CreateNew(Path.Combine(authorityDir, "pairings.sqlite"), companion.DeviceId, protector))
        {
        }

        using (DurableControlGrantStore.CreateNew(Path.Combine(authorityDir, "control-grants.sqlite"), protector))
        {
        }

        using (DurableDesktopGrantStore.CreateNew(Path.Combine(authorityDir, "desktop-grants.sqlite"), protector))
        {
        }

        using (DurableJobStore.CreateNew(Path.Combine(authorityDir, "jobs.sqlite"), protector))
        {
        }

        // 2. Start real DesktopBrokerServiceHost on a protected Windows Named Pipe backed by real WIC JPEG,
        //    real Media Foundation H.264, real ObservationLedger / HeldInputJournal, and real InteractiveUserOperationsHost.
        var brokerPipeName = $"JTSFullStackDesktopBroker25-{Guid.NewGuid():N}";
        var environmentProbe = new SingleConsoleSessionEnvironmentProbe();
        await using var childLauncher = new RealMediaPipeChildLauncher(environmentProbe);
        var brokerOptions = new DesktopBrokerServiceOptions(
            AuthoritySid: CurrentProcessUserSid,
            PipeName: brokerPipeName,
            SharedRootPath: sharedDir,
            ServerOwnerSid: CurrentProcessUserSid);

        await using var brokerHost = new DesktopBrokerServiceHost(
            brokerOptions,
            new CurrentProcessPidCallerVerifier(),
            environmentProbe,
            childLauncher);

        using var brokerCts = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
        var brokerReady = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var brokerTask = brokerHost.RunAsync(() => brokerReady.TrySetResult(), brokerCts.Token);
        await brokerReady.Task.WaitAsync(cts.Token);

        // 3. Start real AuthorityRuntime with EmbeddedLanRelayServer (lanDirect.enabled = true) wired to brokerPipeName.
        var port = ReserveLoopbackPort();
        var relayOriginText = $"https://127.0.0.1:{port}/";
        var canonicalOrigin = $"https://127.0.0.1:{port}";

        var configJson = $$"""
            {
              "schemaVersion": 2,
              "enabled": true,
              "enrollmentId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
              "deviceId": "{{companion.DeviceId}}",
              "authoritySid": "S-1-5-21-111111-222222-333333-1001",
              "relayOrigin": "{{relayOriginText}}",
              "worker": {
                "accountName": ".\\JTSWorker25",
                "accountSid": "S-1-5-21-111111-222222-333333-1002",
                "executablePath": "C:\\Program Files\\JTS Terminal\\JTS.WindowsCompanion.WorkerRunner.exe"
              },
              "desktopBrokerPipe": "{{brokerPipeName}}",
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
            createExecutor: () => new NoOpJobExecutor(),
            createManagementLoop: (enrollment, onStatus, onEnroll, onRevoke) =>
            {
                managementServer = new WindowsEnrollmentManagementServer(
                    config.AuthoritySid,
                    enrollment,
                    onStatus,
                    onEnroll,
                    onRevoke);
                return null;
            },
            stop: runtimeStop.Token,
            lanTransport: AuthorityLanTransport.LegacyRelayEmulation);

        Assert.NotNull(runtime.LanRelay);
        Assert.True(runtime.LanRelay!.AdmissionStore.IsPairingWindowActive);
        var runtimeTask = runtime.RunAsync(runtimeStop.Token);

        try
        {
            Assert.NotNull(managementServer);
            using var http = CreateInsecureHttpsClient(runtime.LanRelay.PublicOrigin);
            using var macRelayClient = new RelayControlClient(runtime.LanRelay.PublicOrigin, mac.Identity, validateOuterCertificate: false);

            // 4. Verify frozen /v1/info (3 lanes) and desktop-v1 /v1/capabilities (4 lanes).
            await macRelayClient.ProbeAsync(cts.Token);

            var capabilities = await macRelayClient.ProbeCapabilitiesAsync(cts.Token);
            Assert.Equal(1, capabilities.ProtocolVersion);
            Assert.Contains("desktop-v1", capabilities.Extensions);
            Assert.Equal([RelayLane.Control, RelayLane.File, RelayLane.Rdp, RelayLane.Desktop], capabilities.Lanes);

            // 5. Simulated Mac pairs via one-use jts-pair://enroll code over LAN HTTPS.
            var invitationId = Guid.NewGuid();
            var pairingId = Guid.NewGuid();
            var controlGrantId = Guid.NewGuid();
            var fileGrantId = Guid.NewGuid();
            var rdpGrantId = Guid.NewGuid();
            var nowUtc = DateTimeOffset.UtcNow;
            var expiresAtUnix = nowUtc.AddMinutes(10).ToUnixTimeSeconds();

            var (enrollUri, claimTokenHash, offerBase64) = CreateEnrollmentOffer(
                canonicalOrigin,
                invitationId,
                mac,
                pairingId,
                controlGrantId,
                fileGrantId,
                rdpGrantId,
                nowUtc,
                expiresAtUnix);

            var (createStatus, createDoc) = await PostAuthenticatedAsync(
                http,
                canonicalOrigin,
                mac,
                "enrollment",
                new
                {
                    action = "create",
                    invitationId = invitationId.ToString("D"),
                    claimTokenHash,
                    offerBase64,
                    expiresAtUnixSeconds = expiresAtUnix,
                },
                cts.Token);
            using (createDoc)
            {
                Assert.Equal(200, createStatus);
                Assert.Equal("pending", createDoc.RootElement.GetProperty("state").GetString());
            }

            Assert.True(runtime.LanRelay.AdmissionStore.IsQuarantinedInvitation(invitationId));

            // Local Windows administrator submits the jts-pair://enroll code.
            var enrollMgmtStatus = await managementServer!.DispatchAsync("enroll", code: enrollUri, token: cts.Token);
            Assert.Equal("pending", enrollMgmtStatus.State);
            Assert.True(runtime.LanRelay.AdmissionStore.IsAdmittedController(mac.DeviceId));
            Assert.True(runtime.LanRelay.AdmissionStore.HasPeerEdge(mac.DeviceId, companion.DeviceId));

            // Wait for Windows EnrollmentCoordinator to claim the encrypted offer and return signed JTS-PAIR-1 claim.
            string? claimHash = null;
            await WaitUntilAsync(async () =>
            {
                var (st, doc) = await PostAuthenticatedAsync(
                    http,
                    canonicalOrigin,
                    mac,
                    "enrollment",
                    new { action = "status", invitationId = invitationId.ToString("D") },
                    cts.Token);
                using (doc)
                {
                    if (st == 200 && doc.RootElement.GetProperty("state").GetString() == "claimed")
                    {
                        claimHash = doc.RootElement.GetProperty("claim").GetProperty("claimHash").GetString();
                        return true;
                    }

                    return false;
                }
            }, cts.Token);
            Assert.NotNull(claimHash);

            // Mac signs JTS-PAIR-CONFIRM-2 and confirms enrollment.
            var confirmedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var confirmTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
                "JTS-PAIR-CONFIRM-2",
                canonicalOrigin,
                invitationId.ToString("D"),
                mac.DeviceId,
                companion.DeviceId,
                claimHash!,
                confirmedAt.ToString(CultureInfo.InvariantCulture),
                expiresAtUnix.ToString(CultureInfo.InvariantCulture)));
            var (confirmCode, confirmDoc) = await PostAuthenticatedAsync(
                http,
                canonicalOrigin,
                mac,
                "enrollment",
                new
                {
                    action = "confirm",
                    invitationId = invitationId.ToString("D"),
                    claimHash = claimHash!,
                    confirmation = new
                    {
                        version = 2,
                        relayOrigin = canonicalOrigin,
                        invitationId = invitationId.ToString("D"),
                        controllerDeviceId = mac.DeviceId,
                        peerDeviceId = companion.DeviceId,
                        claimHash = claimHash!,
                        confirmedAtUnixSeconds = confirmedAt,
                        expiresAtUnixSeconds = expiresAtUnix,
                        signatureBase64 = Convert.ToBase64String(mac.SignP1363(confirmTranscript)),
                    },
                },
                cts.Token);
            confirmDoc.Dispose();
            Assert.Equal(200, confirmCode);

            await WaitUntilAsync(async () =>
            {
                var st = await managementServer.DispatchAsync("status", token: cts.Token);
                if (st.State is "faulted" or "cancelled" or "expired")
                {
                    throw new InvalidOperationException($"Enrollment failed unexpectedly: {st.State} ({st.ErrorCode})");
                }

                return st.State == "bound";
            }, cts.Token);

            // 6. Mac connects control lane over WSS + inner P-256 pinned mTLS, checks "desktop.authorize" in device.status,
            //    and obtains signed desktopGrantId via desktop.authorize.
            var macTrustForCompanion = new RelayPeerTrust(
                companion.DeviceId,
                RelayTlsPolicy.Tls13,
                [RelayLane.Control, RelayLane.File, RelayLane.Rdp, RelayLane.Desktop]);

            var desktopGrantId = Guid.NewGuid();
            var targetBinding = new string('c', 64);

            var controlOffer = await macRelayClient.RequestSessionAsync(companion.DeviceId, RelayLane.Control, cts.Token);
            await using (var controlTls = await macRelayClient.OpenSecureChannelAsync(controlOffer, macTrustForCompanion, cts.Token))
            {
                using var statusDoc = await SendControlLaneRpcAsync(controlTls, "device.status", controlGrantId, new { }, cts.Token);
                Assert.True(statusDoc.RootElement.GetProperty("ok").GetBoolean());
                var advertisedCaps = statusDoc.RootElement.GetProperty("result").GetProperty("capabilities")
                    .EnumerateArray().Select(e => e.GetString()!).ToArray();
                Assert.Contains("desktop.authorize", advertisedCaps);

                var issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
                var grantExpiresAt = issuedAt + 3600;
                var proofTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
                    "jts-desktop-grant-v1",
                    "1",
                    canonicalOrigin,
                    targetBinding,
                    companion.DeviceId,
                    mac.DeviceId,
                    pairingId.ToString("D"),
                    controlGrantId.ToString("D"),
                    desktopGrantId.ToString("D"),
                    issuedAt.ToString(CultureInfo.InvariantCulture),
                    grantExpiresAt.ToString(CultureInfo.InvariantCulture),
                    mac.SpkiBase64));

                using var authDoc = await SendControlLaneRpcAsync(
                    controlTls,
                    "desktop.authorize",
                    controlGrantId,
                    new
                    {
                        version = 1,
                        relayOrigin = canonicalOrigin,
                        targetBinding,
                        companionDeviceId = companion.DeviceId,
                        controllerDeviceId = mac.DeviceId,
                        pairingId = pairingId.ToString("D"),
                        controlGrantId = controlGrantId.ToString("D"),
                        desktopGrantId = desktopGrantId.ToString("D"),
                        issuedAtUnixSeconds = issuedAt,
                        expiresAtUnixSeconds = grantExpiresAt,
                        controllerSpkiBase64 = mac.SpkiBase64,
                        signatureBase64 = Convert.ToBase64String(mac.SignP1363(proofTranscript)),
                    },
                    cts.Token);

                Assert.True(authDoc.RootElement.GetProperty("ok").GetBoolean());
                var ack = DesktopGrantAcknowledgement.ParseAndVerify(
                    authDoc.RootElement.GetProperty("result"),
                    companion.SpkiBase64);
                Assert.Equal(desktopGrantId, ack.DesktopGrantId);
                Assert.Equal(pairingId, ack.PairingId);
                Assert.Equal(companion.DeviceId, ack.CompanionDeviceId);
                Assert.Equal(mac.DeviceId, ack.ControllerDeviceId);
                Assert.Equal(targetBinding, ack.TargetBinding);
            }

            // 7. Mac opens PRIMARY desktop lane (desktop.open -> status -> observe WIC JPEG -> startStream real MF H.264 -> action).
            var primaryOffer = await macRelayClient.RequestSessionAsync(companion.DeviceId, RelayLane.Desktop, cts.Token);
            await using var primaryDesktopTls = await macRelayClient.OpenSecureChannelAsync(primaryOffer, macTrustForCompanion, cts.Token);

            using (var openPrimaryDoc = await SendControlLaneRpcAsync(primaryDesktopTls, "desktop.open", desktopGrantId, new { }, cts.Token))
            {
                Assert.True(openPrimaryDoc.RootElement.GetProperty("ok").GetBoolean());
                Assert.True(openPrimaryDoc.RootElement.GetProperty("result").GetProperty("ready").GetBoolean());
            }

            // 7a. status
            var statusEnv = await SendDesktopRpcAsync(
                primaryDesktopTls,
                DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
                cts.Token);
            Assert.Equal("response", statusEnv.Kind);
            Assert.Equal(1, statusEnv.SessionId);
            Assert.Equal("ready", statusEnv.Body.GetProperty("state").GetProperty("status").GetString());
            Assert.Equal("default", statusEnv.Body.GetProperty("state").GetProperty("desktop").GetString());
            var activeGeneration = statusEnv.Generation;

            // 7b. observe -> real WIC JPEG bytes decoded and pixel-verified at 640x360!
            var observeReqId = Guid.NewGuid().ToString("D");
            await DesktopEnvelopeWire.WriteAsync(
                primaryDesktopTls,
                DesktopEnvelope.CreateRequest(observeReqId, "observe", activeGeneration, 1, new { retainObservation = true }),
                cts.Token);
            var observeEnv = await DesktopEnvelopeWire.ReadAsync(primaryDesktopTls, cts.Token);
            Assert.NotNull(observeEnv);
            Assert.Equal("frame", observeEnv!.Kind);
            Assert.Equal(observeReqId, observeEnv.Id);
            Assert.Equal("jpeg", observeEnv.Body.GetProperty("codec").GetString());
            Assert.Equal(640, observeEnv.Body.GetProperty("width").GetInt32());
            Assert.Equal(360, observeEnv.Body.GetProperty("height").GetInt32());

            var actionableObservationId = observeEnv.Body.GetProperty("observationID").GetString()!;
            var jpegBytes = DesktopEnvelopeWire.DecodePayloadBytes(observeEnv);
            Assert.True(jpegBytes.Length > 128 && jpegBytes[0] == 0xFF && jpegBytes[1] == 0xD8);
            VerifyDecodedWicJpegPixels(jpegBytes, expectedWidth: 640, expectedHeight: 360);

            // 7c. startStream -> correlated response arrives strictly BEFORE real Media Foundation H.264 SPS+PPS+IDR frame!
            var startStreamId = Guid.NewGuid().ToString("D");
            await DesktopEnvelopeWire.WriteAsync(
                primaryDesktopTls,
                DesktopEnvelope.CreateRequest(startStreamId, "startStream", activeGeneration, 1, new { frameRate = 20 }),
                cts.Token);

            var startStreamResp = await DesktopEnvelopeWire.ReadAsync(primaryDesktopTls, cts.Token);
            Assert.NotNull(startStreamResp);
            Assert.Equal("response", startStreamResp!.Kind);
            Assert.Equal(startStreamId, startStreamResp.Id);
            Assert.True(startStreamResp.Body.GetProperty("streaming").GetBoolean());

            var h264FrameEnv = await DesktopEnvelopeWire.ReadAsync(primaryDesktopTls, cts.Token);
            Assert.NotNull(h264FrameEnv);
            Assert.Equal("frame", h264FrameEnv!.Kind);
            Assert.Null(h264FrameEnv.Id);
            Assert.Equal("h264", h264FrameEnv.Body.GetProperty("codec").GetString());
            Assert.Equal(640, h264FrameEnv.Body.GetProperty("width").GetInt32());
            Assert.Equal(360, h264FrameEnv.Body.GetProperty("height").GetInt32());

            var h264AnnexB = DesktopEnvelopeWire.DecodePayloadBytes(h264FrameEnv);
            var nals = H264AnnexBNormalizer.ParseStrictAnnexBNals(h264AnnexB);
            Assert.True(nals.Count >= 3);
            Assert.Equal(H264AnnexBNormalizer.NalTypeSps, nals[0][0] & 0x1F);
            Assert.Equal(H264AnnexBNormalizer.NalTypePps, nals[1][0] & 0x1F);
            Assert.Contains(nals, n => (n[0] & 0x1F) == H264AnnexBNormalizer.NalTypeIdrSlice);
            Assert.True(H264AnnexBNormalizer.TryParseSpsDimensions(nals[0], out var spsW, out var spsH));
            Assert.Equal(640, spsW);
            Assert.Equal(360, spsH);

            // 7d. action (hold VK_SHIFT 0x10) while H.264 stream is live -> consumes observationID once and records held key!
            var keyDownResp = await SendDesktopRpcAsync(
                primaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "action",
                    activeGeneration,
                    1,
                    new { observationID = actionableObservationId, kind = "key", virtualKey = 0x10, pressed = true }),
                cts.Token);
            Assert.True(keyDownResp.Body.GetProperty("accepted").GetBoolean());

            var sessionHost = childLauncher.GetHostInstance(1);
            Assert.True(sessionHost.Orchestrator.IsStreaming);
            Assert.Contains((ushort)0x10, sessionHost.Orchestrator.HeldInputs.HeldKeys);
            Assert.Contains("keyDown:16", sessionHost.InputBackend.Events);

            // Replaying the consumed observationID fails closed with OBSERVATION_STALE!
            var replayResp = await SendDesktopRpcAsync(
                primaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "action",
                    activeGeneration,
                    1,
                    new { observationID = actionableObservationId, kind = "key", virtualKey = 0x10, pressed = false }),
                cts.Token);
            Assert.Equal(DesktopErrorCodes.ObservationStale, replayResp.Body.GetProperty("errorCode").GetString());

            // 8. Mac opens concurrent SECONDARY desktop lane (bindUserSession -> user.command / user.files / user.uia).
            var secondaryOffer = await macRelayClient.RequestSessionAsync(companion.DeviceId, RelayLane.Desktop, cts.Token);
            await using var secondaryDesktopTls = await macRelayClient.OpenSecureChannelAsync(secondaryOffer, macTrustForCompanion, cts.Token);

            using (var openSecondaryDoc = await SendControlLaneRpcAsync(secondaryDesktopTls, "desktop.open", desktopGrantId, new { }, cts.Token))
            {
                Assert.True(openSecondaryDoc.RootElement.GetProperty("ok").GetBoolean());
                Assert.True(openSecondaryDoc.RootElement.GetProperty("result").GetProperty("ready").GetBoolean());
            }

            // 8a. bindUserSession
            var bindResp = await SendDesktopRpcAsync(
                secondaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "bindUserSession",
                    activeGeneration,
                    1,
                    new { generation = activeGeneration.ToString("D"), sessionId = 1 }),
                cts.Token);
            Assert.True(bindResp.Body.GetProperty("bound").GetBoolean());
            Assert.Equal("interactive-user", bindResp.Body.GetProperty("executionIdentity").GetString());
            var interactiveSid = bindResp.Body.GetProperty("userSID").GetString()!;
            Assert.NotEqual("S-1-5-18", interactiveSid);
            Assert.Equal(RealMediaPipeChildLauncher.SimulatedInteractiveUserSid, interactiveSid);
            Assert.Equal(1, childLauncher.ActiveUserAgentCount);

            // 8b. user.command (real PowerShell execution in sharedDir)
            var cmdResp = await SendDesktopRpcAsync(
                secondaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.command",
                    activeGeneration,
                    1,
                    new { script = "Write-Output 'fullstack-non-rdp-ps-ok'" }),
                cts.Token);
            Assert.Equal("interactive-user", cmdResp.Body.GetProperty("executionIdentity").GetString());
            Assert.Equal(interactiveSid, cmdResp.Body.GetProperty("userSID").GetString());
            Assert.Equal(0, cmdResp.Body.GetProperty("result").GetProperty("exitCode").GetInt32());
            Assert.Contains(
                "fullstack-non-rdp-ps-ok",
                cmdResp.Body.GetProperty("result").GetProperty("standardOutput").GetString(),
                StringComparison.Ordinal);

            // 8c. user.files (write + read in sharedDir)
            var expectedFileBytes = Encoding.UTF8.GetBytes("fullstack-sandbox-file-payload");
            var fileWriteResp = await SendDesktopRpcAsync(
                secondaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.files",
                    activeGeneration,
                    1,
                    new
                    {
                        method = "write",
                        relativePath = "e2e-artifact.txt",
                        contentBase64 = Convert.ToBase64String(expectedFileBytes),
                        overwrite = true,
                    }),
                cts.Token);
            Assert.Equal("interactive-user", fileWriteResp.Body.GetProperty("executionIdentity").GetString());
            Assert.Equal(interactiveSid, fileWriteResp.Body.GetProperty("userSID").GetString());
            Assert.Equal(expectedFileBytes, await File.ReadAllBytesAsync(Path.Combine(sharedDir, "e2e-artifact.txt"), cts.Token));

            var fileReadResp = await SendDesktopRpcAsync(
                secondaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.files",
                    activeGeneration,
                    1,
                    new { method = "read", relativePath = "e2e-artifact.txt" }),
                cts.Token);
            Assert.Equal("interactive-user", fileReadResp.Body.GetProperty("executionIdentity").GetString());
            Assert.Equal(interactiveSid, fileReadResp.Body.GetProperty("userSID").GetString());
            Assert.Equal(
                expectedFileBytes,
                Convert.FromBase64String(fileReadResp.Body.GetProperty("result").GetProperty("contentBase64").GetString()!));

            // 8d. user.uia (snapshot + invoke consuming 60s UIA observationID)
            var uiaSnapResp = await SendDesktopRpcAsync(
                secondaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.uia",
                    activeGeneration,
                    1,
                    new { method = "snapshot", maximumDepth = 3 }),
                cts.Token);
            Assert.Equal("interactive-user", uiaSnapResp.Body.GetProperty("executionIdentity").GetString());
            Assert.Equal(interactiveSid, uiaSnapResp.Body.GetProperty("userSID").GetString());
            var uiaObservationId = uiaSnapResp.Body.GetProperty("observationID").GetString()!;

            var uiaInvokeResp = await SendDesktopRpcAsync(
                secondaryDesktopTls,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.uia",
                    activeGeneration,
                    1,
                    new
                    {
                        method = "invoke",
                        observationID = uiaObservationId,
                        selector = new { automationId = "ConnectBtn", name = "Connect", processId = 2026 },
                    }),
                cts.Token);
            Assert.Equal("interactive-user", uiaInvokeResp.Body.GetProperty("executionIdentity").GetString());
            Assert.Equal(interactiveSid, uiaInvokeResp.Body.GetProperty("userSID").GetString());
            Assert.True(uiaInvokeResp.Body.GetProperty("result").GetProperty("completed").GetBoolean());

            // 9. Submit signed JTS-PAIR-REVOKE-2 remote revocation over LAN HTTPS and prove full drain + cryptographic receipt!
            var revocationId = Guid.NewGuid().ToString("D");
            var requestedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var revokeTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
                "JTS-PAIR-REVOKE-2",
                revocationId,
                canonicalOrigin,
                mac.DeviceId,
                companion.DeviceId,
                pairingId.ToString("D"),
                controlGrantId.ToString("D"),
                fileGrantId.ToString("D"),
                rdpGrantId.ToString("D"),
                requestedAt.ToString(CultureInfo.InvariantCulture)));
            var revokeSignatureBytes = mac.SignP1363(revokeTranscript);
            var expectedRequestHash = Convert.ToHexStringLower(SHA256.HashData([.. revokeTranscript, .. revokeSignatureBytes]));

            var (revSubmitCode, revSubmitDoc) = await PostAuthenticatedAsync(
                http,
                canonicalOrigin,
                mac,
                "revocations",
                new
                {
                    action = "submit",
                    revocation = new
                    {
                        version = 2,
                        revocationId,
                        relayOrigin = canonicalOrigin,
                        controllerDeviceId = mac.DeviceId,
                        peerDeviceId = companion.DeviceId,
                        pairingId = pairingId.ToString("D"),
                        grantId = controlGrantId.ToString("D"),
                        fileGrantId = fileGrantId.ToString("D"),
                        rdpGrantId = rdpGrantId.ToString("D"),
                        requestedAtUnixSeconds = requestedAt,
                        signatureBase64 = Convert.ToBase64String(revokeSignatureBytes),
                    },
                },
                cts.Token);
            revSubmitDoc.Dispose();
            Assert.Equal(200, revSubmitCode);

            JsonDocument? completedRevocationDoc = null;
            await WaitUntilAsync(async () =>
            {
                var (st, doc) = await PostAuthenticatedAsync(
                    http,
                    canonicalOrigin,
                    mac,
                    "revocations",
                    new { action = "status", revocationId },
                    cts.Token);
                if (st == 200 && doc.RootElement.GetProperty("state").GetString() == "complete")
                {
                    completedRevocationDoc = doc;
                    return true;
                }

                doc.Dispose();
                return false;
            }, cts.Token);

            // Immediately upon JTS-PAIR-REVOKED-2 completion (with zero extra delay!), held key is released,
            // H.264 stream is stopped, and interactive user agent is terminated!
            Assert.False(sessionHost.Orchestrator.IsStreaming);
            Assert.Empty(sessionHost.Orchestrator.HeldInputs.HeldKeys);
            Assert.Contains("keyUp:16", sessionHost.InputBackend.Events);
            Assert.Equal(0, childLauncher.ActiveUserAgentCount);

            // Cryptographically verify the JTS-PAIR-REVOKED-2 receipt against companion's P-256 public key!
            Assert.NotNull(completedRevocationDoc);
            using (completedRevocationDoc)
            {
                var receipt = completedRevocationDoc!.RootElement.GetProperty("receipt");
                Assert.Equal(2, receipt.GetProperty("version").GetInt32());
                Assert.Equal(revocationId, receipt.GetProperty("revocationId").GetString());
                Assert.Equal(expectedRequestHash, receipt.GetProperty("requestHash").GetString());
                Assert.Equal(mac.DeviceId, receipt.GetProperty("controllerDeviceId").GetString());
                Assert.Equal(companion.DeviceId, receipt.GetProperty("peerDeviceId").GetString());

                var revokedAtUnix = receipt.GetProperty("revokedAtUnixSeconds").GetInt64();
                var receiptSig = Convert.FromBase64String(receipt.GetProperty("signatureBase64").GetString()!);
                var receiptTranscript = Encoding.UTF8.GetBytes(string.Join('\n',
                    "JTS-PAIR-REVOKED-2",
                    revocationId,
                    expectedRequestHash,
                    mac.DeviceId,
                    companion.DeviceId,
                    revokedAtUnix.ToString(CultureInfo.InvariantCulture)));

                using var companionPub = ECDsa.Create();
                companionPub.ImportSubjectPublicKeyInfo(Convert.FromBase64String(companion.SpkiBase64), out _);
                Assert.True(companionPub.VerifyData(
                    receiptTranscript,
                    receiptSig,
                    HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            }
        }
        finally
        {
            await runtimeStop.CancelAsync();
            try
            {
                await runtimeTask;
            }
            catch (OperationCanceledException)
            {
            }

            await runtime.DisposeAsync();

            await brokerCts.CancelAsync();
            await brokerHost.DisposeAsync();
            try
            {
                await brokerTask;
            }
            catch (OperationCanceledException)
            {
            }
        }

        // 10. Reopen desktop-grants.sqlite on disk and verify durable revocation tombstone!
        using var reopenedDesktopGrants = new DurableDesktopGrantStore(Path.Combine(authorityDir, "desktop-grants.sqlite"), protector);
        var tombstonedGrant = Assert.Single(reopenedDesktopGrants.ListLocally());
        Assert.NotNull(tombstonedGrant.RevokedAt);
    }

    private static void VerifyDecodedWicJpegPixels(byte[] jpegBytes, int expectedWidth, int expectedHeight)
    {
        using var ms = new MemoryStream(jpegBytes);
        var decoder = new JpegBitmapDecoder(ms, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
        Assert.Single(decoder.Frames);
        var bgra = new FormatConvertedBitmap(decoder.Frames[0], PixelFormats.Bgra32, null, 0);
        Assert.Equal(expectedWidth, bgra.PixelWidth);
        Assert.Equal(expectedHeight, bgra.PixelHeight);

        var pixels = new byte[expectedWidth * expectedHeight * 4];
        bgra.CopyPixels(pixels, expectedWidth * 4, 0);

        // Top-left quadrant is pure red (R > 210, B < 45); bottom-right quadrant is pure blue (B > 210, R < 45).
        var topLeft = (20 * expectedWidth + 20) * 4;
        Assert.True(pixels[topLeft + 2] > 210);
        Assert.True(pixels[topLeft + 0] < 45);

        var bottomRight = ((expectedHeight - 20) * expectedWidth + (expectedWidth - 20)) * 4;
        Assert.True(pixels[bottomRight + 0] > 210);
        Assert.True(pixels[bottomRight + 2] < 45);
    }

    /// <summary>
    /// Sends a correlated desktop-v1 request envelope and reads until the matching correlated response
    /// arrives (transparently skipping any unsolicited pushed H.264 video frames in flight).
    /// </summary>
    private static async Task<DesktopEnvelope> SendDesktopRpcAsync(
        Stream stream,
        DesktopEnvelope request,
        CancellationToken cancellationToken)
    {
        await DesktopEnvelopeWire.WriteAsync(stream, request, cancellationToken);
        while (true)
        {
            var envelope = await DesktopEnvelopeWire.ReadAsync(stream, cancellationToken);
            Assert.NotNull(envelope);
            if (envelope!.Kind == "frame" && envelope.Id is null)
            {
                continue;
            }

            Assert.Equal(request.Id, envelope.Id);
            return envelope;
        }
    }

    private static async Task<JsonDocument> SendControlLaneRpcAsync(
        Stream stream,
        string operation,
        Guid grantId,
        object parameters,
        CancellationToken token)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            id = Guid.NewGuid().ToString("D"),
            operation,
            grantId = grantId.ToString("D"),
            parameters,
        });
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)body.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(body, token);
        await stream.FlushAsync(token);

        await stream.ReadExactlyAsync(header, token);
        var replyBytes = new byte[BinaryPrimitives.ReadUInt32BigEndian(header)];
        await stream.ReadExactlyAsync(replyBytes, token);
        return JsonDocument.Parse(replyBytes);
    }

    private static int ReserveLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static HttpClient CreateInsecureHttpsClient(Uri origin)
    {
        var handler = new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false };
        handler.SslOptions.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        return new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = origin,
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    private static async Task<(int StatusCode, JsonDocument Document)> PostAuthenticatedAsync(
        HttpClient client,
        string canonicalOrigin,
        EndpointKeyFixture signer,
        string operation,
        object payload,
        CancellationToken token)
    {
        using var challengeResp = await client.PostAsJsonAsync("v1/challenges", new { deviceId = signer.DeviceId, operation }, token);
        var challengeBytes = await challengeResp.Content.ReadAsByteArrayAsync(token);
        var challengeDoc = JsonDocument.Parse(challengeBytes);
        if ((int)challengeResp.StatusCode != 200)
        {
            return ((int)challengeResp.StatusCode, challengeDoc);
        }

        string challengeId;
        string nonceBase64;
        using (challengeDoc)
        {
            challengeId = challengeDoc.RootElement.GetProperty("challengeId").GetString()!;
            nonceBase64 = challengeDoc.RootElement.GetProperty("nonceBase64").GetString()!;
        }

        var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload);
        var payloadHash = Convert.ToHexStringLower(SHA256.HashData(payloadBytes));
        var transcript = Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-RELAY-AUTH-V2",
            canonicalOrigin,
            signer.DeviceId,
            operation,
            challengeId,
            nonceBase64,
            payloadHash));
        var sig = signer.SignP1363(transcript);

        using var opResp = await client.PostAsJsonAsync("v1/" + operation, new
        {
            deviceId = signer.DeviceId,
            challengeId,
            payloadBase64 = Convert.ToBase64String(payloadBytes),
            signatureBase64 = Convert.ToBase64String(sig),
        }, token);
        return ((int)opResp.StatusCode, JsonDocument.Parse(await opResp.Content.ReadAsByteArrayAsync(token)));
    }

    private static (string EnrollmentUri, string ClaimTokenHash, string OfferBase64) CreateEnrollmentOffer(
        string canonicalOrigin,
        Guid invitationId,
        EndpointKeyFixture controller,
        Guid pairingId,
        Guid controlGrantId,
        Guid fileGrantId,
        Guid rdpGrantId,
        DateTimeOffset nowUtc,
        long expiresAtUnix)
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        var salt = Encoding.UTF8.GetBytes($"JTS-PAIR-1\n{invitationId:D}");
        var claimToken = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.UTF8.GetBytes("relay-claim"));
        var claimTokenHash = Convert.ToHexStringLower(SHA256.HashData(claimToken));

        var issuedAtFloor = DateTimeOffset.FromUnixTimeSeconds(nowUtc.ToUnixTimeSeconds());
        var expiresAtExact = DateTimeOffset.FromUnixTimeSeconds(expiresAtUnix);

        var requestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            authorizationSource = "ownerDelegated",
            authorizationReference = "device-ai-control-enabled",
            controllerDeviceID = controller.DeviceId,
            controllerSPKIBase64 = controller.SpkiBase64,
            pairingID = pairingId.ToString("D"),
            grantID = controlGrantId.ToString("D"),
            fileGrantID = fileGrantId.ToString("D"),
            rdpGrantID = rdpGrantId.ToString("D"),
            issuedAtUtc = issuedAtFloor.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            expiresAtUtc = expiresAtExact.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture),
            allowWindows10TLS12 = false,
        });

        var offerPlaintext = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            relayOrigin = canonicalOrigin,
            requestBase64 = Convert.ToBase64String(requestBytes),
            requestSha256 = Convert.ToHexStringLower(SHA256.HashData(requestBytes)),
        });

        var offerKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.UTF8.GetBytes("offer"));
        var offerCipher = new byte[12 + offerPlaintext.Length + 16];
        RandomNumberGenerator.Fill(offerCipher.AsSpan(0, 12));
        using (var aes = new AesGcm(offerKey, 16))
        {
            aes.Encrypt(
                offerCipher.AsSpan(0, 12),
                offerPlaintext,
                offerCipher.AsSpan(12, offerPlaintext.Length),
                offerCipher.AsSpan(12 + offerPlaintext.Length, 16),
                Encoding.UTF8.GetBytes($"JTS-PAIR-1\n{invitationId:D}\noffer"));
        }

        var keyUrl = Convert.ToBase64String(secret).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var uri = $"jts-pair://enroll?relay={Uri.EscapeDataString(canonicalOrigin)}&id={invitationId:D}&key={keyUrl}";
        return (uri, claimTokenHash, Convert.ToBase64String(offerCipher));
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> predicate, CancellationToken token)
    {
        while (!await predicate())
        {
            await Task.Delay(50, token);
        }
    }

    public void Dispose()
    {
        try
        {
            _tempRoot.Delete(recursive: true);
        }
        catch
        {
        }
    }

    private sealed class CurrentProcessPidCallerVerifier : IDesktopBrokerCallerVerifier
    {
        public void VerifyCaller(NamedPipeServerStream pipeServer)
        {
            var pid = DesktopNamedPipeSecurity.RequireConnectedClientProcessId(pipeServer);
            if (pid != (uint)Environment.ProcessId)
            {
                throw new UnauthorizedAccessException(DesktopBrokerErrorCodes.Unauthorized);
            }
        }
    }

    private sealed class SingleConsoleSessionEnvironmentProbe : IDesktopEnvironmentProbe
    {
        public int GetActiveConsoleSessionId() => 1;

        public IReadOnlyList<DesktopSessionSummary> EnumerateSessions() =>
        [
            new DesktopSessionSummary(1, "active", "Console", IsConsole: true),
        ];

        public DesktopEnvironmentSample ProbeInputDesktop(int sessionId, bool bindCallingThread) =>
            sessionId == 1
                ? new DesktopEnvironmentSample(true, "Default", HasInteractiveUser: true, IsUacPromptActive: false)
                : new DesktopEnvironmentSample(false, null, false, ErrorCode: DesktopErrorCodes.SessionNotFound);
    }

    private sealed class HostedSessionInstance : IAsyncDisposable
    {
        public required FullStackRecordingInputBackend InputBackend { get; init; }

        public required Quadrant640x360Capturer Capturer { get; init; }

        public required MediaFoundationH264Encoder H264Encoder { get; init; }

        public required DesktopSessionOrchestrator Orchestrator { get; init; }

        public required NamedPipeClientStream ClientPipe { get; init; }

        public required CancellationTokenSource Cts { get; init; }

        public required Task WorkerTask { get; init; }

        public async ValueTask DisposeAsync()
        {
            await Cts.CancelAsync();
            ClientPipe.Dispose();
            try
            {
                await WorkerTask.WaitAsync(TimeSpan.FromSeconds(3));
            }
            catch
            {
            }

            await Orchestrator.DisposeAsync();
            H264Encoder.Dispose();
            Capturer.Dispose();
            Cts.Dispose();
        }
    }

    private sealed class RealMediaPipeChildLauncher(IDesktopEnvironmentProbe probe) : IDesktopChildProcessLauncher, IAsyncDisposable
    {
        public const string SimulatedInteractiveUserSid = "S-1-5-21-444444444-555555555-666666666-1001";

        private readonly ConcurrentDictionary<int, HostedSessionInstance> _hosts = new();
        private readonly ConcurrentBag<IAsyncDisposable> _disposables = [];
        private int _activeUserAgents;

        public int ActiveUserAgentCount => Volatile.Read(ref _activeUserAgents);

        public HostedSessionInstance GetHostInstance(int sessionId) => _hosts[sessionId];

        public async Task<IDesktopChildConnection> LaunchSessionHostAsync(int sessionId, CancellationToken cancellationToken)
        {
            var pipeName = $"JTSFullStackHost-{Guid.NewGuid():N}";
            var sddl = DesktopNamedPipeSecurity.BuildPrivateSystemPipeSddl(CurrentProcessUserSid);
            var serverPipe = DesktopNamedPipeSecurity.CreateProtectedPipeServer(pipeName, sddl, maxInstances: 1, firstInstance: true);
            var waitTask = serverPipe.WaitForConnectionAsync(cancellationToken);
            var clientPipe = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
                pipeName,
                TimeSpan.FromSeconds(5),
                expectedServerProcessId: (uint)Environment.ProcessId,
                cancellationToken);
            await waitTask;

            var inputBackend = new FullStackRecordingInputBackend();
            var capturer = new Quadrant640x360Capturer();
            var jpegEncoder = new WicJpegSnapshotEncoder();
            var h264Encoder = new MediaFoundationH264Encoder();
            var orchestrator = new DesktopSessionOrchestrator(
                capturer,
                jpegEncoder,
                h264Encoder,
                environmentProbe: probe,
                inputBackend: inputBackend,
                initialSessionId: sessionId);

            var worker = new SessionHostWorker(orchestrator, capturer);
            var cts = new CancellationTokenSource();
            var workerTask = Task.Run(() => worker.RunAsync(clientPipe, cts.Token));

            var instance = new HostedSessionInstance
            {
                InputBackend = inputBackend,
                Capturer = capturer,
                H264Encoder = h264Encoder,
                Orchestrator = orchestrator,
                ClientPipe = clientPipe,
                Cts = cts,
                WorkerTask = workerTask,
            };
            _hosts[sessionId] = instance;
            _disposables.Add(instance);

            return new NamedPipeChildConnection(sessionId, serverPipe, () => instance.DisposeAsync());
        }

        public async Task<UserAgentLaunchAttempt> TryLaunchUserAgentAsync(
            int sessionId,
            string sharedRootPath,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _activeUserAgents);

            var pipeName = $"JTSFullStackUser-{Guid.NewGuid():N}";
            var sddl = DesktopNamedPipeSecurity.BuildPrivateSystemPipeSddl(CurrentProcessUserSid);
            var serverPipe = DesktopNamedPipeSecurity.CreateProtectedPipeServer(pipeName, sddl, maxInstances: 1, firstInstance: true);
            var waitTask = serverPipe.WaitForConnectionAsync(cancellationToken);
            var clientPipe = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
                pipeName,
                TimeSpan.FromSeconds(5),
                expectedServerProcessId: (uint)Environment.ProcessId,
                cancellationToken);
            await waitTask;

            var sandbox = new FileSandbox([new FileRoot(InteractiveUserOperationsHost.DefaultSharedRootId, sharedRootPath)]);
            var fileService = new SandboxedFileService(sandbox);
            var powerShell = new CurrentUserPowerShellExecutor(new CurrentUserShellPolicy(sandbox));
            var host = new InteractiveUserOperationsHost(
                new DeterministicUiaService(),
                powerShell,
                sandbox,
                fileService,
                new FixedInteractiveUserIdentityProvider(SimulatedInteractiveUserSid, sessionId));

            var worker = new UserAgentWorker(host);
            var cts = new CancellationTokenSource();
            var workerTask = Task.Run(() => worker.RunAsync(clientPipe, cts.Token));
            var decremented = 0;

            var connection = new NamedPipeChildConnection(
                sessionId,
                serverPipe,
                async () =>
                {
                    await cts.CancelAsync();
                    clientPipe.Dispose();
                    try
                    {
                        await workerTask.WaitAsync(TimeSpan.FromSeconds(3));
                    }
                    catch
                    {
                    }

                    fileService.Dispose();
                    cts.Dispose();

                    if (Interlocked.Exchange(ref decremented, 1) == 0)
                    {
                        Interlocked.Decrement(ref _activeUserAgents);
                    }
                });

            _disposables.Add(connection);
            return UserAgentLaunchAttempt.Launched(connection, SimulatedInteractiveUserSid);
        }

        public async ValueTask DisposeAsync()
        {
            foreach (var item in _disposables)
            {
                try
                {
                    await item.DisposeAsync();
                }
                catch
                {
                }
            }
        }
    }

    private sealed class NamedPipeChildConnection(
        int sessionId,
        NamedPipeServerStream serverPipe,
        Func<ValueTask> onTerminateAsync) : IDesktopChildConnection
    {
        private int _terminated;

        public int SessionId => sessionId;

        public Stream Transport => serverPipe;

        public bool IsAlive => Volatile.Read(ref _terminated) == 0 && serverPipe.IsConnected;

        public async ValueTask TerminateAsync()
        {
            if (Interlocked.Exchange(ref _terminated, 1) != 0)
            {
                return;
            }

            serverPipe.Dispose();
            await onTerminateAsync();
        }

        public ValueTask DisposeAsync() => TerminateAsync();
    }

    private sealed class Quadrant640x360Capturer : IScreenCapturer
    {
        private readonly DesktopMonitorDescriptor _monitor = new("DISPLAY1", 640, 360, 0, 0, 96, 96, IsPrimary: true);
        private int _tick;

        public DesktopMonitorDescriptor? SelectedMonitor => _monitor;

        public IReadOnlyList<DesktopMonitorDescriptor> EnumerateMonitors() => [_monitor];

        public DesktopMonitorDescriptor SelectMonitor(string monitorId) =>
            monitorId == _monitor.Id
                ? _monitor
                : throw new DesktopOperationException(DesktopErrorCodes.MonitorNotFound);

        public DesktopRawFrame CaptureFrame()
        {
            const int width = 640;
            const int height = 360;
            const int stride = width * 4;
            var pixels = new byte[stride * height];
            var boxX = (60 + Interlocked.Increment(ref _tick) * 16) % (width - 80);

            for (var y = 0; y < height; y++)
            {
                var top = y < height / 2;
                for (var x = 0; x < width; x++)
                {
                    var left = x < width / 2;
                    var offset = y * stride + x * 4;
                    if (top && left)
                    {
                        pixels[offset + 0] = 0;
                        pixels[offset + 1] = 0;
                        pixels[offset + 2] = 255; // Pure Red
                    }
                    else if (top)
                    {
                        pixels[offset + 0] = 0;
                        pixels[offset + 1] = 255; // Pure Green
                        pixels[offset + 2] = 0;
                    }
                    else if (left)
                    {
                        pixels[offset + 0] = 0;
                        pixels[offset + 1] = 220;
                        pixels[offset + 2] = 220; // Yellow
                    }
                    else
                    {
                        pixels[offset + 0] = 255; // Pure Blue
                        pixels[offset + 1] = 0;
                        pixels[offset + 2] = 0;
                    }

                    if (x >= boxX && x < boxX + 48 && y >= 140 && y < 188)
                    {
                        pixels[offset + 0] = 255;
                        pixels[offset + 1] = 255;
                        pixels[offset + 2] = 255;
                    }

                    pixels[offset + 3] = 255;
                }
            }

            return new DesktopRawFrame(width, height, stride, pixels, 0, 0, 96, 96, DateTimeOffset.UtcNow);
        }

        public void Dispose()
        {
        }
    }

    private sealed class FullStackRecordingInputBackend : IInputSynthesisBackend
    {
        private readonly ConcurrentQueue<string> _events = new();

        public IReadOnlyCollection<string> Events => _events.ToArray();

        public DesktopMonitorBounds GetVirtualScreenBounds() => new(0, 0, 640, 360);

        public void BindToInputDesktop()
        {
        }

        public void SendMouseMoveNormalized(int normalizedX, int normalizedY) =>
            _events.Enqueue($"move:{normalizedX},{normalizedY}");

        public void SendMouseButton(DesktopMouseButton button, bool pressed) =>
            _events.Enqueue($"mouse:{button}:{(pressed ? "down" : "up")}");

        public void SendMouseWheel(int delta) =>
            _events.Enqueue($"wheel:{delta}");

        public void SendVirtualKey(ushort virtualKey, bool pressed) =>
            _events.Enqueue($"{(pressed ? "keyDown" : "keyUp")}:{virtualKey}");

        public void SendUnicodeCharacters(ReadOnlySpan<char> utf16Units) =>
            _events.Enqueue($"text:{utf16Units.Length}");

        public void SendSecureAttentionSequence() =>
            _events.Enqueue("sas");
    }

    private sealed class FixedInteractiveUserIdentityProvider(string userSid, int sessionId) : IUserIdentityProvider
    {
        public InteractiveUserIdentity GetCurrentIdentity() => new(userSid, sessionId);
    }

    private sealed class DeterministicUiaService : IUiAutomationService
    {
        private static readonly UiaElement SampleButton = new(
            RuntimeId: "2026.1",
            AutomationId: "ConnectBtn",
            Name: "Connect",
            ControlType: "Button",
            ProcessId: 2026,
            IsEnabled: true,
            IsOffscreen: false,
            Bounds: new UiaBounds(12, 24, 120, 36),
            Children: []);

        public ValueTask<UiaSnapshot> SnapshotAsync(int maximumDepth, int maximumNodes, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new UiaSnapshot(SampleButton, Truncated: false, NodeCount: 1));

        public ValueTask<IReadOnlyList<UiaElement>> FindAsync(UiaSelector selector, int maximumResults, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<UiaElement>>([SampleButton]);

        public ValueTask InvokeAsync(UiaSelector selector, CancellationToken cancellationToken)
        {
            selector.ValidateForMutation();
            return ValueTask.CompletedTask;
        }

        public ValueTask SetValueAsync(UiaSelector selector, string value, CancellationToken cancellationToken)
        {
            selector.ValidateForMutation();
            return ValueTask.CompletedTask;
        }

        public ValueTask SelectAsync(UiaSelector selector, CancellationToken cancellationToken)
        {
            selector.ValidateForMutation();
            return ValueTask.CompletedTask;
        }

        public ValueTask<UiaElement> WaitAsync(UiaSelector selector, TimeSpan timeout, CancellationToken cancellationToken) =>
            ValueTask.FromResult(SampleButton);

        public async IAsyncEnumerable<UiaEvent> WatchAsync(
            UiaSelector? scope,
            IReadOnlyCollection<string> eventTypes,
            [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private sealed class NoOpJobExecutor : IJobExecutor
    {
        public ValueTask<JobExecutionResult> ExecuteAsync(
            JobBinding binding,
            ReadOnlyMemory<byte> payload,
            IJobOutputSink output,
            CancellationToken cancellationToken) =>
            ValueTask.FromResult(new JobExecutionResult(true, "OK"));
    }

    private sealed class AeadProtector : ITaskPayloadProtector
    {
        private readonly byte[] _key = RandomNumberGenerator.GetBytes(32);

        public byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> purpose)
        {
            var output = new byte[12 + plaintext.Length + 16];
            RandomNumberGenerator.Fill(output.AsSpan(0, 12));
            using var aes = new AesGcm(_key, 16);
            aes.Encrypt(output.AsSpan(0, 12), plaintext, output.AsSpan(12, plaintext.Length), output.AsSpan(12 + plaintext.Length, 16), purpose);
            return output;
        }

        public byte[] Unprotect(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> purpose)
        {
            var clear = new byte[ciphertext.Length - 28];
            using var aes = new AesGcm(_key, 16);
            aes.Decrypt(ciphertext[..12], ciphertext.Slice(12, clear.Length), ciphertext.Slice(12 + clear.Length, 16), clear, purpose);
            return clear;
        }
    }

    private sealed class EndpointKeyFixture : IDisposable
    {
        public EndpointKeyFixture(string commonName)
        {
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            SpkiBase64 = Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
            var req = new CertificateRequest($"CN={commonName}", key, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
            req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
                new OidCollection { new("1.3.6.1.5.5.7.3.1"), new("1.3.6.1.5.5.7.3.2") }, true));

            var raw = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(30));
            using (raw)
            {
                var pfx = raw.Export(X509ContentType.Pkcs12);
                Certificate = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet);
            }

            Identity = new RelayEndpointIdentity(Certificate);
            Description = new RelayIdentityDescription(
                Identity.DeviceId,
                SpkiBase64,
                Convert.ToBase64String(Certificate.RawData),
                new DateTimeOffset(Certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero));
        }

        public X509Certificate2 Certificate { get; }

        public RelayEndpointIdentity Identity { get; }

        public RelayIdentityDescription Description { get; }

        public string SpkiBase64 { get; }

        public string DeviceId => Identity.DeviceId;

        public byte[] SignP1363(ReadOnlySpan<byte> transcript)
        {
            using var key = Certificate.GetECDsaPrivateKey()!;
            return key.SignData(transcript, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }

        public void Dispose() => Certificate.Dispose();
    }
}
