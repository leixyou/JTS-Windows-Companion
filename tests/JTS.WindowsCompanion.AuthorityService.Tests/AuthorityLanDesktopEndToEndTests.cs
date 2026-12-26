using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Pipes;
using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using Xunit;

namespace JTS.WindowsCompanion.AuthorityService.Tests;

public sealed class AuthorityLanDesktopEndToEndTests : IDisposable
{
    private readonly DirectoryInfo _tempRoot = Directory.CreateTempSubdirectory("jts-authority-lan-e2e-");

    [Fact]
    public async Task OneCodeLanDirectPairingAuthorizesDesktopStreamsEnvelopesAndDrainsDesktopBeforeRevocationReceipt()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var companion = new EndpointKeyFixture("win-authority");
        using var mac = new EndpointKeyFixture("mac-controller");
        var protector = new AeadProtector();

        var companionRoot = Path.Combine(_tempRoot.FullName, "one-code");
        var authorityDir = Path.Combine(companionRoot, "authority");
        var sharedDir = Path.Combine(companionRoot, "shared");
        Directory.CreateDirectory(authorityDir);
        Directory.CreateDirectory(sharedDir);

        // Initialize standard 4-store state + desktop-grants.sqlite
        using (DurableRelayPairingStore.CreateNew(Path.Combine(authorityDir, "pairings.sqlite"), companion.DeviceId, protector)) { }
        using (DurableControlGrantStore.CreateNew(Path.Combine(authorityDir, "control-grants.sqlite"), protector)) { }
        using (DurableDesktopGrantStore.CreateNew(Path.Combine(authorityDir, "desktop-grants.sqlite"), protector)) { }
        using (DurableJobStore.CreateNew(Path.Combine(authorityDir, "jobs.sqlite"), protector)) { }

        var brokerPipeName = "JTSAuthorityE2EBroker-" + Guid.NewGuid().ToString("N");
        await using var brokerServer = new LoopbackNamedPipeBrokerServer(brokerPipeName);
        brokerServer.Start();

        var port = ReserveLoopbackPort();
        var relayOriginText = $"https://127.0.0.1:{port}/";
        var canonicalOrigin = $"https://127.0.0.1:{port}";

        var configJson = $$"""
            {
              "schemaVersion": 2,
              "enabled": true,
              "enrollmentId": "11111111-2222-3333-4444-555555555555",
              "deviceId": "{{companion.DeviceId}}",
              "authoritySid": "S-1-5-21-111-222-333-1001",
              "relayOrigin": "{{relayOriginText}}",
              "worker": {
                "accountName": ".\\JTSWorker25",
                "accountSid": "S-1-5-21-111-222-333-1002",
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
        // 0 active pairings at startup -> initial 15-minute pairing window is open automatically!
        Assert.True(runtime.LanRelay!.AdmissionStore.IsPairingWindowActive);
        Assert.Equal(canonicalOrigin, runtime.LanRelay.CanonicalOrigin);

        var runTask = runtime.RunAsync(runtimeStop.Token);
        try
        {
            Assert.NotNull(managementServer);

            // Simulate pairing window closing, then elevated admin polling "status" -> re-opens 15-minute pairing window!
            runtime.LanRelay.AdmissionStore.DisablePairingWindow();
            Assert.False(runtime.LanRelay.AdmissionStore.IsPairingWindowActive);
            var idleStatus = await managementServer!.DispatchAsync("status", token: cts.Token);
            Assert.Equal("idle", idleStatus.State);
            Assert.True(runtime.LanRelay.AdmissionStore.IsPairingWindowActive);

            using var http = CreateInsecureHttpsClient(runtime.LanRelay.PublicOrigin);

            // 1. Unadmitted Mac creates enrollment invitation during the 15-minute pairing window (quarantined!)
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
            Assert.False(runtime.LanRelay.AdmissionStore.IsAdmittedController(mac.DeviceId));

            // 2. Local admin submits jts-pair://enroll code via WindowsEnrollmentManagementServer -> promotes quarantine & adds peer edge!
            var enrollStatus = await managementServer.DispatchAsync(
                "enroll",
                code: enrollUri,
                token: cts.Token);
            Assert.Equal("pending", enrollStatus.State);
            Assert.True(runtime.LanRelay.AdmissionStore.IsAdmittedController(mac.DeviceId));
            Assert.True(runtime.LanRelay.AdmissionStore.HasPeerEdge(mac.DeviceId, companion.DeviceId));

            // 3. Wait for Windows EnrollmentCoordinator to claim the offer on EmbeddedLanRelayServer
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

            // 4. Mac submits signed JTS-PAIR-CONFIRM-2 confirmation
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
            var confirmSigBase64 = Convert.ToBase64String(mac.SignP1363(confirmTranscript));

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
                        signatureBase64 = confirmSigBase64,
                    },
                },
                cts.Token);
            confirmDoc.Dispose();
            Assert.Equal(200, confirmCode);

            // Wait for Windows EnrollmentCoordinator to verify confirmation, commit pairings & grants, and activate pairing!
            await WaitUntilAsync(async () =>
            {
                var st = await managementServer.DispatchAsync("status", token: cts.Token);
                if (st.State is "faulted" or "cancelled" or "expired")
                    throw new InvalidOperationException($"Unexpected enrollment state: {st.State} ({st.ErrorCode})");
                return st.State == "bound";
            }, cts.Token);

            // 5. Mac connects RelayLane.Control over EmbeddedLanRelayServer WSS + inner RelaySecureStream pinned mTLS!
            using var macRelayClient = new RelayControlClient(runtime.LanRelay.PublicOrigin, mac.Identity, validateOuterCertificate: false);
            var macTrustForCompanion = new RelayPeerTrust(
                companion.DeviceId,
                RelayTlsPolicy.Tls13,
                [RelayLane.Control, RelayLane.File, RelayLane.Rdp, RelayLane.Desktop]);

            // Verify /v1/capabilities is exposed on EmbeddedLanRelayServer
            var capabilities = await macRelayClient.ProbeCapabilitiesAsync(cts.Token);
            Assert.Contains("desktop-v1", capabilities.Extensions);
            Assert.Contains(RelayLane.Desktop, capabilities.Lanes);

            var controlOffer = await macRelayClient.RequestSessionAsync(companion.DeviceId, RelayLane.Control, cts.Token);
            Guid desktopGrantId = Guid.NewGuid();
            var targetBinding = new string('e', 64);

            await using (var controlTls = await macRelayClient.OpenSecureChannelAsync(controlOffer, macTrustForCompanion, cts.Token))
            {
                // 5a. device.status advertises "desktop.authorize"
                using var statusReplyDoc = await SendControlRpcAsync(
                    controlTls,
                    "device.status",
                    controlGrantId,
                    new { },
                    cts.Token);
                Assert.True(statusReplyDoc.RootElement.GetProperty("ok").GetBoolean());
                var capList = statusReplyDoc.RootElement.GetProperty("result").GetProperty("capabilities")
                    .EnumerateArray().Select(e => e.GetString()!).ToArray();
                Assert.Contains("desktop.authorize", capList);

                // 5b. desktop.authorize commits desktop-grants.sqlite and returns signed jts-desktop-grant-ack-v1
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
                var proofSigBase64 = Convert.ToBase64String(mac.SignP1363(proofTranscript));

                using var authReplyDoc = await SendControlRpcAsync(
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
                        signatureBase64 = proofSigBase64,
                    },
                    cts.Token);

                Assert.True(authReplyDoc.RootElement.GetProperty("ok").GetBoolean());
                var ack = DesktopGrantAcknowledgement.ParseAndVerify(
                    authReplyDoc.RootElement.GetProperty("result"),
                    companion.SpkiBase64);
                Assert.Equal(desktopGrantId, ack.DesktopGrantId);
                Assert.Equal(pairingId, ack.PairingId);
                Assert.Equal(targetBinding, ack.TargetBinding);
            }

            // 6. Mac opens RelayLane.Desktop -> desktop.open -> streams desktop-v1 envelopes through NamedPipeDesktopBrokerClient!
            var desktopOffer = await macRelayClient.RequestSessionAsync(companion.DeviceId, RelayLane.Desktop, cts.Token);
            await using var desktopTls = await macRelayClient.OpenSecureChannelAsync(desktopOffer, macTrustForCompanion, cts.Token);

            using (var openDoc = await SendControlRpcAsync(
                desktopTls,
                "desktop.open",
                desktopGrantId,
                new { },
                cts.Token))
            {
                Assert.True(openDoc.RootElement.GetProperty("ok").GetBoolean());
                Assert.True(openDoc.RootElement.GetProperty("result").GetProperty("ready").GetBoolean());
            }

            // Send a desktop-v1 observe request envelope and receive a JPEG frame envelope back from the named-pipe broker!
            var observeId = Guid.NewGuid().ToString("D");
            var generation = Guid.NewGuid().ToString("D");
            await WriteFramedJsonAsync(desktopTls, new
            {
                version = 1,
                kind = "request",
                id = observeId,
                operation = "observe",
                generation,
                sessionId = 1,
                body = new { retainObservation = true },
                payloadBase64 = (string?)null,
            }, cts.Token);

            using (var frameDoc = await ReadFramedJsonAsync(desktopTls, cts.Token))
            {
                Assert.Equal("frame", frameDoc.RootElement.GetProperty("kind").GetString());
                Assert.Equal(observeId, frameDoc.RootElement.GetProperty("id").GetString());
                Assert.Equal("jpeg", frameDoc.RootElement.GetProperty("body").GetProperty("codec").GetString());
            }

            Assert.True(brokerServer.OpenedSessions.TryPeek(out var brokerContext));
            Assert.Equal(mac.DeviceId, brokerContext!.OwnerDeviceId);
            Assert.Equal(pairingId, brokerContext.PairingId);
            Assert.Equal(controlGrantId, brokerContext.ControlGrantId);
            Assert.Equal(desktopGrantId, brokerContext.DesktopGrantId);
            Assert.Equal(targetBinding, brokerContext.TargetBinding);

            // 7. Remote revocation (JTS-PAIR-REVOKE-2) MUST await desktopBroker.RevokeAndDrainOwnerAsync BEFORE signing JTS-PAIR-REVOKED-2!
            var drainStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseDrain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            brokerServer.OnRevokeAndDrainAsync = async (owner, revokedPid, token) =>
            {
                Assert.Equal(mac.DeviceId, owner);
                Assert.Equal(pairingId, revokedPid);
                drainStarted.TrySetResult();
                await releaseDrain.Task.WaitAsync(token);
            };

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
            var revokeSigBase64 = Convert.ToBase64String(mac.SignP1363(revokeTranscript));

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
                        signatureBase64 = revokeSigBase64,
                    },
                },
                cts.Token);
            revSubmitDoc.Dispose();
            Assert.Equal(200, revSubmitCode);

            // Wait until Authority enters NamedPipeDesktopBrokerClient.RevokeAndDrainOwnerAsync
            await drainStarted.Task.WaitAsync(cts.Token);

            // WHILE desktop broker is still draining, JTS-PAIR-REVOKED-2 completion receipt MUST NOT exist yet!
            var (pendingRevCode, pendingRevDoc) = await PostAuthenticatedAsync(
                http,
                canonicalOrigin,
                mac,
                "revocations",
                new { action = "status", revocationId },
                cts.Token);
            using (pendingRevDoc)
            {
                Assert.Equal(200, pendingRevCode);
                Assert.Equal("pending", pendingRevDoc.RootElement.GetProperty("state").GetString());
            }

            // Release desktop broker drain -> Authority now signs and delivers JTS-PAIR-REVOKED-2!
            releaseDrain.TrySetResult();

            await WaitUntilAsync(async () =>
            {
                var (st, doc) = await PostAuthenticatedAsync(
                    http,
                    canonicalOrigin,
                    mac,
                    "revocations",
                    new { action = "status", revocationId },
                    cts.Token);
                using (doc)
                {
                    return st == 200 && doc.RootElement.GetProperty("state").GetString() == "complete";
                }
            }, cts.Token);

            Assert.NotEmpty(brokerServer.DrainCalls);
        }
        finally
        {
            runtimeStop.Cancel();
            try { await runTask; } catch (OperationCanceledException) { }
            await runtime.DisposeAsync();
        }

        // After clean runtime disposal, reopen desktop-grants.sqlite and verify durable tombstone!
        using var reopenedDesktopGrants = new DurableDesktopGrantStore(Path.Combine(authorityDir, "desktop-grants.sqlite"), protector);
        var tombstoned = Assert.Single(reopenedDesktopGrants.ListLocally());
        Assert.NotNull(tombstoned.RevokedAt);
    }

    [Fact]
    public async Task UpgradesV1AuthorityDirectoryWithoutDesktopGrantsSqliteAndSeedsDelegatedAndConfiguredControllers()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        using var companion = new EndpointKeyFixture("win-v1-upgrade");
        using var delegatedMac = new EndpointKeyFixture("mac-delegated");
        using var configuredMac = new EndpointKeyFixture("mac-configured");
        var protector = new AeadProtector();

        var companionRoot = Path.Combine(_tempRoot.FullName, "v1-upgrade");
        var authorityDir = Path.Combine(companionRoot, "authority");
        var sharedDir = Path.Combine(companionRoot, "shared");
        Directory.CreateDirectory(authorityDir);
        Directory.CreateDirectory(sharedDir);

        var pairingId = Guid.NewGuid();
        var controlGrantId = Guid.NewGuid();
        var fileGrantId = Guid.NewGuid();
        var rdpGrantId = Guid.NewGuid();
        var now = DateTimeOffset.UtcNow;

        // Create ONLY the 3 legacy v1 SQLite stores (NO desktop-grants.sqlite yet!) + delegation-receipt.json
        var delegationBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            authorizationSource = "ownerDelegated",
            authorizationReference = "device-ai-control-enabled",
            controllerDeviceID = delegatedMac.DeviceId,
            controllerSPKIBase64 = delegatedMac.SpkiBase64,
            pairingID = pairingId,
            grantID = controlGrantId,
            fileGrantID = fileGrantId,
            rdpGrantID = rdpGrantId,
            issuedAtUtc = now.AddMinutes(-1),
            expiresAtUtc = now.AddMinutes(20),
            allowWindows10TLS12 = false,
        });
        var delegation = RelayDelegatedEnrollment.Parse(delegationBytes);

        using (var pairings = DurableRelayPairingStore.CreateNew(Path.Combine(authorityDir, "pairings.sqlite"), companion.DeviceId, protector))
        using (var grants = DurableControlGrantStore.CreateNew(Path.Combine(authorityDir, "control-grants.sqlite"), protector))
        {
            pairings.ApproveDelegatedInstallation(delegation);
            grants.ApproveLocally(new ControlGrant(
                delegation.ControllerDeviceID,
                delegation.GrantID,
                DateTimeOffset.MaxValue,
                [ControlOperation.Status, ControlOperation.Submit, ControlOperation.Get, ControlOperation.Cancel, ControlOperation.Output],
                ["powershell.v1"],
                allowDisconnected: true));

            var receiptBytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                version = 1,
                authorizationSource = "ownerDelegated",
                authorizationReference = "device-ai-control-enabled",
                requestSha256 = Convert.ToHexStringLower(SHA256.HashData(delegationBytes)),
                authoritySid = "S-1-5-21-111-222-333-1001",
                approvedAtUtc = now,
                windowsIdentity = companion.Description,
                delegation,
            });
            File.WriteAllBytes(Path.Combine(authorityDir, "delegation-receipt.json"), receiptBytes);
        }
        using (DurableJobStore.CreateNew(Path.Combine(authorityDir, "jobs.sqlite"), protector)) { }

        Assert.False(File.Exists(Path.Combine(authorityDir, "desktop-grants.sqlite")));

        var port = ReserveLoopbackPort();
        var configJson = $$"""
            {
              "schemaVersion": 2,
              "enabled": true,
              "enrollmentId": "22222222-3333-4444-5555-666666666666",
              "deviceId": "{{companion.DeviceId}}",
              "authoritySid": "S-1-5-21-111-222-333-1001",
              "relayOrigin": "https://127.0.0.1:{{port}}/",
              "worker": {
                "accountName": ".\\JTSWorker25",
                "accountSid": "S-1-5-21-111-222-333-1002",
                "executablePath": "C:\\Program Files\\JTS Terminal\\JTS.WindowsCompanion.WorkerRunner.exe"
              },
              "desktopBrokerPipe": "JTSCompanionDesktopBroker25",
              "lanDirect": {
                "enabled": true,
                "bindAddress": "127.0.0.1",
                "port": {{port}},
                "allowPublicInterfaces": false,
                "admittedControllerSpkis": ["{{configuredMac.SpkiBase64}}"]
              }
            }
            """;
        var config = AuthorityConfiguration.Parse(Encoding.UTF8.GetBytes(configJson));

        // Stray -wal without desktop-grants.sqlite MUST fail closed instead of silently repairing corrupt state!
        var strayWal = Path.Combine(authorityDir, "desktop-grants.sqlite-wal");
        await File.WriteAllBytesAsync(strayWal, [1, 2, 3], cts.Token);
        Assert.Throws<ControlPolicyException>(() => AuthorityRuntime.OpenHosted(
            root: authorityDir,
            sharedRoot: sharedDir,
            config: config,
            endpointIdentity: companion.Identity,
            identityDescription: companion.Description,
            protector: protector,
            checkPath: _ => { },
            createExecutor: () => new NoOpJobExecutor()));
        File.Delete(strayWal);

        // Clean v1 upgrade initializes desktop-grants.sqlite, seeds both controllers with peer edges, and keeps pairing window closed (1 active pairing!)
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
            stop: runtimeStop.Token,
            lanTransport: AuthorityLanTransport.LegacyRelayEmulation);

        var runTask = runtime.RunAsync(runtimeStop.Token);
        try
        {
            Assert.True(File.Exists(Path.Combine(authorityDir, "desktop-grants.sqlite")));
            Assert.NotNull(runtime.LanRelay);
            Assert.False(runtime.LanRelay!.AdmissionStore.IsPairingWindowActive);
            Assert.True(runtime.LanRelay.AdmissionStore.HasPeerEdge(delegatedMac.DeviceId, companion.DeviceId));
            Assert.True(runtime.LanRelay.AdmissionStore.HasPeerEdge(configuredMac.DeviceId, companion.DeviceId));

            // Even with a legacy 5-operation ControlGrant (Status permission, without explicit AuthorizeDesktop enum stored),
            // delegatedMac can immediately connect over EmbeddedLanRelayServer and see & invoke desktop.authorize!
            using var delegatedClient = new RelayControlClient(runtime.LanRelay.PublicOrigin, delegatedMac.Identity, validateOuterCertificate: false);
            var trust = new RelayPeerTrust(companion.DeviceId, RelayTlsPolicy.Tls13, [RelayLane.Control]);

            // Wait for CompanionRelayControlService to register presence on EmbeddedLanRelayServer
            await WaitUntilAsync(async () =>
            {
                var peers = await delegatedClient.ListPeersAsync(cts.Token);
                return peers.Any(p => p.DeviceId == companion.DeviceId && p.LastSeenAt is not null);
            }, cts.Token);

            var offer = await delegatedClient.RequestSessionAsync(companion.DeviceId, RelayLane.Control, cts.Token);
            await using var tls = await delegatedClient.OpenSecureChannelAsync(offer, trust, cts.Token);
            using var statusDoc = await SendControlRpcAsync(tls, "device.status", controlGrantId, new { }, cts.Token);
            Assert.True(statusDoc.RootElement.GetProperty("ok").GetBoolean());
            var caps = statusDoc.RootElement.GetProperty("result").GetProperty("capabilities")
                .EnumerateArray().Select(e => e.GetString()!).ToArray();
            Assert.Contains("desktop.authorize", caps);
        }
        finally
        {
            runtimeStop.Cancel();
            try { await runTask; } catch (OperationCanceledException) { }
            await runtime.DisposeAsync();
        }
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
            return ((int)challengeResp.StatusCode, challengeDoc);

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

    private static async Task<JsonDocument> SendControlRpcAsync(
        Stream stream,
        string operation,
        Guid grantId,
        object parameters,
        CancellationToken token)
    {
        await WriteFramedJsonAsync(stream, new
        {
            version = 1,
            id = Guid.NewGuid().ToString("D"),
            operation,
            grantId = grantId.ToString("D"),
            parameters,
        }, token);
        return await ReadFramedJsonAsync(stream, token);
    }

    private static async Task WriteFramedJsonAsync(Stream stream, object payload, CancellationToken token)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(payload);
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)body.Length);
        await stream.WriteAsync(header, token);
        await stream.WriteAsync(body, token);
        await stream.FlushAsync(token);
    }

    private static async Task<JsonDocument> ReadFramedJsonAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        var body = new byte[length];
        await stream.ReadExactlyAsync(body, token);
        return JsonDocument.Parse(body);
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> predicate, CancellationToken token)
    {
        while (!await predicate())
        {
            await Task.Delay(75, token);
        }
    }

    public void Dispose()
    {
        try { _tempRoot.Delete(recursive: true); } catch { }
    }

    private sealed class LoopbackNamedPipeBrokerServer(string pipeName) : IAsyncDisposable
    {
        private readonly CancellationTokenSource _cts = new();
        private Task? _acceptLoop;

        public ConcurrentQueue<DesktopBrokerSessionContext> OpenedSessions { get; } = new();
        public ConcurrentQueue<(string OwnerDeviceId, Guid? PairingId)> DrainCalls { get; } = new();
        public Func<string, Guid?, CancellationToken, Task>? OnRevokeAndDrainAsync { get; set; }

        public void Start() => _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token));

        private async Task AcceptLoopAsync(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                var server = new NamedPipeServerStream(
                    pipeName,
                    PipeDirection.InOut,
                    16,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);

                try
                {
                    await server.WaitForConnectionAsync(token);
                }
                catch
                {
                    await server.DisposeAsync();
                    break;
                }

                _ = Task.Run(() => HandleClientAsync(server, token), CancellationToken.None);
            }
        }

        private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken token)
        {
            await using (pipe)
            {
                try
                {
                    using var handshakeDoc = await ReadFramedJsonAsync(pipe, token);
                    var root = handshakeDoc.RootElement;
                    var command = root.GetProperty("command").GetString();

                    if (command == "revokeAndDrain")
                    {
                        var owner = root.GetProperty("ownerDeviceId").GetString()!;
                        var pidProp = root.GetProperty("pairingId");
                        Guid? pid = pidProp.ValueKind == JsonValueKind.Null ? null : Guid.Parse(pidProp.GetString()!);
                        DrainCalls.Enqueue((owner, pid));
                        if (OnRevokeAndDrainAsync is not null)
                            await OnRevokeAndDrainAsync(owner, pid, token);

                        await WriteFramedJsonAsync(pipe, new { version = 1, ok = true, errorCode = (string?)null }, token);
                        return;
                    }

                    if (command == "openSession")
                    {
                        var ctx = new DesktopBrokerSessionContext(
                            root.GetProperty("ownerDeviceId").GetString()!,
                            Guid.Parse(root.GetProperty("pairingId").GetString()!),
                            Guid.Parse(root.GetProperty("controlGrantId").GetString()!),
                            Guid.Parse(root.GetProperty("desktopGrantId").GetString()!),
                            root.GetProperty("targetBinding").GetString()!);
                        OpenedSessions.Enqueue(ctx);

                        await WriteFramedJsonAsync(pipe, new { version = 1, ok = true, errorCode = (string?)null }, token);

                        while (!token.IsCancellationRequested)
                        {
                            using var envDoc = await ReadFramedJsonAsync(pipe, token);
                            var env = envDoc.RootElement;
                            var reqId = env.GetProperty("id").GetString();
                            var op = env.GetProperty("operation").GetString();
                            var gen = env.GetProperty("generation").GetString();
                            var sid = env.GetProperty("sessionId").GetInt32();

                            if (op == "observe")
                            {
                                byte[] fakeJpeg = [0xFF, 0xD8, 0xFF, 0xD9];
                                await WriteFramedJsonAsync(pipe, new
                                {
                                    version = 1,
                                    kind = "frame",
                                    id = reqId,
                                    operation = "observe",
                                    generation = gen,
                                    sessionId = sid,
                                    body = new
                                    {
                                        frameID = Guid.NewGuid().ToString("D"),
                                        observationID = Guid.NewGuid().ToString("D"),
                                        width = 640,
                                        height = 360,
                                        originX = 0,
                                        originY = 0,
                                        dpiX = 96,
                                        dpiY = 96,
                                        capturedAt = DateTimeOffset.UtcNow.ToString("O"),
                                        codec = "jpeg",
                                    },
                                    payloadBase64 = Convert.ToBase64String(fakeJpeg),
                                }, token);
                            }
                            else
                            {
                                await WriteFramedJsonAsync(pipe, new
                                {
                                    version = 1,
                                    kind = "response",
                                    id = reqId,
                                    operation = op,
                                    generation = gen,
                                    sessionId = sid,
                                    body = new { ok = true },
                                    payloadBase64 = (string?)null,
                                }, token);
                            }
                        }
                    }
                }
                catch
                {
                    // Normal session teardown or cancellation.
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _cts.CancelAsync();
            if (_acceptLoop is not null)
            {
                try { await _acceptLoop; } catch { }
            }
            _cts.Dispose();
        }
    }

    private sealed class NoOpJobExecutor : IJobExecutor
    {
        public ValueTask<JobExecutionResult> ExecuteAsync(JobBinding binding, ReadOnlyMemory<byte> payload, IJobOutputSink output, CancellationToken cancellationToken)
            => ValueTask.FromResult(new JobExecutionResult(true, "OK"));
    }

    private sealed class AeadProtector : ITaskPayloadProtector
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

    private sealed class EndpointKeyFixture : IDisposable
    {
        public X509Certificate2 Certificate { get; }
        public RelayEndpointIdentity Identity { get; }
        public RelayIdentityDescription Description { get; }
        public string SpkiBase64 { get; }
        public string DeviceId => Identity.DeviceId;

        public EndpointKeyFixture(string cn)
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

        public void Dispose() => Certificate.Dispose();
    }
}
