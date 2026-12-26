using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using Microsoft.Data.Sqlite;
using Xunit;

namespace JTS.WindowsCompanion.Control.Tests;

public sealed class DesktopGrantAuthorizationTests
{
    private static string FixtureJsonPath()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Protocols", "JTSRelay", "3.0.0-desktop.3", "desktop-v1", "fixtures", "desktop-grant.json")))
            dir = dir.Parent;
        return Path.Combine(dir?.FullName ?? throw new DirectoryNotFoundException("Repo root not found."),
            "Protocols", "JTSRelay", "3.0.0-desktop.3", "desktop-v1", "fixtures", "desktop-grant.json");
    }

    internal static (ECDsa Key, X509Certificate2 Certificate, string SpkiBase64, string DeviceId) CreateScalarIdentity(byte scalar, string? expectedSpkiBase64 = null)
    {
        ECPoint q;
        if (expectedSpkiBase64 is not null)
        {
            using var imported = ECDsa.Create();
            imported.ImportSubjectPublicKeyInfo(Convert.FromBase64String(expectedSpkiBase64), out _);
            q = imported.ExportParameters(false).Q;
        }
        else
        {
            var generated = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var spkiGen = generated.ExportSubjectPublicKeyInfo();
            var certGen = CreateCert(generated);
            return (generated, certGen, Convert.ToBase64String(spkiGen), Convert.ToHexStringLower(SHA256.HashData(spkiGen)));
        }

        var d = new byte[32];
        d[31] = scalar;
        var key = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = d,
            Q = q,
        });
        var spki = key.ExportSubjectPublicKeyInfo();
        return (key, CreateCert(key), Convert.ToBase64String(spki), Convert.ToHexStringLower(SHA256.HashData(spki)));

        static X509Certificate2 CreateCert(ECDsa ecdsa)
        {
            var req = new CertificateRequest("CN=JTS desktop grant test", ecdsa, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
            var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(2));
            if (!OperatingSystem.IsWindows())
                return cert;
            using (cert)
            {
                var pfx = cert.Export(X509ContentType.Pkcs12);
                try
                {
                    return X509CertificateLoader.LoadPkcs12(pfx, (string?)null, X509KeyStorageFlags.UserKeySet,
                        new Pkcs12LoaderLimits { MaxCertificates = 1, MaxKeys = 1 });
                }
                finally { CryptographicOperations.ZeroMemory(pfx); }
            }
        }
    }

    [Fact]
    public async Task OfficialDesktopGrantFixtureTranscriptsHashesAndEndToEndAuthorizeMatchByteForByte()
    {
        var rawFixture = await File.ReadAllBytesAsync(FixtureJsonPath());
        using var fixtureDoc = JsonDocument.Parse(rawFixture);
        var root = fixtureDoc.RootElement;

        var requestElement = root.GetProperty("request");
        var expectedRequestTranscript = Convert.FromBase64String(root.GetProperty("requestTranscriptBase64").GetString()!);
        var expectedRequestHash = root.GetProperty("requestHash").GetString()!;
        var ackElement = root.GetProperty("acknowledgement");
        var expectedAckTranscript = Convert.FromBase64String(root.GetProperty("ackTranscriptBase64").GetString()!);
        var companionSpkiBase64 = root.GetProperty("companionSpkiBase64").GetString()!;

        // 1. Exact 12-line request transcript, SHA-256 hash, and scalar-1 signature verification.
        var proof = DesktopGrantProof.ParseAndVerify(requestElement);
        Assert.Equal(expectedRequestTranscript, proof.TranscriptBytes());
        Assert.Equal(expectedRequestHash, proof.ComputeProofSha256());

        // 2. Exact 9-line acknowledgement transcript and scalar-2 signature verification against official fixture.
        var fixtureAck = DesktopGrantAcknowledgement.ParseAndVerify(ackElement, companionSpkiBase64);
        Assert.Equal(expectedAckTranscript, fixtureAck.TranscriptBytes());
        Assert.Equal(expectedRequestHash, fixtureAck.ProofSha256);

        // 3. Full end-to-end control session dispatch at committedAtUnixSeconds = 1790899201 using fixture keys.
        var (controllerKey, controllerCert, controllerSpki, controllerId) = CreateScalarIdentity(1, proof.ControllerSpkiBase64);
        var (companionKey, companionCert, _, companionId) = CreateScalarIdentity(2, companionSpkiBase64);
        using var _ck = controllerKey; using var _cc = controllerCert;
        using var _pk = companionKey; using var _pc = companionCert;
        Assert.Equal(proof.ControllerDeviceId, controllerId);
        Assert.Equal(proof.CompanionDeviceId, companionId);

        var tempDir = Directory.CreateTempSubdirectory("jts-desktop-fixture-");
        using var protector = new FixtureProtector();
        var clock = new FixedDesktopClock(DateTimeOffset.FromUnixTimeSeconds(1790899201));
        try
        {
            using var pairings = DurableRelayPairingStore.CreateNew(Path.Combine(tempDir.FullName, "pairings.sqlite"), companionId, protector, clock: clock);
            using var controlGrants = DurableControlGrantStore.CreateNew(Path.Combine(tempDir.FullName, "control-grants.sqlite"), protector, clock: clock);
            using var desktopGrants = DurableDesktopGrantStore.CreateNew(Path.Combine(tempDir.FullName, "desktop-grants.sqlite"), protector, clock: clock);
            using var jobs = DurableJobStore.CreateNew(Path.Combine(tempDir.FullName, "jobs.sqlite"), protector, clock: clock);

            pairings.ApproveLocally(new RelayDevicePairing(
                proof.PairingId,
                controllerId,
                RelayTlsPolicy.Tls13,
                DateTimeOffset.FromUnixTimeSeconds(proof.ExpiresAtUnixSeconds + 3600),
                [RelayLane.Control, RelayLane.File, RelayLane.Rdp],
                new Dictionary<RelayLane, IReadOnlyList<Guid>>
                {
                    [RelayLane.Control] = [proof.ControlGrantId],
                    [RelayLane.File] = [Guid.NewGuid()],
                    [RelayLane.Rdp] = [Guid.NewGuid()],
                }), controllerId);

            controlGrants.ApproveLocally(new ControlGrant(
                controllerId,
                proof.ControlGrantId,
                DateTimeOffset.FromUnixTimeSeconds(proof.ExpiresAtUnixSeconds + 3600),
                Enum.GetValues<ControlOperation>(),
                ["powershell.v1"],
                allowDisconnected: true));

            var companionIdentity = new RelayEndpointIdentity(companionCert);
            var controllerIdentity = new RelayEndpointIdentity(controllerCert);
            var authHandler = new DesktopAuthorizationHandler(
                proof.RelayOrigin,
                companionIdentity,
                pairings,
                controlGrants,
                desktopGrants,
                clock);

            await using var host = new CompanionControlHost(jobs, controlGrants, new PolicyTestExecutor(), clock, authHandler);
            await using var client = await ConnectControlClientAsync(host, controllerIdentity, companionIdentity, proof.ControlGrantId);

            using var response = await client.CallAsync("desktop.authorize", requestElement);
            Assert.True(response.RootElement.GetProperty("ok").GetBoolean());
            var resultNode = response.RootElement.GetProperty("result");

            // Exact 9 wire fields in camelCase, exact transcript bytes, and cryptographic verification.
            var parsedAck = DesktopGrantAcknowledgement.ParseAndVerify(resultNode, companionSpkiBase64);
            Assert.Equal(expectedAckTranscript, parsedAck.TranscriptBytes());
            Assert.Equal(1, parsedAck.Version);
            Assert.Equal(proof.DesktopGrantId, parsedAck.DesktopGrantId);
            Assert.Equal(proof.PairingId, parsedAck.PairingId);
            Assert.Equal(proof.TargetBinding, parsedAck.TargetBinding);
            Assert.Equal(proof.CompanionDeviceId, parsedAck.CompanionDeviceId);
            Assert.Equal(proof.ControllerDeviceId, parsedAck.ControllerDeviceId);
            Assert.Equal(expectedRequestHash, parsedAck.ProofSha256);
            Assert.Equal(1790899201L, parsedAck.CommittedAtUnixSeconds);
        }
        finally
        {
            tempDir.Delete(true);
        }
    }

    [Fact]
    public async Task TimeWindowRejectsStaleNewProofsWhilePost120sLostAckRecoveryReturnsExactOriginalCommitTime()
    {
        await using var env = new DesktopAuthTestEnvironment();
        await using var client = await env.ConnectAsync();

        var baseNow = env.Clock.GetUtcNow().ToUnixTimeSeconds();
        var desktopGrantId = Guid.NewGuid();

        // 1. Brand-new proof outside ±120s issue window fails with DESKTOP_GRANT_TIME_REJECTED so Mac refreshes timestamps.
        var staleNewProof = env.BuildSignedProof(
            desktopGrantId: Guid.NewGuid(),
            issuedAtUnixSeconds: baseNow - 121,
            expiresAtUnixSeconds: baseNow + 3600);
        using (var rejected = await client.CallAsync("desktop.authorize", staleNewProof))
        {
            Assert.False(rejected.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("DESKTOP_GRANT_TIME_REJECTED", rejected.RootElement.GetProperty("errorCode").GetString());
        }
        var futureNewProof = env.BuildSignedProof(
            desktopGrantId: Guid.NewGuid(),
            issuedAtUnixSeconds: baseNow + 121,
            expiresAtUnixSeconds: baseNow + 3600);
        using (var rejectedFuture = await client.CallAsync("desktop.authorize", futureNewProof))
        {
            Assert.False(rejectedFuture.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("DESKTOP_GRANT_TIME_REJECTED", rejectedFuture.RootElement.GetProperty("errorCode").GetString());
        }
        Assert.Empty(env.DesktopGrants.ListLocally());

        // 2. Valid new proof inside ±120s commits durably.
        var validProof = env.BuildSignedProof(
            desktopGrantId: desktopGrantId,
            issuedAtUnixSeconds: baseNow - 5,
            expiresAtUnixSeconds: baseNow + 3600);
        DesktopGrantAcknowledgement firstAck;
        using (var committed = await client.CallAsync("desktop.authorize", validProof))
        {
            Assert.True(committed.RootElement.GetProperty("ok").GetBoolean());
            firstAck = DesktopGrantAcknowledgement.ParseAndVerify(committed.RootElement.GetProperty("result"), env.CompanionSpkiBase64);
            Assert.Equal(baseNow, firstAck.CommittedAtUnixSeconds);
        }

        // 3. Advance clock by +30 minutes (1800s >> 120s window, still < expiresAt): lost-ack replay succeeds idempotently!
        env.Clock.Advance(TimeSpan.FromMinutes(30));
        using (var recovered = await client.CallAsync("desktop.authorize", validProof))
        {
            Assert.True(recovered.RootElement.GetProperty("ok").GetBoolean());
            var secondAck = DesktopGrantAcknowledgement.ParseAndVerify(recovered.RootElement.GetProperty("result"), env.CompanionSpkiBase64);
            Assert.Equal(firstAck.CommittedAtUnixSeconds, secondAck.CommittedAtUnixSeconds);
            Assert.Equal(firstAck.SignatureBase64, secondAck.SignatureBase64);
            Assert.Equal(firstAck.ProofSha256, secondAck.ProofSha256);
        }

        // 4. Reusing the same desktopGrantId with a different targetBinding or expiry fails closed with DESKTOP_GRANT_CONFLICT.
        var now30 = env.Clock.GetUtcNow().ToUnixTimeSeconds();
        var conflictingProof = env.BuildSignedProof(
            desktopGrantId: desktopGrantId,
            issuedAtUnixSeconds: now30,
            expiresAtUnixSeconds: now30 + 1800,
            targetBinding: new string('f', 64));
        using (var conflict = await client.CallAsync("desktop.authorize", conflictingProof))
        {
            Assert.False(conflict.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("DESKTOP_GRANT_CONFLICT", conflict.RootElement.GetProperty("errorCode").GetString());
        }

        // 5. After revocation, replaying the exact proof fails closed with DESKTOP_GRANT_REVOKED.
        await env.DesktopGrants.RevokeAsync(env.ControllerDeviceId, desktopGrantId);
        using (var revoked = await client.CallAsync("desktop.authorize", validProof))
        {
            Assert.False(revoked.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("DESKTOP_GRANT_REVOKED", revoked.RootElement.GetProperty("errorCode").GetString());
        }
    }

    [Fact]
    public async Task LegacyFiveOperationControlGrantWithStatusAdvertisesAndAuthorizesDesktopWhenConfigured()
    {
        // 5-op legacy grant WITHOUT ControlOperation.AuthorizeDesktop
        var legacyOps = new[]
        {
            ControlOperation.Status,
            ControlOperation.Submit,
            ControlOperation.Get,
            ControlOperation.Cancel,
            ControlOperation.Output,
        };
        await using var env = new DesktopAuthTestEnvironment(legacyOps, configureHandlerOnHost: true);
        await using var client = await env.ConnectAsync();

        // 1. device.status advertises sorted, deduplicated capabilities including "desktop.authorize"
        using var status = await client.CallAsync("device.status", new { });
        Assert.True(status.RootElement.GetProperty("ok").GetBoolean());
        var capabilities = status.RootElement.GetProperty("result").GetProperty("capabilities")
            .EnumerateArray().Select(e => e.GetString()!).ToArray();
        Assert.Equal(
            new[] { "desktop.authorize", "device.status", "job.cancel", "job.get", "job.output", "job.submit" },
            capabilities);

        // 2. desktop.authorize succeeds with the 5-op legacy grant
        var now = env.Clock.GetUtcNow().ToUnixTimeSeconds();
        var proof = env.BuildSignedProof(Guid.NewGuid(), now, now + 1800);
        using var authResp = await client.CallAsync("desktop.authorize", proof);
        Assert.True(authResp.RootElement.GetProperty("ok").GetBoolean());
        var ack = DesktopGrantAcknowledgement.ParseAndVerify(authResp.RootElement.GetProperty("result"), env.CompanionSpkiBase64);
        Assert.Equal(env.PairingId, ack.PairingId);

        // 3. Without IDesktopAuthorizationHandler configured on CompanionControlHost, "desktop.authorize" is neither advertised nor callable
        await using var unconfiguredEnv = new DesktopAuthTestEnvironment(Enum.GetValues<ControlOperation>(), configureHandlerOnHost: false);
        await using var unconfiguredClient = await unconfiguredEnv.ConnectAsync();
        using var unconfiguredStatus = await unconfiguredClient.CallAsync("device.status", new { });
        var unconfiguredCaps = unconfiguredStatus.RootElement.GetProperty("result").GetProperty("capabilities")
            .EnumerateArray().Select(e => e.GetString()!).ToArray();
        Assert.DoesNotContain("desktop.authorize", unconfiguredCaps);

        var proof2 = unconfiguredEnv.BuildSignedProof(Guid.NewGuid(), now, now + 1800);
        using var denied = await unconfiguredClient.CallAsync("desktop.authorize", proof2);
        Assert.Equal("CONTROL_GRANT_REJECTED", denied.RootElement.GetProperty("errorCode").GetString());

        // 4. A grant without Status permission is rejected even when IDesktopAuthorizationHandler is configured
        await using var noStatusEnv = new DesktopAuthTestEnvironment([ControlOperation.Get], configureHandlerOnHost: true);
        await using var noStatusClient = await noStatusEnv.ConnectAsync();
        var proof3 = noStatusEnv.BuildSignedProof(Guid.NewGuid(), now, now + 1800);
        using var noStatusDenied = await noStatusClient.CallAsync("desktop.authorize", proof3);
        Assert.Equal("CONTROL_GRANT_REJECTED", noStatusDenied.RootElement.GetProperty("errorCode").GetString());
    }

    [Theory]
    [InlineData("trailing-slash-origin", "DESKTOP_GRANT_INVALID")]
    [InlineData("default-443-origin", "DESKTOP_GRANT_INVALID")]
    [InlineData("http-origin-disallowed", "DESKTOP_GRANT_INVALID")]
    [InlineData("uppercase-hex", "DESKTOP_GRANT_INVALID")]
    [InlineData("uppercase-uuid", "DESKTOP_GRANT_INVALID")]
    [InlineData("bad-signature", "DESKTOP_GRANT_SIGNATURE_INVALID")]
    [InlineData("over-366-days", "DESKTOP_GRANT_INVALID")]
    [InlineData("exceeds-parent-expiry", "DESKTOP_GRANT_EXPIRY_REJECTED")]
    [InlineData("collides-with-file-grant", "DESKTOP_GRANT_CONFLICT")]
    [InlineData("extra-field", "DESKTOP_GRANT_INVALID")]
    public async Task StrictProofAndParentPolicyValidationRejectsMalformedOrConflictingProofs(string kind, string expectedCode)
    {
        await using var env = new DesktopAuthTestEnvironment();
        await using var client = await env.ConnectAsync();
        var now = env.Clock.GetUtcNow().ToUnixTimeSeconds();

        var desktopId = kind == "collides-with-file-grant" ? env.FileGrantId : Guid.NewGuid();
        var origin = kind switch
        {
            "trailing-slash-origin" => "https://relay.example/",
            "default-443-origin" => "https://relay.example:443",
            "http-origin-disallowed" => "http://127.0.0.1:8080",
            _ => env.RelayOrigin,
        };
        var target = kind == "uppercase-hex" ? new string('A', 64) : new string('a', 64);
        var expiresAt = kind switch
        {
            "over-366-days" => now + 366L * 86400L + 1,
            "exceeds-parent-expiry" => env.ParentExpiresAt.ToUnixTimeSeconds() + 60,
            _ => now + 1800,
        };

        var dict = env.BuildSignedProofDictionary(desktopId, now, expiresAt, origin, target);
        if (kind == "uppercase-uuid")
            dict["desktopGrantId"] = desktopId.ToString("D").ToUpperInvariant();
        if (kind == "bad-signature")
            dict["signatureBase64"] = Convert.ToBase64String(new byte[64]);
        if (kind == "extra-field")
            dict["unexpected"] = "value";

        using var response = await client.CallAsync("desktop.authorize", dict);
        Assert.False(response.RootElement.GetProperty("ok").GetBoolean());
        Assert.Equal(expectedCode, response.RootElement.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task DurableDesktopGrantStoreSealsAtRestEnforcesLeaseAndDetectsSqliteTampering()
    {
        var dir = Directory.CreateTempSubdirectory("jts-desktop-store-");
        using var protector = new FixtureProtector();
        var clock = new FixedDesktopClock(DateTimeOffset.FromUnixTimeSeconds(1_790_900_000));
        var dbPath = Path.Combine(dir.FullName, "desktop-grants.sqlite");
        try
        {
            Assert.Equal("DESKTOP_POLICY_NOT_INITIALIZED",
                Assert.Throws<ControlPolicyException>(() => new DurableDesktopGrantStore(dbPath, protector, clock: clock)).Code);

            var (_, controllerCert, controllerSpki, controllerId) = CreateScalarIdentity(0);
            var (_, companionCert, _, companionId) = CreateScalarIdentity(0);
            using var _c1 = controllerCert; using var _c2 = companionCert;
            using var controllerKey = controllerCert.GetECDsaPrivateKey()!;

            var pairingId = Guid.NewGuid();
            var controlGrantId = Guid.NewGuid();
            var desktopGrantId = Guid.NewGuid();
            var secretTarget = "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface";
            var transcript = DesktopGrantWire.BuildProofTranscript(
                1, "https://relay.example", secretTarget, companionId, controllerId,
                pairingId, controlGrantId, desktopGrantId, 1_790_900_000, 1_790_903_600, controllerSpki);
            var sig = Convert.ToBase64String(controllerKey.SignData(transcript, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            var proof = new DesktopGrantProof(1, "https://relay.example", secretTarget, companionId, controllerId,
                pairingId, controlGrantId, desktopGrantId, 1_790_900_000, 1_790_903_600, controllerSpki, sig);

            using (var store = DurableDesktopGrantStore.CreateNew(dbPath, protector, clock: clock))
            {
                // Exclusive .lease prevents concurrent second open
                Assert.Throws<IOException>(() => new DurableDesktopGrantStore(dbPath, protector, clock: clock));
                store.CommitProof(proof, proof.ComputeProofSha256(), 1_790_900_000);
            }

            // Encrypted at rest: targetBinding & relayOrigin do not appear in plaintext SQLite bytes
            var rawBytes = Encoding.UTF8.GetString(await File.ReadAllBytesAsync(dbPath));
            Assert.DoesNotContain(secretTarget, rawBytes);
            Assert.DoesNotContain("https://relay.example", rawBytes);

            using (var reopened = new DurableDesktopGrantStore(dbPath, protector, clock: clock))
            {
                var active = await reopened.FindActiveAsync(controllerId, desktopGrantId);
                Assert.NotNull(active);
                Assert.Equal(secretTarget, active!.TargetBinding);
            }

            // Tamper with indexed pairing_id column -> unsealing detects binding mismatch and throws DESKTOP_POLICY_INVALID
            using (var rawDb = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Pooling = false }.ToString()))
            {
                rawDb.Open();
                using var cmd = rawDb.CreateCommand();
                cmd.CommandText = "UPDATE desktop_grants SET pairing_id=$p;";
                cmd.Parameters.AddWithValue("$p", Guid.NewGuid().ToString("D"));
                cmd.ExecuteNonQuery();
            }

            using (var tampered = new DurableDesktopGrantStore(dbPath, protector, clock: clock))
            {
                var ex = await Assert.ThrowsAsync<ControlPolicyException>(() => tampered.FindActiveAsync(controllerId, desktopGrantId).AsTask());
                Assert.Equal("DESKTOP_POLICY_INVALID", ex.Code);
            }
        }
        finally
        {
            dir.Delete(true);
        }
    }

    [Fact]
    public async Task DirectLocalOriginAndServeDirectAsyncEnforceAlpnIsolationOriginPolicyAndDurablePersistence()
    {
        var dir = Directory.CreateTempSubdirectory("jts-direct-desktop-auth-");
        using var protector = new FixtureProtector();
        var clock = new FixedDesktopClock(DateTimeOffset.FromUnixTimeSeconds(1_796_000_000));
        var (controllerKey, controllerCert, controllerSpki, controllerId) = CreateScalarIdentity(0);
        var (companionKey, companionCert, companionSpki, companionId) = CreateScalarIdentity(0);
        using var _ck = controllerKey; using var _cc = controllerCert;
        using var _pk = companionKey; using var _pc = companionCert;
        var controllerIdentity = new RelayEndpointIdentity(controllerCert);
        var companionIdentity = new RelayEndpointIdentity(companionCert);

        try
        {
            var pairingId = Guid.NewGuid();
            var controlGrantId = Guid.NewGuid();
            var parentExpiry = clock.GetUtcNow().AddHours(4);
            var desktopDbPath = Path.Combine(dir.FullName, "desktop-grants.sqlite");

            using var pairings = DurableRelayPairingStore.CreateNew(Path.Combine(dir.FullName, "pairings.sqlite"), companionId, protector, clock: clock);
            using var controlGrants = DurableControlGrantStore.CreateNew(Path.Combine(dir.FullName, "control-grants.sqlite"), protector, clock: clock);
            using var jobs = DurableJobStore.CreateNew(Path.Combine(dir.FullName, "jobs.sqlite"), protector, clock: clock);

            var policy = OperatingSystem.IsMacOS() ? RelayTlsPolicy.ExplicitWindows10Tls12 : RelayTlsPolicy.Tls13;
            pairings.ApproveLocally(new RelayDevicePairing(
                pairingId,
                controllerId,
                policy,
                parentExpiry,
                [RelayLane.Control, RelayLane.File, RelayLane.Rdp],
                new Dictionary<RelayLane, IReadOnlyList<Guid>>
                {
                    [RelayLane.Control] = [controlGrantId],
                    [RelayLane.File] = [Guid.NewGuid()],
                    [RelayLane.Rdp] = [Guid.NewGuid()],
                }), controllerId);

            controlGrants.ApproveLocally(new ControlGrant(
                controllerId,
                controlGrantId,
                parentExpiry,
                Enum.GetValues<ControlOperation>(),
                ["powershell.v1"],
                allowDisconnected: true));

            Dictionary<string, object> BuildProof(Guid desktopGrantId, string origin)
            {
                var now = clock.GetUtcNow().ToUnixTimeSeconds();
                var target = new string('b', 64);
                var transcript = DesktopGrantWire.BuildProofTranscript(
                    1, origin, target, companionId, controllerId,
                    pairingId, controlGrantId, desktopGrantId, now, now + 1800, controllerSpki);
                var sig = Convert.ToBase64String(controllerKey.SignData(
                    transcript, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
                return new Dictionary<string, object>(StringComparer.Ordinal)
                {
                    ["version"] = 1,
                    ["relayOrigin"] = origin,
                    ["targetBinding"] = target,
                    ["companionDeviceId"] = companionId,
                    ["controllerDeviceId"] = controllerId,
                    ["pairingId"] = pairingId.ToString("D"),
                    ["controlGrantId"] = controlGrantId.ToString("D"),
                    ["desktopGrantId"] = desktopGrantId.ToString("D"),
                    ["issuedAtUnixSeconds"] = now,
                    ["expiresAtUnixSeconds"] = now + 1800,
                    ["controllerSpkiBase64"] = controllerSpki,
                    ["signatureBase64"] = sig,
                };
            }

            Guid committedDirectGrantId;
            using (var desktopGrants = DurableDesktopGrantStore.CreateNew(desktopDbPath, protector, clock: clock))
            {
                // 1. Default relay-only handler (allowDirectLocalOrigin: false) rejects "direct://local"
                var relayOnlyHandler = new DesktopAuthorizationHandler("https://relay.example", companionIdentity, pairings, controlGrants, desktopGrants, clock);
                await using (var relayHost = new CompanionControlHost(jobs, controlGrants, new PolicyTestExecutor(), clock, relayOnlyHandler))
                await using (var relayClient = await ConnectControlClientAsync(relayHost, controllerIdentity, companionIdentity, controlGrantId))
                {
                    using var deniedDirect = await relayClient.CallAsync("desktop.authorize", BuildProof(Guid.NewGuid(), "direct://local"));
                    Assert.False(deniedDirect.RootElement.GetProperty("ok").GetBoolean());
                    Assert.Equal("DESKTOP_GRANT_BINDING_MISMATCH", deniedDirect.RootElement.GetProperty("errorCode").GetString());
                }

                // 2. Hybrid handler (relayOrigin + allowDirectLocalOrigin: true) served over ServeDirectAsync (jts-direct-v1)
                var hybridHandler = new DesktopAuthorizationHandler(
                    "https://relay.example", companionIdentity, pairings, controlGrants, desktopGrants, clock,
                    allowDirectLocalOrigin: true);
                await using var directHost = new CompanionControlHost(jobs, controlGrants, new PolicyTestExecutor(), clock, hybridHandler);

                // Cross-protocol client attempting jts-relay-v1 against ServeDirectAsync fails closed
                using (var mismatchListener = new TcpListener(IPAddress.Loopback, 0))
                {
                    mismatchListener.Start();
                    using var badClient = new TcpClient();
                    await badClient.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)mismatchListener.LocalEndpoint).Port);
                    using var acceptedBad = await mismatchListener.AcceptTcpClientAsync();
                    var badBinding = new RelayBinding(Guid.NewGuid(), RelayLane.Control, controllerId, companionId);
                    var serverTask = directHost.ServeDirectAsync(
                        acceptedBad.GetStream(), companionIdentity, new(controllerId, policy, [RelayLane.Control]), badBinding);
                    var clientTask = RelaySecureStream.AuthenticateAsync(
                        badClient.GetStream(), controllerIdentity, new(companionId, policy, [RelayLane.Control]), badBinding,
                        controller: true, applicationProtocol: RelaySecureStream.RelayApplicationProtocol);
                    await Assert.ThrowsAnyAsync<Exception>(() => Task.WhenAll(serverTask, clientTask));
                }

                // Matching jts-direct-v1 client authorizes both "direct://local" and configured HTTPS relay origin, while rejecting malformed direct origins
                using var directListener = new TcpListener(IPAddress.Loopback, 0);
                directListener.Start();
                var tcpClient = new TcpClient();
                await tcpClient.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)directListener.LocalEndpoint).Port);
                var accepted = await directListener.AcceptTcpClientAsync();
                var binding = new RelayBinding(Guid.NewGuid(), RelayLane.Control, controllerId, companionId);
                var serveTask = Task.Run(async () =>
                {
                    try { await directHost.ServeDirectAsync(accepted.GetStream(), companionIdentity, new(controllerId, policy, [RelayLane.Control]), binding); }
                    finally { accepted.Dispose(); }
                });
                var tls = await RelaySecureStream.AuthenticateAsync(
                    tcpClient.GetStream(), controllerIdentity, new(companionId, policy, [RelayLane.Control]), binding,
                    controller: true, applicationProtocol: RelaySecureStream.DirectApplicationProtocol);
                await using var directClient = new ControlTestClient(tcpClient, tls, serveTask, controlGrantId);

                committedDirectGrantId = Guid.NewGuid();
                using (var okDirect = await directClient.CallAsync("desktop.authorize", BuildProof(committedDirectGrantId, "direct://local")))
                {
                    Assert.True(okDirect.RootElement.GetProperty("ok").GetBoolean());
                    var ack = DesktopGrantAcknowledgement.ParseAndVerify(okDirect.RootElement.GetProperty("result"), companionSpki);
                    Assert.Equal(committedDirectGrantId, ack.DesktopGrantId);
                }

                using (var okRelay = await directClient.CallAsync("desktop.authorize", BuildProof(Guid.NewGuid(), "https://relay.example")))
                {
                    Assert.True(okRelay.RootElement.GetProperty("ok").GetBoolean());
                }

                foreach (var badDirectOrigin in new[] { "direct://local/", "DIRECT://LOCAL", "direct://192.168.10.20:49872" })
                {
                    using var badResp = await directClient.CallAsync("desktop.authorize", BuildProof(Guid.NewGuid(), badDirectOrigin));
                    Assert.False(badResp.RootElement.GetProperty("ok").GetBoolean());
                    Assert.Equal("DESKTOP_GRANT_INVALID", badResp.RootElement.GetProperty("errorCode").GetString());
                }

                // 3. Pure direct handler (relayOrigin: null, allowDirectLocalOrigin: true) accepts "direct://local" and rejects HTTPS relay origin
                var pureDirectHandler = new DesktopAuthorizationHandler(
                    relayOrigin: null, companionIdentity, pairings, controlGrants, desktopGrants, clock,
                    allowDirectLocalOrigin: true);
                var pureElem = JsonSerializer.SerializeToElement(BuildProof(Guid.NewGuid(), "direct://local"));
                var pureAck = await pureDirectHandler.AuthorizeAsync(controllerId, controlGrantId, pureElem, CancellationToken.None);
                Assert.Equal(pairingId, pureAck.PairingId);

                var relayElem = JsonSerializer.SerializeToElement(BuildProof(Guid.NewGuid(), "https://relay.example"));
                var mismatchEx = await Assert.ThrowsAsync<ControlProtocolException>(() =>
                    pureDirectHandler.AuthorizeAsync(controllerId, controlGrantId, relayElem, CancellationToken.None));
                Assert.Equal("DESKTOP_GRANT_BINDING_MISMATCH", mismatchEx.Code);
            }

            // 4. Reopen SQLite store to verify "direct://local" unseals cleanly
            using (var reopened = new DurableDesktopGrantStore(desktopDbPath, protector, clock: clock))
            {
                var persisted = await reopened.FindActiveAsync(controllerId, committedDirectGrantId);
                Assert.NotNull(persisted);
                Assert.Equal("direct://local", persisted!.RelayOrigin);
            }
        }
        finally
        {
            dir.Delete(true);
        }
    }

    internal static async Task<ControlTestClient> ConnectControlClientAsync(
        CompanionControlHost host,
        RelayEndpointIdentity clientIdentity,
        RelayEndpointIdentity serverIdentity,
        Guid defaultGrantId)
    {
        var policy = OperatingSystem.IsMacOS() ? RelayTlsPolicy.ExplicitWindows10Tls12 : RelayTlsPolicy.Tls13;
        var binding = new RelayBinding(Guid.NewGuid(), RelayLane.Control, clientIdentity.DeviceId, serverIdentity.DeviceId);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var client = new TcpClient();
        await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
        var accepted = await listener.AcceptTcpClientAsync();
        var server = Task.Run(async () =>
        {
            try { await host.ServeAsync(accepted.GetStream(), serverIdentity, new(clientIdentity.DeviceId, policy, [RelayLane.Control]), binding); }
            finally { accepted.Dispose(); }
        });
        var tls = await RelaySecureStream.AuthenticateAsync(
            client.GetStream(),
            clientIdentity,
            new(serverIdentity.DeviceId, policy, [RelayLane.Control]),
            binding,
            true);
        return new ControlTestClient(client, tls, server, defaultGrantId);
    }

    internal sealed class FixedDesktopClock(DateTimeOffset initial) : TimeProvider
    {
        private DateTimeOffset _now = initial;
        public override DateTimeOffset GetUtcNow() => _now;
        public void Advance(TimeSpan delta) => _now += delta;
    }

    private sealed class DesktopAuthTestEnvironment : IAsyncDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("jts-desktop-auth-env-");
        private readonly FixtureProtector _protector = new();
        private readonly ECDsa _controllerKey;
        private readonly X509Certificate2 _controllerCert;
        private readonly ECDsa _companionKey;
        private readonly X509Certificate2 _companionCert;

        internal FixedDesktopClock Clock { get; } = new(DateTimeOffset.FromUnixTimeSeconds(1_795_000_000));
        internal string RelayOrigin => "https://relay.example";
        internal string ControllerSpkiBase64 { get; }
        internal string CompanionSpkiBase64 { get; }
        internal string ControllerDeviceId { get; }
        internal string CompanionDeviceId { get; }
        internal RelayEndpointIdentity ControllerIdentity { get; }
        internal RelayEndpointIdentity CompanionIdentity { get; }
        internal Guid PairingId { get; } = Guid.NewGuid();
        internal Guid ControlGrantId { get; } = Guid.NewGuid();
        internal Guid FileGrantId { get; } = Guid.NewGuid();
        internal Guid RdpGrantId { get; } = Guid.NewGuid();
        internal DateTimeOffset ParentExpiresAt { get; }
        internal DurableRelayPairingStore Pairings { get; }
        internal DurableControlGrantStore ControlGrants { get; }
        internal DurableDesktopGrantStore DesktopGrants { get; }
        internal DurableJobStore Jobs { get; }
        internal CompanionControlHost Host { get; }

        internal DesktopAuthTestEnvironment(IEnumerable<ControlOperation>? operations = null, bool configureHandlerOnHost = true)
        {
            (_controllerKey, _controllerCert, ControllerSpkiBase64, ControllerDeviceId) = CreateScalarIdentity(0);
            (_companionKey, _companionCert, CompanionSpkiBase64, CompanionDeviceId) = CreateScalarIdentity(0);
            ControllerIdentity = new(_controllerCert);
            CompanionIdentity = new(_companionCert);
            ParentExpiresAt = Clock.GetUtcNow().AddHours(4);

            Pairings = DurableRelayPairingStore.CreateNew(Path.Combine(_dir.FullName, "pairings.sqlite"), CompanionDeviceId, _protector, clock: Clock);
            ControlGrants = DurableControlGrantStore.CreateNew(Path.Combine(_dir.FullName, "control-grants.sqlite"), _protector, clock: Clock);
            DesktopGrants = DurableDesktopGrantStore.CreateNew(Path.Combine(_dir.FullName, "desktop-grants.sqlite"), _protector, clock: Clock);
            Jobs = DurableJobStore.CreateNew(Path.Combine(_dir.FullName, "jobs.sqlite"), _protector, clock: Clock);

            Pairings.ApproveLocally(new RelayDevicePairing(
                PairingId,
                ControllerDeviceId,
                RelayTlsPolicy.Tls13,
                ParentExpiresAt,
                [RelayLane.Control, RelayLane.File, RelayLane.Rdp],
                new Dictionary<RelayLane, IReadOnlyList<Guid>>
                {
                    [RelayLane.Control] = [ControlGrantId],
                    [RelayLane.File] = [FileGrantId],
                    [RelayLane.Rdp] = [RdpGrantId],
                }), ControllerDeviceId);

            ControlGrants.ApproveLocally(new ControlGrant(
                ControllerDeviceId,
                ControlGrantId,
                ParentExpiresAt,
                operations ?? Enum.GetValues<ControlOperation>(),
                ["powershell.v1"],
                allowDisconnected: true));

            var handler = configureHandlerOnHost
                ? new DesktopAuthorizationHandler(RelayOrigin, CompanionIdentity, Pairings, ControlGrants, DesktopGrants, Clock)
                : null;
            Host = new CompanionControlHost(Jobs, ControlGrants, new PolicyTestExecutor(), Clock, handler);
        }

        internal Task<ControlTestClient> ConnectAsync()
            => ConnectControlClientAsync(Host, ControllerIdentity, CompanionIdentity, ControlGrantId);

        internal Dictionary<string, object> BuildSignedProofDictionary(
            Guid desktopGrantId,
            long issuedAtUnixSeconds,
            long expiresAtUnixSeconds,
            string? relayOrigin = null,
            string? targetBinding = null)
        {
            var origin = relayOrigin ?? RelayOrigin;
            var target = targetBinding ?? new string('a', 64);
            var transcript = Encoding.UTF8.GetBytes(string.Join('\n',
                "jts-desktop-grant-v1",
                "1",
                origin,
                target,
                CompanionDeviceId,
                ControllerDeviceId,
                PairingId.ToString("D"),
                ControlGrantId.ToString("D"),
                desktopGrantId.ToString("D"),
                issuedAtUnixSeconds.ToString(CultureInfo.InvariantCulture),
                expiresAtUnixSeconds.ToString(CultureInfo.InvariantCulture),
                ControllerSpkiBase64));
            var sig = Convert.ToBase64String(_controllerKey.SignData(
                transcript,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

            return new Dictionary<string, object>(StringComparer.Ordinal)
            {
                ["version"] = 1,
                ["relayOrigin"] = origin,
                ["targetBinding"] = target,
                ["companionDeviceId"] = CompanionDeviceId,
                ["controllerDeviceId"] = ControllerDeviceId,
                ["pairingId"] = PairingId.ToString("D"),
                ["controlGrantId"] = ControlGrantId.ToString("D"),
                ["desktopGrantId"] = desktopGrantId.ToString("D"),
                ["issuedAtUnixSeconds"] = issuedAtUnixSeconds,
                ["expiresAtUnixSeconds"] = expiresAtUnixSeconds,
                ["controllerSpkiBase64"] = ControllerSpkiBase64,
                ["signatureBase64"] = sig,
            };
        }

        internal object BuildSignedProof(
            Guid desktopGrantId,
            long issuedAtUnixSeconds,
            long expiresAtUnixSeconds,
            string? targetBinding = null)
            => BuildSignedProofDictionary(desktopGrantId, issuedAtUnixSeconds, expiresAtUnixSeconds, targetBinding: targetBinding);

        public async ValueTask DisposeAsync()
        {
            await Host.DisposeAsync();
            Jobs.Dispose();
            DesktopGrants.Dispose();
            ControlGrants.Dispose();
            Pairings.Dispose();
            _companionCert.Dispose();
            _companionKey.Dispose();
            _controllerCert.Dispose();
            _controllerKey.Dispose();
            _protector.Dispose();
            _dir.Delete(true);
        }
    }
}
