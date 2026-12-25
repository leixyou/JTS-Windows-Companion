using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;

namespace JTS.WindowsCompanion.LanRelay.Tests;

public sealed class LanTlsAndAdmissionStoreTests : IDisposable
{
    private readonly DirectoryInfo _tempDir = Directory.CreateTempSubdirectory("jts-lan-stores-tests-");

    [Fact]
    public void TlsCertificateStoreGeneratesSealsReloadsAndAutoRotatesBeforeExpiry()
    {
        var clock = new FakeTimeProvider();
        var protector = new TestAeadPayloadProtector();
        var path = Path.Combine(_tempDir.FullName, LanTlsCertificateStore.DefaultFileName);

        string initialThumbprint;
        using (var store1 = new LanTlsCertificateStore(path, protector, clock))
        {
            var cert = store1.GetOrCreateServerCertificate(
                additionalIpAddresses: [IPAddress.Parse("192.168.50.10")],
                additionalDnsNames: ["win-desktop.local"]);

            Assert.True(cert.HasPrivateKey);
            using var key = cert.GetECDsaPublicKey();
            Assert.NotNull(key);
            Assert.Equal(256, key!.KeySize);
            initialThumbprint = cert.Thumbprint;

            var sanExt = cert.Extensions["2.5.29.17"];
            Assert.NotNull(sanExt);
            var formattedSan = sanExt!.Format(multiLine: true);
            Assert.Contains("192.168.50.10", formattedSan, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("localhost", formattedSan, StringComparison.OrdinalIgnoreCase);
        }

        // Reloading from sealed disk returns exact same certificate
        using (var store2 = new LanTlsCertificateStore(path, protector, clock))
        {
            var reloaded = store2.GetOrCreateServerCertificate();
            Assert.Equal(initialThumbprint, reloaded.Thumbprint);

            // Advancing within 30 days of 397-day expiry triggers automatic rotation
            clock.Advance(TimeSpan.FromDays(370));
            var rotated = store2.GetOrCreateServerCertificate();
            Assert.NotEqual(initialThumbprint, rotated.Thumbprint);
        }

        // Tampering with lan-outer-tls.sealed fails closed rather than silently regenerating
        var tampered = File.ReadAllBytes(path);
        tampered[^1] ^= 0xFF;
        File.WriteAllBytes(path, tampered);

        using var storeCorrupt = new LanTlsCertificateStore(path, protector, clock);
        var ex = Assert.Throws<LanRelayException>(() => storeCorrupt.GetOrCreateServerCertificate());
        Assert.Equal("LAN_TLS_STORE_CORRUPT", ex.Code);
    }

    [Fact]
    public void AdmissionStorePersistsPreAdmittedControllersAndEnforcesQuarantinedPairingWindowRules()
    {
        var clock = new FakeTimeProvider();
        var protector = new TestAeadPayloadProtector();
        var path = Path.Combine(_tempDir.FullName, LanControllerAdmissionStore.DefaultFileName);

        using var controllerA = new TestEndpointFixture("mac-a");
        using var controllerB = new TestEndpointFixture("mac-b");
        using var wrongController = new TestEndpointFixture("mac-wrong");
        using var companion = new TestEndpointFixture("win-local");

        using (var store = new LanControllerAdmissionStore(path, protector, clock))
        {
            // Duration > 15 min or <= 0 fails closed
            Assert.Throws<LanRelayException>(() => store.EnablePairingWindow(TimeSpan.Zero));
            Assert.Throws<LanRelayException>(() => store.EnablePairingWindow(TimeSpan.FromMinutes(16)));

            // Pre-admit controllerA
            var admittedId = store.AdmitController(controllerA.SpkiBase64, companion.DeviceId);
            Assert.Equal(controllerA.DeviceId, admittedId);
            Assert.True(store.IsAdmittedController(controllerA.DeviceId));
            Assert.True(store.HasPeerEdge(controllerA.DeviceId, companion.DeviceId));

            // Outside Pairing Window, unknown controllerB cannot request any challenge
            Assert.False(store.CanIssueChallenge(controllerB.DeviceId, "enrollment"));
            Assert.False(store.CanIssueChallenge(controllerB.DeviceId, "devices"));

            // Open 5-minute Pairing Window: unknown controllerB can ONLY request "enrollment" challenge
            _ = store.EnablePairingWindow(TimeSpan.FromMinutes(5));
            Assert.True(store.IsPairingWindowActive);
            Assert.True(store.CanIssueChallenge(controllerB.DeviceId, "enrollment"));
            Assert.False(store.CanIssueChallenge(controllerB.DeviceId, "devices"));
            Assert.False(store.CanIssueChallenge(controllerB.DeviceId, "sessions"));

            // Stage valid Auth V2 create signature for controllerB
            var invValid = Guid.NewGuid();
            var transcriptValid = LanChallengeService.BuildAuthV2Transcript(
                "https://192.168.1.10:8443",
                controllerB.DeviceId,
                "enrollment",
                "challenge-1",
                Convert.ToBase64String(new byte[32]),
                LanRelayWire.Sha256Hex(Encoding.UTF8.GetBytes("{\"action\":\"create\"}")));
            var sigValid = controllerB.SignP1363(transcriptValid);
            store.StageQuarantinedInvitation(invValid, controllerB.DeviceId, transcriptValid, sigValid, clock.GetUtcNow().AddMinutes(10));

            // Supplying mismatched SPKI fails closed with LAN_QUARANTINE_IDENTITY_MISMATCH
            var mismatchEx = Assert.Throws<LanRelayException>(() => store.PromoteQuarantinedController(invValid, wrongController.SpkiBase64));
            Assert.Equal("LAN_QUARANTINE_IDENTITY_MISMATCH", mismatchEx.Code);
            Assert.False(store.IsAdmittedController(controllerB.DeviceId));

            // Supplying genuine SPKI verifies SHA256(SPKI) == deviceId AND verifies saved Auth V2 signature!
            var promotedId = store.PromoteQuarantinedController(invValid, controllerB.SpkiBase64);
            Assert.Equal(controllerB.DeviceId, promotedId);
            Assert.True(store.IsAdmittedController(controllerB.DeviceId));

            // Forged Auth V2 signature during Pairing Window is rejected & evicted upon promotion
            using var victimMac = new TestEndpointFixture("mac-victim");
            var invForged = Guid.NewGuid();
            var forgedSig = new byte[64];
            RandomNumberGenerator.Fill(forgedSig);
            store.StageQuarantinedInvitation(invForged, victimMac.DeviceId, transcriptValid, forgedSig, clock.GetUtcNow().AddMinutes(10));

            var forgedEx = Assert.Throws<LanRelayException>(() => store.PromoteQuarantinedController(invForged, victimMac.SpkiBase64));
            Assert.Equal("LAN_QUARANTINE_SIGNATURE_INVALID", forgedEx.Code);
            Assert.False(store.IsAdmittedController(victimMac.DeviceId));
            Assert.False(store.IsQuarantinedInvitation(invForged));
        }

        // Reload store: both controllerA and promoted controllerB persist, while Pairing Window is closed on restart
        using (var reloaded = new LanControllerAdmissionStore(path, protector, clock))
        {
            Assert.False(reloaded.IsPairingWindowActive);
            Assert.True(reloaded.IsAdmittedController(controllerA.DeviceId));
            Assert.True(reloaded.IsAdmittedController(controllerB.DeviceId));
            Assert.True(reloaded.HasPeerEdge(controllerA.DeviceId, companion.DeviceId));
        }
    }

    [Fact]
    public void VerifiesOfficialSecurityV2CryptographicFixtures()
    {
        // Exact test vectors from Protocols/JTSRelay/2.0.0-security.1/security-v2/fixtures/
        const string controllerSpkiB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";
        const string peerSpkiB64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI/EdmmXgHd1UQ247QQCk9msafdDDbun2t5jzpgimeBLedInhz0Q==";
        const string expectedControllerId = "5cd252fb0ce8932436faf8ccd1040981b89ee4ad6b9fe9e2a2b7e71aacb27cd3";
        const string expectedPeerId = "dc0ce633dbcc913dafafa4b89ac44d8ce683fdfc3f60c8bdf21213b9f2b534ba";

        Assert.Equal(expectedControllerId, LanRelayWire.ValidateAndComputeP256SpkiDeviceId(controllerSpkiB64, out var controllerSpki));
        Assert.Equal(expectedPeerId, LanRelayWire.ValidateAndComputeP256SpkiDeviceId(peerSpkiB64, out var peerSpki));

        // 1. auth-v2.json
        var authPayload = LanRelayWire.DecodeCanonicalBase64("eyJhY3Rpb24iOiJzdGF0dXMiLCJpbnZpdGF0aW9uSWQiOiIxMTExMTExMS0xMTExLTQxMTEtODExMS0xMTExMTExMTExMTEifQ==", 1024);
        var authTranscript = LanChallengeService.BuildAuthV2Transcript(
            "https://relay.example.test:9443",
            expectedControllerId,
            "enrollment",
            "6a99e63c-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            LanRelayWire.Sha256Hex(authPayload));
        Assert.Equal(
            "SlRTLVJFTEFZLUFVVEgtVjIKaHR0cHM6Ly9yZWxheS5leGFtcGxlLnRlc3Q6OTQ0Mwo1Y2QyNTJmYjBjZTg5MzI0MzZmYWY4Y2NkMTA0MDk4MWI4OWVlNGFkNmI5ZmU5ZTJhMmI3ZTcxYWFjYjI3Y2QzCmVucm9sbG1lbnQKNmE5OWU2M2MtYWFhYS00YWFhLThhYWEtYWFhYWFhYWFhYWFhCkFBRUNBd1FGQmdjSUNRb0xEQTBPRHhBUkVoTVVGUllYR0JrYUd4d2RIaDg9CjVjYTkyNGU0ZGMxYjgyMzkyMmUxZDVmZWM0YWMzNDk0ZWZkNTgxZDBiNWFhYjMxODk0ZTUxYTUyNmI2ZTJjYzM=",
            Convert.ToBase64String(authTranscript));
        var authSig = LanRelayWire.DecodeCanonicalBase64Exact("gHfCpJMiD+zRPhx9OH9L+HAqKnLQ0rZnG8LRIkhxEo3iHXDVq6V9q02QGlG6CHiWDuoGgEo686mQzfTUBIygVg==", 64);
        Assert.True(LanRelayWire.VerifyP256Signature(controllerSpki, authTranscript, authSig));

        // 2. confirmation-v2.json
        var confirmModel = new LanStoredConfirmation(
            Version: 2,
            RelayOrigin: "https://relay.example.test:9443",
            InvitationId: "11111111-1111-4111-8111-111111111111",
            ControllerDeviceId: expectedControllerId,
            PeerDeviceId: expectedPeerId,
            ClaimHash: "bdc43e1a43e53ddae4ab88cd68ae3a05a5bffdd1959695d1de6779887f720655",
            ConfirmedAtUnixSeconds: 1790467500,
            ExpiresAtUnixSeconds: 1790469000,
            SignatureBase64: "dmhpVCJxSG8uaDJvxHOWm24oHQcG6IzkUoh5p8GfB+rQuITIWPiogCk/6L2D50lYSeJarX2chbxR6orLhFVkNw==");
        var confirmTranscript = LanEnrollmentRegistry.BuildConfirmationTranscript(confirmModel);
        Assert.True(LanRelayWire.VerifyP256Signature(controllerSpki, confirmTranscript, LanRelayWire.DecodeCanonicalBase64Exact(confirmModel.SignatureBase64, 64)));

        // 3. revocation-v2.json
        var revokeReq = new LanRevocationRequestModel(
            Version: 2,
            RevocationId: "66666666-6666-4666-8666-666666666666",
            RelayOrigin: "https://relay.example.test:9443",
            ControllerDeviceId: expectedControllerId,
            PeerDeviceId: expectedPeerId,
            PairingId: "22222222-2222-4222-8222-222222222222",
            GrantId: "33333333-3333-4333-8333-333333333333",
            FileGrantId: "44444444-4444-4444-8444-444444444444",
            RdpGrantId: "55555555-5555-4555-8555-555555555555",
            RequestedAtUnixSeconds: 1790467600,
            SignatureBase64: "TYjcH749Gl/6RF56Is4ez0Vw7qC/J+6vuMflwdRmoZ7Q3fscd8iCOElZQ8KgsuXus0eD0+CUp8nxObU8OxCoZA==");
        var revokeReqTranscript = LanEnrollmentRegistry.BuildRevocationRequestTranscript(revokeReq);
        var revokeReqSig = LanRelayWire.DecodeCanonicalBase64Exact(revokeReq.SignatureBase64, 64);
        Assert.True(LanRelayWire.VerifyP256Signature(controllerSpki, revokeReqTranscript, revokeReqSig));
        var computedReqHash = LanRelayWire.Sha256Hex([.. revokeReqTranscript, .. revokeReqSig]);
        Assert.Equal("d9a1a1b40a18fa1c0c49617022a340f5e5e7207f47ecc2476a83681b9698429b", computedReqHash);

        var revokeReceipt = new LanRevocationReceiptModel(
            Version: 2,
            RevocationId: "66666666-6666-4666-8666-666666666666",
            RequestHash: computedReqHash,
            ControllerDeviceId: expectedControllerId,
            PeerDeviceId: expectedPeerId,
            RevokedAtUnixSeconds: 1790467601,
            SignatureBase64: "4I31a8ytPJVJhF9IBl2+14bkkPT09stD6aJVAetR8OWrCjpszsV495UwlRKRRmgLdjD8Rf1DsqRE7KwU4rNyxw==");
        var revokeReceiptTranscript = LanEnrollmentRegistry.BuildRevocationReceiptTranscript(revokeReceipt);
        Assert.True(LanRelayWire.VerifyP256Signature(peerSpki, revokeReceiptTranscript, LanRelayWire.DecodeCanonicalBase64Exact(revokeReceipt.SignatureBase64, 64)));
    }

    public void Dispose()
    {
        try { _tempDir.Delete(recursive: true); } catch { }
    }
}
