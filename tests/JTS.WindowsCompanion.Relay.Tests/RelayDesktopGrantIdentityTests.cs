using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Xunit;

namespace JTS.WindowsCompanion.Relay.Tests;

public sealed class RelayDesktopGrantIdentityTests
{
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Protocols", "JTSRelay", "3.0.0-desktop.3", "desktop-v1", "fixtures", "desktop-grant.json")))
            dir = dir.Parent;
        return dir?.FullName ?? throw new DirectoryNotFoundException("Could not locate repository root.");
    }

    private static X509Certificate2 CreateCertificateFromScalar(byte scalar, string expectedSpkiBase64)
    {
        var spki = Convert.FromBase64String(expectedSpkiBase64);
        using var pub = ECDsa.Create();
        pub.ImportSubjectPublicKeyInfo(spki, out _);
        var pubParams = pub.ExportParameters(false);

        var d = new byte[32];
        d[31] = scalar;
        using var key = ECDsa.Create(new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            D = d,
            Q = pubParams.Q,
        });

        var req = new CertificateRequest("CN=JTS desktop-v1 fixture scalar", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        if (!OperatingSystem.IsWindows())
            return cert;

        using (cert)
        {
            var pfx = cert.Export(X509ContentType.Pkcs12);
            try { return new X509Certificate2(pfx, (string?)null, X509KeyStorageFlags.UserKeySet); }
            finally { CryptographicOperations.ZeroMemory(pfx); }
        }
    }

    [Fact]
    public void SignDesktopGrantAcknowledgementVerifiesAgainstProtocolFixtureIdentity()
    {
        var fixturePath = Path.Combine(FindRepoRoot(), "Protocols", "JTSRelay", "3.0.0-desktop.3", "desktop-v1", "fixtures", "desktop-grant.json");
        using var doc = JsonDocument.Parse(File.ReadAllBytes(fixturePath));
        var root = doc.RootElement;
        var companionSpkiBase64 = root.GetProperty("companionSpkiBase64").GetString()!;
        var ackTranscript = Convert.FromBase64String(root.GetProperty("ackTranscriptBase64").GetString()!);
        var ackNode = root.GetProperty("acknowledgement");

        using var companionCert = CreateCertificateFromScalar(2, companionSpkiBase64);
        var identity = new RelayEndpointIdentity(companionCert);
        Assert.Equal(ackNode.GetProperty("companionDeviceId").GetString(), identity.DeviceId);

        var signature = identity.SignDesktopGrantAcknowledgement(ackTranscript);
        Assert.Equal(64, signature.Length);

        using var verifier = ECDsa.Create();
        verifier.ImportSubjectPublicKeyInfo(Convert.FromBase64String(companionSpkiBase64), out _);
        Assert.True(verifier.VerifyData(
            ackTranscript,
            Convert.FromBase64String(ackNode.GetProperty("signatureBase64").GetString()!),
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
        Assert.True(verifier.VerifyData(
            ackTranscript,
            signature,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
    }

    [Theory]
    [InlineData("wrong-domain")]
    [InlineData("wrong-version")]
    [InlineData("trailing-lf")]
    [InlineData("same-uuids")]
    [InlineData("wrong-companion")]
    [InlineData("same-devices")]
    [InlineData("bad-timestamp")]
    public void SignDesktopGrantAcknowledgementEnforcesDomainSeparationAndFieldBounds(string mutation)
    {
        using var cert = TransportFixture.Certificate("companion-ack-signer");
        var identity = new RelayEndpointIdentity(cert);
        var desktopGrantId = "32345678-1234-4abc-8def-123456789abc";
        var pairingId = "12345678-1234-4abc-8def-123456789abc";
        var target = new string('a', 64);
        var controller = new string('c', 64);
        var proofHash = new string('d', 64);

        var lines = new[]
        {
            mutation == "wrong-domain" ? "JTS-PAIR-REVOKED-2" : "jts-desktop-grant-ack-v1",
            mutation == "wrong-version" ? "2" : "1",
            desktopGrantId,
            mutation == "same-uuids" ? desktopGrantId : pairingId,
            target,
            mutation == "wrong-companion" ? new string('e', 64) : identity.DeviceId,
            mutation == "same-devices" ? identity.DeviceId : controller,
            proofHash,
            mutation == "bad-timestamp" ? "01790899201" : "1790899201",
        };
        var text = string.Join('\n', lines) + (mutation == "trailing-lf" ? "\n" : "");
        var bytes = Encoding.UTF8.GetBytes(text);

        var ex = Assert.Throws<RelayProtocolException>(() => identity.SignDesktopGrantAcknowledgement(bytes));
        Assert.Equal("DESKTOP_GRANT_ACK_TRANSCRIPT_INVALID", ex.Code);
    }
}
