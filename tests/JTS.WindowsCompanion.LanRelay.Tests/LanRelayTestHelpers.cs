using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.LanRelay.Tests;

internal sealed class FakeTimeProvider : TimeProvider
{
    private DateTimeOffset _now;

    public FakeTimeProvider(DateTimeOffset? initialUtc = null)
    {
        _now = initialUtc ?? new DateTimeOffset(2026, 12, 25, 16, 0, 0, TimeSpan.Zero);
    }

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan delta) => _now = _now.Add(delta);
}

internal sealed class TestAeadPayloadProtector : ITaskPayloadProtector
{
    private readonly byte[] _masterKey = new byte[32];

    public TestAeadPayloadProtector()
    {
        RandomNumberGenerator.Fill(_masterKey);
    }

    public byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> purpose)
    {
        var output = new byte[12 + plaintext.Length + 16];
        RandomNumberGenerator.Fill(output.AsSpan(0, 12));
        using var aes = new AesGcm(_masterKey, 16);
        aes.Encrypt(
            output.AsSpan(0, 12),
            plaintext,
            output.AsSpan(12, plaintext.Length),
            output.AsSpan(12 + plaintext.Length, 16),
            purpose);
        return output;
    }

    public byte[] Unprotect(ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> purpose)
    {
        if (ciphertext.Length < 28)
            throw new CryptographicException("Ciphertext too short.");

        var clear = new byte[ciphertext.Length - 28];
        using var aes = new AesGcm(_masterKey, 16);
        aes.Decrypt(
            ciphertext[..12],
            ciphertext.Slice(12, clear.Length),
            ciphertext.Slice(12 + clear.Length, 16),
            clear,
            purpose);
        return clear;
    }
}

internal sealed class TestEndpointFixture : IDisposable
{
    public X509Certificate2 Certificate { get; }
    public RelayEndpointIdentity Identity { get; }
    public string SpkiBase64 { get; }
    public byte[] SpkiBytes { get; }
    public string DeviceId => Identity.DeviceId;

    public TestEndpointFixture(string commonName)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        SpkiBytes = key.ExportSubjectPublicKeyInfo();
        SpkiBase64 = Convert.ToBase64String(SpkiBytes);

        var request = new CertificateRequest("CN=" + commonName, key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, critical: true));
        var usages = new OidCollection { new("1.3.6.1.5.5.7.3.1"), new("1.3.6.1.5.5.7.3.2") };
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(usages, critical: true));

        var rawCert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-10), DateTimeOffset.UtcNow.AddHours(4));
        if (!OperatingSystem.IsWindows())
        {
            Certificate = rawCert;
        }
        else
        {
            using (rawCert)
            {
                var pfx = rawCert.Export(X509ContentType.Pkcs12);
                try
                {
                    Certificate = X509CertificateLoader.LoadPkcs12(
                        pfx,
                        password: null,
                        X509KeyStorageFlags.UserKeySet,
                        new Pkcs12LoaderLimits { MaxCertificates = 1, MaxKeys = 1 });
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(pfx);
                }
            }
        }

        Identity = new RelayEndpointIdentity(Certificate);
    }

    public byte[] SignP1363(ReadOnlySpan<byte> transcript)
    {
        using var key = Certificate.GetECDsaPrivateKey()!;
        return key.SignData(transcript, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    }

    public void Dispose() => Certificate.Dispose();
}

internal static class LanTestHttpHelper
{
    public static HttpClient CreateInsecureHttpsClient(Uri baseOrigin)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
        };
        handler.SslOptions.RemoteCertificateValidationCallback = static (_, _, _, _) => true;
        return new HttpClient(handler, disposeHandler: true)
        {
            BaseAddress = baseOrigin,
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    public static async Task<(int StatusCode, JsonDocument Json)> PostJsonAsync(
        HttpClient client,
        string path,
        object payload,
        CancellationToken cancellationToken = default)
    {
        using var response = await client.PostAsJsonAsync(path, payload, cancellationToken);
        var bytes = await response.Content.ReadAsByteArrayAsync(cancellationToken);
        return ((int)response.StatusCode, JsonDocument.Parse(bytes));
    }

    public static async Task<(int StatusCode, JsonDocument Json)> PostAuthenticatedAsync(
        HttpClient client,
        string canonicalOrigin,
        TestEndpointFixture signer,
        string operation,
        object payload,
        byte[]? overrideSignature = null,
        CancellationToken cancellationToken = default)
    {
        var (challengeStatus, challengeDoc) = await PostJsonAsync(
            client,
            "v1/challenges",
            new { deviceId = signer.DeviceId, operation },
            cancellationToken);

        if (challengeStatus != 200)
            return (challengeStatus, challengeDoc);

        using (challengeDoc)
        {
            var challengeId = challengeDoc.RootElement.GetProperty("challengeId").GetString()!;
            var nonceBase64 = challengeDoc.RootElement.GetProperty("nonceBase64").GetString()!;
            var payloadBytes = JsonSerializer.SerializeToUtf8Bytes(payload);
            var payloadHash = LanRelayWire.Sha256Hex(payloadBytes);
            var transcript = Encoding.UTF8.GetBytes(string.Join('\n',
                "JTS-RELAY-AUTH-V2",
                canonicalOrigin,
                signer.DeviceId,
                operation,
                challengeId,
                nonceBase64,
                payloadHash));

            var signature = overrideSignature ?? signer.SignP1363(transcript);
            return await PostJsonAsync(
                client,
                "v1/" + operation,
                new
                {
                    deviceId = signer.DeviceId,
                    challengeId,
                    payloadBase64 = Convert.ToBase64String(payloadBytes),
                    signatureBase64 = Convert.ToBase64String(signature),
                },
                cancellationToken);
        }
    }

    public static (string EnrollmentUri, byte[] Secret, byte[] ClaimToken, string ClaimTokenHash, string OfferBase64) CreateEncryptedEnrollmentOffer(
        string canonicalOrigin,
        Guid invitationId,
        TestEndpointFixture controller,
        DateTimeOffset nowUtc)
    {
        var secret = new byte[32];
        RandomNumberGenerator.Fill(secret);

        var salt = Encoding.UTF8.GetBytes($"JTS-PAIR-1\n{invitationId:D}");
        var claimToken = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.UTF8.GetBytes("relay-claim"));
        var claimTokenHash = LanRelayWire.Sha256Hex(claimToken);

        var requestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            authorizationSource = "ownerDelegated",
            authorizationReference = "device-ai-control-enabled",
            controllerDeviceID = controller.DeviceId,
            controllerSPKIBase64 = controller.SpkiBase64,
            pairingID = Guid.NewGuid().ToString("D"),
            grantID = Guid.NewGuid().ToString("D"),
            fileGrantID = Guid.NewGuid().ToString("D"),
            rdpGrantID = Guid.NewGuid().ToString("D"),
            issuedAtUtc = nowUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            expiresAtUtc = nowUtc.AddMinutes(15).ToString("yyyy-MM-ddTHH:mm:ssZ"),
            allowWindows10TLS12 = true,
        });

        var offerPlaintext = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            relayOrigin = canonicalOrigin,
            requestBase64 = Convert.ToBase64String(requestBytes),
            requestSha256 = LanRelayWire.Sha256Hex(requestBytes),
        });

        var offerKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.UTF8.GetBytes("offer"));
        var offerCombined = new byte[12 + offerPlaintext.Length + 16];
        RandomNumberGenerator.Fill(offerCombined.AsSpan(0, 12));
        using (var aes = new AesGcm(offerKey, 16))
        {
            aes.Encrypt(
                offerCombined.AsSpan(0, 12),
                offerPlaintext,
                offerCombined.AsSpan(12, offerPlaintext.Length),
                offerCombined.AsSpan(12 + offerPlaintext.Length, 16),
                Encoding.UTF8.GetBytes($"JTS-PAIR-1\n{invitationId:D}\noffer"));
        }
        CryptographicOperations.ZeroMemory(offerKey);

        var keyUrl = LanRelayWire.EncodeBase64UrlUnpadded(secret);
        var uri = $"jts-pair://enroll?relay={Uri.EscapeDataString(canonicalOrigin)}&id={invitationId:D}&key={keyUrl}";
        return (uri, secret, claimToken, claimTokenHash, Convert.ToBase64String(offerCombined));
    }
}
