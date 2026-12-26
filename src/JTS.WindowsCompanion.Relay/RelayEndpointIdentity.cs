using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace JTS.WindowsCompanion.Relay;

/// <summary>An already enrolled identity. This type does not create keys, pair devices or modify certificate stores.</summary>
public sealed class RelayEndpointIdentity
{
    private readonly object _signingGate = new();
    internal X509Certificate2 Certificate { get; }
    public string DeviceId { get; }

    /// <remarks>The caller owns the certificate and must keep it alive until all connections finish.</remarks>
    public RelayEndpointIdentity(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        if (!certificate.HasPrivateKey) throw new ArgumentException("An enrolled private identity is required.", nameof(certificate));
        Certificate = certificate;
        DeviceId = CertificateDeviceId(certificate);
    }

    internal byte[] Sign(ReadOnlySpan<byte> data)
    {
        lock (_signingGate)
        {
            using var key = Certificate.GetECDsaPrivateKey()
                ?? throw new RelayProtocolException("RELAY_IDENTITY_INVALID");
            return key.SignData(data, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
    }

    /// <summary>Proof of possession for one exact enrollment claim; no private material is exported.</summary>
    public byte[] SignEnrollmentTranscript(ReadOnlySpan<byte> transcript)
    {
        if (transcript.Length is < 100 or > 512) throw new RelayProtocolException("ENROLLMENT_TRANSCRIPT_INVALID");
        var fields = System.Text.Encoding.UTF8.GetString(transcript).Split('\n');
        if (fields.Length != 6 || fields[0] != "JTS-PAIR-1" || !Guid.TryParseExact(fields[1], "D", out var id)
            || id == Guid.Empty || id.ToString("D") != fields[1] || fields.Skip(2).Any(f => !RelayWire.IsDeviceId(f)))
            throw new RelayProtocolException("ENROLLMENT_TRANSCRIPT_INVALID");
        return Sign(transcript);
    }

    /// <summary>Signs an exact, durable revocation completion. Does not expose a general signing RPC.</summary>
    public byte[] SignRevocationReceipt(ReadOnlySpan<byte> transcript)
    {
        if (transcript.Length is < 100 or > 512) throw new RelayProtocolException("REVOCATION_TRANSCRIPT_INVALID");
        var f = System.Text.Encoding.UTF8.GetString(transcript).Split('\n');
        if (f.Length != 6 || f[0] != "JTS-PAIR-REVOKED-2" || !Guid.TryParseExact(f[1], "D", out var id)
            || id == Guid.Empty || id.ToString("D") != f[1] || f.Skip(2).Take(3).Any(s => !RelayWire.IsDeviceId(s))
            || f[4] != DeviceId || !long.TryParse(f[5], out var seconds) || seconds is < 1 or > 253402300799)
            throw new RelayProtocolException("REVOCATION_TRANSCRIPT_INVALID");
        return Sign(transcript);
    }

    /// <summary>Signs an exact, durably committed desktop-v1 grant sidecar acknowledgement. Never a general signing oracle.</summary>
    public byte[] SignDesktopGrantAcknowledgement(ReadOnlySpan<byte> transcript)
    {
        if (transcript.Length is < 350 or > 512) throw new RelayProtocolException("DESKTOP_GRANT_ACK_TRANSCRIPT_INVALID");
        string text;
        try { text = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(transcript); }
        catch (ArgumentException) { throw new RelayProtocolException("DESKTOP_GRANT_ACK_TRANSCRIPT_INVALID"); }
        var f = text.Split('\n');
        if (f.Length != 9
            || f[0] != "jts-desktop-grant-ack-v1"
            || f[1] != "1"
            || !IsCanonicalNonZeroUuid(f[2])
            || !IsCanonicalNonZeroUuid(f[3])
            || f[2] == f[3]
            || !RelayWire.IsDeviceId(f[4])
            || f[5] != DeviceId
            || !RelayWire.IsDeviceId(f[6])
            || f[6] == DeviceId
            || !RelayWire.IsDeviceId(f[7])
            || !long.TryParse(f[8], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var committedAt)
            || committedAt is < 1 or > 253402300799
            || committedAt.ToString(System.Globalization.CultureInfo.InvariantCulture) != f[8])
        {
            throw new RelayProtocolException("DESKTOP_GRANT_ACK_TRANSCRIPT_INVALID");
        }
        return Sign(transcript);
    }

    /// <summary>Signs an exact, durably committed LAN direct enrollment acknowledgement (`jts-direct-enroll-ack-v1`). Never a general signing oracle.</summary>
    public byte[] SignDirectEnrollmentAcknowledgement(ReadOnlySpan<byte> transcript)
    {
        if (transcript.Length is < 340 or > 512)
            throw new RelayProtocolException("DIRECT_ENROLL_ACK_TRANSCRIPT_INVALID");

        string text;
        try { text = new System.Text.UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(transcript); }
        catch (ArgumentException) { throw new RelayProtocolException("DIRECT_ENROLL_ACK_TRANSCRIPT_INVALID"); }

        var f = text.Split('\n');
        if (f.Length != 11
            || f[0] != "jts-direct-enroll-ack-v1"
            || f[1] != "1"
            || !IsCanonicalNonZeroUuid(f[2])
            || f[3] != DeviceId
            || !RelayWire.IsDeviceId(f[4])
            || f[4] == DeviceId
            || !IsCanonicalNonZeroUuid(f[5])
            || !IsCanonicalNonZeroUuid(f[6])
            || !IsCanonicalNonZeroUuid(f[7])
            || !IsCanonicalNonZeroUuid(f[8])
            || new HashSet<string>(StringComparer.Ordinal) { f[5], f[6], f[7], f[8] }.Count != 4
            || !TryParseCanonicalUnixSeconds(f[9], out var boundAt)
            || !TryParseCanonicalUnixSeconds(f[10], out var expiresAt)
            || expiresAt <= boundAt)
        {
            throw new RelayProtocolException("DIRECT_ENROLL_ACK_TRANSCRIPT_INVALID");
        }

        return Sign(transcript);
    }

    private static bool TryParseCanonicalUnixSeconds(string value, out long seconds)
    {
        if (long.TryParse(value, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out seconds)
            && seconds is >= 1 and <= 253_402_300_799L
            && seconds.ToString(System.Globalization.CultureInfo.InvariantCulture) == value)
        {
            return true;
        }

        seconds = 0;
        return false;
    }

    private static bool IsCanonicalNonZeroUuid(string value)
        => Guid.TryParseExact(value, "D", out var id) && id != Guid.Empty && id.ToString("D") == value;

    internal static string CertificateDeviceId(X509Certificate2 certificate)
    {
        using var key = certificate.GetECDsaPublicKey()
            ?? throw new RelayProtocolException("RELAY_IDENTITY_INVALID");
        var parameters = key.ExportParameters(false);
        if (parameters.Curve.Oid.Value != "1.2.840.10045.3.1.7")
            throw new RelayProtocolException("RELAY_IDENTITY_INVALID");
        return RelayWire.Hash(key.ExportSubjectPublicKeyInfo());
    }
}
