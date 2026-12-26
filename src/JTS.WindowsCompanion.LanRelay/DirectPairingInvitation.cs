using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace JTS.WindowsCompanion.LanRelay;

public static class DirectCompanionLimits
{
    public const ushort DefaultPort = 49872;
    public const string LaneAlpn = "jts-direct-v1";
    public const string EnrollAlpn = "jts-direct-enroll-v1";
    public const string AuthorityOrigin = "direct://local";
    public const byte PreambleVersion = 1;
    public const int PreambleHeaderBytes = 8;
    public const int MaximumPreambleBytes = 1024;
    public const int MaximumEnrollFrameBytes = 16 * 1024;
    public const int MaximumInvitationCodeBytes = 4096;
    public const long DefaultInvitationLifetimeSeconds = 300;
    public const long MaximumUnixSeconds = 253_402_300_799L;

    public static ReadOnlySpan<byte> PreambleMagic => "JTSD"u8;
}

public sealed record DirectEndpoint
{
    public string Host { get; }
    public ushort Port { get; }
    public string CanonicalUrl { get; }

    public DirectEndpoint(string host, ushort port = DirectCompanionLimits.DefaultPort)
    {
        CanonicalUrl = FormatDirectUrl(host, port);
        (Host, Port) = ParseDirectEndpoint(CanonicalUrl);
    }

    public static DirectEndpoint Parse(string urlString)
    {
        var (host, port) = ParseDirectEndpoint(urlString);
        return new DirectEndpoint(host, port);
    }

    public static string FormatDirectUrl(string host, ushort port = DirectCompanionLimits.DefaultPort)
    {
        if (string.IsNullOrEmpty(host) || port == 0)
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);

        var trimmed = host.Trim();
        if (trimmed.Length == 0
            || Encoding.UTF8.GetByteCount(trimmed) > 253
            || trimmed.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c) || c is '\\' or '/' or '@' or '?' or '#'))
        {
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
        }

        string unbracketed;
        if (trimmed.StartsWith('[') || trimmed.EndsWith(']'))
        {
            if (!trimmed.StartsWith('[') || !trimmed.EndsWith(']') || trimmed.Length <= 2)
                throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
            unbracketed = trimmed[1..^1];
        }
        else
        {
            unbracketed = trimmed;
        }

        if (unbracketed.Length == 0)
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);

        var lower = unbracketed.ToLowerInvariant();
        var formattedHost = lower.Contains(':', StringComparison.Ordinal) ? $"[{lower}]" : lower;
        var candidate = string.Create(CultureInfo.InvariantCulture, $"direct://{formattedHost}:{port}");
        _ = ParseDirectEndpoint(candidate);
        return candidate;
    }

    public static (string Host, ushort Port) ParseDirectEndpoint(string raw)
    {
        if (string.IsNullOrEmpty(raw))
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);

        var byteCount = Encoding.UTF8.GetByteCount(raw);
        if (byteCount is < 1 or > 2048
            || raw.Any(static c => char.IsControl(c) || char.IsWhiteSpace(c) || c == '\\'))
        {
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
        }

        const string schemePrefix = "direct://";
        if (!raw.StartsWith(schemePrefix, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);

        var authorityAndRest = raw.AsSpan(schemePrefix.Length);
        if (authorityAndRest.IsEmpty
            || authorityAndRest.IndexOfAny("/?#@".AsSpan()) >= 0)
        {
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
        }

        if (!Uri.TryCreate(raw, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, "direct", StringComparison.Ordinal)
            || uri.UserInfo.Length != 0
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0
            || !string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)
            || uri.Port is < 1 or > 65535)
        {
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
        }

        string cleanHost;
        int portSeparator;
        if (authorityAndRest[0] == '[')
        {
            var closeBracket = authorityAndRest.IndexOf(']');
            if (closeBracket <= 1 || closeBracket + 1 >= authorityAndRest.Length || authorityAndRest[closeBracket + 1] != ':')
                throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);

            cleanHost = authorityAndRest[1..closeBracket].ToString();
            portSeparator = closeBracket + 1;

            var ipCandidate = cleanHost;
            var zoneIndex = cleanHost.IndexOf('%', StringComparison.Ordinal);
            if (zoneIndex >= 0)
            {
                if (zoneIndex == 0 || zoneIndex == cleanHost.Length - 1)
                    throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
                ipCandidate = cleanHost[..zoneIndex];
            }

            if (!IPAddress.TryParse(ipCandidate, out var ipv6) || ipv6.AddressFamily != AddressFamily.InterNetworkV6)
                throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
        }
        else
        {
            portSeparator = authorityAndRest.IndexOf(':');
            if (portSeparator <= 0 || authorityAndRest[(portSeparator + 1)..].Contains(':'))
                throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);

            cleanHost = authorityAndRest[..portSeparator].ToString();
        }

        var portSpan = authorityAndRest[(portSeparator + 1)..];
        if (portSpan.IsEmpty
            || (portSpan.Length > 1 && portSpan[0] == '0')
            || !ushort.TryParse(portSpan, NumberStyles.None, CultureInfo.InvariantCulture, out var parsedPort)
            || parsedPort == 0)
        {
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
        }

        if (cleanHost.Length == 0
            || Encoding.UTF8.GetByteCount(cleanHost) > 253
            || !cleanHost.All(static c => char.IsAsciiLetterOrDigit(c) || c is '.' or ':' or '-' or '_' or '%'))
        {
            throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
        }

        return (cleanHost.ToLowerInvariant(), parsedPort);
    }
}

/// <summary>
/// Short-lived LAN direct pairing invitation generated by Windows Companion (<c>jtswin://pair/...</c>).
/// Encodes alphabetically sorted UTF-8 JSON in unpadded Base64URL and redacts secret material in <see cref="ToString"/>.
/// </summary>
public sealed class DirectPairingInvitation : IEquatable<DirectPairingInvitation>
{
    public const string Prefix = "jtswin://pair/";
    public const int MaximumCodeBytes = DirectCompanionLimits.MaximumInvitationCodeBytes;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly string[] RequiredKeys =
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
    ];

    public int Version { get; }
    public string Name { get; }
    public string Host { get; }
    public ushort Port { get; }
    public string CompanionDeviceId { get; }
    public string CompanionSpkiBase64 { get; }
    public string InvitationId { get; }
    public string SecretBase64 { get; }
    public long ExpiresAtUnixSeconds { get; }
    public bool AllowWindows10TLS12 { get; }

    public Guid InvitationUuid => Guid.ParseExact(InvitationId, "D");
    public DateTimeOffset ExpiresAt => DateTimeOffset.FromUnixTimeSeconds(ExpiresAtUnixSeconds);
    public string DirectUrl { get; }

    public DirectPairingInvitation(
        string name,
        string host,
        string companionDeviceId,
        string companionSpkiBase64,
        string invitationId,
        string secretBase64,
        long expiresAtUnixSeconds,
        ushort port = DirectCompanionLimits.DefaultPort,
        bool allowWindows10TLS12 = false,
        int version = 1)
    {
        Version = version;
        Name = name ?? throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        Host = host ?? throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        Port = port;
        CompanionDeviceId = companionDeviceId ?? throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        CompanionSpkiBase64 = companionSpkiBase64 ?? throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        InvitationId = invitationId ?? throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        SecretBase64 = secretBase64 ?? throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        ExpiresAtUnixSeconds = expiresAtUnixSeconds;
        AllowWindows10TLS12 = allowWindows10TLS12;
        DirectUrl = ValidateCore(now: null);
    }

    public static DirectPairingInvitation Create(
        string name,
        string host,
        string companionDeviceId,
        string companionSpkiBase64,
        ushort port = DirectCompanionLimits.DefaultPort,
        bool allowWindows10TLS12 = false,
        long? expiresAtUnixSeconds = null,
        Guid? invitationId = null,
        ReadOnlySpan<byte> secret = default,
        TimeProvider? clock = null)
    {
        var nowUnix = (clock ?? TimeProvider.System).GetUtcNow().ToUnixTimeSeconds();
        var expiry = expiresAtUnixSeconds ?? (nowUnix + DirectCompanionLimits.DefaultInvitationLifetimeSeconds);
        var id = invitationId ?? Guid.NewGuid();
        if (id == Guid.Empty)
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        byte[] secretBytes;
        if (secret.IsEmpty)
        {
            secretBytes = new byte[32];
            RandomNumberGenerator.Fill(secretBytes);
        }
        else
        {
            if (secret.Length != 32)
                throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
            secretBytes = secret.ToArray();
        }

        try
        {
            var canonicalHost = new DirectEndpoint(host, port).Host;
            return new DirectPairingInvitation(
                name: name,
                host: canonicalHost,
                companionDeviceId: companionDeviceId,
                companionSpkiBase64: companionSpkiBase64,
                invitationId: id.ToString("D"),
                secretBase64: Convert.ToBase64String(secretBytes),
                expiresAtUnixSeconds: expiry,
                port: port,
                allowWindows10TLS12: allowWindows10TLS12,
                version: 1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secretBytes);
        }
    }

    public static DirectPairingInvitation Parse(string code, DateTimeOffset? now = null)
    {
        if (string.IsNullOrWhiteSpace(code))
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        var trimmed = code.Trim();
        if (Encoding.UTF8.GetByteCount(trimmed) > MaximumCodeBytes
            || !trimmed.StartsWith(Prefix, StringComparison.Ordinal))
        {
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        }

        var payloadPart = trimmed[Prefix.Length..];
        var jsonBytes = DecodeBase64UrlUnpaddedVariable(payloadPart, MaximumCodeBytes, "DIRECT_INVITATION_INVALID");
        try
        {
            if (jsonBytes.Length > MaximumCodeBytes)
                throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

            using var doc = LanRelayWire.ParseStrictJson(jsonBytes);
            var root = doc.RootElement;
            LanRelayWire.RequireExactProperties(root, RequiredKeys);

            var version = LanRelayWire.GetRequiredInt32(root, "version");
            if (version != 1)
                throw new LanRelayException("DIRECT_INVITATION_VERSION_UNSUPPORTED", 400);

            var name = GetStrictString(root, "name", 512);
            var host = GetStrictString(root, "host", 255);
            var portInt = LanRelayWire.GetRequiredInt32(root, "port");
            if (portInt is < 1 or > 65535)
                throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

            var companionDeviceId = GetStrictString(root, "companionDeviceId", 64);
            var companionSpkiBase64 = GetStrictString(root, "companionSpkiBase64", 1024);
            var invitationId = GetStrictString(root, "invitationId", 36);
            var secretBase64 = GetStrictString(root, "secretBase64", 128);
            var expiresAt = LanRelayWire.GetRequiredInt64(root, "expiresAtUnixSeconds");
            var allowTls12 = GetRequiredBoolean(root, "allowWindows10TLS12");

            var invitation = new DirectPairingInvitation(
                name: name,
                host: host,
                companionDeviceId: companionDeviceId,
                companionSpkiBase64: companionSpkiBase64,
                invitationId: invitationId,
                secretBase64: secretBase64,
                expiresAtUnixSeconds: expiresAt,
                port: (ushort)portInt,
                allowWindows10TLS12: allowTls12,
                version: version);
            invitation.Validate(now);
            return invitation;
        }
        catch (LanRelayException ex) when (ex.Code != "DIRECT_INVITATION_VERSION_UNSUPPORTED")
        {
            throw new LanRelayException("DIRECT_INVITATION_INVALID", ex, 400);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    public string EncodeCode()
    {
        _ = ValidateCore(now: null);
        var jsonBytes = SerializeSortedUtf8Json();
        try
        {
            var encoded = Prefix + LanRelayWire.EncodeBase64UrlUnpadded(jsonBytes);
            if (Encoding.UTF8.GetByteCount(encoded) > MaximumCodeBytes)
                throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
            return encoded;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(jsonBytes);
        }
    }

    public byte[] SerializeSortedUtf8Json()
    {
        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            // Exact alphabetical order matching Swift JSONEncoder [.sortedKeys, .withoutEscapingSlashes]:
            writer.WriteStartObject();
            writer.WriteBoolean("allowWindows10TLS12", AllowWindows10TLS12);
            writer.WriteString("companionDeviceId", CompanionDeviceId);
            writer.WriteString("companionSpkiBase64", CompanionSpkiBase64);
            writer.WriteNumber("expiresAtUnixSeconds", ExpiresAtUnixSeconds);
            writer.WriteString("host", Host);
            writer.WriteString("invitationId", InvitationId);
            writer.WriteString("name", Name);
            writer.WriteNumber("port", Port);
            writer.WriteString("secretBase64", SecretBase64);
            writer.WriteNumber("version", Version);
            writer.WriteEndObject();
        }
        return buffer.WrittenSpan.ToArray();
    }

    public byte[] DecodeCompanionSpkiBytes()
        => LanRelayWire.DecodeCanonicalBase64(CompanionSpkiBase64, 512, "DIRECT_INVITATION_INVALID");

    public byte[] DecodeSecretBytes()
        => LanRelayWire.DecodeCanonicalBase64Exact(SecretBase64, 32, "DIRECT_INVITATION_INVALID");

    public void Validate(DateTimeOffset? now = null) => _ = ValidateCore(now);

    private string ValidateCore(DateTimeOffset? now)
    {
        if (Version != 1)
            throw new LanRelayException("DIRECT_INVITATION_VERSION_UNSUPPORTED", 400);

        var trimmedName = Name.Trim();
        if (trimmedName.Length == 0
            || !string.Equals(trimmedName, Name, StringComparison.Ordinal)
            || StrictUtf8.GetByteCount(trimmedName) > 128
            || trimmedName.Any(char.IsControl))
        {
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);
        }

        string directUrl;
        try
        {
            directUrl = DirectEndpoint.FormatDirectUrl(Host, Port);
        }
        catch (LanRelayException ex)
        {
            throw new LanRelayException("DIRECT_INVITATION_INVALID", ex, 400);
        }

        if (!LanRelayWire.IsDeviceId(CompanionDeviceId))
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        var derivedDeviceId = ValidateCanonicalP256Spki(CompanionSpkiBase64, "DIRECT_INVITATION_INVALID");
        if (!string.Equals(derivedDeviceId, CompanionDeviceId, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        if (!LanRelayWire.TryParseCanonicalUuid(InvitationId, out _))
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        var secretBytes = LanRelayWire.DecodeCanonicalBase64Exact(SecretBase64, 32, "DIRECT_INVITATION_INVALID");
        CryptographicOperations.ZeroMemory(secretBytes);

        if (ExpiresAtUnixSeconds is < 1 or > DirectCompanionLimits.MaximumUnixSeconds)
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        if (now.HasValue && ExpiresAtUnixSeconds <= now.Value.ToUnixTimeSeconds())
            throw new LanRelayException("DIRECT_INVITATION_EXPIRED", 400);

        return directUrl;
    }

    internal static string ValidateCanonicalP256Spki(string spkiBase64, string errorCode)
    {
        var spkiBytes = LanRelayWire.DecodeCanonicalBase64(spkiBase64, 512, errorCode);
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spkiBytes, out var bytesRead);
            if (bytesRead != spkiBytes.Length || key.KeySize != 256)
                throw new LanRelayException(errorCode, 400);

            var parameters = key.ExportParameters(includePrivateParameters: false);
            if (!string.Equals(parameters.Curve.Oid?.Value, LanRelayWire.P256CurveOid, StringComparison.Ordinal))
                throw new LanRelayException(errorCode, 400);

            var canonical = key.ExportSubjectPublicKeyInfo();
            if (!canonical.AsSpan().SequenceEqual(spkiBytes))
                throw new LanRelayException(errorCode, 400);
        }
        catch (CryptographicException ex)
        {
            throw new LanRelayException(errorCode, ex, 400);
        }

        return LanRelayWire.Sha256Hex(spkiBytes);
    }

    internal static byte[] DecodeBase64UrlUnpaddedVariable(string text, int maxOutputBytes, string errorCode)
    {
        if (string.IsNullOrEmpty(text) || text.Length > maxOutputBytes * 2 + 8)
            throw new LanRelayException(errorCode, 400);

        foreach (var ch in text)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_'))
                throw new LanRelayException(errorCode, 400);
        }

        var padded = text.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            2 => padded + "==",
            3 => padded + "=",
            0 => padded,
            _ => throw new LanRelayException(errorCode, 400),
        };

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(padded);
        }
        catch (FormatException ex)
        {
            throw new LanRelayException(errorCode, ex, 400);
        }

        if (bytes.Length == 0
            || bytes.Length > maxOutputBytes
            || !string.Equals(LanRelayWire.EncodeBase64UrlUnpadded(bytes), text, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new LanRelayException(errorCode, 400);
        }

        return bytes;
    }

    private static string GetStrictString(JsonElement obj, string name, int maxChars)
    {
        if (!obj.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.String)
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        var value = prop.GetString();
        if (string.IsNullOrEmpty(value) || value.Length > maxChars || value.Contains('\0', StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_INVITATION_INVALID", 400);

        return value;
    }

    internal static bool GetRequiredBoolean(JsonElement obj, string name, string errorCode = "DIRECT_INVITATION_INVALID")
    {
        if (!obj.TryGetProperty(name, out var prop)
            || prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new LanRelayException(errorCode, 400);
        }
        return prop.GetBoolean();
    }

    public override string ToString() => "DirectPairingInvitation (secret redacted)";

    public bool Equals(DirectPairingInvitation? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;

        var a = Encoding.UTF8.GetBytes(SecretBase64);
        var b = Encoding.UTF8.GetBytes(other.SecretBase64);
        var secretsEqual = CryptographicOperations.FixedTimeEquals(a, b);
        CryptographicOperations.ZeroMemory(a);
        CryptographicOperations.ZeroMemory(b);

        return secretsEqual
            && Version == other.Version
            && string.Equals(Name, other.Name, StringComparison.Ordinal)
            && string.Equals(Host, other.Host, StringComparison.Ordinal)
            && Port == other.Port
            && string.Equals(CompanionDeviceId, other.CompanionDeviceId, StringComparison.Ordinal)
            && string.Equals(CompanionSpkiBase64, other.CompanionSpkiBase64, StringComparison.Ordinal)
            && string.Equals(InvitationId, other.InvitationId, StringComparison.Ordinal)
            && ExpiresAtUnixSeconds == other.ExpiresAtUnixSeconds
            && AllowWindows10TLS12 == other.AllowWindows10TLS12;
    }

    public override bool Equals(object? obj) => Equals(obj as DirectPairingInvitation);

    public override int GetHashCode()
        => HashCode.Combine(Version, Name, Host, Port, CompanionDeviceId, InvitationId, ExpiresAtUnixSeconds, AllowWindows10TLS12);
}
