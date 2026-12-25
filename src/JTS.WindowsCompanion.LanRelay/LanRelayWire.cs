using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace JTS.WindowsCompanion.LanRelay;

internal static class LanRelayWire
{
    internal const int MaximumHttpHeaderBytes = 16 * 1024;
    internal const int MaximumHttpBodyBytes = 32 * 1024;
    internal const int MaximumAuthenticatedPayloadBytes = 16 * 1024;
    internal const int MaximumEnrollmentCiphertextBytes = 8 * 1024;
    internal const int MaximumWebSocketChunkBytes = 16 * 1024;
    internal const string P256CurveOid = "1.2.840.10045.3.1.7";

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    internal static bool IsDeviceId(string? value)
        => value is { Length: 64 } && value.All(static c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    internal static bool IsLaneName(string? value)
        => value is "control" or "file" or "rdp" or "desktop";

    internal static bool IsOperationName(string? value)
        => value is "presence" or "devices" or "sessions" or "poll" or "enrollment" or "revocations";

    internal static bool IsTicket(string? value)
        => value is { Length: 43 } && value.All(static c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_');

    internal static bool TryParseCanonicalUuid(string? value, out Guid id)
    {
        if (value is { Length: 36 }
            && Guid.TryParseExact(value, "D", out id)
            && id != Guid.Empty
            && string.Equals(id.ToString("D"), value, StringComparison.Ordinal))
        {
            return true;
        }

        id = Guid.Empty;
        return false;
    }

    internal static Guid ParseCanonicalUuid(string? value, string errorCode = "RELAY_UUID_INVALID")
        => TryParseCanonicalUuid(value, out var id) ? id : throw new LanRelayException(errorCode, 400);

    internal static string Sha256Hex(ReadOnlySpan<byte> bytes)
        => Convert.ToHexStringLower(SHA256.HashData(bytes));

    internal static byte[] DecodeCanonicalBase64(string? text, int maximumBytes, string errorCode = "RELAY_BASE64_INVALID")
    {
        if (string.IsNullOrEmpty(text) || text.Length > maximumBytes * 2 + 8)
            throw new LanRelayException(errorCode, 400);

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(text);
        }
        catch (FormatException)
        {
            throw new LanRelayException(errorCode, 400);
        }

        if (bytes.Length == 0 || bytes.Length > maximumBytes || !string.Equals(Convert.ToBase64String(bytes), text, StringComparison.Ordinal))
            throw new LanRelayException(errorCode, 400);

        return bytes;
    }

    internal static byte[] DecodeCanonicalBase64Exact(string? text, int exactBytes, string errorCode = "RELAY_BASE64_INVALID")
    {
        var bytes = DecodeCanonicalBase64(text, exactBytes, errorCode);
        if (bytes.Length != exactBytes)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new LanRelayException(errorCode, 400);
        }
        return bytes;
    }

    internal static string EncodeBase64UrlUnpadded(ReadOnlySpan<byte> bytes)
        => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    internal static byte[] DecodeCanonicalBase64UrlUnpadded(string? text, int exactBytes, string errorCode = "RELAY_TOKEN_INVALID")
    {
        if (string.IsNullOrEmpty(text) || text.Length > exactBytes * 2 + 8)
            throw new LanRelayException(errorCode, 401);

        foreach (var ch in text)
        {
            if (!char.IsAsciiLetterOrDigit(ch) && ch is not ('-' or '_'))
                throw new LanRelayException(errorCode, 401);
        }

        var padded = text.Replace('-', '+').Replace('_', '/');
        padded = (padded.Length % 4) switch
        {
            2 => padded + "==",
            3 => padded + "=",
            0 => padded,
            _ => throw new LanRelayException(errorCode, 401),
        };

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            throw new LanRelayException(errorCode, 401);
        }

        if (bytes.Length != exactBytes || !string.Equals(EncodeBase64UrlUnpadded(bytes), text, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new LanRelayException(errorCode, 401);
        }

        return bytes;
    }

    internal static string ValidateAndComputeP256SpkiDeviceId(string? spkiBase64, out byte[] spkiBytes, string errorCode = "RELAY_SPKI_INVALID")
    {
        spkiBytes = DecodeCanonicalBase64(spkiBase64, 512, errorCode);
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spkiBytes, out var bytesRead);
            if (bytesRead != spkiBytes.Length || key.KeySize != 256)
                throw new LanRelayException(errorCode, 400);

            var parameters = key.ExportParameters(includePrivateParameters: false);
            if (!string.Equals(parameters.Curve.Oid?.Value, P256CurveOid, StringComparison.Ordinal))
                throw new LanRelayException(errorCode, 400);
        }
        catch (CryptographicException ex)
        {
            throw new LanRelayException(errorCode, ex, 400);
        }

        return Sha256Hex(spkiBytes);
    }

    internal static bool VerifyP256Signature(ReadOnlySpan<byte> spkiBytes, ReadOnlySpan<byte> transcript, ReadOnlySpan<byte> signature64)
    {
        if (signature64.Length != 64 || spkiBytes.IsEmpty || spkiBytes.Length > 512)
            return false;

        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spkiBytes, out var bytesRead);
            if (bytesRead != spkiBytes.Length || key.KeySize != 256)
                return false;

            var parameters = key.ExportParameters(includePrivateParameters: false);
            if (!string.Equals(parameters.Curve.Oid?.Value, P256CurveOid, StringComparison.Ordinal))
                return false;

            return key.VerifyData(transcript, signature64, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    internal static string CanonicalizeOrigin(Uri origin, bool allowLoopbackDevelopmentHttp = false)
    {
        ArgumentNullException.ThrowIfNull(origin);
        return CanonicalizeOrigin(origin.AbsoluteUri, allowLoopbackDevelopmentHttp);
    }

    internal static string CanonicalizeOrigin(string? text, bool allowLoopbackDevelopmentHttp = false)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 2048 || text.Any(char.IsControl))
            throw new LanRelayException("RELAY_ORIGIN_INVALID", 400);

        if (!Uri.TryCreate(text, UriKind.Absolute, out var uri)
            || uri.UserInfo.Length != 0
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0
            || !string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)
            || uri.Host.Length == 0
            || uri.Port is < 1 or > 65535)
        {
            throw new LanRelayException("RELAY_ORIGIN_INVALID", 400);
        }

        var isHttps = string.Equals(uri.Scheme, "https", StringComparison.Ordinal);
        var isAllowedLoopbackHttp = allowLoopbackDevelopmentHttp
            && string.Equals(uri.Scheme, "http", StringComparison.Ordinal)
            && IPAddress.TryParse(uri.Host, out var ip)
            && IPAddress.IsLoopback(ip);

        if (!isHttps && !isAllowedLoopbackHttp)
            throw new LanRelayException("RELAY_ORIGIN_INVALID", 400);

        var normalized = uri.GetLeftPart(UriPartial.Authority).ToLowerInvariant();
        if (!string.Equals(text, normalized, StringComparison.Ordinal)
            && !string.Equals(text, normalized + "/", StringComparison.Ordinal))
        {
            throw new LanRelayException("RELAY_ORIGIN_INVALID", 400);
        }

        return normalized;
    }

    internal static JsonDocument ParseStrictJson(ReadOnlyMemory<byte> utf8Bytes, int maxDepth = 8)
    {
        var span = utf8Bytes.Span;
        if (span.IsEmpty)
            throw new LanRelayException("RELAY_JSON_INVALID", 400);

        if (span.Length >= 3 && span[0] == 0xEF && span[1] == 0xBB && span[2] == 0xBF)
            throw new LanRelayException("RELAY_JSON_BOM_REJECTED", 400);

        try
        {
            _ = StrictUtf8.GetCharCount(span);
            var document = JsonDocument.Parse(utf8Bytes, new JsonDocumentOptions
            {
                MaxDepth = maxDepth,
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
            });
            try
            {
                RejectDuplicateProperties(document.RootElement);
                return document;
            }
            catch
            {
                document.Dispose();
                throw;
            }
        }
        catch (Exception ex) when (ex is JsonException or DecoderFallbackException)
        {
            throw new LanRelayException("RELAY_JSON_INVALID", ex, 400);
        }
    }

    internal static void RequireExactProperties(JsonElement element, params ReadOnlySpan<string> expected)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new LanRelayException("RELAY_JSON_OBJECT_REQUIRED", 400);

        var remaining = new HashSet<string>(StringComparer.Ordinal);
        foreach (var name in expected)
            remaining.Add(name);

        foreach (var prop in element.EnumerateObject())
        {
            if (!remaining.Remove(prop.Name))
                throw new LanRelayException("RELAY_JSON_FIELD_UNEXPECTED", 400);
        }

        if (remaining.Count != 0)
            throw new LanRelayException("RELAY_JSON_FIELD_MISSING", 400);
    }

    internal static string GetRequiredString(JsonElement obj, string name, int maxLength, bool allowEmpty = false)
    {
        if (!obj.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.String)
            throw new LanRelayException("RELAY_JSON_FIELD_INVALID", 400);

        var text = prop.GetString();
        if (text is null
            || (!allowEmpty && text.Length == 0)
            || text.Length > maxLength
            || text.Contains('\0', StringComparison.Ordinal))
        {
            throw new LanRelayException("RELAY_JSON_FIELD_INVALID", 400);
        }

        return text;
    }

    internal static long GetRequiredInt64(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt64(out var value))
            throw new LanRelayException("RELAY_JSON_FIELD_INVALID", 400);

        return value;
    }

    internal static int GetRequiredInt32(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var prop) || prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt32(out var value))
            throw new LanRelayException("RELAY_JSON_FIELD_INVALID", 400);

        return value;
    }

    private static void RejectDuplicateProperties(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var prop in element.EnumerateObject())
            {
                if (!seen.Add(prop.Name))
                    throw new JsonException("Duplicate JSON property.");
                RejectDuplicateProperties(prop.Value);
            }
        }
        else if (element.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in element.EnumerateArray())
                RejectDuplicateProperties(item);
        }
    }
}
