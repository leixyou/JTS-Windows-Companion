using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Security;

namespace JTS.WindowsCompanion.Updates;

public static class SelfUpdateErrorCodes
{
    public const string TrustKeyMissing = "UPDATE_TRUST_KEY_MISSING";
    public const string ManifestInvalid = "UPDATE_MANIFEST_INVALID";
    public const string SignatureInvalid = "UPDATE_SIGNATURE_INVALID";
    public const string RepositoryMismatch = "UPDATE_REPOSITORY_MISMATCH";
    public const string RollbackRejected = "UPDATE_ROLLBACK_REJECTED";
    public const string AlreadyCurrent = "UPDATE_ALREADY_CURRENT";
    public const string MinimumVersionRequired = "UPDATE_MINIMUM_VERSION_REQUIRED";
    public const string UrlRejected = "UPDATE_URL_REJECTED";
    public const string NetworkUnavailable = "UPDATE_NETWORK_UNAVAILABLE";
    public const string ReleaseNotFound = "UPDATE_RELEASE_NOT_FOUND";
    public const string AssetNotFound = "UPDATE_ASSET_NOT_FOUND";
    public const string AssetHashMismatch = "UPDATE_ASSET_HASH_MISMATCH";
    public const string ArchiveInvalid = "UPDATE_ARCHIVE_INVALID";
    public const string InProgress = "UPDATE_IN_PROGRESS";
    public const string LaunchFailed = "UPDATE_LAUNCH_FAILED";
    public const string ApplyFailed = "UPDATE_APPLY_FAILED";
    public const string RolledBack = "UPDATE_ROLLED_BACK";
    public const string Unavailable = "UPDATE_UNAVAILABLE";

    public static bool IsValidCode(string? code)
        => code is { Length: >= 1 and <= 64 }
            && code.All(static c => c is (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '_');

    public static string Sanitize(string? code, string fallback = ApplyFailed)
        => IsValidCode(code) ? code! : fallback;
}

public sealed class SelfUpdateException(string code, string? message = null, Exception? innerException = null)
    : IOException(message ?? code, innerException)
{
    public string Code { get; } = SelfUpdateErrorCodes.Sanitize(code);
}

public sealed record SignedUpdateManifest(
    int SchemaVersion,
    string Repository,
    string ReleaseId,
    string Version,
    long Sequence,
    DateTimeOffset PublishedAt,
    string AssetName,
    string AssetSha256,
    long AssetSize,
    long MinimumCurrentSequence,
    string PayloadSha256)
{
    public bool IsNewerThan(long currentSequence, string? currentReleaseId)
    {
        if (currentSequence < 0)
            return false;
        if (!string.IsNullOrEmpty(currentReleaseId)
            && string.Equals(ReleaseId, currentReleaseId, StringComparison.Ordinal))
        {
            return false;
        }
        return Sequence > currentSequence;
    }

    public void ValidateUpgradeTarget(long currentSequence, string? currentReleaseId)
    {
        if (currentSequence < 0)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Current sequence cannot be negative.");
        if (!string.IsNullOrEmpty(currentReleaseId)
            && string.Equals(ReleaseId, currentReleaseId, StringComparison.Ordinal))
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.AlreadyCurrent, "Installed release already matches target releaseId.");
        }
        if (Sequence == currentSequence)
            throw new SelfUpdateException(SelfUpdateErrorCodes.AlreadyCurrent, "Installed sequence already matches target sequence.");
        if (Sequence < currentSequence)
            throw new SelfUpdateException(SelfUpdateErrorCodes.RollbackRejected, "Refusing downgrade to an older update sequence.");
        if (currentSequence < MinimumCurrentSequence)
            throw new SelfUpdateException(SelfUpdateErrorCodes.MinimumVersionRequired, "Current version is below minimumCurrentSequence.");
    }
}

/// <summary>
/// Authenticates GitHub Release update manifests using the compiled-in P-256 release public key
/// and enforces strict repository, host allowlist, and anti-rollback invariants.
/// </summary>
public static class UpdateManifestTrust
{
    public const string OfficialRepository = "leixyou/JTS-Windows-Companion";
    public const int CurrentSchemaVersion = 1;
    public const int MaximumEnvelopeBytes = 64 * 1024;
    public const long MaximumAssetBytes = 512L * 1024 * 1024;
    public const string UpdateManifestSuffix = "-update.json";
    public static readonly Uri LatestReleaseApiUri = new($"https://api.github.com/repos/{OfficialRepository}/releases/latest");

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    private static readonly HashSet<string> AllowedCdnHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    };

    public static SignedUpdateManifest VerifyUsingEmbeddedKey(byte[] envelope, string expectedRepository = OfficialRepository)
    {
        if (!ReleaseManifestTrust.HasEmbeddedPublicKey)
            throw new SelfUpdateException(SelfUpdateErrorCodes.TrustKeyMissing, "This build has no embedded Companion release trust key.");
        return Verify(envelope, ReleaseManifestTrust.ReadEmbeddedPublicKeyPem(), expectedRepository);
    }

    public static SignedUpdateManifest Verify(byte[] envelope, string publicKeyPem, string expectedRepository = OfficialRepository)
    {
        if (envelope is null || envelope.Length is <= 0 or > MaximumEnvelopeBytes)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update manifest size is out of bounds.");
        if (string.IsNullOrWhiteSpace(expectedRepository))
            throw new SelfUpdateException(SelfUpdateErrorCodes.RepositoryMismatch, "Expected repository is required.");

        byte[] payload;
        byte[] signature;
        try
        {
            using var outer = ParseStrictJson(envelope);
            RequireExactProperties(outer.RootElement, "payload", "signature");
            payload = DecodeCanonicalBase64(outer.RootElement.GetProperty("payload"));
            signature = DecodeCanonicalBase64(outer.RootElement.GetProperty("signature"));
        }
        catch (SelfUpdateException)
        {
            throw;
        }
        catch (Exception error) when (error is JsonException or FormatException or InvalidOperationException or ArgumentException or DecoderFallbackException)
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update manifest envelope is malformed.", error);
        }

        try
        {
            using var key = ImportP256PublicKey(publicKeyPem);
            if (signature.Length != 64 || !key.VerifyData(payload, signature, HashAlgorithmName.SHA256,
                    DSASignatureFormat.IeeeP1363FixedFieldConcatenation))
            {
                throw new SelfUpdateException(SelfUpdateErrorCodes.SignatureInvalid, "Update manifest signature verification failed.");
            }
        }
        catch (SelfUpdateException)
        {
            throw;
        }
        catch (Exception error) when (error is CryptographicException or FormatException or UnauthorizedAccessException or ArgumentException)
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.SignatureInvalid, "Update manifest trust key or signature is invalid.", error);
        }

        try
        {
            using var doc = ParseStrictJson(payload);
            var root = doc.RootElement;
            RequireExactProperties(
                root,
                "schemaVersion",
                "repository",
                "releaseId",
                "version",
                "sequence",
                "publishedAt",
                "assetName",
                "assetSha256",
                "assetSize",
                "minimumCurrentSequence");

            var schemaVersion = ReadExactInt32(root, "schemaVersion");
            if (schemaVersion != CurrentSchemaVersion)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Unsupported update manifest schemaVersion.");

            var repository = ReadNonEmptyString(root, "repository", 128);
            if (!string.Equals(repository, expectedRepository, StringComparison.Ordinal))
                throw new SelfUpdateException(SelfUpdateErrorCodes.RepositoryMismatch, "Update manifest repository does not match pinned repository.");

            var releaseId = ReadNonEmptyString(root, "releaseId", 64);
            if (!IsPortableName(releaseId, 64))
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Invalid releaseId.");

            var version = ReadNonEmptyString(root, "version", 64);
            if (!IsPortableName(version, 64))
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Invalid version.");

            var sequence = ReadExactInt64(root, "sequence");
            if (sequence < 1)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update sequence must be positive.");

            var publishedAtText = ReadNonEmptyString(root, "publishedAt", 64);
            if (!DateTimeOffset.TryParse(
                    publishedAtText,
                    CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                    out var publishedAt))
            {
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Invalid publishedAt timestamp.");
            }

            var assetName = ReadNonEmptyString(root, "assetName", 128);
            if (!IsPortableName(assetName, 128) || !assetName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update assetName must be a portable .zip filename.");

            var assetSha256 = ReadNonEmptyString(root, "assetSha256", 64);
            if (!IsLowercaseHex64(assetSha256))
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update assetSha256 must be 64 lowercase hex characters.");

            var assetSize = ReadExactInt64(root, "assetSize");
            if (assetSize is < 1 or > MaximumAssetBytes)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update assetSize is out of bounds.");

            var minimumCurrentSequence = ReadExactInt64(root, "minimumCurrentSequence");
            if (minimumCurrentSequence < 0 || minimumCurrentSequence > sequence)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update minimumCurrentSequence is out of bounds.");

            var payloadHash = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
            return new SignedUpdateManifest(
                schemaVersion,
                repository,
                releaseId,
                version,
                sequence,
                publishedAt,
                assetName,
                assetSha256,
                assetSize,
                minimumCurrentSequence,
                payloadHash);
        }
        catch (SelfUpdateException)
        {
            throw;
        }
        catch (Exception error) when (error is JsonException or FormatException or InvalidOperationException or ArgumentException or DecoderFallbackException or OverflowException)
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Update manifest payload is invalid.", error);
        }
    }

    public static byte[] SignPayload(
        ECDsa privateKey,
        string repository,
        string releaseId,
        string version,
        long sequence,
        DateTimeOffset publishedAt,
        string assetName,
        string assetSha256,
        long assetSize,
        long minimumCurrentSequence = 0)
    {
        ArgumentNullException.ThrowIfNull(privateKey);
        if (!string.Equals(repository, OfficialRepository, StringComparison.Ordinal)
            && !IsValidRepositorySlug(repository))
        {
            throw new ArgumentException("Invalid repository slug.", nameof(repository));
        }

        if (!IsPortableName(releaseId, 64))
            throw new ArgumentException("Invalid releaseId.", nameof(releaseId));
        if (!IsPortableName(version, 64))
            throw new ArgumentException("Invalid version.", nameof(version));
        if (sequence < 1)
            throw new ArgumentOutOfRangeException(nameof(sequence), "Sequence must be >= 1.");
        if (!IsPortableName(assetName, 128) || !assetName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            throw new ArgumentException("assetName must be a portable .zip filename.", nameof(assetName));
        if (!IsLowercaseHex64(assetSha256))
            throw new ArgumentException("assetSha256 must be 64 lowercase hex characters.", nameof(assetSha256));
        if (assetSize is < 1 or > MaximumAssetBytes)
            throw new ArgumentOutOfRangeException(nameof(assetSize));
        if (minimumCurrentSequence < 0 || minimumCurrentSequence > sequence)
            throw new ArgumentOutOfRangeException(nameof(minimumCurrentSequence));

        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            schemaVersion = CurrentSchemaVersion,
            repository,
            releaseId,
            version,
            sequence,
            publishedAt = publishedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", CultureInfo.InvariantCulture),
            assetName,
            assetSha256,
            assetSize,
            minimumCurrentSequence,
        });

        var signature = privateKey.SignData(payload, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            payload = Convert.ToBase64String(payload),
            signature = Convert.ToBase64String(signature),
        });
    }

    public static bool IsAllowedDownloadUri(Uri? uri, string expectedRepository = OfficialRepository)
    {
        if (uri is null || !uri.IsAbsoluteUri)
            return false;

        var raw = uri.OriginalString;
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 2048 || raw.Any(static c => char.IsControl(c) || c == '\\'))
            return false;
        if (!string.Equals(uri.Scheme, "https", StringComparison.Ordinal))
            return false;
        if (!string.IsNullOrEmpty(uri.UserInfo) || uri.Port != 443)
            return false;
        if (uri.HostNameType != UriHostNameType.Dns || IPAddress.TryParse(uri.Host, out _))
            return false;

        var host = uri.Host;
        if (host.Length == 0 || !host.All(static c => c <= 127))
            return false;

        var path = uri.AbsolutePath;
        if (string.Equals(host, "api.github.com", StringComparison.OrdinalIgnoreCase))
        {
            return path.StartsWith($"/repos/{expectedRepository}/releases", StringComparison.Ordinal);
        }

        if (string.Equals(host, "github.com", StringComparison.OrdinalIgnoreCase))
        {
            return path.StartsWith($"/{expectedRepository}/releases/download/", StringComparison.Ordinal);
        }

        if (AllowedCdnHosts.Contains(host))
        {
            return path.Length > 1 && path[0] == '/';
        }

        return false;
    }

    public static bool IsPortableName(string? name, int maximumLength)
        => name is { Length: > 0 }
            && name.Length <= maximumLength
            && char.IsAsciiLetterOrDigit(name[0])
            && name.All(static c => char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-');

    public static bool IsLowercaseHex64(string? value)
        => value is { Length: 64 }
            && value.All(static c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    private static bool IsValidRepositorySlug(string? repository)
    {
        if (string.IsNullOrWhiteSpace(repository) || repository.Length > 128)
            return false;
        var parts = repository.Split('/');
        return parts.Length == 2 && IsPortableName(parts[0], 60) && IsPortableName(parts[1], 64);
    }

    private static JsonDocument ParseStrictJson(byte[] bytes)
    {
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "UTF-8 BOM is forbidden.");
        _ = StrictUtf8.GetString(bytes);
        EnsureNoDuplicateKeys(bytes);
        return JsonDocument.Parse(bytes, new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 6,
        });
    }

    private static void EnsureNoDuplicateKeys(ReadOnlySpan<byte> bytes)
    {
        var reader = new Utf8JsonReader(bytes, new JsonReaderOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 6,
        });
        var scopes = new Stack<HashSet<string>?>();
        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    scopes.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;
                case JsonTokenType.EndObject:
                    if (scopes.Count == 0)
                        throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
                    _ = scopes.Pop();
                    break;
                case JsonTokenType.StartArray:
                    scopes.Push(null);
                    break;
                case JsonTokenType.EndArray:
                    if (scopes.Count == 0)
                        throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
                    _ = scopes.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    var set = scopes.Count > 0 ? scopes.Peek() : null;
                    var name = reader.GetString();
                    if (set is null || name is null || name.Contains('\0', StringComparison.Ordinal) || !set.Add(name))
                        throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Duplicate or invalid JSON key.");
                    break;
            }
        }
        if (scopes.Count != 0 || reader.BytesConsumed != bytes.Length)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
    }

    private static void RequireExactProperties(JsonElement element, params string[] expected)
    {
        if (element.ValueKind != JsonValueKind.Object)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Expected JSON object.");
        var remaining = new HashSet<string>(expected, StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!remaining.Remove(property.Name))
                throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Unexpected property in update manifest.");
        }
        if (remaining.Count != 0)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, "Missing required property in update manifest.");
    }

    private static byte[] DecodeCanonicalBase64(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.String || element.GetString() is not { Length: > 0 } encoded)
            throw new FormatException("Missing base64 string.");
        var bytes = Convert.FromBase64String(encoded);
        if (!string.Equals(Convert.ToBase64String(bytes), encoded, StringComparison.Ordinal))
            throw new FormatException("Noncanonical base64 string.");
        return bytes;
    }

    private static string ReadNonEmptyString(JsonElement root, string name, int maximumLength)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind != JsonValueKind.String
            || prop.GetString() is not { Length: > 0 } value
            || value.Length > maximumLength
            || value.Any(char.IsControl))
        {
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid, $"Invalid string property '{name}'.");
        }
        return value;
    }

    private static readonly char[] FloatIndicators = ['.', 'e', 'E'];

    private static int ReadExactInt32(JsonElement root, string name)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind != JsonValueKind.Number)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
        var raw = prop.GetRawText();
        if (raw.IndexOfAny(FloatIndicators) >= 0 || !prop.TryGetInt32(out var value))
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
        return value;
    }

    private static long ReadExactInt64(JsonElement root, string name)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind != JsonValueKind.Number)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
        var raw = prop.GetRawText();
        if (raw.IndexOfAny(FloatIndicators) >= 0 || !prop.TryGetInt64(out var value))
            throw new SelfUpdateException(SelfUpdateErrorCodes.ManifestInvalid);
        return value;
    }

    private static ECDsa ImportP256PublicKey(string pem)
    {
        if (pem is null || pem.Length > 4096 || !PemEncoding.TryFind(pem, out var fields)
            || !pem[fields.Label].Equals("PUBLIC KEY", StringComparison.Ordinal)
            || !string.IsNullOrWhiteSpace(pem[..fields.Location.Start])
            || !string.IsNullOrWhiteSpace(pem[fields.Location.End..]))
        {
            throw new UnauthorizedAccessException("The Companion release anchor must be one P-256 public key.");
        }

        var der = Convert.FromBase64String(pem[fields.Base64Data]);
        var key = ECDsa.Create();
        try
        {
            key.ImportSubjectPublicKeyInfo(der, out var consumed);
            if (consumed != der.Length || key.ExportParameters(false).Curve.Oid.Value != "1.2.840.10045.3.1.7")
                throw new UnauthorizedAccessException("The Companion release anchor must use P-256.");
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }
}
