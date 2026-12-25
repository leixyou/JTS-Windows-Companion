using System.Globalization;
using System.Text;
using System.Text.Json;

namespace JTS.WindowsCompanion.DesktopService;

public sealed record DesktopAuthorityConfig(string AuthoritySid, string DesktopServicePipeName)
{
    public const int MaximumBytes = 16 * 1024;

    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    public static string GetDefaultCompanionRoot() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "JTS Terminal",
            "Companion25");

    public static string GetDefaultAuthorityConfigPath() =>
        Path.Combine(GetDefaultCompanionRoot(), "authority", "authority.json");

    public static string GetDefaultSharedRootPath() =>
        Path.Combine(GetDefaultCompanionRoot(), "shared");

    public static DesktopAuthorityConfig LoadFromFile(string configPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(configPath);
        var fullPath = Path.GetFullPath(configPath);
        RejectReparsePoints(fullPath);

        using var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is < 1 or > MaximumBytes)
        {
            throw Invalid();
        }

        var bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        return Parse(bytes);
    }

    private static void RejectReparsePoints(string fullPath)
    {
        var current = fullPath;
        while (!string.IsNullOrEmpty(current))
        {
            var attrs = File.GetAttributes(current);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException("DESKTOP_AUTHORITY_CONFIG_REPARSE_REJECTED");
            }

            var parent = Path.GetDirectoryName(current);
            if (string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            current = parent;
        }
    }

    public static DesktopAuthorityConfig Parse(ReadOnlySpan<byte> utf8Bytes)
    {
        if (utf8Bytes.Length is < 1 or > MaximumBytes)
        {
            throw Invalid();
        }

        if (utf8Bytes.Length >= 3 && utf8Bytes[0] == 0xEF && utf8Bytes[1] == 0xBB && utf8Bytes[2] == 0xBF)
        {
            throw Invalid();
        }

        try
        {
            _ = StrictUtf8.GetCharCount(utf8Bytes);
        }
        catch (DecoderFallbackException ex)
        {
            throw new IOException("DESKTOP_AUTHORITY_CONFIG_INVALID", ex);
        }

        EnsureNoDuplicateJsonKeys(utf8Bytes);

        try
        {
            using var document = JsonDocument.Parse(
                utf8Bytes.ToArray(),
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 8,
                });

            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw Invalid();
            }

            if (!root.TryGetProperty("schemaVersion", out var schemaProp)
                || schemaProp.ValueKind != JsonValueKind.Number
                || !schemaProp.TryGetInt32(out var schemaVersion)
                || schemaVersion is not (1 or 2))
            {
                throw Invalid();
            }

            if (!root.TryGetProperty("authoritySid", out var sidProp)
                || sidProp.ValueKind != JsonValueKind.String
                || sidProp.GetString() is not { } authoritySid)
            {
                throw Invalid();
            }

            ValidateDedicatedAuthoritySid(authoritySid);

            var pipeName = DesktopServiceArguments.DefaultBrokerPipeName;
            if (schemaVersion >= 2
                && root.TryGetProperty("desktopServicePipe", out var pipeProp)
                && pipeProp.ValueKind != JsonValueKind.Null)
            {
                if (pipeProp.ValueKind != JsonValueKind.String
                    || pipeProp.GetString() is not { } configuredPipe
                    || !DesktopServiceArguments.IsSafeLocalPipeName(configuredPipe))
                {
                    throw Invalid();
                }

                pipeName = configuredPipe;
            }

            return new DesktopAuthorityConfig(authoritySid, pipeName);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or OverflowException)
        {
            throw new IOException("DESKTOP_AUTHORITY_CONFIG_INVALID", ex);
        }
    }

    public static void ValidateDedicatedAuthoritySid(string sid)
    {
        if (string.IsNullOrEmpty(sid) || sid.Length > 100 || sid.Any(char.IsControl))
        {
            throw Invalid();
        }

        var parts = sid.Split('-');
        if (parts.Length != 8
            || !sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)
            || !parts.Skip(4).All(p =>
                uint.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                && string.Equals(n.ToString(CultureInfo.InvariantCulture), p, StringComparison.Ordinal))
            || uint.Parse(parts[7], CultureInfo.InvariantCulture) < 1000)
        {
            throw Invalid();
        }
    }

    private static void EnsureNoDuplicateJsonKeys(ReadOnlySpan<byte> utf8Bytes)
    {
        var reader = new Utf8JsonReader(utf8Bytes, new JsonReaderOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 8,
        });

        var scopes = new Stack<HashSet<string>?>();
        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        scopes.Push(new HashSet<string>(StringComparer.Ordinal));
                        break;

                    case JsonTokenType.EndObject:
                        if (scopes.Count == 0)
                        {
                            throw Invalid();
                        }

                        _ = scopes.Pop();
                        break;

                    case JsonTokenType.StartArray:
                        scopes.Push(null);
                        break;

                    case JsonTokenType.EndArray:
                        if (scopes.Count == 0)
                        {
                            throw Invalid();
                        }

                        _ = scopes.Pop();
                        break;

                    case JsonTokenType.PropertyName:
                    {
                        var set = scopes.Count > 0 ? scopes.Peek() : null;
                        var name = reader.GetString();
                        if (set is null || name is null || name.Contains('\0', StringComparison.Ordinal) || !set.Add(name))
                        {
                            throw Invalid();
                        }

                        break;
                    }
                }
            }
        }
        catch (JsonException ex)
        {
            throw new IOException("DESKTOP_AUTHORITY_CONFIG_INVALID", ex);
        }

        if (scopes.Count != 0 || reader.BytesConsumed != utf8Bytes.Length)
        {
            throw Invalid();
        }
    }

    private static IOException Invalid() => new("DESKTOP_AUTHORITY_CONFIG_INVALID");
}
