using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.WorkerService;

namespace JTS.WindowsCompanion.DesktopService;

public sealed record DesktopLanDirectConfig(
    bool Enabled,
    IPAddress BindAddress,
    int Port,
    bool AllowPublicInterfaces,
    IReadOnlyList<string> AdmittedControllerSpkis);

public sealed record DesktopAuthorityConfig(
    string AuthoritySid,
    string DesktopServicePipeName,
    int SchemaVersion = 1,
    Guid EnrollmentId = default,
    string DeviceId = "",
    Uri? RelayOrigin = null,
    WorkerServiceInstallation? Worker = null,
    DesktopLanDirectConfig? LanDirect = null)
{
    public const int MaximumBytes = 16 * 1024;
    public const int MaximumAdmittedControllerSpkis = 32;
    private const string P256CurveOid = "1.2.840.10045.3.1.7";

    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    public string DesktopBrokerPipe => DesktopServicePipeName;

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

            if (schemaVersion == 1)
            {
                RequireProperties(root, "schemaVersion", "enabled", "enrollmentId", "deviceId", "authoritySid", "relayOrigin", "worker");
            }
            else
            {
                RequireProperties(root, "schemaVersion", "enabled", "enrollmentId", "deviceId", "authoritySid", "relayOrigin", "worker", "desktopBrokerPipe", "lanDirect");
            }

            if (!RequireBoolean(root, "enabled"))
            {
                throw new IOException("DESKTOP_AUTHORITY_ROUTE_DISABLED");
            }

            var enrollmentText = RequireString(root, "enrollmentId", 36);
            if (!Guid.TryParseExact(enrollmentText, "D", out var enrollmentId)
                || enrollmentId == Guid.Empty
                || !string.Equals(enrollmentId.ToString("D"), enrollmentText, StringComparison.Ordinal))
            {
                throw Invalid();
            }

            var deviceId = RequireString(root, "deviceId", 64);
            if (deviceId.Length != 64 || deviceId.Any(static c => !"0123456789abcdef".Contains(c)))
            {
                throw Invalid();
            }

            var authoritySid = RequireString(root, "authoritySid", 100);
            ValidateDedicatedAuthoritySid(authoritySid);

            var workerElement = root.GetProperty("worker");
            RequireProperties(workerElement, "accountName", "accountSid", "executablePath");
            var worker = new WorkerServiceInstallation(
                RequireString(workerElement, "executablePath", 240),
                RequireString(workerElement, "accountName", 22),
                RequireString(workerElement, "accountSid", 100));
            if (string.Equals(worker.AccountSid, authoritySid, StringComparison.Ordinal))
            {
                throw new IOException("DESKTOP_AUTHORITY_WORKER_ACCOUNT_MUST_DIFFER");
            }

            var originText = RequireString(root, "relayOrigin", 2048);
            if (originText.Any(static c => char.IsControl(c) || c == '\\')
                || !Uri.TryCreate(originText, UriKind.Absolute, out var relayOrigin)
                || !string.Equals(relayOrigin.Scheme, "https", StringComparison.Ordinal)
                || relayOrigin.Host.Length == 0
                || relayOrigin.Port is < 1 or > 65535
                || relayOrigin.UserInfo.Length != 0
                || relayOrigin.Query.Length != 0
                || relayOrigin.Fragment.Length != 0
                || !string.Equals(relayOrigin.AbsolutePath, "/", StringComparison.Ordinal))
            {
                throw new IOException("DESKTOP_AUTHORITY_RELAY_ORIGIN_REJECTED");
            }

            var pipeName = DesktopServiceArguments.DefaultBrokerPipeName;
            DesktopLanDirectConfig? lanDirect = null;

            if (schemaVersion == 2)
            {
                pipeName = RequireString(root, "desktopBrokerPipe", DesktopServiceArguments.MaximumPipeNameLength);
                if (!IsValidDesktopBrokerPipeName(pipeName))
                {
                    throw Invalid();
                }

                lanDirect = ParseLanDirect(root.GetProperty("lanDirect"), deviceId);
            }

            return new DesktopAuthorityConfig(
                authoritySid,
                pipeName,
                schemaVersion,
                enrollmentId,
                deviceId,
                relayOrigin,
                worker,
                lanDirect);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or FormatException or ArgumentException or OverflowException or CryptographicException)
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

    private static bool IsValidDesktopBrokerPipeName(string? pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName)
            || pipeName.Length is < 1 or > DesktopServiceArguments.MaximumPipeNameLength
            || pipeName is "." or "..")
        {
            return false;
        }

        foreach (var ch in pipeName)
        {
            if (char.IsControl(ch) || ch is '\\' or '/' or ':')
            {
                return false;
            }
        }

        return true;
    }

    private static DesktopLanDirectConfig? ParseLanDirect(JsonElement element, string localCompanionDeviceId)
    {
        if (element.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        RequireProperties(element, "enabled", "bindAddress", "port", "allowPublicInterfaces", "admittedControllerSpkis");
        var enabled = RequireBoolean(element, "enabled");
        var bindAddress = ParseBindAddress(RequireString(element, "bindAddress", 64));

        var portProp = element.GetProperty("port");
        if (portProp.ValueKind != JsonValueKind.Number || !portProp.TryGetInt32(out var port) || port is < 1 or > 65535)
        {
            throw Invalid();
        }

        var allowPublicInterfaces = RequireBoolean(element, "allowPublicInterfaces");

        var spkisProp = element.GetProperty("admittedControllerSpkis");
        if (spkisProp.ValueKind != JsonValueKind.Array || spkisProp.GetArrayLength() > MaximumAdmittedControllerSpkis)
        {
            throw Invalid();
        }

        var spkis = new List<string>(spkisProp.GetArrayLength());
        var seenDeviceIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in spkisProp.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { } spki)
            {
                throw Invalid();
            }

            var controllerDeviceId = ValidateCanonicalControllerSpki(spki, localCompanionDeviceId);
            if (!seenDeviceIds.Add(controllerDeviceId))
            {
                throw Invalid();
            }

            spkis.Add(spki);
        }

        return new DesktopLanDirectConfig(enabled, bindAddress, port, allowPublicInterfaces, spkis.AsReadOnly());
    }

    private static string ValidateCanonicalControllerSpki(string spkiBase64, string localCompanionDeviceId)
    {
        if (string.IsNullOrEmpty(spkiBase64) || spkiBase64.Length > 512 || spkiBase64.Any(char.IsControl))
        {
            throw Invalid();
        }

        var spkiBytes = Convert.FromBase64String(spkiBase64);
        if (spkiBytes.Length is < 1 or > 512 || !string.Equals(Convert.ToBase64String(spkiBytes), spkiBase64, StringComparison.Ordinal))
        {
            throw Invalid();
        }

        using var key = ECDsa.Create();
        key.ImportSubjectPublicKeyInfo(spkiBytes, out var bytesRead);
        if (bytesRead != spkiBytes.Length
            || key.KeySize != 256
            || !string.Equals(key.ExportParameters(includePrivateParameters: false).Curve.Oid?.Value, P256CurveOid, StringComparison.Ordinal)
            || !key.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(spkiBytes))
        {
            throw Invalid();
        }

        var controllerDeviceId = Convert.ToHexStringLower(SHA256.HashData(spkiBytes));
        if (string.Equals(controllerDeviceId, localCompanionDeviceId, StringComparison.Ordinal))
        {
            throw Invalid();
        }

        return controllerDeviceId;
    }

    private static IPAddress ParseBindAddress(string text)
    {
        if (text.Any(static c => char.IsWhiteSpace(c) || c == '%')
            || (!text.Contains('.', StringComparison.Ordinal) && !text.Contains(':', StringComparison.Ordinal))
            || !IPAddress.TryParse(text, out var address))
        {
            throw Invalid();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (!string.Equals(address.ToString(), text, StringComparison.Ordinal) || IPAddress.Broadcast.Equals(address))
            {
                throw Invalid();
            }

            Span<byte> b = stackalloc byte[4];
            if (!address.TryWriteBytes(b, out var written) || written != 4 || b[0] >= 224)
            {
                throw Invalid();
            }

            return address;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.ScopeId != 0)
            {
                throw Invalid();
            }

            Span<byte> b = stackalloc byte[16];
            if (!address.TryWriteBytes(b, out var written) || written != 16 || b[0] == 0xFF)
            {
                throw Invalid();
            }

            return address;
        }

        throw Invalid();
    }

    private static void RequireProperties(JsonElement element, params string[] names)
    {
        if (element.ValueKind != JsonValueKind.Object)
        {
            throw Invalid();
        }

        var remaining = names.ToHashSet(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
        {
            if (!remaining.Remove(property.Name))
            {
                throw Invalid();
            }
        }

        if (remaining.Count != 0)
        {
            throw Invalid();
        }
    }

    private static bool RequireBoolean(JsonElement root, string name)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw Invalid();
        }

        return prop.GetBoolean();
    }

    private static string RequireString(JsonElement root, string name, int maxLength)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind != JsonValueKind.String)
        {
            throw Invalid();
        }

        var result = prop.GetString();
        if (string.IsNullOrEmpty(result) || result.Length > maxLength || result.Any(char.IsControl))
        {
            throw Invalid();
        }

        return result;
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
