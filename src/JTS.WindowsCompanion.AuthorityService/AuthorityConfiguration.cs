using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.WorkerService;

namespace JTS.WindowsCompanion.AuthorityService;

internal sealed record AuthorityLanDirectConfiguration(
    bool Enabled,
    IPAddress BindAddress,
    int Port,
    bool AllowPublicInterfaces,
    IReadOnlyList<string> AdmittedControllerSpkis);

internal sealed record AuthorityConfiguration(
    Guid EnrollmentId,
    string DeviceId,
    string AuthoritySid,
    Uri RelayOrigin,
    WorkerServiceInstallation Worker,
    string DesktopBrokerPipe = AuthorityConfiguration.DefaultDesktopBrokerPipe,
    AuthorityLanDirectConfiguration? LanDirect = null,
    int SchemaVersion = 1)
{
    internal const int MaximumBytes = 16384;
    internal const string ServiceName = "JTSCompanionAuthority25";
    internal const string DefaultDesktopBrokerPipe = NamedPipeDesktopBrokerClient.DefaultPipeName;
    internal const int MaximumAdmittedControllerSpkis = 32;
    private const string P256CurveOid = "1.2.840.10045.3.1.7";
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    internal static AuthorityConfiguration Parse(byte[] bytes)
    {
        try
        {
            if (bytes.Length is < 1 or > MaximumBytes) throw Invalid();
            if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) throw Invalid();
            _ = StrictUtf8.GetCharCount(bytes);
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 8,
            });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object) throw Invalid();
            if (!root.TryGetProperty("schemaVersion", out var schemaProp)
                || schemaProp.ValueKind != JsonValueKind.Number
                || !schemaProp.TryGetInt32(out var schemaVersion)
                || schemaVersion is not (1 or 2))
            {
                throw Invalid();
            }

            if (schemaVersion == 1)
            {
                Properties(root, "schemaVersion", "enabled", "enrollmentId", "deviceId", "authoritySid", "relayOrigin", "worker");
            }
            else
            {
                Properties(root, "schemaVersion", "enabled", "enrollmentId", "deviceId", "authoritySid", "relayOrigin", "worker", "desktopBrokerPipe", "lanDirect");
            }

            if (!Boolean(root, "enabled")) throw new AuthorityException("AUTHORITY_ROUTE_DISABLED");
            var enrollment = String(root, "enrollmentId", 36);
            if (!Guid.TryParseExact(enrollment, "D", out var id) || id == Guid.Empty || id.ToString("D") != enrollment) throw Invalid();
            var device = String(root, "deviceId", 64);
            if (device.Length != 64 || device.Any(c => !"0123456789abcdef".Contains(c))) throw Invalid();
            var authority = String(root, "authoritySid", 100);
            DedicatedSid(authority);
            var worker = root.GetProperty("worker");
            Properties(worker, "accountName", "accountSid", "executablePath");
            var installation = new WorkerServiceInstallation(String(worker, "executablePath", 240), String(worker, "accountName", 22), String(worker, "accountSid", 100));
            if (installation.AccountSid == authority) throw new AuthorityException("AUTHORITY_WORKER_ACCOUNT_MUST_DIFFER");
            var originText = String(root, "relayOrigin", 2048);
            if (originText.Any(c => char.IsControl(c) || c == '\\') || !Uri.TryCreate(originText, UriKind.Absolute, out var origin)
                || origin.Scheme != "https" || origin.Host.Length == 0 || origin.Port is < 1 or > 65535
                || origin.UserInfo.Length != 0 || origin.Query.Length != 0 || origin.Fragment.Length != 0
                || origin.AbsolutePath != "/")
            {
                throw new AuthorityException("AUTHORITY_RELAY_ORIGIN_REJECTED");
            }

            var desktopBrokerPipe = DefaultDesktopBrokerPipe;
            AuthorityLanDirectConfiguration? lanDirect = null;

            if (schemaVersion == 2)
            {
                desktopBrokerPipe = String(root, "desktopBrokerPipe", 128);
                if (!IsValidDesktopBrokerPipeName(desktopBrokerPipe)) throw Invalid();
                lanDirect = ParseLanDirect(root.GetProperty("lanDirect"), device);
            }

            return new(id, device, authority, origin, installation, desktopBrokerPipe, lanDirect, schemaVersion);
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or FormatException or ArgumentException or OverflowException or CryptographicException)
        {
            throw Invalid();
        }
    }

    internal static bool IsValidDesktopBrokerPipeName(string? pipeName)
    {
        if (string.IsNullOrWhiteSpace(pipeName) || pipeName.Length is < 1 or > 128 || pipeName is "." or "..")
            return false;
        foreach (var ch in pipeName)
        {
            if (char.IsControl(ch) || ch is '\\' or '/' or ':')
                return false;
        }
        return true;
    }

    internal static string ValidateCanonicalControllerSpki(string spkiBase64, string localCompanionDeviceId)
    {
        if (string.IsNullOrEmpty(spkiBase64) || spkiBase64.Length > 512 || spkiBase64.Any(char.IsControl))
            throw Invalid();

        var spkiBytes = Convert.FromBase64String(spkiBase64);
        if (spkiBytes.Length is < 1 or > 512 || !string.Equals(Convert.ToBase64String(spkiBytes), spkiBase64, StringComparison.Ordinal))
            throw Invalid();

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
            throw Invalid();

        return controllerDeviceId;
    }

    private static AuthorityLanDirectConfiguration? ParseLanDirect(JsonElement element, string localCompanionDeviceId)
    {
        if (element.ValueKind == JsonValueKind.Null)
            return null;

        Properties(element, "enabled", "bindAddress", "port", "allowPublicInterfaces", "admittedControllerSpkis");
        var enabled = Boolean(element, "enabled");
        var bindAddressText = String(element, "bindAddress", 64);
        var bindAddress = ParseBindAddress(bindAddressText);

        var portProp = element.GetProperty("port");
        if (portProp.ValueKind != JsonValueKind.Number || !portProp.TryGetInt32(out var port) || port is < 1 or > 65535)
            throw Invalid();

        var allowPublicInterfaces = Boolean(element, "allowPublicInterfaces");

        var spkisProp = element.GetProperty("admittedControllerSpkis");
        if (spkisProp.ValueKind != JsonValueKind.Array || spkisProp.GetArrayLength() > MaximumAdmittedControllerSpkis)
            throw Invalid();

        var spkis = new List<string>(spkisProp.GetArrayLength());
        var seenDeviceIds = new HashSet<string>(StringComparer.Ordinal);
        foreach (var item in spkisProp.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String || item.GetString() is not { } spki)
                throw Invalid();

            var controllerDeviceId = ValidateCanonicalControllerSpki(spki, localCompanionDeviceId);
            if (!seenDeviceIds.Add(controllerDeviceId))
                throw Invalid();

            spkis.Add(spki);
        }

        return new AuthorityLanDirectConfiguration(enabled, bindAddress, port, allowPublicInterfaces, spkis.AsReadOnly());
    }

    private static IPAddress ParseBindAddress(string text)
    {
        if (text.Any(c => char.IsWhiteSpace(c) || c == '%')
            || (!text.Contains('.', StringComparison.Ordinal) && !text.Contains(':', StringComparison.Ordinal))
            || !IPAddress.TryParse(text, out var address))
        {
            throw Invalid();
        }

        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            if (!string.Equals(address.ToString(), text, StringComparison.Ordinal) || IPAddress.Broadcast.Equals(address))
                throw Invalid();

            Span<byte> b = stackalloc byte[4];
            if (!address.TryWriteBytes(b, out var written) || written != 4 || b[0] >= 224)
                throw Invalid();

            return address;
        }

        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (address.ScopeId != 0)
                throw Invalid();

            Span<byte> b = stackalloc byte[16];
            if (!address.TryWriteBytes(b, out var written) || written != 16 || b[0] == 0xFF)
                throw Invalid();

            return address;
        }

        throw Invalid();
    }

    private static void DedicatedSid(string sid)
    {
        var parts = sid.Split('-');
        if (parts.Length != 8 || !sid.StartsWith("S-1-5-21-", StringComparison.Ordinal)
            || !parts.Skip(4).All(p => uint.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out var n)
                && n.ToString(CultureInfo.InvariantCulture) == p) || uint.Parse(parts[7], CultureInfo.InvariantCulture) < 1000)
        {
            throw Invalid();
        }
    }

    private static void Properties(JsonElement element, params string[] names)
    {
        if (element.ValueKind != JsonValueKind.Object) throw Invalid();
        var remaining = names.ToHashSet(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject()) if (!remaining.Remove(property.Name)) throw Invalid();
        if (remaining.Count != 0) throw Invalid();
    }

    private static bool Boolean(JsonElement root, string name)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw Invalid();
        return prop.GetBoolean();
    }

    private static string String(JsonElement root, string name, int length)
    {
        var prop = root.GetProperty(name);
        if (prop.ValueKind != JsonValueKind.String) throw Invalid();
        var result = prop.GetString();
        if (result is null || result.Length is < 1 || result.Length > length || result.Any(c => char.IsControl(c))) throw Invalid();
        return result;
    }

    private static AuthorityException Invalid() => new("AUTHORITY_CONFIGURATION_INVALID");
}

internal sealed class AuthorityException(string code) : IOException(code)
{ internal string Code { get; } = code; }
