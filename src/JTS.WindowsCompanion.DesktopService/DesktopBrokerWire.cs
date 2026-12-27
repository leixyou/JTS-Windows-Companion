using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.Wire;
using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.DesktopService;

public sealed record DesktopBrokerOpenSessionRequest(
    string OwnerDeviceId,
    Guid PairingId,
    Guid ControlGrantId,
    Guid DesktopGrantId,
    string TargetBinding);

public sealed record DesktopBrokerRevokeAndDrainRequest(
    string OwnerDeviceId,
    Guid? PairingId);

public sealed record DesktopBrokerPromptDirectPairingRequest(
    Guid InvitationId,
    string ControllerName,
    string ControllerDeviceId,
    string SasCode,
    long ExpiresAtUnixSeconds);

public sealed record DesktopBrokerHandshakeRequest(
    int Version,
    string Command,
    DesktopBrokerOpenSessionRequest? OpenSession,
    DesktopBrokerRevokeAndDrainRequest? RevokeAndDrain,
    DesktopBrokerPromptDirectPairingRequest? PromptDirectPairing = null);

public sealed record DesktopBrokerPromptDecisionResponse(
    int Version,
    string Decision);

public sealed record DesktopBrokerHandshakeResponse(
    int Version,
    bool Ok,
    string? ErrorCode)
{
    public static DesktopBrokerHandshakeResponse Success() =>
        new(DesktopBrokerWire.CurrentVersion, Ok: true, ErrorCode: null);

    public static DesktopBrokerHandshakeResponse Failure(string errorCode) =>
        new(
            DesktopBrokerWire.CurrentVersion,
            Ok: false,
            ErrorCode: DesktopErrorCodes.EnsureValid(errorCode, DesktopBrokerErrorCodes.RequestInvalid));
}

public static class DesktopBrokerErrorCodes
{
    public const string Unauthorized = "DESKTOP_BROKER_UNAUTHORIZED";
    public const string RequestInvalid = "DESKTOP_BROKER_REQUEST_INVALID";
    public const string Unavailable = "DESKTOP_UNAVAILABLE";
    public const string Busy = "DESKTOP_BUSY";
}

public static class DesktopBrokerWire
{
    public const string DefaultPipeName = "JTSCompanionDesktopBroker25";
    public const int CurrentVersion = 1;
    public const int MaximumHandshakeFrameBytes = 16 * 1024; // 16 KiB
    public const string OpenSessionCommand = "openSession";
    public const string RevokeAndDrainCommand = "revokeAndDrain";
    public const string PromptDirectPairingCommand = "promptDirectPairing";
    public const string UpdateCheckCommand = "updateCheck";
    public const string UpdateApplyCommand = "updateApply";

    public const string DecisionApproved = "approved";
    public const string DecisionRejected = "rejected";
    public const string DecisionExpired = "expired";
    public const string DecisionUnavailable = "unavailable";

    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    private static readonly HashSet<string> AllowedRequestProperties = new(StringComparer.Ordinal)
    {
        "version",
        "command",
        "ownerDeviceId",
        "pairingId",
        "controlGrantId",
        "desktopGrantId",
        "targetBinding",
        "invitationId",
        "controllerName",
        "controllerDeviceId",
        "sasCode",
        "expiresAtUnixSeconds",
    };

    private static readonly HashSet<string> AllowedResponseProperties = new(StringComparer.Ordinal)
    {
        "version",
        "ok",
        "errorCode",
    };

    private static readonly HashSet<string> AllowedDecisionProperties = new(StringComparer.Ordinal)
    {
        "version",
        "decision",
    };

    public static async ValueTask<byte[]> ReadBoundedFrameAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[4];
        try
        {
            await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw new DesktopProtocolException(DesktopBrokerErrorCodes.RequestInvalid, "Truncated broker handshake header.", ex);
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is < 1 or > MaximumHandshakeFrameBytes)
        {
            throw new DesktopProtocolException(DesktopBrokerErrorCodes.RequestInvalid, "Broker handshake frame length out of bounds.");
        }

        var payload = new byte[(int)length];
        try
        {
            await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw new DesktopProtocolException(DesktopBrokerErrorCodes.RequestInvalid, "Truncated broker handshake payload.", ex);
        }

        return payload;
    }

    public static async ValueTask WriteRawFrameAsync(Stream stream, ReadOnlyMemory<byte> utf8Json, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (utf8Json.Length is < 1 or > MaximumHandshakeFrameBytes)
        {
            throw new DesktopProtocolException(DesktopBrokerErrorCodes.RequestInvalid, "Broker handshake payload exceeds 16 KiB.");
        }

        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)utf8Json.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(utf8Json, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static DesktopBrokerHandshakeRequest ParseRequest(ReadOnlySpan<byte> utf8Json)
    {
        ValidateStrictHandshakeJson(utf8Json, AllowedRequestProperties);

        using var doc = JsonDocument.Parse(
            utf8Json.ToArray(),
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });

        var root = doc.RootElement;
        var version = ReadExactInt32(root, "version");
        if (version != CurrentVersion)
        {
            throw Invalid("Unsupported broker handshake version.");
        }

        var command = ReadRequiredString(root, "command", maxLength: 32);

        switch (command)
        {
            case OpenSessionCommand:
            {
                EnsureNullOrAbsent(root, "invitationId");
                EnsureNullOrAbsent(root, "controllerName");
                EnsureNullOrAbsent(root, "controllerDeviceId");
                EnsureNullOrAbsent(root, "sasCode");
                EnsureNullOrAbsent(root, "expiresAtUnixSeconds");

                var ownerDeviceId = ReadRequiredLowercaseHex64(root, "ownerDeviceId");
                var pairingId = ReadRequiredNonZeroLowercaseUuid(root, "pairingId");
                var controlGrantId = ReadRequiredNonZeroLowercaseUuid(root, "controlGrantId");
                var desktopGrantId = ReadRequiredNonZeroLowercaseUuid(root, "desktopGrantId");
                var targetBinding = ReadRequiredLowercaseHex64(root, "targetBinding");
                return new DesktopBrokerHandshakeRequest(
                    Version: CurrentVersion,
                    Command: OpenSessionCommand,
                    OpenSession: new DesktopBrokerOpenSessionRequest(
                        ownerDeviceId,
                        pairingId,
                        controlGrantId,
                        desktopGrantId,
                        targetBinding),
                    RevokeAndDrain: null,
                    PromptDirectPairing: null);
            }

            case RevokeAndDrainCommand:
            {
                EnsureNullOrAbsent(root, "controlGrantId");
                EnsureNullOrAbsent(root, "desktopGrantId");
                EnsureNullOrAbsent(root, "targetBinding");
                EnsureNullOrAbsent(root, "invitationId");
                EnsureNullOrAbsent(root, "controllerName");
                EnsureNullOrAbsent(root, "controllerDeviceId");
                EnsureNullOrAbsent(root, "sasCode");
                EnsureNullOrAbsent(root, "expiresAtUnixSeconds");

                var ownerDeviceId = ReadRequiredLowercaseHex64(root, "ownerDeviceId");
                var pairingId = ReadOptionalNonZeroLowercaseUuid(root, "pairingId");
                return new DesktopBrokerHandshakeRequest(
                    Version: CurrentVersion,
                    Command: RevokeAndDrainCommand,
                    OpenSession: null,
                    RevokeAndDrain: new DesktopBrokerRevokeAndDrainRequest(ownerDeviceId, pairingId),
                    PromptDirectPairing: null);
            }

            case PromptDirectPairingCommand:
            {
                EnsureNullOrAbsent(root, "ownerDeviceId");
                EnsureNullOrAbsent(root, "pairingId");
                EnsureNullOrAbsent(root, "controlGrantId");
                EnsureNullOrAbsent(root, "desktopGrantId");
                EnsureNullOrAbsent(root, "targetBinding");

                var invitationId = ReadRequiredNonZeroLowercaseUuid(root, "invitationId");
                var controllerName = ReadRequiredTrimmedDisplayName(root, "controllerName", maxUtf8Bytes: 128);
                var controllerDeviceId = ReadRequiredLowercaseHex64(root, "controllerDeviceId");
                var sasCode = ReadRequiredSasCode(root, "sasCode");
                var expiresAt = ReadExactPositiveInt64(root, "expiresAtUnixSeconds");
                return new DesktopBrokerHandshakeRequest(
                    Version: CurrentVersion,
                    Command: PromptDirectPairingCommand,
                    OpenSession: null,
                    RevokeAndDrain: null,
                    PromptDirectPairing: new DesktopBrokerPromptDirectPairingRequest(
                        invitationId,
                        controllerName,
                        controllerDeviceId,
                        sasCode,
                        expiresAt));
            }

            case UpdateCheckCommand:
            case UpdateApplyCommand:
            {
                EnsureNullOrAbsent(root, "ownerDeviceId");
                EnsureNullOrAbsent(root, "pairingId");
                EnsureNullOrAbsent(root, "controlGrantId");
                EnsureNullOrAbsent(root, "desktopGrantId");
                EnsureNullOrAbsent(root, "targetBinding");
                EnsureNullOrAbsent(root, "invitationId");
                EnsureNullOrAbsent(root, "controllerName");
                EnsureNullOrAbsent(root, "controllerDeviceId");
                EnsureNullOrAbsent(root, "sasCode");
                EnsureNullOrAbsent(root, "expiresAtUnixSeconds");

                return new DesktopBrokerHandshakeRequest(
                    Version: CurrentVersion,
                    Command: command,
                    OpenSession: null,
                    RevokeAndDrain: null,
                    PromptDirectPairing: null);
            }

            default:
                throw Invalid($"Unsupported broker command '{command}'.");
        }
    }

    public static byte[] EncodeOpenSessionRequest(DesktopBrokerOpenSessionRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!IsLowercaseHex64(request.OwnerDeviceId)
            || !IsLowercaseHex64(request.TargetBinding)
            || request.PairingId == Guid.Empty
            || request.ControlGrantId == Guid.Empty
            || request.DesktopGrantId == Guid.Empty)
        {
            throw Invalid("Invalid openSession fields.");
        }

        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", CurrentVersion);
            writer.WriteString("command", OpenSessionCommand);
            writer.WriteString("ownerDeviceId", request.OwnerDeviceId);
            writer.WriteString("pairingId", request.PairingId.ToString("D"));
            writer.WriteString("controlGrantId", request.ControlGrantId.ToString("D"));
            writer.WriteString("desktopGrantId", request.DesktopGrantId.ToString("D"));
            writer.WriteString("targetBinding", request.TargetBinding);
            writer.WriteEndObject();
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static byte[] EncodeRevokeAndDrainRequest(DesktopBrokerRevokeAndDrainRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!IsLowercaseHex64(request.OwnerDeviceId)
            || (request.PairingId.HasValue && request.PairingId.Value == Guid.Empty))
        {
            throw Invalid("Invalid revokeAndDrain fields.");
        }

        var buffer = new ArrayBufferWriter<byte>(160);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", CurrentVersion);
            writer.WriteString("command", RevokeAndDrainCommand);
            writer.WriteString("ownerDeviceId", request.OwnerDeviceId);
            if (request.PairingId.HasValue)
            {
                writer.WriteString("pairingId", request.PairingId.Value.ToString("D"));
            }
            else
            {
                writer.WriteNull("pairingId");
            }

            writer.WriteEndObject();
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static byte[] EncodeResponse(DesktopBrokerHandshakeResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        if (response.Version != CurrentVersion)
        {
            throw Invalid("Unsupported broker response version.");
        }

        if (response.Ok && response.ErrorCode is not null)
        {
            throw Invalid("Successful broker response must have null errorCode.");
        }

        if (!response.Ok && !DesktopErrorCodes.IsValidCode(response.ErrorCode))
        {
            throw Invalid("Failed broker response must carry a valid errorCode.");
        }

        var buffer = new ArrayBufferWriter<byte>(96);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", response.Version);
            writer.WriteBoolean("ok", response.Ok);
            if (response.ErrorCode is null)
            {
                writer.WriteNull("errorCode");
            }
            else
            {
                writer.WriteString("errorCode", response.ErrorCode);
            }

            writer.WriteEndObject();
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static byte[] EncodePromptDirectPairingRequest(DesktopBrokerPromptDirectPairingRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.InvitationId == Guid.Empty
            || string.IsNullOrWhiteSpace(request.ControllerName)
            || !string.Equals(request.ControllerName.Trim(), request.ControllerName, StringComparison.Ordinal)
            || request.ControllerName.Any(char.IsControl)
            || StrictUtf8.GetByteCount(request.ControllerName) > 128
            || !IsLowercaseHex64(request.ControllerDeviceId)
            || !IsValidSasCode(request.SasCode)
            || request.ExpiresAtUnixSeconds <= 0)
        {
            throw Invalid("Invalid promptDirectPairing fields.");
        }

        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", CurrentVersion);
            writer.WriteString("command", PromptDirectPairingCommand);
            writer.WriteString("invitationId", request.InvitationId.ToString("D"));
            writer.WriteString("controllerName", request.ControllerName);
            writer.WriteString("controllerDeviceId", request.ControllerDeviceId);
            writer.WriteString("sasCode", request.SasCode);
            writer.WriteNumber("expiresAtUnixSeconds", request.ExpiresAtUnixSeconds);
            writer.WriteEndObject();
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static byte[] EncodePromptDecisionResponse(string decision)
    {
        if (!IsValidPromptDecision(decision))
            throw Invalid("Unsupported prompt decision value.");

        var buffer = new ArrayBufferWriter<byte>(64);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", CurrentVersion);
            writer.WriteString("decision", decision);
            writer.WriteEndObject();
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static DesktopBrokerPromptDecisionResponse ParsePromptDecisionResponse(ReadOnlySpan<byte> utf8Json)
    {
        ValidateStrictHandshakeJson(utf8Json, AllowedDecisionProperties, requireAllAllowedProperties: true);

        using var doc = JsonDocument.Parse(
            utf8Json.ToArray(),
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });

        var root = doc.RootElement;
        var version = ReadExactInt32(root, "version");
        if (version != CurrentVersion)
            throw Invalid("Unsupported prompt decision version.");

        var decision = ReadRequiredString(root, "decision", maxLength: 32);
        if (!IsValidPromptDecision(decision))
            throw Invalid("Invalid prompt decision value.");

        return new DesktopBrokerPromptDecisionResponse(version, decision);
    }

    public static async ValueTask WritePromptDecisionResponseAsync(
        Stream stream,
        string decision,
        CancellationToken cancellationToken)
    {
        var json = EncodePromptDecisionResponse(decision);
        await WriteRawFrameAsync(stream, json, cancellationToken).ConfigureAwait(false);
    }

    public static byte[] EncodeUpdateStatusResponse(SelfUpdateStatusSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        var normalized = SelfUpdateStatusSnapshot.Normalize(snapshot);

        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
        }))
        {
            writer.WriteStartObject();
            writer.WriteNumber("version", CurrentVersion);
            writer.WriteString("repository", normalized.Repository);
            writer.WriteString("currentVersion", normalized.CurrentVersion);
            writer.WriteString("currentReleaseId", normalized.CurrentReleaseId);
            writer.WriteNumber("currentSequence", normalized.CurrentSequence);
            writer.WriteBoolean("updateAvailable", normalized.UpdateAvailable);
            WriteNullableString(writer, "latestVersion", normalized.LatestVersion);
            WriteNullableString(writer, "latestReleaseId", normalized.LatestReleaseId);
            if (normalized.LatestSequence.HasValue)
                writer.WriteNumber("latestSequence", normalized.LatestSequence.Value);
            else
                writer.WriteNull("latestSequence");
            writer.WriteString("state", normalized.State);
            writer.WriteNumber("progressPercent", normalized.ProgressPercent);
            WriteNullableString(writer, "lastErrorCode", normalized.LastErrorCode);
            WriteNullableString(writer, "lastCheckedAtUtc", normalized.LastCheckedAtUtc);
            WriteNullableString(writer, "lastUpdatedAtUtc", normalized.LastUpdatedAtUtc);
            writer.WriteEndObject();
            writer.Flush();
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static async ValueTask WriteUpdateStatusResponseAsync(
        Stream stream,
        SelfUpdateStatusSnapshot snapshot,
        CancellationToken cancellationToken)
    {
        var json = EncodeUpdateStatusResponse(snapshot);
        await WriteRawFrameAsync(stream, json, cancellationToken).ConfigureAwait(false);
    }

    private static void WriteNullableString(Utf8JsonWriter writer, string propertyName, string? value)
    {
        if (value is null)
            writer.WriteNull(propertyName);
        else
            writer.WriteString(propertyName, value);
    }

    public static bool IsValidPromptDecision(string? value)
        => value is DecisionApproved or DecisionRejected or DecisionExpired or DecisionUnavailable;

    public static bool IsValidSasCode(string? value)
        => value is { Length: 7 }
            && char.IsAsciiDigit(value[0])
            && char.IsAsciiDigit(value[1])
            && char.IsAsciiDigit(value[2])
            && value[3] == ' '
            && char.IsAsciiDigit(value[4])
            && char.IsAsciiDigit(value[5])
            && char.IsAsciiDigit(value[6]);

    public static DesktopBrokerHandshakeResponse ParseResponse(ReadOnlySpan<byte> utf8Json)
    {
        ValidateStrictHandshakeJson(utf8Json, AllowedResponseProperties, requireAllAllowedProperties: true);

        using var doc = JsonDocument.Parse(
            utf8Json.ToArray(),
            new JsonDocumentOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 4,
            });

        var root = doc.RootElement;
        var version = ReadExactInt32(root, "version");
        if (version != CurrentVersion)
        {
            throw Invalid("Unsupported broker response version.");
        }

        if (!root.TryGetProperty("ok", out var okProp)
            || okProp.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw Invalid("Broker response 'ok' must be boolean.");
        }

        var ok = okProp.GetBoolean();
        string? errorCode = null;
        if (!root.TryGetProperty("errorCode", out var errProp))
        {
            throw Invalid("Broker response missing 'errorCode'.");
        }

        if (errProp.ValueKind == JsonValueKind.String)
        {
            errorCode = errProp.GetString();
            if (!DesktopErrorCodes.IsValidCode(errorCode))
            {
                throw Invalid("Broker response 'errorCode' is invalid.");
            }
        }
        else if (errProp.ValueKind != JsonValueKind.Null)
        {
            throw Invalid("Broker response 'errorCode' must be string or null.");
        }

        if (ok && errorCode is not null)
        {
            throw Invalid("Broker response cannot be ok=true with non-null errorCode.");
        }

        if (!ok && errorCode is null)
        {
            throw Invalid("Broker response cannot be ok=false with null errorCode.");
        }

        return new DesktopBrokerHandshakeResponse(version, ok, errorCode);
    }

    public static async ValueTask WriteResponseAsync(
        Stream stream,
        DesktopBrokerHandshakeResponse response,
        CancellationToken cancellationToken)
    {
        var json = EncodeResponse(response);
        await WriteRawFrameAsync(stream, json, cancellationToken).ConfigureAwait(false);
    }

    public static async ValueTask<DesktopBrokerHandshakeResponse> ReadResponseAsync(
        Stream stream,
        CancellationToken cancellationToken)
    {
        var raw = await ReadBoundedFrameAsync(stream, cancellationToken).ConfigureAwait(false);
        return ParseResponse(raw);
    }

    public static bool IsLowercaseHex64(string? value)
    {
        if (value is null || value.Length != 64)
        {
            return false;
        }

        foreach (var ch in value)
        {
            var isHex = (ch is >= '0' and <= '9') || (ch is >= 'a' and <= 'f');
            if (!isHex)
            {
                return false;
            }
        }

        return true;
    }

    private static void ValidateStrictHandshakeJson(
        ReadOnlySpan<byte> utf8Json,
        HashSet<string> allowedTopLevelKeys,
        bool requireAllAllowedProperties = false)
    {
        if (utf8Json.Length is < 1 or > MaximumHandshakeFrameBytes)
        {
            throw Invalid("Broker handshake JSON length is out of bounds.");
        }

        if (utf8Json.Length >= 3 && utf8Json[0] == 0xEF && utf8Json[1] == 0xBB && utf8Json[2] == 0xBF)
        {
            throw Invalid("UTF-8 BOM is forbidden in broker handshake frames.");
        }

        try
        {
            _ = StrictUtf8.GetCharCount(utf8Json);
        }
        catch (DecoderFallbackException ex)
        {
            throw new DesktopProtocolException(DesktopBrokerErrorCodes.RequestInvalid, "Invalid UTF-8 in broker handshake.", ex);
        }

        var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 4,
        });

        HashSet<string>? rootKeys = null;
        var depth = 0;

        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        if (depth != 0 || rootKeys is not null)
                        {
                            throw Invalid("Nested objects are not permitted in broker handshake frames.");
                        }

                        rootKeys = new HashSet<string>(StringComparer.Ordinal);
                        depth = 1;
                        break;

                    case JsonTokenType.EndObject:
                        if (depth != 1)
                        {
                            throw Invalid("Unexpected JSON object closure.");
                        }

                        depth = 0;
                        break;

                    case JsonTokenType.StartArray:
                        throw Invalid("Arrays are not permitted in broker handshake frames.");

                    case JsonTokenType.PropertyName:
                    {
                        if (depth != 1 || rootKeys is null)
                        {
                            throw Invalid("Unexpected property outside root handshake object.");
                        }

                        var key = reader.GetString();
                        if (key is null
                            || key.Contains('\0', StringComparison.Ordinal)
                            || !allowedTopLevelKeys.Contains(key)
                            || !rootKeys.Add(key))
                        {
                            throw Invalid($"Unknown or duplicate handshake property '{key}'.");
                        }

                        break;
                    }
                }
            }
        }
        catch (JsonException ex)
        {
            throw new DesktopProtocolException(DesktopBrokerErrorCodes.RequestInvalid, "Malformed JSON in broker handshake.", ex);
        }

        if (rootKeys is null || depth != 0 || reader.BytesConsumed != utf8Json.Length)
        {
            throw Invalid("Broker handshake must be a single complete JSON object.");
        }

        if (requireAllAllowedProperties && rootKeys.Count != allowedTopLevelKeys.Count)
        {
            throw Invalid("Broker response is missing required properties.");
        }
    }

    private static int ReadExactInt32(JsonElement root, string key)
    {
        if (!root.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.Number)
        {
            throw Invalid($"Handshake property '{key}' must be an integer.");
        }

        var raw = prop.GetRawText();
        foreach (var ch in raw)
        {
            if (ch is '.' or 'e' or 'E')
            {
                throw Invalid($"Handshake property '{key}' must be an exact integer.");
            }
        }

        if (!prop.TryGetInt32(out var val))
        {
            throw Invalid($"Handshake property '{key}' is out of Int32 range.");
        }

        return val;
    }

    private static string ReadRequiredString(JsonElement root, string key, int maxLength)
    {
        if (!root.TryGetProperty(key, out var prop)
            || prop.ValueKind != JsonValueKind.String
            || prop.GetString() is not { Length: > 0 } value
            || value.Length > maxLength
            || value.Any(char.IsControl))
        {
            throw Invalid($"Handshake property '{key}' is invalid.");
        }

        return value;
    }

    private static string ReadRequiredLowercaseHex64(JsonElement root, string key)
    {
        var value = ReadRequiredString(root, key, maxLength: 64);
        if (!IsLowercaseHex64(value))
        {
            throw Invalid($"Handshake property '{key}' must be 64 lowercase hex characters.");
        }

        return value;
    }

    private static Guid ReadRequiredNonZeroLowercaseUuid(JsonElement root, string key)
    {
        var text = ReadRequiredString(root, key, maxLength: 36);
        if (!DesktopEnvelopeWire.TryParseLowercaseUuid(text, out var uuid) || uuid == Guid.Empty)
        {
            throw Invalid($"Handshake property '{key}' must be a canonical non-zero lowercase UUID.");
        }

        return uuid;
    }

    private static Guid? ReadOptionalNonZeroLowercaseUuid(JsonElement root, string key)
    {
        if (!root.TryGetProperty(key, out var prop) || prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.String
            || prop.GetString() is not { } text
            || !DesktopEnvelopeWire.TryParseLowercaseUuid(text, out var uuid)
            || uuid == Guid.Empty)
        {
            throw Invalid($"Handshake property '{key}' must be null or a canonical non-zero lowercase UUID.");
        }

        return uuid;
    }

    private static void EnsureNullOrAbsent(JsonElement root, string key)
    {
        if (root.TryGetProperty(key, out var prop) && prop.ValueKind != JsonValueKind.Null)
        {
            throw Invalid($"Handshake property '{key}' is not permitted for this command.");
        }
    }

    private static long ReadExactPositiveInt64(JsonElement root, string key)
    {
        if (!root.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.Number)
            throw Invalid($"Handshake property '{key}' must be an integer.");

        var raw = prop.GetRawText();
        foreach (var ch in raw)
        {
            if (ch is '.' or 'e' or 'E')
                throw Invalid($"Handshake property '{key}' must be an exact integer.");
        }

        if (!prop.TryGetInt64(out var val) || val <= 0)
            throw Invalid($"Handshake property '{key}' must be a positive Int64.");

        return val;
    }

    private static string ReadRequiredTrimmedDisplayName(JsonElement root, string key, int maxUtf8Bytes)
    {
        var value = ReadRequiredString(root, key, maxLength: maxUtf8Bytes);
        if (!string.Equals(value.Trim(), value, StringComparison.Ordinal)
            || StrictUtf8.GetByteCount(value) > maxUtf8Bytes)
        {
            throw Invalid($"Handshake property '{key}' must be trimmed and <= {maxUtf8Bytes} UTF-8 bytes.");
        }

        return value;
    }

    private static string ReadRequiredSasCode(JsonElement root, string key)
    {
        var value = ReadRequiredString(root, key, maxLength: 7);
        if (!IsValidSasCode(value))
            throw Invalid($"Handshake property '{key}' must match 6-digit SAS format 'DDD DDD'.");

        return value;
    }

    private static DesktopProtocolException Invalid(string message) =>
        new(DesktopBrokerErrorCodes.RequestInvalid, message);
}
