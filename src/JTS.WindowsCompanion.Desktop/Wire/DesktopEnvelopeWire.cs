using System.Buffers;
using System.Buffers.Binary;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace JTS.WindowsCompanion.Desktop.Wire;

public static class DesktopEnvelopeWire
{
    public const int MaximumFrameBytes = 8 * 1024 * 1024; // 8,388,608
    public const int MaximumDecodedPayloadBytes = 6 * 1024 * 1024; // 6,291,456
    public const int MaximumBodyKeys = 64;
    public const int MaximumOperationLength = 64;
    public const int MaximumWriteChunkBytes = 16 * 1024;
    public const int MaximumJsonDepth = 96;

    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    private static readonly string[] RequiredTopLevelKeys =
    [
        "body",
        "generation",
        "id",
        "kind",
        "operation",
        "payloadBase64",
        "sessionId",
        "version",
    ];

    private static readonly int MaximumPayloadBase64Length =
        ((MaximumDecodedPayloadBytes + 2) / 3) * 4;

    internal static readonly JsonSerializerOptions BodySerializerOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        NumberHandling = JsonNumberHandling.Strict,
        WriteIndented = false,
    };

    public static byte[] EncodeJson(DesktopEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidateEnvelope(envelope);

        var buffer = new ArrayBufferWriter<byte>(512);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
            Indented = false,
            SkipValidation = false,
        }))
        {
            // Sorted top-level keys matching Mac JSONEncoder(.sortedKeys, .withoutEscapingSlashes)
            // and always emitting all 8 required keys (with explicit null when absent).
            writer.WriteStartObject();

            writer.WritePropertyName("body");
            WriteValidatedJsonElement(writer, envelope.Body);

            writer.WriteString("generation", envelope.Generation.ToString("D"));

            if (envelope.Id is null)
            {
                writer.WriteNull("id");
            }
            else
            {
                writer.WriteString("id", envelope.Id);
            }

            writer.WriteString("kind", envelope.Kind);

            if (envelope.Operation is null)
            {
                writer.WriteNull("operation");
            }
            else
            {
                writer.WriteString("operation", envelope.Operation);
            }

            if (envelope.PayloadBase64 is null)
            {
                writer.WriteNull("payloadBase64");
            }
            else
            {
                writer.WriteString("payloadBase64", envelope.PayloadBase64);
            }

            writer.WriteNumber("sessionId", envelope.SessionId);
            writer.WriteNumber("version", envelope.Version);

            writer.WriteEndObject();
            writer.Flush();
        }

        if (buffer.WrittenCount is <= 0 or > MaximumFrameBytes)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop JSON exceeds the 8 MiB envelope limit.");
        }

        return buffer.WrittenSpan.ToArray();
    }

    public static byte[] EncodeFrame(DesktopEnvelope envelope)
    {
        var json = EncodeJson(envelope);
        var frame = new byte[4 + json.Length];
        BinaryPrimitives.WriteUInt32BigEndian(frame.AsSpan(0, 4), (uint)json.Length);
        json.CopyTo(frame.AsSpan(4));
        return frame;
    }

    public static DesktopEnvelope DecodeFrame(ReadOnlySpan<byte> frameBytes)
    {
        if (frameBytes.Length < 5)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop frame is too short.");
        }

        var declaredLength = BinaryPrimitives.ReadUInt32BigEndian(frameBytes[..4]);
        if (declaredLength is 0 or > MaximumFrameBytes || declaredLength != (uint)(frameBytes.Length - 4))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop frame length prefix mismatch.");
        }

        return DecodeJson(frameBytes[4..]);
    }

    public static DesktopEnvelope DecodeJson(ReadOnlySpan<byte> utf8Json)
    {
        if (utf8Json.Length is 0 or > MaximumFrameBytes)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop envelope length is out of bounds.");
        }

        // Reject UTF-8 BOM explicitly per desktop-v1 specification.
        if (utf8Json.Length >= 3 && utf8Json[0] == 0xEF && utf8Json[1] == 0xBB && utf8Json[2] == 0xBF)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "UTF-8 BOM is forbidden in desktop envelopes.");
        }

        // Reject invalid UTF-8 byte sequences (lone surrogates, overlong encodings, invalid bytes).
        try
        {
            _ = StrictUtf8.GetCharCount(utf8Json);
        }
        catch (DecoderFallbackException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Invalid UTF-8 in desktop envelope.", ex);
        }

        ValidateStrictJsonStructure(utf8Json);

        using var document = ParseDocument(utf8Json);
        var root = document.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop envelope root must be a JSON object.");
        }

        var version = ReadExactInt32(root, "version");
        var kind = ReadRequiredString(root, "kind");
        var id = ReadOptionalString(root, "id");
        var operation = ReadOptionalString(root, "operation");
        var generationText = ReadRequiredString(root, "generation");
        if (!TryParseLowercaseUuid(generationText, out var generation))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop generation must be a canonical lowercase UUID.");
        }

        var sessionId = ReadExactInt32(root, "sessionId");
        if (!root.TryGetProperty("body", out var bodyElement) || bodyElement.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop body must be a JSON object.");
        }

        var payloadBase64 = ReadOptionalString(root, "payloadBase64");

        var envelope = new DesktopEnvelope(
            kind: kind,
            id: id,
            operation: operation,
            generation: generation,
            sessionId: sessionId,
            body: bodyElement,
            payloadBase64: payloadBase64,
            version: version);

        ValidateEnvelope(envelope);
        return envelope;
    }

    public static byte[] DecodePayloadBytes(DesktopEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidateEnvelope(envelope);
        return envelope.PayloadBase64 is null ? [] : Convert.FromBase64String(envelope.PayloadBase64);
    }

    public static async ValueTask<DesktopEnvelope?> ReadAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var header = new byte[4];
        var firstRead = await stream.ReadAsync(header.AsMemory(0, 1), cancellationToken).ConfigureAwait(false);
        if (firstRead == 0)
        {
            return null;
        }

        try
        {
            await stream.ReadExactlyAsync(header.AsMemory(1, 3), cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Truncated desktop frame header.", ex);
        }

        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is 0 or > MaximumFrameBytes)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop frame length out of bounds.");
        }

        var payload = new byte[(int)length];
        try
        {
            await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        }
        catch (EndOfStreamException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Truncated desktop frame payload.", ex);
        }

        return DecodeJson(payload);
    }

    public static async ValueTask WriteAsync(Stream stream, DesktopEnvelope envelope, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var json = EncodeJson(envelope);

        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)json.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);

        for (var offset = 0; offset < json.Length; offset += MaximumWriteChunkBytes)
        {
            var chunkLength = Math.Min(MaximumWriteChunkBytes, json.Length - offset);
            await stream.WriteAsync(json.AsMemory(offset, chunkLength), cancellationToken).ConfigureAwait(false);
        }

        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static bool TryParseLowercaseUuid(string? text, out Guid uuid)
    {
        if (text is null || text.Length != 36)
        {
            uuid = Guid.Empty;
            return false;
        }

        for (var i = 0; i < text.Length; i++)
        {
            var ch = text[i];
            var isDash = i is 8 or 13 or 18 or 23;
            if (isDash)
            {
                if (ch != '-')
                {
                    uuid = Guid.Empty;
                    return false;
                }
            }
            else if (!((ch is >= '0' and <= '9') || (ch is >= 'a' and <= 'f')))
            {
                uuid = Guid.Empty;
                return false;
            }
        }

        return Guid.TryParseExact(text, "D", out uuid);
    }

    private static void ValidateEnvelope(DesktopEnvelope envelope)
    {
        if (envelope.Version != DesktopEnvelope.CurrentVersion)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Unsupported desktop envelope version.");
        }

        if (envelope.Kind is not ("request" or "response" or "state" or "frame"))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Invalid desktop envelope kind.");
        }

        if (envelope.Generation == Guid.Empty)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop generation UUID must be non-zero.");
        }

        if (envelope.SessionId < 0)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop sessionId must be non-negative.");
        }

        if (envelope.Id is not null && (!TryParseLowercaseUuid(envelope.Id, out var parsedId) || parsedId == Guid.Empty))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop id must be null or a non-zero lowercase UUID.");
        }

        if (envelope.Operation is not null && !IsValidOperationName(envelope.Operation))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop operation must be 1..64 ASCII letters or '.'.");
        }

        if (envelope.Body.ValueKind != JsonValueKind.Object)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop body must be a JSON object.");
        }

        var bodyKeyCount = 0;
        foreach (var property in envelope.Body.EnumerateObject())
        {
            bodyKeyCount++;
            if (bodyKeyCount > MaximumBodyKeys)
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop body exceeds 64 top-level keys.");
            }

            ValidateFiniteJsonNumbers(property.Value, depth: 1);
        }

        if (envelope.PayloadBase64 is not null)
        {
            if (envelope.Kind != "frame")
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "payloadBase64 is permitted only when kind is 'frame'.");
            }

            ValidateCanonicalBase64(envelope.PayloadBase64);
        }
        else if (envelope.Kind == "frame")
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Frame envelopes require a non-null canonical payloadBase64.");
        }
    }

    private static void ValidateCanonicalBase64(string text)
    {
        if (text.Length == 0 || (text.Length & 3) != 0 || text.Length > MaximumPayloadBase64Length)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Frame payloadBase64 length is invalid.");
        }

        var paddingCount = 0;
        if (text[^1] == '=')
        {
            paddingCount = text[^2] == '=' ? 2 : 1;
        }

        var dataLength = text.Length - paddingCount;
        for (var i = 0; i < dataLength; i++)
        {
            if (Base64CharValue(text[i]) < 0)
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Frame payloadBase64 contains non-canonical characters.");
            }
        }

        var decodedLength = (text.Length >> 2) * 3 - paddingCount;
        if (decodedLength is <= 0 or > MaximumDecodedPayloadBytes)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Decoded frame payload must be 1..6,291,456 bytes.");
        }

        // Canonical RFC 4648 padded Base64 requires unused trailing bits before '=' / '==' to be zero.
        if (paddingCount == 2)
        {
            if ((Base64CharValue(text[^3]) & 0x0F) != 0)
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Frame payloadBase64 must be canonical standard padded Base64.");
            }
        }
        else if (paddingCount == 1)
        {
            if ((Base64CharValue(text[^2]) & 0x03) != 0)
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Frame payloadBase64 must be canonical standard padded Base64.");
            }
        }
    }

    private static int Base64CharValue(char ch) => ch switch
    {
        >= 'A' and <= 'Z' => ch - 'A',
        >= 'a' and <= 'z' => ch - 'a' + 26,
        >= '0' and <= '9' => ch - '0' + 52,
        '+' => 62,
        '/' => 63,
        _ => -1,
    };

    private static bool IsValidOperationName(string operation)
    {
        if (operation.Length is <= 0 or > MaximumOperationLength)
        {
            return false;
        }

        foreach (var ch in operation)
        {
            var ok = (ch is >= 'A' and <= 'Z') || (ch is >= 'a' and <= 'z') || ch == '.';
            if (!ok)
            {
                return false;
            }
        }

        return true;
    }

    private static void ValidateStrictJsonStructure(ReadOnlySpan<byte> utf8Json)
    {
        var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = MaximumJsonDepth,
        });

        var objectKeyScopes = new Stack<HashSet<string>?>();
        HashSet<string>? rootKeys = null;
        var sawRootObject = false;

        try
        {
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                    {
                        var set = new HashSet<string>(StringComparer.Ordinal);
                        if (!sawRootObject && objectKeyScopes.Count == 0)
                        {
                            sawRootObject = true;
                            rootKeys = set;
                        }

                        objectKeyScopes.Push(set);
                        break;
                    }

                    case JsonTokenType.EndObject:
                    {
                        if (objectKeyScopes.Count == 0)
                        {
                            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Mismatched JSON object closure.");
                        }

                        _ = objectKeyScopes.Pop();
                        break;
                    }

                    case JsonTokenType.StartArray:
                    {
                        if (!sawRootObject && objectKeyScopes.Count == 0)
                        {
                            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop root must be an object, not an array.");
                        }

                        objectKeyScopes.Push(null);
                        break;
                    }

                    case JsonTokenType.EndArray:
                    {
                        if (objectKeyScopes.Count == 0)
                        {
                            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Mismatched JSON array closure.");
                        }

                        _ = objectKeyScopes.Pop();
                        break;
                    }

                    case JsonTokenType.PropertyName:
                    {
                        var currentScope = objectKeyScopes.Peek()
                            ?? throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Property name encountered outside JSON object.");
                        var key = reader.GetString()
                            ?? throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Null JSON property name.");
                        if (key.Contains('\0', StringComparison.Ordinal))
                        {
                            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "JSON property name contains NUL.");
                        }

                        if (!currentScope.Add(key))
                        {
                            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Duplicate JSON key '{key}' is forbidden.");
                        }

                        break;
                    }

                    case JsonTokenType.Number:
                    {
                        if (!reader.TryGetInt64(out _) && (!reader.TryGetDouble(out var dbl) || !double.IsFinite(dbl)))
                        {
                            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Non-finite JSON number is forbidden.");
                        }

                        break;
                    }
                }
            }
        }
        catch (JsonException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Malformed JSON in desktop envelope.", ex);
        }

        if (!sawRootObject || rootKeys is null || objectKeyScopes.Count != 0 || reader.BytesConsumed != utf8Json.Length)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop JSON must be a single complete object.");
        }

        if (rootKeys.Count != RequiredTopLevelKeys.Length)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop JSON must contain exact 8 required envelope keys.");
        }

        foreach (var required in RequiredTopLevelKeys)
        {
            if (!rootKeys.Contains(required))
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Missing required envelope key '{required}'.");
            }
        }
    }

    private static JsonDocument ParseDocument(ReadOnlySpan<byte> utf8Json)
    {
        try
        {
            return JsonDocument.Parse(
                utf8Json.ToArray(),
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = MaximumJsonDepth,
                });
        }
        catch (JsonException ex)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Failed to parse desktop JSON.", ex);
        }
    }

    private static int ReadExactInt32(JsonElement root, string key)
    {
        if (!root.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.Number)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' must be an integer.");
        }

        // Reject floating-point representations like 1.0 by inspecting raw text as well as TryGetInt32.
        var raw = prop.GetRawText();
        foreach (var ch in raw)
        {
            if (ch is '.' or 'e' or 'E')
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' must be an exact integer.");
            }
        }

        if (!prop.TryGetInt32(out var value))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' is out of Int32 range.");
        }

        return value;
    }

    private static string ReadRequiredString(JsonElement root, string key)
    {
        if (!root.TryGetProperty(key, out var prop) || prop.ValueKind != JsonValueKind.String)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' must be a string.");
        }

        var value = prop.GetString();
        if (value is null || value.Contains('\0', StringComparison.Ordinal))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' is invalid.");
        }

        return value;
    }

    private static string? ReadOptionalString(JsonElement root, string key)
    {
        if (!root.TryGetProperty(key, out var prop))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' is missing.");
        }

        if (prop.ValueKind == JsonValueKind.Null)
        {
            return null;
        }

        if (prop.ValueKind != JsonValueKind.String)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' must be a string or null.");
        }

        var value = prop.GetString();
        if (value is null || value.Contains('\0', StringComparison.Ordinal))
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, $"Envelope property '{key}' contains NUL.");
        }

        return value;
    }

    private static void ValidateFiniteJsonNumbers(JsonElement element, int depth)
    {
        if (depth > MaximumJsonDepth)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Desktop body exceeds maximum JSON depth.");
        }

        switch (element.ValueKind)
        {
            case JsonValueKind.Number:
                if (!element.TryGetInt64(out _) && (!element.TryGetDouble(out var dbl) || !double.IsFinite(dbl)))
                {
                    throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Non-finite number in desktop body.");
                }

                break;

            case JsonValueKind.Object:
                foreach (var prop in element.EnumerateObject())
                {
                    if (prop.Name.Contains('\0', StringComparison.Ordinal))
                    {
                        throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "NUL byte in desktop body key.");
                    }

                    ValidateFiniteJsonNumbers(prop.Value, depth + 1);
                }

                break;

            case JsonValueKind.Array:
                foreach (var item in element.EnumerateArray())
                {
                    ValidateFiniteJsonNumbers(item, depth + 1);
                }

                break;
        }
    }

    private static void WriteValidatedJsonElement(Utf8JsonWriter writer, JsonElement element)
    {
        ValidateFiniteJsonNumbers(element, depth: 0);
        element.WriteTo(writer);
    }
}
