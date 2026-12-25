using System.Text.Json;

namespace JTS.WindowsCompanion.Desktop.Wire;

/// <summary>
/// Represents a single desktop-v1 envelope. String formatting intentionally omits all
/// payload, body, generation, and credential contents so sensitive data is never logged.
/// </summary>
public sealed class DesktopEnvelope
{
    public const int CurrentVersion = 1;

    private static readonly JsonElement EmptyObjectElement = ParseEmptyObject();

    public DesktopEnvelope(
        string kind,
        string? id,
        string? operation,
        Guid generation,
        int sessionId,
        JsonElement? body = null,
        string? payloadBase64 = null,
        int version = CurrentVersion)
    {
        Version = version;
        Kind = kind ?? throw new ArgumentNullException(nameof(kind));
        Id = id;
        Operation = operation;
        Generation = generation;
        SessionId = sessionId;
        Body = body is { ValueKind: not JsonValueKind.Undefined } defined
            ? defined.Clone()
            : EmptyObjectElement;
        PayloadBase64 = payloadBase64;
    }

    public int Version { get; }

    public string Kind { get; }

    public string? Id { get; }

    public string? Operation { get; }

    public Guid Generation { get; }

    public int SessionId { get; }

    public JsonElement Body { get; }

    public string? PayloadBase64 { get; }

    public static DesktopEnvelope CreateRequest(
        string id,
        string operation,
        Guid generation,
        int sessionId,
        object? body = null) =>
        new(
            kind: "request",
            id: id,
            operation: operation,
            generation: generation,
            sessionId: sessionId,
            body: ToBodyElement(body),
            payloadBase64: null);

    public static DesktopEnvelope CreateResponse(
        string? id,
        string? operation,
        Guid generation,
        int sessionId,
        object? body = null) =>
        new(
            kind: "response",
            id: id,
            operation: operation,
            generation: generation,
            sessionId: sessionId,
            body: ToBodyElement(body),
            payloadBase64: null);

    public static DesktopEnvelope CreateErrorResponse(
        string? id,
        string? operation,
        Guid generation,
        int sessionId,
        string errorCode)
    {
        var validated = DesktopErrorCodes.EnsureValid(errorCode, DesktopErrorCodes.RequestInvalid);
        return new DesktopEnvelope(
            kind: "response",
            id: id,
            operation: operation,
            generation: generation,
            sessionId: sessionId,
            body: ToBodyElement(new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["errorCode"] = validated,
            }),
            payloadBase64: null);
    }

    public static DesktopEnvelope CreateState(
        Guid generation,
        int sessionId,
        object stateBody) =>
        new(
            kind: "state",
            id: null,
            operation: null,
            generation: generation,
            sessionId: sessionId,
            body: ToBodyElement(stateBody),
            payloadBase64: null);

    public static DesktopEnvelope CreateFrame(
        string? id,
        string? operation,
        Guid generation,
        int sessionId,
        object body,
        ReadOnlySpan<byte> payloadBytes) =>
        new(
            kind: "frame",
            id: id,
            operation: operation,
            generation: generation,
            sessionId: sessionId,
            body: ToBodyElement(body),
            payloadBase64: Convert.ToBase64String(payloadBytes));

    public static JsonElement ToBodyElement(object? value)
    {
        if (value is null)
        {
            return EmptyObjectElement;
        }

        if (value is JsonElement element)
        {
            return element.Clone();
        }

        return JsonSerializer.SerializeToElement(value, DesktopEnvelopeWire.BodySerializerOptions);
    }

    public override string ToString() => "DesktopEnvelope (contents omitted)";

    private static JsonElement ParseEmptyObject()
    {
        using var doc = JsonDocument.Parse("{}"u8.ToArray());
        return doc.RootElement.Clone();
    }
}
