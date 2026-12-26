using System.Buffers.Binary;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace JTS.WindowsCompanion.Enrollment;

/// <remarks>
/// Legacy operations (<c>status</c>, <c>enroll</c>, <c>revoke</c>) keep the exact four-field frame so that a new setup
/// client still talks to a not-yet-upgraded authority. LAN Direct parameters are only emitted for
/// <c>createDirectInvitation</c> and are omitted from the frame when null.
/// </remarks>
internal sealed record EnrollmentManagementRequest(int Version, string Operation, string? Code, Guid? InvitationId)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? Host { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public int? Port { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public bool? AllowWindows10Tls12 { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] public string? DisplayName { get; init; }
    public override string ToString() => "EnrollmentManagementRequest (secret omitted)";
}

internal static class EnrollmentManagementOperations
{
    internal const string Status = "status", Enroll = "enroll", Revoke = "revoke";
    internal const string CreateDirectInvitation = "createDirectInvitation", DirectStatus = "directStatus",
        ApproveDirectPairing = "approveDirectPairing", RejectDirectPairing = "rejectDirectPairing";
}
internal static class EnrollmentManagementWire
{
    internal const string PipeName = "JTSCompanionEnrollment25";
    internal static async Task<byte[]> ReadAsync(Stream input, CancellationToken token)
    {
        var header = new byte[4]; await input.ReadExactlyAsync(header, token).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is < 1 or > 8192) throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");
        var bytes = new byte[length]; await input.ReadExactlyAsync(bytes, token).ConfigureAwait(false); return bytes;
    }
    internal static async Task WriteAsync<T>(Stream output, T value, CancellationToken token)
    {
        var bytes = JsonSerializer.SerializeToUtf8Bytes(value, new JsonSerializerOptions { PropertyNamingPolicy = JsonNamingPolicy.CamelCase });
        if (bytes.Length > 8192) throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");
        var header = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(header, (uint)bytes.Length);
        await output.WriteAsync(header, token).ConfigureAwait(false); await output.WriteAsync(bytes, token).ConfigureAwait(false);
        await output.FlushAsync(token).ConfigureAwait(false);
    }
    internal static async Task<byte[]> ReceiveReplyAsync(Stream pipe, CancellationToken token)
    {
        var bytes = await ReadAsync(pipe, token).ConfigureAwait(false);
        await pipe.WriteAsync(new byte[] { 0xAC }, token).ConfigureAwait(false);
        await pipe.FlushAsync(token).ConfigureAwait(false);
        return bytes;
    }
    internal static async Task ReplyAsync<T>(Stream pipe, T value, CancellationToken token)
    {
        await WriteAsync(pipe, value, token).ConfigureAwait(false);
        // DisconnectNamedPipe discards unread bytes. A bounded acknowledgement avoids blocking FlushFileBuffers.
        var ack = new byte[1]; await pipe.ReadExactlyAsync(ack, token).ConfigureAwait(false);
        if (ack[0] != 0xAC) throw Invalid();
    }
    internal static EnrollmentManagementRequest Parse(byte[] bytes)
    {
        try
        {
            using var doc = JsonDocument.Parse(bytes); var p = doc.RootElement;
            if (p.ValueKind != JsonValueKind.Object) throw Invalid();
            var operation = p.TryGetProperty("operation", out var op) && op.ValueKind == JsonValueKind.String ? op.GetString() : null;
            if (operation == EnrollmentManagementOperations.CreateDirectInvitation)
            {
                var optional = new List<string> { "version", "operation", "code", "invitationId", "host", "allowWindows10Tls12" };
                if (p.TryGetProperty("port", out _)) optional.Add("port");
                if (p.TryGetProperty("displayName", out _)) optional.Add("displayName");
                EnrollmentCrypto.Fields(p, [.. optional]);
            }
            else EnrollmentCrypto.Fields(p, "version", "operation", "code", "invitationId");
            if (p.GetProperty("version").GetInt32() != 1) throw Invalid();
            var code = p.GetProperty("code").GetString();
            var value = p.GetProperty("invitationId"); Guid? id = value.ValueKind == JsonValueKind.Null ? null : value.GetGuid();
            switch (operation)
            {
                case EnrollmentManagementOperations.Status or EnrollmentManagementOperations.DirectStatus when code is null && id is null:
                    return new(1, operation, null, null);
                case EnrollmentManagementOperations.Enroll when code is { Length: >= 1 and <= 4096 } && id is null:
                    return new(1, operation, code, null);
                // A null invitation revokes every active pairing (LAN Direct and relay); a non-empty one names a relay attempt.
                case EnrollmentManagementOperations.Revoke when code is null && (id is null || id != Guid.Empty):
                    return new(1, operation, null, id);
                case EnrollmentManagementOperations.ApproveDirectPairing or EnrollmentManagementOperations.RejectDirectPairing
                    when code is null && id is { } nonempty && nonempty != Guid.Empty:
                    return new(1, operation, null, id);
                case EnrollmentManagementOperations.CreateDirectInvitation when code is null && id is null:
                {
                    var host = p.GetProperty("host").GetString();
                    if (host is not { Length: >= 1 and <= 253 } || host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c) || c is '/' or '\\' or '@' or '?' or '#'))
                        throw Invalid();
                    int? port = null;
                    if (p.TryGetProperty("port", out var portValue) && portValue.ValueKind != JsonValueKind.Null)
                    {
                        var parsed = portValue.GetInt32();
                        if (parsed is < 1 or > 65535) throw Invalid();
                        port = parsed;
                    }
                    var tls12 = p.GetProperty("allowWindows10Tls12");
                    if (tls12.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) throw Invalid();
                    string? displayName = null;
                    if (p.TryGetProperty("displayName", out var nameValue) && nameValue.ValueKind != JsonValueKind.Null)
                    {
                        displayName = nameValue.GetString();
                        if (displayName is not { Length: >= 1 and <= 128 } || displayName.Any(char.IsControl)
                            || !string.Equals(displayName.Trim(), displayName, StringComparison.Ordinal))
                            throw Invalid();
                    }
                    return new(1, operation, null, null)
                    {
                        Host = host,
                        Port = port,
                        AllowWindows10Tls12 = tls12.GetBoolean(),
                        DisplayName = displayName,
                    };
                }
                default:
                    throw Invalid();
            }
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or KeyNotFoundException) { throw Invalid(); }
    }
    private static EnrollmentException Invalid() => new("ENROLLMENT_REQUEST_INVALID");
}

internal static class EnrollmentCallerPolicy
{
    internal static void Require(string? sid, bool system, bool administrator, bool elevated, int tokenSession, int processSession)
    {
        if (sid is null || !sid.StartsWith("S-1-5-21-", StringComparison.Ordinal) || system || !administrator || !elevated
            || tokenSession < 1 || tokenSession != processSession) throw new EnrollmentException("ENROLLMENT_ACCESS_DENIED");
    }
}
