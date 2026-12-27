using System.Runtime.Versioning;
using System.Text.Json;

namespace JTS.WindowsCompanion.Enrollment;

[SupportedOSPlatform("windows")]
public static class WindowsEnrollmentManagementClient
{
    private static readonly JsonSerializerOptions ReplyOptions = new() { PropertyNameCaseInsensitive = true };
    internal static readonly string[] StatusFields = ["state", "deviceId", "relayOrigin", "invitationId", "errorCode"];
    internal static readonly string[] DirectStatusFields =
    [
        "state", "deviceId", "active", "lanPort", "invitationId", "invitationHost", "invitationPort", "invitationExpiresAtUnixSeconds",
        "allowWindows10Tls12", "pendingInvitationId", "pendingControllerName", "pendingControllerDeviceId", "pendingSasCode",
        "pairedControllerName", "pairedControllerDeviceId", "errorCode",
    ];
    internal static readonly string[] LegacyDirectStatusFieldsWithoutSas =
    [
        "state", "deviceId", "active", "lanPort", "invitationId", "invitationHost", "invitationPort", "invitationExpiresAtUnixSeconds",
        "allowWindows10Tls12", "pendingInvitationId", "pendingControllerName", "pendingControllerDeviceId",
        "pairedControllerName", "pairedControllerDeviceId", "errorCode",
    ];
    internal static readonly string[] InvitationFields =
        ["invitationCode", "invitationId", "host", "port", "expiresAtUnixSeconds", "allowWindows10Tls12"];

    public static Task<EnrollmentManagementStatus> StatusAsync(CancellationToken token = default)
        => SendAsync<EnrollmentManagementStatus>(new(1, EnrollmentManagementOperations.Status, null, null), StatusFields, token);
    public static Task<EnrollmentManagementStatus> EnrollAsync(string code, CancellationToken token = default)
        => SendAsync<EnrollmentManagementStatus>(new(1, EnrollmentManagementOperations.Enroll, code, null), StatusFields, token);
    public static Task<EnrollmentManagementStatus> RevokeAsync(Guid invitationId, CancellationToken token = default)
        => SendAsync<EnrollmentManagementStatus>(new(1, EnrollmentManagementOperations.Revoke, null, invitationId), StatusFields, token);

    /// <summary>Revokes every active pairing (LAN Direct and relay) and cancels any outstanding direct invitation.</summary>
    public static Task<EnrollmentManagementStatus> RevokeAllAsync(CancellationToken token = default)
        => SendAsync<EnrollmentManagementStatus>(new(1, EnrollmentManagementOperations.Revoke, null, null), StatusFields, token);

    /// <summary>
    /// Mints a fresh 5-minute <c>jtswin://pair/...</c> invitation. <paramref name="port"/> defaults to the installed LAN
    /// Direct port; <paramref name="displayName"/> defaults to the computer name. The returned code is secret.
    /// </summary>
    public static Task<DirectInvitationResult> CreateDirectInvitationAsync(string host, int? port, bool allowWindows10Tls12,
        string? displayName = null, CancellationToken token = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(host);
        return SendAsync<DirectInvitationResult>(new(1, EnrollmentManagementOperations.CreateDirectInvitation, null, null)
        {
            Host = host.Trim(),
            Port = port,
            AllowWindows10Tls12 = allowWindows10Tls12,
            DisplayName = string.IsNullOrWhiteSpace(displayName) ? null : displayName.Trim(),
        }, InvitationFields, token);
    }

    /// <summary>
    /// Reads LAN Direct state. An authority installed before LAN Direct v1 rejects this operation with
    /// <c>ENROLLMENT_REQUEST_INVALID</c>, which callers should present as "upgrade required".
    /// </summary>
    public static Task<DirectManagementStatus> DirectStatusAsync(CancellationToken token = default)
        => SendAsync<DirectManagementStatus>(new(1, EnrollmentManagementOperations.DirectStatus, null, null), DirectStatusFields, token);
    public static Task<DirectManagementStatus> ApproveDirectPairingAsync(Guid invitationId, CancellationToken token = default)
        => SendAsync<DirectManagementStatus>(new(1, EnrollmentManagementOperations.ApproveDirectPairing, null, invitationId), DirectStatusFields, token);
    public static Task<DirectManagementStatus> RejectDirectPairingAsync(Guid invitationId, CancellationToken token = default)
        => SendAsync<DirectManagementStatus>(new(1, EnrollmentManagementOperations.RejectDirectPairing, null, invitationId), DirectStatusFields, token);

    private static async Task<T> SendAsync<T>(EnrollmentManagementRequest request, string[] fields, CancellationToken token) where T : class
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token); timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            using var pipe = await WindowsEnrollmentNative.ConnectAsync(timeout.Token).ConfigureAwait(false);
            await EnrollmentManagementWire.WriteAsync(pipe, request, timeout.Token).ConfigureAwait(false);
            var bytes = await EnrollmentManagementWire.ReceiveReplyAsync(pipe, timeout.Token).ConfigureAwait(false);
            return ParseReply<T>(bytes, fields);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { throw new EnrollmentException("ENROLLMENT_SERVICE_UNAVAILABLE"); }
    }

    internal static T ParseReply<T>(byte[] bytes, string[] fields) where T : class
    {
        try
        {
            using var doc = JsonDocument.Parse(bytes); var p = doc.RootElement;
            // Every operation reports failures in the legacy five-field status shape.
            if (p.ValueKind == JsonValueKind.Object && p.TryGetProperty("state", out var state) && state.ValueKind == JsonValueKind.String
                && state.GetString() == "error")
            {
                EnrollmentCrypto.Fields(p, StatusFields);
                var code = p.GetProperty("errorCode");
                throw new EnrollmentException(code.ValueKind == JsonValueKind.String && code.GetString() is { Length: > 0 and <= 128 } text
                    ? text : "ENROLLMENT_REQUEST_FAILED");
            }
            if (ReferenceEquals(fields, DirectStatusFields)
                && p.ValueKind == JsonValueKind.Object
                && !p.TryGetProperty("pendingSasCode", out _))
            {
                EnrollmentCrypto.Fields(p, LegacyDirectStatusFieldsWithoutSas);
            }
            else
            {
                EnrollmentCrypto.Fields(p, fields);
            }
            return JsonSerializer.Deserialize<T>(bytes, ReplyOptions) ?? throw new EnrollmentException("ENROLLMENT_RESPONSE_INVALID");
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or FormatException or KeyNotFoundException)
        { throw new EnrollmentException("ENROLLMENT_RESPONSE_INVALID"); }
    }
}

public sealed class WindowsEnrollmentManagementServer(
    string authoritySid,
    EnrollmentCoordinator coordinator,
    Action? onStatusQueried = null,
    Action<string>? onBeforeEnroll = null,
    Action? onAfterRevoke = null,
    IDirectEnrollmentManagement? direct = null)
{
    private static readonly string[] ActiveAttemptStates = ["pending", "claimed", "committing", "bound", "revoking"];

    public bool DirectAvailable => direct is not null;

    public async Task<EnrollmentManagementStatus> DispatchAsync(
        string operation,
        string? code = null,
        Guid? invitationId = null,
        CancellationToken token = default)
    {
        switch (operation)
        {
            case EnrollmentManagementOperations.Status:
                if (code is not null || invitationId is not null) throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");
                onStatusQueried?.Invoke();
                return await coordinator.StatusAsync(token).ConfigureAwait(false);
            case EnrollmentManagementOperations.Enroll:
                if (code is null || invitationId is not null) throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");
                onBeforeEnroll?.Invoke(code);
                return await coordinator.EnrollAsync(code, token).ConfigureAwait(false);
            case EnrollmentManagementOperations.Revoke:
                if (code is not null) throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");
                return await RevokeAsync(invitationId, token).ConfigureAwait(false);
            default:
                throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");
        }
    }

    /// <summary>
    /// Revokes the named relay attempt (or, when <paramref name="invitationId"/> is null, the latest active relay attempt)
    /// and then every active LAN Direct / relay pairing through the direct authority cascade.
    /// </summary>
    public async Task<EnrollmentManagementStatus> RevokeAsync(Guid? invitationId, CancellationToken token = default)
    {
        if (invitationId == Guid.Empty) throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");
        EnrollmentManagementStatus status;
        if (invitationId is { } named)
        {
            try
            {
                status = await coordinator.RevokeAsync(named, token).ConfigureAwait(false);
                if (direct is not null)
                    await direct.RevokeAllAsync(token).ConfigureAwait(false);
            }
            catch (EnrollmentException error) when (direct is not null && error.Code == "ENROLLMENT_NOT_FOUND")
            {
                var before = await direct.StatusAsync(token).ConfigureAwait(false);
                if (!before.IsBound && !before.HasPendingRequest && before.InvitationId != named)
                    throw;
                await direct.RevokeAllAsync(token).ConfigureAwait(false);
                status = await coordinator.StatusAsync(token).ConfigureAwait(false);
            }
        }
        else
        {
            status = await coordinator.StatusAsync(token).ConfigureAwait(false);
            if (status.InvitationId is { } latest && ActiveAttemptStates.Contains(status.State, StringComparer.Ordinal))
                status = await coordinator.RevokeAsync(latest, token).ConfigureAwait(false);
            else if (direct is null)
                throw new EnrollmentException("ENROLLMENT_NOT_FOUND");
            if (direct is not null)
                await direct.RevokeAllAsync(token).ConfigureAwait(false);
        }
        onAfterRevoke?.Invoke();
        return status;
    }

    public Task<DirectInvitationResult> CreateDirectInvitationAsync(string host, int? port, bool allowWindows10Tls12,
        string? displayName = null, CancellationToken token = default)
        => RequireDirect().CreateInvitationAsync(host, port, allowWindows10Tls12, displayName, token);

    public async Task<DirectManagementStatus> DirectStatusAsync(CancellationToken token = default)
    {
        if (direct is not null) return await direct.StatusAsync(token).ConfigureAwait(false);
        var relay = await coordinator.StatusAsync(token).ConfigureAwait(false);
        return DirectManagementStatus.Inactive(relay.DeviceId, string.Equals(relay.State, "bound", StringComparison.Ordinal));
    }

    public Task<DirectManagementStatus> ApproveDirectPairingAsync(Guid invitationId, CancellationToken token = default)
        => invitationId == Guid.Empty ? throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID") : RequireDirect().ApproveAsync(invitationId, token);

    public Task<DirectManagementStatus> RejectDirectPairingAsync(Guid invitationId, CancellationToken token = default)
        => invitationId == Guid.Empty ? throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID") : RequireDirect().RejectAsync(invitationId, token);

    internal async Task<object> DispatchRequestAsync(EnrollmentManagementRequest request, CancellationToken token)
        => request.Operation switch
        {
            EnrollmentManagementOperations.CreateDirectInvitation => await CreateDirectInvitationAsync(
                request.Host ?? throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID"), request.Port,
                request.AllowWindows10Tls12 ?? throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID"), request.DisplayName, token).ConfigureAwait(false),
            EnrollmentManagementOperations.DirectStatus => await DirectStatusAsync(token).ConfigureAwait(false),
            EnrollmentManagementOperations.ApproveDirectPairing => await ApproveDirectPairingAsync(
                request.InvitationId ?? Guid.Empty, token).ConfigureAwait(false),
            EnrollmentManagementOperations.RejectDirectPairing => await RejectDirectPairingAsync(
                request.InvitationId ?? Guid.Empty, token).ConfigureAwait(false),
            _ => await DispatchAsync(request.Operation, request.Code, request.InvitationId, token).ConfigureAwait(false),
        };

    private IDirectEnrollmentManagement RequireDirect() => direct ?? throw new EnrollmentException("ENROLLMENT_DIRECT_UNAVAILABLE");

    [SupportedOSPlatform("windows")]
    public async Task RunAsync(CancellationToken token)
    {
        // One held first-instance pipe prevents another local process from taking this name between requests.
        using var pipe = WindowsEnrollmentNative.CreateServer(authoritySid);
        while (true)
        {
            await pipe.WaitForConnectionAsync(token).ConfigureAwait(false);
            using var requestTime = CancellationTokenSource.CreateLinkedTokenSource(token); requestTime.CancelAfter(TimeSpan.FromSeconds(30));
            try
            {
                // Windows impersonates the security context of the last message read, not merely the connected process.
                // Read a bounded frame first; no parsing or operation is permitted before token verification.
                var frame = await EnrollmentManagementWire.ReadAsync(pipe, requestTime.Token).ConfigureAwait(false);
                WindowsEnrollmentNative.VerifyClient(pipe);
                var request = EnrollmentManagementWire.Parse(frame);
                var reply = await DispatchRequestAsync(request, requestTime.Token).ConfigureAwait(false);
                await EnrollmentManagementWire.ReplyAsync(pipe, reply, requestTime.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
            catch (Exception error) when (error is IOException or UnauthorizedAccessException or OperationCanceledException
                or System.Security.SecurityException or InvalidOperationException or ArgumentException)
            {
                // Only a stable error code crosses the pipe; never an exception message that could echo request material.
                try { await EnrollmentManagementWire.ReplyAsync(pipe, new EnrollmentManagementStatus("error", "", "", null,
                    error is EnrollmentException known ? known.Code : "ENROLLMENT_REQUEST_FAILED"), requestTime.Token).ConfigureAwait(false); }
                catch (Exception failure) when (failure is IOException or OperationCanceledException or InvalidOperationException or ObjectDisposedException) { }
            }
            finally { try { pipe.Disconnect(); } catch (InvalidOperationException) { } }
        }
    }
}
