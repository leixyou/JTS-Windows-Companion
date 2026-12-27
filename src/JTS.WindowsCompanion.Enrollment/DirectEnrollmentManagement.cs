using System.Text.Json.Serialization;

namespace JTS.WindowsCompanion.Enrollment;

/// <summary>
/// A freshly minted 5-minute <c>jtswin://pair/...</c> LAN Direct invitation, returned only to the elevated local
/// setup client over the administrator/authority ACL-protected <c>JTSCompanionEnrollment25</c> pipe.
/// The invitation code embeds the one-use pairing secret: never log it or include it in error output.
/// </summary>
public sealed record DirectInvitationResult(
    string InvitationCode,
    Guid InvitationId,
    string Host,
    int Port,
    long ExpiresAtUnixSeconds,
    bool AllowWindows10Tls12)
{
    public override string ToString()
        => $"DirectInvitationResult {{ InvitationId = {InvitationId:D}, Host = {Host}, Port = {Port}, "
            + $"ExpiresAtUnixSeconds = {ExpiresAtUnixSeconds}, AllowWindows10Tls12 = {AllowWindows10Tls12}, InvitationCode = (secret omitted) }}";
}

/// <summary>
/// LAN Direct (<c>jts-direct-v1</c>) management snapshot. Contains no secrets.
/// <para><see cref="State"/> is <c>bound</c> when any active direct or relay pairing exists, <c>pending</c> when a Mac
/// request awaits local approval, <c>waiting</c> when an unexpired invitation is outstanding, otherwise <c>idle</c>.</para>
/// </summary>
public sealed record DirectManagementStatus(
    string State,
    string DeviceId,
    bool Active,
    int? LanPort,
    Guid? InvitationId,
    string? InvitationHost,
    int? InvitationPort,
    long? InvitationExpiresAtUnixSeconds,
    bool AllowWindows10Tls12,
    Guid? PendingInvitationId,
    string? PendingControllerName,
    string? PendingControllerDeviceId,
    string? PairedControllerName,
    string? PairedControllerDeviceId,
    string? ErrorCode = null,
    string? PendingSasCode = null)
{
    public const string Idle = "idle";
    public const string Waiting = "waiting";
    public const string Pending = "pending";
    public const string Bound = "bound";

    [JsonIgnore] public bool HasPendingRequest => PendingInvitationId is not null;
    [JsonIgnore] public bool IsBound => string.Equals(State, Bound, StringComparison.Ordinal);

    /// <summary>Status reported when the authority has no LAN Direct server (relay-only or legacy installation).</summary>
    public static DirectManagementStatus Inactive(string deviceId, bool bound)
        => new(bound ? Bound : Idle, deviceId, false, null, null, null, null, null, false, null, null, null, null, null);
}

/// <summary>Authority-side LAN Direct operations exposed to the local management pipe.</summary>
public interface IDirectEnrollmentManagement
{
    Task<DirectInvitationResult> CreateInvitationAsync(string host, int? port, bool allowWindows10Tls12, string? displayName, CancellationToken token);
    Task<DirectManagementStatus> StatusAsync(CancellationToken token);
    Task<DirectManagementStatus> ApproveAsync(Guid invitationId, CancellationToken token);
    Task<DirectManagementStatus> RejectAsync(Guid invitationId, CancellationToken token);

    /// <summary>
    /// Revokes every active pairing (direct and relay): desktop grants, desktop broker drain, control grants,
    /// pairing epoch, live direct sockets, and any outstanding direct invitation.
    /// </summary>
    Task RevokeAllAsync(CancellationToken token);
}
