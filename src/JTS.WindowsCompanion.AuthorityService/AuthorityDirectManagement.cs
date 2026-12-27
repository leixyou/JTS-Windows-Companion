using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;

namespace JTS.WindowsCompanion.AuthorityService;

/// <summary>
/// Bridges the local administrator management pipe to the native <c>jts-direct-v1</c> LAN server and local pairing stores:
/// mints <c>jtswin://pair/...</c> invitations, surfaces pending Mac requests, approves/rejects them and
/// performs the full local revocation cascade across both direct and relay pairings. Never logs invitation codes or secrets.
/// </summary>
internal sealed class AuthorityDirectManagement : IDirectEnrollmentManagement, IDisposable
{
    private readonly object _gate = new();
    private readonly SemaphoreSlim _revocation = new(1, 1);
    private readonly DirectEnrollmentCoordinator? _enrollment;
    private readonly DirectLanServer? _server;
    private readonly DirectMdnsAdvertiser? _mdnsAdvertiser;
    private readonly DurableRelayPairingStore _pairings;
    private readonly DurableControlGrantStore _controlGrants;
    private readonly DurableDesktopGrantStore _desktopGrants;
    private readonly IDesktopBrokerClient _desktopBroker;
    private readonly CompanionControlHost _host;
    private readonly Func<string, Guid, CancellationToken, ValueTask>? _relayRevokePairing;
    private readonly string _deviceId;
    private readonly TimeProvider _clock;
    private readonly Dictionary<string, string> _controllerNames = new(StringComparer.Ordinal);
    private readonly Dictionary<Guid, CancellationTokenSource> _activePrompts = [];
    private readonly Dictionary<Guid, Task> _promptTasks = [];
    private readonly CancellationTokenSource _shutdownCts = new();
    private Guid? _currentInvitation;
    private string? _currentHost;
    private int _currentPort;
    private bool _disposed;

    internal AuthorityDirectManagement(
        string deviceId,
        DirectEnrollmentCoordinator? enrollment,
        DirectLanServer? server,
        DurableRelayPairingStore pairings,
        DurableControlGrantStore controlGrants,
        DurableDesktopGrantStore desktopGrants,
        IDesktopBrokerClient desktopBroker,
        CompanionControlHost host,
        Func<string, Guid, CancellationToken, ValueTask>? relayRevokePairing,
        TimeProvider clock,
        DirectMdnsAdvertiser? mdnsAdvertiser = null)
    {
        _deviceId = deviceId;
        _enrollment = enrollment;
        _server = server;
        _mdnsAdvertiser = mdnsAdvertiser;
        _pairings = pairings;
        _controlGrants = controlGrants;
        _desktopGrants = desktopGrants;
        _desktopBroker = desktopBroker;
        _host = host;
        _relayRevokePairing = relayRevokePairing;
        _clock = clock;

        if (_enrollment is not null)
        {
            _enrollment.PendingApprovalLocked += OnPendingApprovalLocked;
            _enrollment.PendingApprovalResolved += OnPendingApprovalResolved;
        }
    }

    internal bool IsActive => _server is not null && _enrollment is not null;
    internal int? LanPort => _server?.BoundPort;

    public Task<DirectInvitationResult> CreateInvitationAsync(string host, int? port, bool allowWindows10Tls12, string? displayName,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var (enrollment, server) = RequireDirectServer();
        var boundPort = (int)server.BoundPort;
        var effectivePort = port ?? boundPort;
        if (effectivePort != boundPort)
            throw new EnrollmentException("ENROLLMENT_DIRECT_PORT_MISMATCH");
        var name = string.IsNullOrWhiteSpace(displayName) ? DefaultDisplayName() : displayName.Trim();
        return Translate(() =>
        {
            lock (_gate)
            {
                // A regenerated code supersedes the previous one: an outstanding, unbound invitation stops being accepted.
                if (_currentInvitation is { } previous)
                {
                    CancelPromptLocked(previous);
                    TryReject(previous);
                }
                enrollment.AllowDiscoveryTls12 = allowWindows10Tls12;
                _mdnsAdvertiser?.SetAllowWindows10Tls12(allowWindows10Tls12);
                var invitation = enrollment.CreateInvitation(name, host.Trim(), (ushort)effectivePort, allowWindows10Tls12);
                _currentInvitation = invitation.InvitationUuid;
                _currentHost = invitation.Host;
                _currentPort = invitation.Port;
                return Task.FromResult(new DirectInvitationResult(
                    invitation.EncodeCode(),
                    invitation.InvitationUuid,
                    invitation.Host,
                    invitation.Port,
                    invitation.ExpiresAtUnixSeconds,
                    invitation.AllowWindows10TLS12));
            }
        });
    }

    public Task<DirectManagementStatus> StatusAsync(CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        return Task.FromResult(Snapshot());
    }

    public async Task<DirectManagementStatus> ApproveAsync(Guid invitationId, CancellationToken token)
    {
        var (enrollment, _) = RequireDirectServer();
        CancelPrompt(invitationId);
        var receipt = await TranslateAsync(() => enrollment.ApproveAsync(invitationId, token)).ConfigureAwait(false);
        lock (_gate)
        {
            _controllerNames[receipt.ControllerDeviceId] = receipt.ControllerName;
            if (_currentInvitation == invitationId)
                _currentInvitation = null;
        }
        return Snapshot();
    }

    public Task<DirectManagementStatus> RejectAsync(Guid invitationId, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        var (enrollment, _) = RequireDirectServer();
        CancelPrompt(invitationId);
        _ = Translate(() => enrollment.Reject(invitationId));
        lock (_gate)
        {
            if (_currentInvitation == invitationId)
                _currentInvitation = null;
        }
        return Task.FromResult(Snapshot());
    }

    public Task RevokeAllAsync(CancellationToken token) => RevokeAllCoreAsync(namedTarget: null, token);

    internal async Task<bool> RevokeAllOrMatchAsync(Guid? namedTarget, CancellationToken token)
    {
        var acted = false;
        await _revocation.WaitAsync(token).ConfigureAwait(false);
        try
        {
            lock (_gate)
            {
                CancelAllPromptsLocked();
                if (namedTarget is { } target && _enrollment?.GetInvitationStatus(target) is { } targetSnap
                    && string.Equals(targetSnap.Status, "pending", StringComparison.Ordinal))
                {
                    TryReject(target);
                    acted = true;
                }
                if (_currentInvitation is { } current)
                {
                    TryReject(current);
                    acted = true;
                }
                _currentInvitation = null;
                foreach (var pending in SafePendingApprovals())
                {
                    TryReject(pending.InvitationId);
                    acted = true;
                }
            }

            var drainPending = false;
            var now = _clock.GetUtcNow();
            var activePairings = ListActivePairings(now);
            var activeControlGrants = _controlGrants.ListLocally()
                .Where(g => g.RevokedAt is null && g.Grant?.ExpiresAt > now)
                .ToArray();

            var owners = activePairings.Select(p => p.ControllerDeviceId)
                .Concat(activeControlGrants.Select(g => g.OwnerDeviceId))
                .Distinct(StringComparer.Ordinal)
                .ToArray();

            foreach (var owner in owners)
            {
                acted = true;
                var ownerPairings = activePairings
                    .Where(p => string.Equals(p.ControllerDeviceId, owner, StringComparison.Ordinal))
                    .ToArray();

                // 1. Revoke all desktop grants owned by this controller (across every parent control grant and pairing epoch).
                await _desktopGrants.RevokeByOwnerOrPairingAsync(owner, pairingId: null, CancellationToken.None).ConfigureAwait(false);

                // 2. Drain any active desktop broker sessions for this controller.
                if (ownerPairings.Length == 0)
                {
                    try { await _desktopBroker.RevokeAndDrainOwnerAsync(owner, pairingId: null, token).ConfigureAwait(false); }
                    catch (Exception error) when (error is not OperationCanceledException || !token.IsCancellationRequested) { drainPending = true; }
                }
                else
                {
                    foreach (var record in ownerPairings)
                    {
                        try { await _desktopBroker.RevokeAndDrainOwnerAsync(owner, record.PairingId, token).ConfigureAwait(false); }
                        catch (Exception error) when (error is not OperationCanceledException || !token.IsCancellationRequested) { drainPending = true; }
                    }
                }

                // 3. Durably revoke every control grant for this owner, cancelling live jobs and control streams.
                var grantIds = ownerPairings
                    .SelectMany(r => r.Policy?.GrantsFor(RelayLane.Control) ?? [])
                    .Concat(activeControlGrants
                        .Where(g => string.Equals(g.OwnerDeviceId, owner, StringComparison.Ordinal))
                        .Select(g => g.GrantId))
                    .Distinct()
                    .ToArray();
                foreach (var grantId in grantIds)
                    await _host.RevokeGrantDurablyAsync(owner, grantId, CancellationToken.None).ConfigureAwait(false);

                // 4. Durably revoke every pairing epoch and cut all active relay + DirectLanServer sockets.
                foreach (var record in ownerPairings)
                {
                    var pairingId = record.PairingId;
                    if (_relayRevokePairing is not null)
                    {
                        try { await _relayRevokePairing(owner, pairingId, CancellationToken.None).ConfigureAwait(false); }
                        catch (Exception error) when (error is not ControlProtocolException { Code: "CONTROL_PAIRING_REVOCATION_NOT_DURABLE" }) { drainPending = true; }
                        if (_server is not null)
                        {
                            var stopped = _server.StopPeer(owner, pairingId);
                            try { await Task.WhenAll(stopped).WaitAsync(TimeSpan.FromSeconds(5), CancellationToken.None).ConfigureAwait(false); }
                            catch { drainPending = true; }
                        }
                    }
                    else if (_server is not null)
                    {
                        try { await _server.RevokePairingAsync(owner, pairingId, CancellationToken.None).ConfigureAwait(false); }
                        catch (Exception error) when (error is not PairingStoreException) { drainPending = true; }
                    }
                    else
                    {
                        await _pairings.RevokeAsync(owner, pairingId, CancellationToken.None).ConfigureAwait(false);
                    }

                    if ((await _pairings.FindAsync(owner, CancellationToken.None).ConfigureAwait(false))?.PairingId == pairingId)
                        throw new EnrollmentException("ENROLLMENT_REVOCATION_NOT_DURABLE");
                }

                // 5. Ensure control host blocks the peer and finishes draining any running worker execution.
                _host.RevokePeer(owner);
                try { await _host.DrainRevokedPeerAsync(owner, CancellationToken.None).ConfigureAwait(false); }
                catch { drainPending = true; }
            }

            if (drainPending)
                throw new EnrollmentException("ENROLLMENT_REVOCATION_DRAIN_PENDING");

            return acted;
        }
        finally
        {
            _revocation.Release();
        }
    }

    private async Task RevokeAllCoreAsync(Guid? namedTarget, CancellationToken token)
        => _ = await RevokeAllOrMatchAsync(namedTarget, token).ConfigureAwait(false);

    internal DirectManagementStatus Snapshot()
    {
        var now = _clock.GetUtcNow();
        var nowUnix = now.ToUnixTimeSeconds();
        lock (_gate)
        {
            var active = IsActive;
            var pending = active ? SafePendingApprovals() : [];
            var chosenPending = pending.FirstOrDefault(p => p.InvitationId == _currentInvitation) ?? pending.FirstOrDefault();
            if (chosenPending?.ControllerDeviceId is { } pendingDevice && chosenPending.ControllerName is { } pendingName)
                _controllerNames.TryAdd(pendingDevice, pendingName);

            DirectInvitationSnapshot? current = null;
            if (active && _currentInvitation is { } currentId)
            {
                current = SafeInvitationStatus(currentId);
                if (current is null || !string.Equals(current.Status, "pending", StringComparison.Ordinal)
                    || current.InvitationExpiresAtUnixSeconds <= nowUnix)
                    current = null;
            }

            var paired = ListActivePairings(now).OrderByDescending(p => p.ApprovedAt).FirstOrDefault();
            var state = paired is not null ? DirectManagementStatus.Bound
                : chosenPending is not null ? DirectManagementStatus.Pending
                : current is not null ? DirectManagementStatus.Waiting
                : DirectManagementStatus.Idle;
            string? pairedName = null;
            if (paired is not null)
                _controllerNames.TryGetValue(paired.ControllerDeviceId, out pairedName);

            return new DirectManagementStatus(
                state,
                _deviceId,
                Active: active,
                LanPort: LanPort,
                InvitationId: current?.InvitationId,
                InvitationHost: current is null ? null : _currentHost,
                InvitationPort: current is null ? null : _currentPort,
                InvitationExpiresAtUnixSeconds: current?.InvitationExpiresAtUnixSeconds,
                AllowWindows10Tls12: current?.AllowWindows10TLS12 ?? (_enrollment?.AllowDiscoveryTls12 ?? false),
                PendingInvitationId: chosenPending?.InvitationId,
                PendingControllerName: chosenPending?.ControllerName,
                PendingControllerDeviceId: chosenPending?.ControllerDeviceId,
                PairedControllerName: pairedName,
                PairedControllerDeviceId: paired?.ControllerDeviceId,
                PendingSasCode: chosenPending?.PendingSasCode);
        }
    }

    private (DirectEnrollmentCoordinator Enrollment, DirectLanServer Server) RequireDirectServer()
        => _enrollment is not null && _server is not null
            ? (_enrollment, _server)
            : throw new EnrollmentException("ENROLLMENT_DIRECT_UNAVAILABLE");

    private List<RelayPairingRecord> ListActivePairings(DateTimeOffset now)
    {
        var active = new List<RelayPairingRecord>();
        for (var offset = 0; offset < 4096; offset += 64)
        {
            var page = _pairings.ListLocally(offset, 64);
            active.AddRange(page.Where(p => p.RevokedAt is null && p.ApprovedAt <= now && p.Policy?.ExpiresAt > now));
            if (page.Count < 64)
                break;
        }
        return active;
    }

    private IReadOnlyList<DirectInvitationSnapshot> SafePendingApprovals()
    {
        if (_enrollment is null) return [];
        try { return _enrollment.ListPendingApprovals(); }
        catch (ObjectDisposedException) { return []; }
    }

    private DirectInvitationSnapshot? SafeInvitationStatus(Guid invitationId)
    {
        if (_enrollment is null) return null;
        try { return _enrollment.GetInvitationStatus(invitationId); }
        catch (ObjectDisposedException) { return null; }
    }

    private void TryReject(Guid invitationId)
    {
        if (_enrollment is null) return;
        try { _ = _enrollment.Reject(invitationId); }
        catch (LanRelayException) { /* Already bound, unknown or pruned: nothing left to cancel. */ }
        catch (ObjectDisposedException) { }
    }

    private void OnPendingApprovalLocked(DirectInvitationSnapshot snapshot)
    {
        if (snapshot.InvitationId == Guid.Empty
            || string.IsNullOrWhiteSpace(snapshot.ControllerName)
            || string.IsNullOrWhiteSpace(snapshot.ControllerDeviceId)
            || string.IsNullOrWhiteSpace(snapshot.PendingSasCode))
        {
            return;
        }

        CancellationTokenSource promptCts;
        lock (_gate)
        {
            if (_disposed || _activePrompts.ContainsKey(snapshot.InvitationId))
                return;

            promptCts = CancellationTokenSource.CreateLinkedTokenSource(_shutdownCts.Token);
            _activePrompts[snapshot.InvitationId] = promptCts;
            _promptTasks[snapshot.InvitationId] = Task.Run(
                () => RunDesktopApprovalPromptAsync(snapshot, promptCts),
                CancellationToken.None);
        }
    }

    private void OnPendingApprovalResolved(Guid invitationId) => CancelPrompt(invitationId);

    private async Task RunDesktopApprovalPromptAsync(
        DirectInvitationSnapshot snapshot,
        CancellationTokenSource promptCts)
    {
        try
        {
            var remainingSeconds = snapshot.InvitationExpiresAtUnixSeconds - _clock.GetUtcNow().ToUnixTimeSeconds();
            if (remainingSeconds <= 0)
                return;

            using var expiryCts = new CancellationTokenSource(
                TimeSpan.FromSeconds(Math.Clamp(remainingSeconds + 2, 1L, 600L)),
                _clock);
            using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(promptCts.Token, expiryCts.Token);

            var request = new DirectPairingPromptRequest(
                snapshot.InvitationId,
                snapshot.ControllerName!,
                snapshot.ControllerDeviceId!,
                snapshot.PendingSasCode!,
                snapshot.InvitationExpiresAtUnixSeconds);

            var decision = await _desktopBroker.PromptDirectPairingApprovalAsync(request, linkedCts.Token).ConfigureAwait(false);
            if (promptCts.IsCancellationRequested)
                return;

            if (string.Equals(decision, DirectPairingPromptDecisions.Approved, StringComparison.Ordinal))
            {
                _ = await ApproveAsync(snapshot.InvitationId, _shutdownCts.Token).ConfigureAwait(false);
            }
            else if (string.Equals(decision, DirectPairingPromptDecisions.Rejected, StringComparison.Ordinal))
            {
                _ = await RejectAsync(snapshot.InvitationId, _shutdownCts.Token).ConfigureAwait(false);
            }
        }
        catch
        {
            // Prompt cancellation (SetupWindow action, revocation, expiration) or unavailable desktop broker
            // is completely non-fatal; SetupWindow polling/approval remains operational.
        }
        finally
        {
            lock (_gate)
            {
                if (_activePrompts.TryGetValue(snapshot.InvitationId, out var active) && ReferenceEquals(active, promptCts))
                    _activePrompts.Remove(snapshot.InvitationId);
                _promptTasks.Remove(snapshot.InvitationId);
            }

            promptCts.Dispose();
        }
    }

    private void CancelPrompt(Guid invitationId)
    {
        lock (_gate)
        {
            CancelPromptLocked(invitationId);
        }
    }

    private void CancelPromptLocked(Guid invitationId)
    {
        if (_activePrompts.Remove(invitationId, out var cts))
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }
    }

    private void CancelAllPromptsLocked()
    {
        foreach (var cts in _activePrompts.Values)
        {
            try { cts.Cancel(); } catch (ObjectDisposedException) { }
        }

        _activePrompts.Clear();
    }

    public void Dispose()
    {
        Task[] pendingTasks;
        lock (_gate)
        {
            if (_disposed)
                return;
            _disposed = true;
            CancelAllPromptsLocked();
            pendingTasks = [.. _promptTasks.Values];
            _promptTasks.Clear();
        }

        if (_enrollment is not null)
        {
            _enrollment.PendingApprovalLocked -= OnPendingApprovalLocked;
            _enrollment.PendingApprovalResolved -= OnPendingApprovalResolved;
        }

        try { _shutdownCts.Cancel(); } catch { }
        if (pendingTasks.Length > 0)
        {
            try { Task.WaitAll(pendingTasks, TimeSpan.FromSeconds(2)); } catch { }
        }

        _shutdownCts.Dispose();
        _revocation.Dispose();
    }

    private static string DefaultDisplayName()
    {
        var name = Environment.MachineName.Trim();
        return name.Length is >= 1 and <= 64 && !name.Any(char.IsControl) ? name : "Windows";
    }

    private static T Translate<T>(Func<T> operation)
    {
        try { return operation(); }
        catch (LanRelayException error) { throw new EnrollmentException(error.Code); }
        catch (ArgumentException) { throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID"); }
    }

    private static async Task<T> TranslateAsync<T>(Func<Task<T>> operation)
    {
        try { return await operation().ConfigureAwait(false); }
        catch (LanRelayException error) { throw new EnrollmentException(error.Code); }
        catch (ControlProtocolException error) { throw new EnrollmentException(error.Code); }
        catch (PairingStoreException) { throw new EnrollmentException("ENROLLMENT_DIRECT_APPROVAL_FAILED"); }
        catch (ControlPolicyException) { throw new EnrollmentException("ENROLLMENT_DIRECT_APPROVAL_FAILED"); }
    }
}
