using System.Security.Cryptography;
using System.Text;
using JTS.WindowsCompanion.Control;
using Xunit;

namespace JTS.WindowsCompanion.Enrollment.Tests;

public sealed class DesktopEnrollmentAndRevocationCascadeTests
{
    [Fact]
    public async Task NewlyApprovedEnrollmentGrantIncludesAuthorizeDesktopOperation()
    {
        using var f = new EnrollmentFixture();
        await f.Coordinator.EnrollAsync(f.Code);
        await f.Coordinator.StepAsync();
        f.Confirm();
        await f.Coordinator.StepAsync();

        var approved = Assert.Single(f.Grants.ListLocally()).Grant!;
        Assert.Equal(8, approved.Operations.Count);
        Assert.Contains(ControlOperation.AuthorizeDesktop, approved.Operations);
        Assert.Contains(ControlOperation.Status, approved.Operations);
        Assert.Contains(ControlOperation.UpdateCheck, approved.Operations);
        Assert.Contains(ControlOperation.UpdateApply, approved.Operations);
    }

    [Fact]
    public async Task RemoteParentRevocationTombstonesDesktopSidecarAndAwaitsDesktopBrokerDrainBeforeSigningReceipt()
    {
        using var env = new DesktopRevocationFixture();
        await env.BindAsync();
        var desktopGrantId = env.CommitDesktopGrant(env.Request.PairingID, env.Request.GrantID, env.Request.ControllerDeviceID, env.Request.ControllerSPKIBase64);
        Assert.NotNull(await env.DesktopGrants.FindActiveAsync(env.Request.ControllerDeviceID, desktopGrantId));

        var brokerDrainStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseBrokerDrain = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var events = new List<string>();

        env.OnWorkerDrain = () => events.Add("worker-drained");
        env.Broker.OnRevokeAndDrain = async (owner, pairingId, token) =>
        {
            Assert.Equal(env.Request.ControllerDeviceID, owner);
            Assert.Equal(env.Request.PairingID, pairingId);
            events.Add("desktop-broker-drain-started");
            brokerDrainStarted.TrySetResult();
            await releaseBrokerDrain.Task.WaitAsync(token);
            events.Add("desktop-broker-drained");
        };

        var revokeRequest = env.CreateSignedRevocationRequest();
        env.Revocations.Pending.Add(new(revokeRequest, env.Request.ControllerSPKIBase64));

        var stepTask = env.Coordinator.StepAsync();
        await brokerDrainStarted.Task.WaitAsync(TimeSpan.FromSeconds(3));

        // BEFORE desktop broker finishes draining:
        // 1. All 3 durable stores (pairings, control-grants, desktop-grants) MUST already be durably tombstoned.
        Assert.NotNull(Assert.Single(env.Pairings.ListLocally()).RevokedAt);
        Assert.NotNull(Assert.Single(env.Grants.ListLocally()).RevokedAt);
        Assert.NotNull(Assert.Single(env.DesktopGrants.ListLocally()).RevokedAt);
        Assert.Null(await env.DesktopGrants.FindActiveAsync(env.Request.ControllerDeviceID, desktopGrantId));
        // 2. ZERO JTS-PAIR-REVOKED-2 completion receipts may exist or be delivered yet!
        Assert.Empty(env.Revocations.Completed);

        // Release desktop broker drain -> JTS-PAIR-REVOKED-2 receipt is now signed and delivered.
        releaseBrokerDrain.SetResult();
        await stepTask;

        var receipt = Assert.Single(env.Revocations.Completed);
        Assert.Equal(revokeRequest.RequestHash, receipt.RequestHash);
        Assert.Equal(new[] { "worker-drained", "desktop-broker-drain-started", "desktop-broker-drained" }, events);
        Assert.Equal("revoked", (await env.Coordinator.StatusAsync()).State);
    }

    [Fact]
    public async Task FailedDesktopBrokerDrainWithholdsRevocationReceiptUntilSubsequentRetryConfirmsDrain()
    {
        using var env = new DesktopRevocationFixture();
        await env.BindAsync();
        var desktopGrantId = env.CommitDesktopGrant(env.Request.PairingID, env.Request.GrantID, env.Request.ControllerDeviceID, env.Request.ControllerSPKIBase64);

        var failBroker = true;
        env.Broker.OnRevokeAndDrain = (_, _, _) =>
            failBroker ? Task.FromException(new IOException("desktop broker busy")) : Task.CompletedTask;

        env.Revocations.Pending.Add(new(env.CreateSignedRevocationRequest(), env.Request.ControllerSPKIBase64));
        await env.Coordinator.StepAsync();

        // Tombstones are durable, but JTS-PAIR-REVOKED-2 is withheld because desktop drain failed!
        Assert.NotNull(Assert.Single(env.DesktopGrants.ListLocally()).RevokedAt);
        Assert.Null(await env.DesktopGrants.FindActiveAsync(env.Request.ControllerDeviceID, desktopGrantId));
        Assert.Empty(env.Revocations.Completed);
        var pendingStatus = await env.Coordinator.StatusAsync();
        Assert.Equal("revoking", pendingStatus.State);
        Assert.Equal("ENROLLMENT_REVOCATION_PENDING", pendingStatus.ErrorCode);

        failBroker = false;
        await env.Coordinator.StepAsync();
        Assert.Single(env.Revocations.Completed);
        Assert.Equal("revoked", (await env.Coordinator.StatusAsync()).State);
        Assert.True(env.Broker.Calls.Count >= 2);
    }

    [Fact]
    public async Task LocalRevokeAndStartupReplayTombstoneDesktopSidecarsAndOldEpochDoesNotKillNewEpochDesktopGrant()
    {
        using var env = new DesktopRevocationFixture();
        await env.BindAsync();
        var oldDesktopGrant = env.CommitDesktopGrant(env.Request.PairingID, env.Request.GrantID, env.Request.ControllerDeviceID, env.Request.ControllerSPKIBase64);
        var oldRevokeRequest = env.CreateSignedRevocationRequest();

        // 1. Local administrator revocation tombstones desktop sidecar and drains desktop broker.
        var status = await env.Coordinator.StatusAsync();
        await env.Coordinator.RevokeAsync(status.InvitationId!.Value);
        Assert.NotNull(env.DesktopGrants.FindRecord(oldDesktopGrant)!.RevokedAt);
        Assert.Single(env.Broker.Calls);

        // 2. Enroll a fresh epoch for the same controller and commit a fresh DesktopGrant under the new epoch.
        var freshPairingId = Guid.NewGuid();
        var freshControlGrantId = Guid.NewGuid();
        var freshEnrollment = env.Request with
        {
            PairingID = freshPairingId,
            GrantID = freshControlGrantId,
            FileGrantID = Guid.NewGuid(),
            RdpGrantID = Guid.NewGuid(),
        };
        env.Pairings.ApproveLocally(freshEnrollment.Pairing(), freshEnrollment.ControllerDeviceID);
        env.Grants.ApproveLocally(new ControlGrant(
            freshEnrollment.ControllerDeviceID,
            freshControlGrantId,
            DateTimeOffset.MaxValue,
            Enum.GetValues<ControlOperation>(),
            ["powershell.v1"],
            allowDisconnected: true));
        var freshDesktopGrant = env.CommitDesktopGrant(freshPairingId, freshControlGrantId, freshEnrollment.ControllerDeviceID, freshEnrollment.ControllerSPKIBase64);

        // 3. Delayed old-epoch revocation confirms old tombstone without revoking freshDesktopGrant or draining fresh desktop session!
        var callsBefore = env.Broker.Calls.Count;
        env.Revocations.Pending.Add(new(oldRevokeRequest, env.Request.ControllerSPKIBase64));
        await env.Coordinator.StepAsync();
        Assert.Single(env.Revocations.Completed);
        Assert.Equal(callsBefore, env.Broker.Calls.Count);
        Assert.NotNull(await env.DesktopGrants.FindActiveAsync(freshEnrollment.ControllerDeviceID, freshDesktopGrant));
    }

    [Fact]
    public async Task PrepareStartupTombstonesDesktopSidecarsBeforeHostStartsAndStillAwaitsBrokerDrainForReceipt()
    {
        using var env = new DesktopRevocationFixture();
        await env.BindAsync();
        var desktopGrantId = env.CommitDesktopGrant(env.Request.PairingID, env.Request.GrantID, env.Request.ControllerDeviceID, env.Request.ControllerSPKIBase64);
        var revokeRequest = env.CreateSignedRevocationRequest();

        env.PersistJournaledRevocationAndRunStartup(revokeRequest);

        // Startup tombstoned desktop-grants.sqlite before any control host or executor starts, without issuing a receipt yet
        Assert.NotNull(env.DesktopGrants.FindRecord(desktopGrantId)!.RevokedAt);
        Assert.Empty(env.Revocations.Completed);
        Assert.Empty(env.Broker.Calls);

        // Subsequent runtime StepAsync drains broker and then completes receipt
        await env.Coordinator.StepAsync();
        Assert.Single(env.Broker.Calls);
        Assert.Single(env.Revocations.Completed);
    }

    private sealed class RecordingDesktopBroker : IDesktopBrokerClient
    {
        internal List<(string OwnerDeviceId, Guid? PairingId)> Calls { get; } = [];
        internal Func<string, Guid?, CancellationToken, Task>? OnRevokeAndDrain;

        public Task ServeSessionAsync(Stream laneStream, DesktopBrokerSessionContext context, CancellationToken cancellationToken)
            => Task.CompletedTask;

        public async ValueTask RevokeAndDrainOwnerAsync(string ownerDeviceId, Guid? pairingId, CancellationToken cancellationToken)
        {
            Calls.Add((ownerDeviceId, pairingId));
            if (OnRevokeAndDrain is not null)
                await OnRevokeAndDrain(ownerDeviceId, pairingId, cancellationToken);
        }
    }

    private sealed class DesktopRevocationFixture : IDisposable
    {
        private readonly EnrollmentFixture _inner = new(mailbox: true);
        private readonly TestProtector _desktopProtector = new();
        private readonly ECDsa _proofSigner = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        internal DurableDesktopGrantStore DesktopGrants { get; }
        internal RecordingDesktopBroker Broker { get; } = new();
        internal EnrollmentCoordinator Coordinator { get; private set; }
        internal Action? OnWorkerDrain;

        internal string Code => _inner.Code;
        internal JTS.WindowsCompanion.Pairing.RelayDelegatedEnrollment Request => _inner.Request;
        internal JTS.WindowsCompanion.Pairing.DurableRelayPairingStore Pairings => _inner.Pairings;
        internal DurableControlGrantStore Grants => _inner.Grants;
        internal FakeRevocationRelay Revocations => _inner.Revocations;

        internal DesktopRevocationFixture()
        {
            _inner.Coordinator.Dispose();
            DesktopGrants = DurableDesktopGrantStore.CreateNew(
                Path.Combine(_inner.DirectoryPath, "desktop-grants.sqlite"),
                _desktopProtector,
                clock: _inner.Clock);
            Coordinator = new EnrollmentCoordinator(
                _inner.Path,
                "https://relay.example.test",
                _inner.Spki,
                _inner.Identity,
                _desktopProtector,
                _ => { },
                _inner.Pairings,
                _inner.Grants,
                _inner.Pairings.RevokeAsync,
                _inner.Grants.RevokeAsync,
                (_, _, _) => ValueTask.CompletedTask,
                _inner.Relay,
                _inner.Clock,
                checkpoint: null,
                revocations: _inner.Revocations,
                drainPeer: (_, _) => { OnWorkerDrain?.Invoke(); return ValueTask.CompletedTask; },
                desktopGrants: DesktopGrants,
                desktopBroker: Broker);
        }

        internal async Task BindAsync()
        {
            await Coordinator.EnrollAsync(Code);
            await Coordinator.StepAsync();
            _inner.Confirm();
            await Coordinator.StepAsync();
            Assert.Equal("bound", (await Coordinator.StatusAsync()).State);
        }

        internal RevocationRequest CreateSignedRevocationRequest() => _inner.RevokeRequest();

        internal void PersistJournaledRevocationAndRunStartup(RevocationRequest request)
        {
            Coordinator.Dispose();
            using (var journal = new RevocationJournal(_inner.Path + ".revocations", _inner.Identity.DeviceId, _desktopProtector, _ => { }))
                journal.Save(new(new(request, _inner.Request.ControllerSPKIBase64)));
            EnrollmentCoordinator.PrepareStartupCore(
                _inner.Path,
                "https://relay.example.test",
                _inner.Identity.DeviceId,
                _desktopProtector,
                _ => { },
                _inner.Pairings,
                _inner.Grants,
                _inner.Clock,
                checkpoint: null,
                desktopGrants: DesktopGrants);
            Coordinator = new EnrollmentCoordinator(
                _inner.Path,
                "https://relay.example.test",
                _inner.Spki,
                _inner.Identity,
                _desktopProtector,
                _ => { },
                _inner.Pairings,
                _inner.Grants,
                _inner.Pairings.RevokeAsync,
                _inner.Grants.RevokeAsync,
                (_, _, _) => ValueTask.CompletedTask,
                _inner.Relay,
                _inner.Clock,
                checkpoint: null,
                revocations: _inner.Revocations,
                drainPeer: (_, _) => { OnWorkerDrain?.Invoke(); return ValueTask.CompletedTask; },
                desktopGrants: DesktopGrants,
                desktopBroker: Broker);
        }

        internal Guid CommitDesktopGrant(Guid pairingId, Guid controlGrantId, string controllerDeviceId, string controllerSpkiBase64)
        {
            var desktopGrantId = Guid.NewGuid();
            var issuedAt = _inner.Clock.Now.ToUnixTimeSeconds();
            var expiresAt = issuedAt + 3600;
            var targetBinding = new string('d', 64);
            var transcript = Encoding.UTF8.GetBytes(string.Join('\n',
                "jts-desktop-grant-v1",
                "1",
                "https://relay.example.test",
                targetBinding,
                _inner.Identity.DeviceId,
                controllerDeviceId,
                pairingId.ToString("D"),
                controlGrantId.ToString("D"),
                desktopGrantId.ToString("D"),
                issuedAt,
                expiresAt,
                controllerSpkiBase64));
            var proofSha = Convert.ToHexStringLower(SHA256.HashData(transcript));
            var dummySig = Convert.ToBase64String(_proofSigner.SignData(transcript, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            var proof = new DesktopGrantProof(
                1,
                "https://relay.example.test",
                targetBinding,
                _inner.Identity.DeviceId,
                controllerDeviceId,
                pairingId,
                controlGrantId,
                desktopGrantId,
                issuedAt,
                expiresAt,
                controllerSpkiBase64,
                dummySig);
            DesktopGrants.CommitProof(proof, proofSha, issuedAt);
            return desktopGrantId;
        }

        public void Dispose()
        {
            Coordinator.Dispose();
            DesktopGrants.Dispose();
            _proofSigner.Dispose();
            _desktopProtector.Dispose();
            _inner.Dispose();
        }
    }
}
