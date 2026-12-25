using Xunit;
using JTS.WindowsCompanion.Relay;

namespace JTS.WindowsCompanion.Pairing.Tests;

public sealed class PairingPersistenceTests
{
    [Theory]
    [InlineData(RelayTlsPolicy.Tls13)]
    [InlineData(RelayTlsPolicy.ExplicitWindows10Tls12)]
    public async Task AllThreeLanePoliciesReopenExactlyWithSealedGrantBindings(RelayTlsPolicy tls)
    {
        using var f = new PairingFixture();
        var grants = Enum.GetValues<RelayLane>().ToDictionary(l => l, _ => (IReadOnlyList<Guid>)new[] { Guid.NewGuid() });
        var policy = f.Policy(tls: tls, lanes: Enum.GetValues<RelayLane>(), grants: grants);
        using (var store = f.Create())
        {
            var approved = store.ApproveLocally(policy, f.PeerId); Assert.Null(approved.RevokedAt);
            Assert.Equal(f.Clock.GetUtcNow(), approved.ApprovedAt);
            Assert.Equal("wal", f.Sql("PRAGMA journal_mode;"));
            foreach (var file in System.IO.Directory.GetFiles(f.Directory.FullName).Where(p => !p.EndsWith(".lease", StringComparison.Ordinal)))
            {
                using var handle = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                var bytes = new byte[handle.Length];
                handle.ReadExactly(bytes);
                foreach (var id in grants.Values.SelectMany(v => v)) Assert.True(bytes.AsSpan().IndexOf(id.ToByteArray()) < 0);
            }
        }
        using var reopened = f.Open(); var restored = await reopened.FindAsync(f.PeerId);
        Assert.NotNull(restored); Assert.True(policy.SamePolicy(restored));
        Assert.Null(await reopened.FindAsync(new string('c', 64))); Assert.Equal(1L, f.Sql("PRAGMA user_version;"));
    }

    [Fact]
    public async Task RevokedKnownAndUnknownEpochsRemainTombstonedAcrossReopen()
    {
        using var f = new PairingFixture(); var known = f.Policy(); var absent = f.Policy();
        using (var store = f.Create())
        {
            store.ApproveLocally(known, f.PeerId); await store.RevokeAsync(f.PeerId, known.PairingId);
            await store.RevokeAsync(f.PeerId, absent.PairingId);
        }
        using var reopened = f.Open(); Assert.Null(await reopened.FindAsync(f.PeerId));
        foreach (var policy in new[] { known, absent })
        {
            Assert.Equal("PAIRING_EPOCH_CONFLICT", Assert.Throws<PairingStoreException>(() => reopened.ApproveLocally(policy, f.PeerId)).Code);
            await reopened.RevokeAsync(f.PeerId, policy.PairingId);
        }
        Assert.Equal(2, reopened.ListLocally().Count); Assert.All(reopened.ListLocally(), r => Assert.NotNull(r.RevokedAt));
    }

    [Fact]
    public async Task NewEpochRequiresPriorRevocationAndDoesNotInheritOldGrants()
    {
        using var f = new PairingFixture(); using var store = f.Create(); var grant = Guid.NewGuid();
        var old = f.Policy(grants: new Dictionary<RelayLane, IReadOnlyList<Guid>> { [RelayLane.Control] = [grant] });
        store.ApproveLocally(old, f.PeerId); var next = f.Policy();
        Assert.Equal("PAIRING_PEER_ALREADY_PAIRED", Assert.Throws<PairingStoreException>(() => store.ApproveLocally(next, f.PeerId)).Code);
        await store.RevokeAsync(f.PeerId, old.PairingId); store.ApproveLocally(next, f.PeerId);
        Assert.Empty((await store.FindAsync(f.PeerId))!.GrantsFor(RelayLane.Control));
        Assert.Equal("PAIRING_EPOCH_CONFLICT", (await Assert.ThrowsAsync<PairingStoreException>(() => store.RevokeAsync(f.PeerId, old.PairingId).AsTask())).Code);
        Assert.Equal(next.PairingId, (await store.FindAsync(f.PeerId))!.PairingId);
    }

    [Fact]
    public async Task ExpiryAndBackwardsClockCannotAuthorizeAndCapacityDoesNotEvictHistory()
    {
        using var f = new PairingFixture(); using var store = f.Create(1); var policy = f.Policy(); store.ApproveLocally(policy, f.PeerId);
        f.Clock.Advance(TimeSpan.FromMinutes(-1)); Assert.Null(await store.FindAsync(f.PeerId));
        f.Clock.Advance(TimeSpan.FromHours(2)); Assert.Null(await store.FindAsync(f.PeerId));
        await store.RevokeAsync(f.PeerId, policy.PairingId);
        Assert.Equal("PAIRING_STORE_CAPACITY", Assert.Throws<PairingStoreException>(() => store.ApproveLocally(f.Policy(), f.PeerId)).Code);
        Assert.NotNull(Assert.Single(store.ListLocally()).RevokedAt);
    }

    [Fact]
    public async Task CancelledOrWrongOwnerRevocationCannotChangeApproval()
    {
        using var f = new PairingFixture(); using var store = f.Create(); var policy = f.Policy(); store.ApproveLocally(policy, f.PeerId);
        using var cancelled = new CancellationTokenSource(); cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => store.RevokeAsync(f.PeerId, policy.PairingId, cancelled.Token).AsTask());
        await Assert.ThrowsAsync<PairingStoreException>(() => store.RevokeAsync(new string('c', 64), policy.PairingId).AsTask());
        Assert.NotNull(await store.FindAsync(f.PeerId));
    }

    [Fact]
    public async Task IdenticalRepeatedApprovalIsIdempotentButChangesConflict()
    {
        using var f = new PairingFixture(); using var store = f.Create(); var policy = f.Policy();
        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => Task.Run(() => store.ApproveLocally(policy, f.PeerId))));
        Assert.All(results, r => Assert.Equal(results[0].ApprovedAt, r.ApprovedAt)); Assert.Single(store.ListLocally());
        var changed = f.Policy(id: policy.PairingId, tls: RelayTlsPolicy.ExplicitWindows10Tls12);
        Assert.Equal("PAIRING_EPOCH_CONFLICT", Assert.Throws<PairingStoreException>(() => store.ApproveLocally(changed, f.PeerId)).Code);
    }

    [Fact]
    public void MissingStoreWrongProtectorAndWrongLocalIdentityNeverReinitialize()
    {
        using var f = new PairingFixture();
        Assert.Equal("PAIRING_STORE_NOT_INITIALIZED", Assert.Throws<PairingStoreException>(() => f.Open()).Code); Assert.False(File.Exists(f.Path));
        using (var store = f.Create()) store.ApproveLocally(f.Policy(), f.PeerId);
        Assert.Throws<IOException>(() => f.Create()); using var wrong = new TestProtector();
        Assert.Equal("PAIRING_STORE_INVALID", Assert.Throws<PairingStoreException>(() => new DurableRelayPairingStore(f.Path, f.LocalId, wrong)).Code);
        Assert.Equal("PAIRING_STORE_INVALID", Assert.Throws<PairingStoreException>(() => new DurableRelayPairingStore(f.Path, new string('c', 64), f.Protector)).Code);
        using var reopened = f.Open(); Assert.Single(reopened.ListLocally());
    }

    [Fact]
    public void ConfirmationMustMatchPeerAndCannotApproveSelf()
    {
        using var f = new PairingFixture(); using var store = f.Create();
        Assert.Equal("PAIRING_CONFIRMATION_MISMATCH", Assert.Throws<PairingStoreException>(() => store.ApproveLocally(f.Policy(), f.LocalId)).Code);
        Assert.Equal("PAIRING_CONFIRMATION_MISMATCH", Assert.Throws<PairingStoreException>(() => store.ApproveLocally(f.Policy(peer: f.LocalId), f.LocalId)).Code);
        Assert.Empty(store.ListLocally());
    }

    [Fact]
    public void LeaseReparsePathAndUnboundedInventoryAreRejected()
    {
        using var f = new PairingFixture();
        using (var store = f.Create())
        {
            Assert.Throws<IOException>(() => f.Open());
            Assert.Throws<ArgumentOutOfRangeException>(() => store.ListLocally(count: 65));
            Assert.Throws<ArgumentOutOfRangeException>(() => store.ListLocally(offset: -1));
        }
        if (!OperatingSystem.IsWindows())
        {
            var link = System.IO.Path.Combine(f.Directory.FullName, "linked.sqlite"); File.CreateSymbolicLink(link, f.Path);
            Assert.Throws<ArgumentException>(() => new DurableRelayPairingStore(link, f.LocalId, f.Protector));
        }
    }

    [Fact]
    public async Task LegacyV1ThreeLaneBinaryRecordsRemainByteExactAndBackwardCompatible()
    {
        using var f = new PairingFixture();
        var pairingId = Guid.NewGuid();
        var controlGrant = Guid.NewGuid();
        var fileGrant = Guid.NewGuid();
        var rdpGrant = Guid.NewGuid();
        var approvedAt = f.Clock.GetUtcNow();
        var expiresAt = approvedAt.AddHours(2);

        // Build exact pre-desktop-v1 binary format: version 1, mask 7, ONLY 3 ushort counts (Control, File, Rdp).
        byte[] legacyV1Plaintext;
        using (var ms = new MemoryStream())
        using (var writer = new BinaryWriter(ms, System.Text.Encoding.UTF8, leaveOpen: true))
        {
            writer.Write((byte)1);
            writer.Write(pairingId.ToByteArray());
            writer.Write(Convert.FromHexString(f.PeerId));
            writer.Write(true);
            writer.Write(approvedAt.ToUnixTimeMilliseconds());
            writer.Write(expiresAt.ToUnixTimeMilliseconds());
            writer.Write((byte)RelayTlsPolicy.Tls13);
            writer.Write((byte)7); // Control (1) | File (2) | Rdp (4)
            writer.Write((ushort)1); writer.Write(controlGrant.ToByteArray());
            writer.Write((ushort)1); writer.Write(fileGrant.ToByteArray());
            writer.Write((ushort)1); writer.Write(rdpGrant.ToByteArray());
            writer.Write(false);
            writer.Flush();
            legacyV1Plaintext = ms.ToArray();
        }

        // 1. Pre-existing v1 bytes on disk open cleanly in RelayPairingCodec and DurableRelayPairingStore.
        using (var store = f.Create())
        {
            var storeId = (string)f.Sql("SELECT store_id FROM pairing_metadata;")!;
            var purpose = System.Text.Encoding.UTF8.GetBytes($"JTS-DEVICE-PAIRING-V1/record\n{storeId}\n{f.LocalId}\n{f.PeerId}\n{pairingId:D}");
            var legacyCipher = f.Protector.Protect(legacyV1Plaintext, purpose);

            var openedRecord = RelayPairingCodec.Open(legacyCipher, f.PeerId, pairingId, f.Protector, purpose);
            Assert.NotNull(openedRecord.Policy);
            Assert.Equal([RelayLane.Control, RelayLane.File, RelayLane.Rdp], openedRecord.Policy!.AllowedLanes);
            Assert.Equal([controlGrant], openedRecord.Policy.GrantsFor(RelayLane.Control));
            Assert.Equal([fileGrant], openedRecord.Policy.GrantsFor(RelayLane.File));
            Assert.Equal([rdpGrant], openedRecord.Policy.GrantsFor(RelayLane.Rdp));
            Assert.Empty(openedRecord.Policy.GrantsFor(RelayLane.Desktop));

            // 2. Sealing a 3-lane policy without Desktop emits version 1 byte-for-byte identical plaintext (no 4th ushort!).
            var resealedCipher = RelayPairingCodec.Seal(openedRecord, f.Protector, purpose);
            var resealedPlaintext = f.Protector.Unprotect(resealedCipher, purpose);
            Assert.Equal(1, resealedPlaintext[0]);
            Assert.Equal(legacyV1Plaintext, resealedPlaintext);

            // 3. Injecting raw v1 ciphertext into SQLite works seamlessly across FindAsync, ListLocally, and RevokeAsync.
            f.Sql("INSERT INTO relay_pairings VALUES($id,$owner,1,$record);",
                ("$id", pairingId.ToString("D")), ("$owner", f.PeerId), ("$record", legacyCipher));
            var found = await store.FindAsync(f.PeerId);
            Assert.NotNull(found);
            Assert.True(openedRecord.Policy.SamePolicy(found!));

            await store.RevokeAsync(f.PeerId, pairingId);
            Assert.Null(await store.FindAsync(f.PeerId));
            var revokedCipher = (byte[])f.Sql("SELECT sealed_record FROM relay_pairings WHERE pairing_id=$id;", ("$id", pairingId.ToString("D")))!;
            var revokedPlaintext = f.Protector.Unprotect(revokedCipher, purpose);
            Assert.Equal(1, revokedPlaintext[0]);
        }
    }

    [Fact]
    public async Task FourLaneDesktopPolicyUsesRecordVersion2AndRoundTripsCleanly()
    {
        using var f = new PairingFixture();
        var controlGrant = Guid.NewGuid();
        var desktopGrant = Guid.NewGuid();
        var policy = f.Policy(
            lanes: [RelayLane.Control, RelayLane.Desktop],
            grants: new Dictionary<RelayLane, IReadOnlyList<Guid>>
            {
                [RelayLane.Control] = [controlGrant],
                [RelayLane.Desktop] = [desktopGrant],
            });

        using (var store = f.Create())
        {
            store.ApproveLocally(policy, f.PeerId);
            var storeId = (string)f.Sql("SELECT store_id FROM pairing_metadata;")!;
            var purpose = System.Text.Encoding.UTF8.GetBytes($"JTS-DEVICE-PAIRING-V1/record\n{storeId}\n{f.LocalId}\n{f.PeerId}\n{policy.PairingId:D}");
            var cipher = (byte[])f.Sql("SELECT sealed_record FROM relay_pairings;")!;
            var clear = f.Protector.Unprotect(cipher, purpose);
            Assert.Equal(2, clear[0]);
            Assert.Equal(9, clear[67]); // Control (1) | Desktop (8)
        }

        using var reopened = f.Open();
        var restored = await reopened.FindAsync(f.PeerId);
        Assert.NotNull(restored);
        Assert.True(policy.SamePolicy(restored!));
        Assert.Equal([RelayLane.Control, RelayLane.Desktop], restored!.AllowedLanes);
        Assert.Equal([controlGrant], restored.GrantsFor(RelayLane.Control));
        Assert.Equal([desktopGrant], restored.GrantsFor(RelayLane.Desktop));
        Assert.True(restored.PeerTrust.Allows(RelayLane.Desktop));

        await reopened.RevokeAsync(f.PeerId, policy.PairingId);
        Assert.Null(await reopened.FindAsync(f.PeerId));
        Assert.NotNull(Assert.Single(reopened.ListLocally()).RevokedAt);
    }
}
