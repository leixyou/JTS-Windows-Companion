using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.Control;

/// <summary>Authority-owned durable sidecar store for desktop-v1 permissions (`desktop-grants.sqlite`).</summary>
public sealed class DurableDesktopGrantStore : IDisposable
{
    private const string EmptyPairingSentinel = "";
    private static readonly byte[] HeaderPurpose = Encoding.UTF8.GetBytes("JTS-COMPANION-DESKTOP-POLICY-V1/header");
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    private readonly object _gate = new();
    private readonly SqliteConnection _db;
    private readonly FileStream _lease;
    private readonly ITaskPayloadProtector _protector;
    private readonly TimeProvider _clock;
    private readonly int _maximumRecords;
    private readonly Guid _storeId;
    private bool _disposed;

    public DurableDesktopGrantStore(string databasePath, ITaskPayloadProtector protector,
        int maximumRecords = 4096, TimeProvider? clock = null)
        : this(databasePath, protector, maximumRecords, clock, createNew: false) { }

    /// <summary>Explicit first-time local setup only. Existing/missing/corrupt stores are never silently replaced.</summary>
    public static DurableDesktopGrantStore CreateNew(string databasePath, ITaskPayloadProtector protector,
        int maximumRecords = 4096, TimeProvider? clock = null)
        => new(databasePath, protector, maximumRecords, clock, createNew: true);

    private DurableDesktopGrantStore(string databasePath, ITaskPayloadProtector protector,
        int maximumRecords, TimeProvider? clock, bool createNew)
    {
        ArgumentNullException.ThrowIfNull(protector);
        if (maximumRecords is < 1 or > 16384)
            throw new ArgumentOutOfRangeException(nameof(maximumRecords));

        var path = ValidatePath(databasePath);
        if (!createNew && !File.Exists(path))
            throw new ControlPolicyException("DESKTOP_POLICY_NOT_INITIALIZED");

        _protector = protector;
        _clock = clock ?? TimeProvider.System;
        _maximumRecords = maximumRecords;
        _lease = new(path + ".lease", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        _db = new(new SqliteConnectionStringBuilder
        {
            DataSource = path,
            Mode = SqliteOpenMode.ReadWrite,
            Pooling = false,
            DefaultTimeout = 5,
        }.ToString());

        try
        {
            if (createNew)
            {
                using (new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None)) { }
            }
            _db.Open();
            if (!createNew) _storeId = AuthenticateHeader();
            Execute("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000; PRAGMA secure_delete=ON;");
            Execute("PRAGMA max_page_count=65536; PRAGMA journal_size_limit=1048576;");
            if (createNew) _storeId = Initialize();
            if (Convert.ToInt64(Scalar("SELECT count(*) FROM desktop_grants;"), System.Globalization.CultureInfo.InvariantCulture) > _maximumRecords)
                throw new ControlPolicyException("DESKTOP_POLICY_CAPACITY");
        }
        catch
        {
            _db.Dispose();
            _lease.Dispose();
            throw;
        }
    }

    public DesktopPolicyRecord? FindRecord(Guid desktopGrantId)
    {
        if (desktopGrantId == Guid.Empty)
            throw new ControlPolicyException("DESKTOP_POLICY_IDENTITY_INVALID");

        lock (_gate)
        {
            Check();
            return Read(desktopGrantId);
        }
    }

    public ValueTask<DesktopGrantBinding?> FindActiveAsync(
        string authenticatedOwner,
        Guid desktopGrantId,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateIdentity(authenticatedOwner, desktopGrantId);
        lock (_gate)
        {
            Check();
            cancellationToken.ThrowIfCancellationRequested();
            var record = Read(desktopGrantId);
            if (record is null
                || !string.Equals(record.ControllerDeviceId, authenticatedOwner, StringComparison.Ordinal)
                || record.RevokedAt is not null
                || record.Grant is null)
            {
                return ValueTask.FromResult<DesktopGrantBinding?>(null);
            }

            var now = _clock.GetUtcNow();
            var active = record.CommittedAt <= now
                && record.Grant.ExpiresAtUnixSeconds > now.ToUnixTimeSeconds()
                && record.Grant.ExpiresAt > now;
            return ValueTask.FromResult(active ? record.Grant : null);
        }
    }

    public ValueTask<DesktopGrantBinding?> FindAnyActiveForPairingAsync(
        string controllerDeviceId,
        Guid pairingId,
        IReadOnlyCollection<Guid>? allowedControlGrantIds = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateIdentity(controllerDeviceId, pairingId);
        lock (_gate)
        {
            Check();
            cancellationToken.ThrowIfCancellationRequested();
            var ids = ReadIdsForOwnerAndPairing(controllerDeviceId, pairingId);
            var now = _clock.GetUtcNow();
            var nowUnix = now.ToUnixTimeSeconds();
            foreach (var id in ids)
            {
                var record = Read(id) ?? throw Invalid();
                if (record.RevokedAt is null
                    && record.Grant is { } grant
                    && grant.PairingId == pairingId
                    && record.CommittedAt <= now
                    && grant.ExpiresAtUnixSeconds > nowUnix
                    && grant.ExpiresAt > now
                    && (allowedControlGrantIds is null || allowedControlGrantIds.Contains(grant.ControlGrantId)))
                {
                    return ValueTask.FromResult<DesktopGrantBinding?>(grant);
                }
            }
            return ValueTask.FromResult<DesktopGrantBinding?>(null);
        }
    }

    public DesktopPolicyRecord CommitProof(DesktopGrantProof proof, string proofSha256, long committedAtUnixSeconds)
    {
        ArgumentNullException.ThrowIfNull(proof);
        if (!DesktopGrantWire.IsHex64(proofSha256) || committedAtUnixSeconds is < 1 or > 253402300799)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");

        lock (_gate)
        {
            Check();
            var existing = Read(proof.DesktopGrantId);
            if (existing is not null)
            {
                if (existing.RevokedAt is not null)
                    throw new ControlProtocolException("DESKTOP_GRANT_REVOKED");
                if (existing.Grant is not null && existing.Grant.MatchesProof(proof, proofSha256))
                    return existing;
                throw new ControlProtocolException("DESKTOP_GRANT_CONFLICT");
            }

            RequireCapacity();
            var binding = new DesktopGrantBinding(
                proof.DesktopGrantId,
                proof.PairingId,
                proof.ControlGrantId,
                proof.RelayOrigin,
                proof.TargetBinding,
                proof.CompanionDeviceId,
                proof.ControllerDeviceId,
                proofSha256,
                proof.IssuedAtUnixSeconds,
                proof.ExpiresAtUnixSeconds,
                committedAtUnixSeconds,
                AckSignatureBase64: null);

            var record = new DesktopPolicyRecord(
                proof.ControllerDeviceId,
                proof.DesktopGrantId,
                proof.PairingId,
                binding,
                DateTimeOffset.FromUnixTimeSeconds(committedAtUnixSeconds),
                RevokedAt: null);
            Write(record, insert: true);
            return record;
        }
    }

    public DesktopPolicyRecord SaveAcknowledgementSignature(string controllerDeviceId, Guid desktopGrantId, string signatureBase64)
    {
        ValidateIdentity(controllerDeviceId, desktopGrantId);
        _ = DesktopGrantWire.DecodeCanonicalBase64Exact(signatureBase64, 64, "DESKTOP_GRANT_INVALID");

        lock (_gate)
        {
            Check();
            var existing = Read(desktopGrantId);
            if (existing is null || !string.Equals(existing.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal))
                throw Invalid();
            if (existing.RevokedAt is not null || existing.Grant is null)
                throw new ControlProtocolException("DESKTOP_GRANT_REVOKED");
            if (existing.Grant.AckSignatureBase64 is not null)
                return existing;

            var updated = existing with { Grant = existing.Grant with { AckSignatureBase64 = signatureBase64 } };
            Write(updated, insert: false);
            return updated;
        }
    }

    public ValueTask RevokeAsync(string controllerDeviceId, Guid desktopGrantId, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ValidateIdentity(controllerDeviceId, desktopGrantId);
        lock (_gate)
        {
            Check();
            cancellationToken.ThrowIfCancellationRequested();
            var record = Read(desktopGrantId);
            if (record is not null && !string.Equals(record.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal))
                throw new ControlPolicyException("DESKTOP_POLICY_GRANT_CONFLICT");
            if (record?.RevokedAt is not null)
                return ValueTask.CompletedTask;
            if (record is null)
                RequireCapacity();

            var revoked = record is null
                ? new DesktopPolicyRecord(controllerDeviceId, desktopGrantId, null, null, null, Now())
                : record with { RevokedAt = Now() };
            Write(revoked, insert: record is null);
            return ValueTask.CompletedTask;
        }
    }

    public ValueTask<int> RevokeByOwnerOrPairingAsync(
        string controllerDeviceId,
        Guid? pairingId = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return ValueTask.FromResult(RevokeByOwnerOrPairing(controllerDeviceId, pairingId));
    }

    public int RevokeByOwnerOrPairing(string controllerDeviceId, Guid? pairingId = null)
    {
        if (!DesktopGrantWire.IsHex64(controllerDeviceId) || pairingId == Guid.Empty)
            throw new ControlPolicyException("DESKTOP_POLICY_IDENTITY_INVALID");

        lock (_gate)
        {
            Check();
            var ids = ReadIdsForOwnerAndPairing(controllerDeviceId, pairingId);
            if (ids.Count == 0)
                return 0;

            var toRevoke = new List<DesktopPolicyRecord>(ids.Count);
            var now = Now();
            foreach (var id in ids)
            {
                var record = Read(id) ?? throw Invalid();
                if (!string.Equals(record.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal))
                    throw Invalid();
                if (pairingId is { } expectedPairing && record.PairingId != expectedPairing)
                    continue;
                if (record.RevokedAt is null)
                    toRevoke.Add(record with { RevokedAt = now });
            }

            if (toRevoke.Count == 0)
                return 0;

            using var transaction = _db.BeginTransaction();
            foreach (var revoked in toRevoke)
            {
                var cipher = Seal(revoked);
                var pairingCol = revoked.PairingId?.ToString("D") ?? EmptyPairingSentinel;
                using var command = Command(
                    "UPDATE desktop_grants SET sealed_record=$record WHERE desktop_grant_id=$id AND owner=$owner AND pairing_id=$pairing;",
                    ("$id", revoked.DesktopGrantId.ToString("D")),
                    ("$owner", revoked.ControllerDeviceId),
                    ("$pairing", pairingCol),
                    ("$record", cipher));
                command.Transaction = transaction;
                if (command.ExecuteNonQuery() != 1)
                    throw Invalid();
            }
            transaction.Commit();
            return toRevoke.Count;
        }
    }

    public IReadOnlyList<DesktopPolicyRecord> ListLocally()
    {
        lock (_gate)
        {
            Check();
            var ids = new List<Guid>();
            using (var command = Command("SELECT desktop_grant_id FROM desktop_grants ORDER BY desktop_grant_id LIMIT $limit;", ("$limit", _maximumRecords + 1)))
            using (var reader = command.ExecuteReader())
            {
                while (reader.Read())
                    ids.Add(ParseId(reader.GetString(0)));
            }
            if (ids.Count > _maximumRecords)
                throw new ControlPolicyException("DESKTOP_POLICY_CAPACITY");
            return ids.Select(id => Read(id) ?? throw Invalid()).ToArray();
        }
    }

    private List<Guid> ReadIdsForOwnerAndPairing(string owner, Guid? pairingId)
    {
        var ids = new List<Guid>();
        using var command = pairingId is { } pid
            ? Command("SELECT desktop_grant_id FROM desktop_grants WHERE owner=$owner AND pairing_id=$pairing ORDER BY desktop_grant_id LIMIT $limit;",
                ("$owner", owner), ("$pairing", pid.ToString("D")), ("$limit", _maximumRecords + 1))
            : Command("SELECT desktop_grant_id FROM desktop_grants WHERE owner=$owner ORDER BY desktop_grant_id LIMIT $limit;",
                ("$owner", owner), ("$limit", _maximumRecords + 1));
        using var reader = command.ExecuteReader();
        while (reader.Read())
            ids.Add(ParseId(reader.GetString(0)));
        if (ids.Count > _maximumRecords)
            throw new ControlPolicyException("DESKTOP_POLICY_CAPACITY");
        return ids;
    }

    private Guid Initialize()
    {
        var id = Guid.NewGuid();
        var clear = Header(id);
        var cipher = _protector.Protect(clear, HeaderPurpose);
        if (cipher is not { Length: > 0 and <= ControlPolicyCodec.MaximumCiphertext })
            throw Invalid();

        using var transaction = _db.BeginTransaction();
        using var schema = Command("""
            CREATE TABLE policy_metadata(singleton INTEGER PRIMARY KEY CHECK(singleton=1),store_id TEXT NOT NULL,seal BLOB NOT NULL);
            CREATE TABLE desktop_grants(desktop_grant_id TEXT PRIMARY KEY,owner TEXT NOT NULL,pairing_id TEXT NOT NULL,sealed_record BLOB NOT NULL);
            CREATE INDEX idx_desktop_grants_owner_pairing ON desktop_grants(owner, pairing_id);
            PRAGMA user_version=1;
            """);
        schema.Transaction = transaction;
        schema.ExecuteNonQuery();
        using var insert = Command("INSERT INTO policy_metadata VALUES(1,$id,$seal);", ("$id", id.ToString("D")), ("$seal", cipher));
        insert.Transaction = transaction;
        insert.ExecuteNonQuery();
        transaction.Commit();
        return id;
    }

    private Guid AuthenticateHeader()
    {
        if (Convert.ToInt32(Scalar("PRAGMA user_version;"), System.Globalization.CultureInfo.InvariantCulture) != 1)
            throw new ControlPolicyException("DESKTOP_POLICY_VERSION_UNSUPPORTED");

        using var command = Command("SELECT store_id,length(seal),seal FROM policy_metadata WHERE singleton=1;");
        using var reader = command.ExecuteReader();
        if (!reader.Read() || reader.GetInt64(1) is < 1 or > ControlPolicyCodec.MaximumCiphertext)
            throw Invalid();

        var id = ParseId(reader.GetString(0));
        byte[]? clear = null;
        try
        {
            clear = _protector.Unprotect((byte[])reader.GetValue(2), HeaderPurpose);
            if (clear is null || !CryptographicOperations.FixedTimeEquals(clear, Header(id)))
                throw Invalid();
        }
        catch (CryptographicException)
        {
            throw Invalid();
        }
        finally
        {
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
        }
        return id;
    }

    private DesktopPolicyRecord? Read(Guid id)
    {
        using var command = Command(
            "SELECT owner,pairing_id,length(sealed_record),sealed_record FROM desktop_grants WHERE desktop_grant_id=$id;",
            ("$id", id.ToString("D")));
        using var reader = command.ExecuteReader();
        if (!reader.Read())
            return null;
        if (reader.GetInt64(2) is < 1 or > ControlPolicyCodec.MaximumCiphertext)
            throw Invalid();

        var owner = reader.GetString(0);
        var pairingText = reader.GetString(1);
        ValidateIdentity(owner, id);
        Guid? expectedPairing = pairingText.Length == 0 ? null : ParseId(pairingText);
        return Open((byte[])reader.GetValue(3), owner, id, expectedPairing);
    }

    private void Write(DesktopPolicyRecord record, bool insert)
    {
        var cipher = Seal(record);
        var pairingText = record.PairingId?.ToString("D") ?? EmptyPairingSentinel;
        using var transaction = _db.BeginTransaction();
        using var command = Command(
            insert
                ? "INSERT INTO desktop_grants(desktop_grant_id,owner,pairing_id,sealed_record) VALUES($id,$owner,$pairing,$record);"
                : "UPDATE desktop_grants SET sealed_record=$record WHERE desktop_grant_id=$id AND owner=$owner AND pairing_id=$pairing;",
            ("$id", record.DesktopGrantId.ToString("D")),
            ("$owner", record.ControllerDeviceId),
            ("$pairing", pairingText),
            ("$record", cipher));
        command.Transaction = transaction;
        if (command.ExecuteNonQuery() != 1)
            throw Invalid();
        transaction.Commit();
    }

    private byte[] Seal(DesktopPolicyRecord record)
    {
        var g = record.Grant;
        var bytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            owner = record.ControllerDeviceId,
            desktopGrantId = record.DesktopGrantId.ToString("D"),
            pairingId = record.PairingId?.ToString("D"),
            committedAt = record.CommittedAt?.ToUnixTimeMilliseconds(),
            revokedAt = record.RevokedAt?.ToUnixTimeMilliseconds(),
            grant = g is null ? null : new SealedGrantData(
                g.PairingId.ToString("D"),
                g.ControlGrantId.ToString("D"),
                g.RelayOrigin,
                g.TargetBinding,
                g.CompanionDeviceId,
                g.ControllerDeviceId,
                g.ProofSha256,
                g.IssuedAtUnixSeconds,
                g.ExpiresAtUnixSeconds,
                g.CommittedAtUnixSeconds,
                g.AckSignatureBase64),
        }, JsonOptions);

        try
        {
            if (bytes.Length > ControlPolicyCodec.MaximumPlaintext)
                throw Invalid();
            var cipher = _protector.Protect(bytes, Purpose(record.ControllerDeviceId, record.DesktopGrantId));
            if (cipher is not { Length: > 0 and <= ControlPolicyCodec.MaximumCiphertext })
                throw Invalid();
            return cipher;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private DesktopPolicyRecord Open(byte[] cipher, string owner, Guid id, Guid? expectedColumnPairing)
    {
        byte[]? clear = null;
        try
        {
            if (cipher.Length is 0 or > ControlPolicyCodec.MaximumCiphertext)
                throw Invalid();
            clear = _protector.Unprotect(cipher, Purpose(owner, id));
            if (clear is not { Length: > 0 and <= ControlPolicyCodec.MaximumPlaintext })
                throw Invalid();

            using var doc = ControlWire.Parse(clear);
            var node = doc.RootElement;
            ControlWire.Fields(node, "version", "owner", "desktopGrantId", "pairingId", "committedAt", "revokedAt", "grant");
            if (ControlWire.Integer(node, "version") != 1
                || !string.Equals(ControlWire.Text(node, "owner", 64), owner, StringComparison.Ordinal)
                || ControlWire.Id(node, "desktopGrantId") != id)
            {
                throw Invalid();
            }

            var pairingProp = node.GetProperty("pairingId");
            Guid? pairingId = pairingProp.ValueKind == JsonValueKind.Null ? null : ControlWire.Id(node, "pairingId");
            if (pairingId != expectedColumnPairing)
                throw Invalid();

            var committedAt = ReadOptionalTime(node, "committedAt");
            var revokedAt = ReadOptionalTime(node, "revokedAt");
            var grantNode = node.GetProperty("grant");
            DesktopGrantBinding? grant = null;

            if (grantNode.ValueKind != JsonValueKind.Null)
            {
                ControlWire.Fields(grantNode,
                    "pairingId",
                    "controlGrantId",
                    "relayOrigin",
                    "targetBinding",
                    "companionDeviceId",
                    "controllerDeviceId",
                    "proofSha256",
                    "issuedAtUnixSeconds",
                    "expiresAtUnixSeconds",
                    "committedAtUnixSeconds",
                    "ackSignatureBase64");

                var grantPairingId = ControlWire.Id(grantNode, "pairingId");
                var controlGrantId = ControlWire.Id(grantNode, "controlGrantId");
                if (pairingId != grantPairingId || id == grantPairingId || id == controlGrantId || grantPairingId == controlGrantId)
                    throw Invalid();

                var relayOrigin = DesktopGrantWire.RequireCanonicalOrigin(
                    ControlWire.Text(grantNode, "relayOrigin", 2048),
                    allowLoopbackDevelopmentHttp: true);
                var targetBinding = ControlWire.Text(grantNode, "targetBinding", 64);
                var companionDeviceId = ControlWire.Text(grantNode, "companionDeviceId", 64);
                var controllerDeviceId = ControlWire.Text(grantNode, "controllerDeviceId", 64);
                var proofSha256 = ControlWire.Text(grantNode, "proofSha256", 64);
                if (!DesktopGrantWire.IsHex64(targetBinding)
                    || !DesktopGrantWire.IsHex64(companionDeviceId)
                    || !DesktopGrantWire.IsHex64(controllerDeviceId)
                    || !DesktopGrantWire.IsHex64(proofSha256)
                    || companionDeviceId == controllerDeviceId
                    || !string.Equals(controllerDeviceId, owner, StringComparison.Ordinal))
                {
                    throw Invalid();
                }

                var issuedAt = ControlWire.Integer(grantNode, "issuedAtUnixSeconds");
                var expiresAt = ControlWire.Integer(grantNode, "expiresAtUnixSeconds");
                var committedAtUnix = ControlWire.Integer(grantNode, "committedAtUnixSeconds");
                if (issuedAt is < 1 or > 253402300799
                    || expiresAt is < 1 or > 253402300799
                    || committedAtUnix is < 1 or > 253402300799
                    || expiresAt <= issuedAt
                    || expiresAt - issuedAt > DesktopGrantProof.MaximumLifetimeSeconds
                    || committedAt is null
                    || committedAt.Value.ToUnixTimeSeconds() != committedAtUnix)
                {
                    throw Invalid();
                }

                string? ackSig = null;
                var ackProp = grantNode.GetProperty("ackSignatureBase64");
                if (ackProp.ValueKind != JsonValueKind.Null)
                {
                    ackSig = ControlWire.Text(grantNode, "ackSignatureBase64", 256);
                    _ = DesktopGrantWire.DecodeCanonicalBase64Exact(ackSig, 64, "DESKTOP_GRANT_INVALID");
                }

                grant = new DesktopGrantBinding(
                    id,
                    grantPairingId,
                    controlGrantId,
                    relayOrigin,
                    targetBinding,
                    companionDeviceId,
                    controllerDeviceId,
                    proofSha256,
                    issuedAt,
                    expiresAt,
                    committedAtUnix,
                    ackSig);
            }
            else if (committedAt is not null || revokedAt is null || pairingId is not null)
            {
                throw Invalid();
            }

            return new DesktopPolicyRecord(owner, id, pairingId, grant, committedAt, revokedAt);
        }
        catch (Exception error) when (error is CryptographicException or JsonException or ArgumentException
            or ControlProtocolException or InvalidOperationException)
        {
            throw Invalid();
        }
        finally
        {
            if (clear is not null) CryptographicOperations.ZeroMemory(clear);
        }
    }

    private void RequireCapacity()
    {
        if (Convert.ToInt64(Scalar("SELECT count(*) FROM desktop_grants;"), System.Globalization.CultureInfo.InvariantCulture) >= _maximumRecords)
            throw new ControlPolicyException("DESKTOP_POLICY_CAPACITY");
    }

    private DateTimeOffset Now()
        => DateTimeOffset.FromUnixTimeMilliseconds(_clock.GetUtcNow().ToUnixTimeMilliseconds());

    private void Check() => ObjectDisposedException.ThrowIf(_disposed, this);

    private byte[] Purpose(string owner, Guid id)
        => Encoding.UTF8.GetBytes($"JTS-COMPANION-DESKTOP-POLICY-V1/record\n{_storeId:D}\n{owner}\n{id:D}");

    private static byte[] Header(Guid id)
        => Encoding.UTF8.GetBytes($"JTS-COMPANION-DESKTOP-POLICY-V1\n{id:D}");

    private static void ValidateIdentity(string owner, Guid id)
    {
        if (!DesktopGrantWire.IsHex64(owner) || id == Guid.Empty)
            throw new ControlPolicyException("DESKTOP_POLICY_IDENTITY_INVALID");
    }

    private static Guid ParseId(string text)
    {
        if (!Guid.TryParseExact(text, "D", out var id) || id == Guid.Empty || !string.Equals(text, id.ToString("D"), StringComparison.Ordinal))
            throw Invalid();
        return id;
    }

    private static DateTimeOffset? ReadOptionalTime(JsonElement node, string name)
        => node.GetProperty(name).ValueKind == JsonValueKind.Null
            ? null
            : DateTimeOffset.FromUnixTimeMilliseconds(ControlWire.Integer(node, name));

    private static ControlPolicyException Invalid() => new("DESKTOP_POLICY_INVALID");

    private SqliteCommand Command(string sql, params (string Key, object Value)[] args)
    {
        var command = _db.CreateCommand();
        command.CommandText = sql;
        foreach (var arg in args)
            command.Parameters.AddWithValue(arg.Key, arg.Value);
        return command;
    }

    private object? Scalar(string sql)
    {
        using var command = Command(sql);
        return command.ExecuteScalar();
    }

    private void Execute(string sql)
    {
        using var command = Command(sql);
        command.ExecuteNonQuery();
    }

    private static string ValidatePath(string path)
    {
        if (!Path.IsPathFullyQualified(path))
            throw new ArgumentException("An absolute private policy database path is required.");
        path = Path.GetFullPath(path);
        var parent = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(parent))
            throw new ArgumentException("Provision the private policy directory before opening it.");
        foreach (var item in new[] { parent, path, path + ".lease", path + "-wal", path + "-shm" })
            RejectLinks(item);
        if (!OperatingSystem.IsWindows()
            && (File.GetUnixFileMode(parent) & (UnixFileMode.GroupWrite | UnixFileMode.OtherWrite)) != 0)
        {
            throw new ArgumentException("The policy directory must not be group/world writable.");
        }
        return path;
    }

    private static void RejectLinks(string path)
    {
        string? current = path;
        do
        {
            if (new FileInfo(current).LinkTarget is not null
                || ((File.Exists(current) || Directory.Exists(current)) && (File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0))
            {
                throw new ArgumentException("The policy database path cannot traverse a reparse point.");
            }
            current = OperatingSystem.IsWindows() ? Path.GetDirectoryName(current) : null;
        } while (!string.IsNullOrEmpty(current));
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_db.State == System.Data.ConnectionState.Open)
            {
                try { Execute("PRAGMA wal_checkpoint(TRUNCATE);"); }
                catch { /* Best-effort WAL flush on close; never mask caller exceptions. */ }
            }
            _db.Dispose();
            _lease.Dispose();
        }
    }

    private sealed record SealedGrantData(
        string PairingId,
        string ControlGrantId,
        string RelayOrigin,
        string TargetBinding,
        string CompanionDeviceId,
        string ControllerDeviceId,
        string ProofSha256,
        long IssuedAtUnixSeconds,
        long ExpiresAtUnixSeconds,
        long CommittedAtUnixSeconds,
        string? AckSignatureBase64);
}
