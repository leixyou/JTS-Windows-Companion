using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record AdmittedControllerRecord(
    string ControllerDeviceId,
    string ControllerSpkiBase64,
    DateTimeOffset AdmittedAtUtc);

public sealed record AdmittedPeerEdgeRecord(
    string ControllerDeviceId,
    string CompanionDeviceId,
    DateTimeOffset CreatedAtUtc);

/// <summary>
/// DPAPI-sealed store (<c>lan-admissions.sealed</c>) of admitted Mac controller SPKIs, reciprocal peer edges,
/// and the bounded Admin-Authorized Pairing Window with quarantined <c>JTS-RELAY-AUTH-V2</c> verification.
/// </summary>
public sealed class LanControllerAdmissionStore : IDisposable
{
    public const string DefaultFileName = "lan-admissions.sealed";
    public const int MaximumAdmittedControllers = 128;
    public const int MaximumQuarantinedInvitations = 4;
    public static readonly TimeSpan MaximumPairingWindowDuration = TimeSpan.FromMinutes(15);

    private const int DocumentVersion = 1;
    private const int MaximumSealedFileBytes = 1024 * 1024;
    private static readonly byte[] SealPurpose = Encoding.UTF8.GetBytes("JTS-LAN-ADMISSIONS-V1");
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private sealed record PersistedDocument(
        int Version,
        List<AdmittedControllerRecord> Controllers,
        List<AdmittedPeerEdgeRecord> PeerEdges);

    private sealed class IdentityEntry(string deviceId, string spkiBase64, byte[] spkiBytes, DateTimeOffset admittedAtUtc)
    {
        public string DeviceId { get; } = deviceId;
        public string SpkiBase64 { get; } = spkiBase64;
        public byte[] SpkiBytes { get; } = spkiBytes;
        public DateTimeOffset AdmittedAtUtc { get; } = admittedAtUtc;
    }

    private sealed class QuarantinedEntry(
        Guid invitationId,
        string controllerDeviceId,
        byte[] rawAuthV2Transcript,
        byte[] rawSignature64,
        DateTimeOffset expiresAtUtc)
    {
        public Guid InvitationId { get; } = invitationId;
        public string ControllerDeviceId { get; } = controllerDeviceId;
        public byte[] RawAuthV2Transcript { get; } = rawAuthV2Transcript;
        public byte[] RawSignature64 { get; } = rawSignature64;
        public DateTimeOffset ExpiresAtUtc { get; } = expiresAtUtc;

        public void ClearSensitiveBuffers()
        {
            CryptographicOperations.ZeroMemory(RawAuthV2Transcript);
            CryptographicOperations.ZeroMemory(RawSignature64);
        }
    }

    private readonly string _path;
    private readonly ITaskPayloadProtector _protector;
    private readonly TimeProvider _clock;
    private readonly Action<string>? _verifyPathAccess;
    private readonly FileStream _lease;
    private readonly object _gate = new();
    private readonly Dictionary<string, IdentityEntry> _controllers = new(StringComparer.Ordinal);
    private readonly Dictionary<string, IdentityEntry> _companions = new(StringComparer.Ordinal);
    private readonly Dictionary<(string ControllerId, string CompanionId), DateTimeOffset> _peerEdges = [];
    private readonly Dictionary<Guid, QuarantinedEntry> _quarantined = [];
    private DateTimeOffset? _pairingWindowExpiresAtUtc;
    private bool _disposed;

    public LanControllerAdmissionStore(
        string path,
        ITaskPayloadProtector protector,
        TimeProvider? clock = null,
        Action<string>? verifyPathAccess = null)
    {
        ArgumentNullException.ThrowIfNull(protector);
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            throw new ArgumentException("A fully-qualified sealed admissions path is required.", nameof(path));

        _path = Path.GetFullPath(path);
        _protector = protector;
        _clock = clock ?? TimeProvider.System;
        _verifyPathAccess = verifyPathAccess;

        var directory = Path.GetDirectoryName(_path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);

        _verifyPathAccess?.Invoke(_path);
        _verifyPathAccess?.Invoke(_path + ".lease");
        _verifyPathAccess?.Invoke(_path + ".pending");

        _lease = new FileStream(_path + ".lease", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            if (File.Exists(_path + ".pending"))
            {
                _ = ReadDocument(_path + ".pending");
                File.Move(_path + ".pending", _path, overwrite: true);
            }

            if (File.Exists(_path))
            {
                var doc = ReadDocument(_path);
                LoadDocumentLocked(doc);
            }
        }
        catch
        {
            _lease.Dispose();
            throw;
        }
    }

    public string FilePath => _path;

    public bool IsPairingWindowActive
    {
        get
        {
            lock (_gate)
            {
                return IsPairingWindowActiveLocked(_clock.GetUtcNow());
            }
        }
    }

    public DateTimeOffset? PairingWindowExpiresAtUtc
    {
        get
        {
            lock (_gate)
            {
                var now = _clock.GetUtcNow();
                return IsPairingWindowActiveLocked(now) ? _pairingWindowExpiresAtUtc : null;
            }
        }
    }

    public DateTimeOffset EnablePairingWindow(TimeSpan duration)
    {
        if (duration <= TimeSpan.Zero || duration > MaximumPairingWindowDuration)
            throw new LanRelayException("LAN_PAIRING_WINDOW_DURATION_INVALID", 400);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var now = _clock.GetUtcNow();
            PurgeExpiredQuarantinedLocked(now);
            var expiresAt = now.Add(duration);
            _pairingWindowExpiresAtUtc = expiresAt;
            return expiresAt;
        }
    }

    public void DisablePairingWindow()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            _pairingWindowExpiresAtUtc = null;
            foreach (var entry in _quarantined.Values)
                entry.ClearSensitiveBuffers();
            _quarantined.Clear();
        }
    }

    public string AdmitController(string controllerSpkiBase64, string? pairedCompanionDeviceId = null)
    {
        var deviceId = LanRelayWire.ValidateAndComputeP256SpkiDeviceId(controllerSpkiBase64, out var spkiBytes, "LAN_CONTROLLER_SPKI_INVALID");
        if (pairedCompanionDeviceId is not null && (!LanRelayWire.IsDeviceId(pairedCompanionDeviceId) || string.Equals(pairedCompanionDeviceId, deviceId, StringComparison.Ordinal)))
            throw new LanRelayException("LAN_COMPANION_DEVICE_ID_INVALID", 400);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_companions.ContainsKey(deviceId))
                throw new LanRelayException("LAN_IDENTITY_ROLE_CONFLICT", 409);

            var now = _clock.GetUtcNow();
            if (!_controllers.ContainsKey(deviceId))
            {
                if (_controllers.Count >= MaximumAdmittedControllers)
                    throw new LanRelayException("LAN_CONTROLLER_CAPACITY_EXCEEDED", 429);

                _controllers[deviceId] = new IdentityEntry(deviceId, controllerSpkiBase64, spkiBytes, now);
            }

            if (pairedCompanionDeviceId is not null)
                _peerEdges[(deviceId, pairedCompanionDeviceId)] = now;

            PersistLocked();
            return deviceId;
        }
    }

    public bool RemoveController(string controllerDeviceId)
    {
        if (!LanRelayWire.IsDeviceId(controllerDeviceId))
            throw new LanRelayException("LAN_CONTROLLER_ID_INVALID", 400);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var removed = _controllers.Remove(controllerDeviceId);
            var removedEdges = RemoveEdgesForControllerLocked(controllerDeviceId);

            List<Guid>? quarantinedIds = null;
            foreach (var pair in _quarantined)
            {
                if (string.Equals(pair.Value.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal))
                {
                    quarantinedIds ??= [];
                    quarantinedIds.Add(pair.Key);
                }
            }

            if (quarantinedIds is not null)
            {
                foreach (var id in quarantinedIds)
                {
                    if (_quarantined.Remove(id, out var q))
                        q.ClearSensitiveBuffers();
                }
            }

            if (removed || removedEdges)
                PersistLocked();

            return removed;
        }
    }

    public string RegisterLocalCompanion(string companionSpkiBase64)
    {
        var deviceId = LanRelayWire.ValidateAndComputeP256SpkiDeviceId(companionSpkiBase64, out var spkiBytes, "LAN_COMPANION_SPKI_INVALID");
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_controllers.ContainsKey(deviceId))
                throw new LanRelayException("LAN_IDENTITY_ROLE_CONFLICT", 409);

            _companions[deviceId] = new IdentityEntry(deviceId, companionSpkiBase64, spkiBytes, _clock.GetUtcNow());
            return deviceId;
        }
    }

    public void AddPeerEdge(string controllerDeviceId, string companionDeviceId)
    {
        if (!LanRelayWire.IsDeviceId(controllerDeviceId)
            || !LanRelayWire.IsDeviceId(companionDeviceId)
            || string.Equals(controllerDeviceId, companionDeviceId, StringComparison.Ordinal))
        {
            throw new LanRelayException("RELAY_BINDING_INVALID", 400);
        }

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_controllers.ContainsKey(controllerDeviceId))
                throw new LanRelayException("LAN_CONTROLLER_NOT_ADMITTED", 403);

            _peerEdges[(controllerDeviceId, companionDeviceId)] = _clock.GetUtcNow();
            PersistLocked();
        }
    }

    public bool RemovePeerEdge(string controllerDeviceId, string companionDeviceId)
    {
        if (!LanRelayWire.IsDeviceId(controllerDeviceId) || !LanRelayWire.IsDeviceId(companionDeviceId))
            return false;

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_peerEdges.Remove((controllerDeviceId, companionDeviceId)))
                return false;

            PersistLocked();
            return true;
        }
    }

    public bool HasPeerEdge(string deviceA, string deviceB)
    {
        if (!LanRelayWire.IsDeviceId(deviceA) || !LanRelayWire.IsDeviceId(deviceB))
            return false;

        lock (_gate)
        {
            return _peerEdges.ContainsKey((deviceA, deviceB)) || _peerEdges.ContainsKey((deviceB, deviceA));
        }
    }

    public IReadOnlyList<string> GetPeers(string deviceId)
    {
        if (!LanRelayWire.IsDeviceId(deviceId))
            return [];

        lock (_gate)
        {
            var peers = new List<string>();
            foreach (var (controllerId, companionId) in _peerEdges.Keys)
            {
                if (string.Equals(controllerId, deviceId, StringComparison.Ordinal))
                    peers.Add(companionId);
                else if (string.Equals(companionId, deviceId, StringComparison.Ordinal))
                    peers.Add(controllerId);
            }
            return peers;
        }
    }

    public IReadOnlyList<AdmittedControllerRecord> ListAdmittedControllers()
    {
        lock (_gate)
        {
            return _controllers.Values
                .OrderBy(static c => c.AdmittedAtUtc)
                .Select(static c => new AdmittedControllerRecord(c.DeviceId, c.SpkiBase64, c.AdmittedAtUtc))
                .ToArray();
        }
    }

    public bool IsAdmittedController(string? deviceId)
    {
        if (!LanRelayWire.IsDeviceId(deviceId))
            return false;

        lock (_gate)
        {
            return _controllers.ContainsKey(deviceId!);
        }
    }

    public bool IsAdmittedDevice(string? deviceId)
    {
        if (!LanRelayWire.IsDeviceId(deviceId))
            return false;

        lock (_gate)
        {
            return _controllers.ContainsKey(deviceId!) || _companions.ContainsKey(deviceId!);
        }
    }

    internal bool CanIssueChallenge(string deviceId, string operation)
    {
        if (!LanRelayWire.IsDeviceId(deviceId) || !LanRelayWire.IsOperationName(operation))
            return false;

        lock (_gate)
        {
            if (_controllers.ContainsKey(deviceId))
                return true;

            if (_companions.ContainsKey(deviceId))
                return !string.Equals(operation, "enrollment", StringComparison.Ordinal);

            // Unknown devices may ONLY request an enrollment challenge during an active Admin-Authorized Pairing Window.
            if (!string.Equals(operation, "enrollment", StringComparison.Ordinal))
                return false;

            var now = _clock.GetUtcNow();
            PurgeExpiredQuarantinedLocked(now);
            if (!IsPairingWindowActiveLocked(now))
                return false;

            return _quarantined.Count < MaximumQuarantinedInvitations
                || _quarantined.Values.Any(q => string.Equals(q.ControllerDeviceId, deviceId, StringComparison.Ordinal));
        }
    }

    internal bool TryGetAdmittedIdentity(string deviceId, out string spkiBase64, out byte[] spkiBytes, out bool isController)
    {
        lock (_gate)
        {
            if (_controllers.TryGetValue(deviceId, out var controller))
            {
                spkiBase64 = controller.SpkiBase64;
                spkiBytes = controller.SpkiBytes;
                isController = true;
                return true;
            }

            if (_companions.TryGetValue(deviceId, out var companion))
            {
                spkiBase64 = companion.SpkiBase64;
                spkiBytes = companion.SpkiBytes;
                isController = false;
                return true;
            }

            spkiBase64 = string.Empty;
            spkiBytes = [];
            isController = false;
            return false;
        }
    }

    internal void StageQuarantinedInvitation(
        Guid invitationId,
        string controllerDeviceId,
        ReadOnlySpan<byte> rawAuthV2Transcript,
        ReadOnlySpan<byte> rawSignature64,
        DateTimeOffset expiresAtUtc)
    {
        if (invitationId == Guid.Empty || !LanRelayWire.IsDeviceId(controllerDeviceId))
            throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

        if (rawAuthV2Transcript.IsEmpty || rawAuthV2Transcript.Length > 2048 || rawSignature64.Length != 64)
            throw new LanRelayException("RELAY_AUTH_SIGNATURE_INVALID", 401);

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var now = _clock.GetUtcNow();
            PurgeExpiredQuarantinedLocked(now);

            if (!IsPairingWindowActiveLocked(now))
                throw new LanRelayException("LAN_PAIRING_WINDOW_CLOSED", 403);

            if (_controllers.ContainsKey(controllerDeviceId) || _companions.ContainsKey(controllerDeviceId))
                throw new LanRelayException("LAN_QUARANTINE_STATE_CONFLICT", 409);

            if (_quarantined.ContainsKey(invitationId))
                throw new LanRelayException("LAN_QUARANTINE_DUPLICATE_INVITATION", 409);

            if (_quarantined.Count >= MaximumQuarantinedInvitations)
                throw new LanRelayException("LAN_QUARANTINE_CAPACITY_EXCEEDED", 429);

            _quarantined[invitationId] = new QuarantinedEntry(
                invitationId,
                controllerDeviceId,
                rawAuthV2Transcript.ToArray(),
                rawSignature64.ToArray(),
                expiresAtUtc);
        }
    }

    internal void RemoveQuarantinedInvitation(Guid invitationId)
    {
        lock (_gate)
        {
            if (_quarantined.Remove(invitationId, out var entry))
                entry.ClearSensitiveBuffers();
        }
    }

    public bool IsQuarantinedInvitation(Guid invitationId)
    {
        lock (_gate)
        {
            PurgeExpiredQuarantinedLocked(_clock.GetUtcNow());
            return _quarantined.ContainsKey(invitationId);
        }
    }

    /// <summary>
    /// Verifies <c>SHA256(SPKI) == controllerDeviceId</c> AND verifies the staged <c>create</c>
    /// <c>JTS-RELAY-AUTH-V2</c> signature against <paramref name="controllerSpkiBase64"/> before admitting.
    /// </summary>
    public string PromoteQuarantinedController(Guid invitationId, string controllerSpkiBase64)
    {
        if (invitationId == Guid.Empty)
            throw new LanRelayException("ENROLLMENT_INVITATION_INVALID", 400);

        var computedDeviceId = LanRelayWire.ValidateAndComputeP256SpkiDeviceId(
            controllerSpkiBase64,
            out var spkiBytes,
            "LAN_CONTROLLER_SPKI_INVALID");

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var now = _clock.GetUtcNow();
            PurgeExpiredQuarantinedLocked(now);

            if (!_quarantined.TryGetValue(invitationId, out var staged))
                throw new LanRelayException("LAN_QUARANTINE_NOT_FOUND", 404);

            var expectedIdBytes = Encoding.ASCII.GetBytes(staged.ControllerDeviceId);
            var actualIdBytes = Encoding.ASCII.GetBytes(computedDeviceId);
            if (!CryptographicOperations.FixedTimeEquals(expectedIdBytes, actualIdBytes))
                throw new LanRelayException("LAN_QUARANTINE_IDENTITY_MISMATCH", 403);

            if (!LanRelayWire.VerifyP256Signature(spkiBytes, staged.RawAuthV2Transcript, staged.RawSignature64))
            {
                _quarantined.Remove(invitationId);
                staged.ClearSensitiveBuffers();
                throw new LanRelayException("LAN_QUARANTINE_SIGNATURE_INVALID", 403);
            }

            if (_companions.ContainsKey(computedDeviceId))
                throw new LanRelayException("LAN_IDENTITY_ROLE_CONFLICT", 409);

            if (!_controllers.ContainsKey(computedDeviceId))
            {
                if (_controllers.Count >= MaximumAdmittedControllers)
                    throw new LanRelayException("LAN_CONTROLLER_CAPACITY_EXCEEDED", 429);

                _controllers[computedDeviceId] = new IdentityEntry(computedDeviceId, controllerSpkiBase64, spkiBytes, now);
                PersistLocked();
            }

            _quarantined.Remove(invitationId);
            staged.ClearSensitiveBuffers();
            return computedDeviceId;
        }
    }

    private bool IsPairingWindowActiveLocked(DateTimeOffset now)
    {
        if (_pairingWindowExpiresAtUtc is not { } exp)
            return false;

        if (now >= exp)
        {
            _pairingWindowExpiresAtUtc = null;
            return false;
        }

        return true;
    }

    private void PurgeExpiredQuarantinedLocked(DateTimeOffset now)
    {
        if (_quarantined.Count == 0)
            return;

        List<Guid>? expired = null;
        foreach (var pair in _quarantined)
        {
            if (pair.Value.ExpiresAtUtc <= now)
            {
                expired ??= [];
                expired.Add(pair.Key);
            }
        }

        if (expired is not null)
        {
            foreach (var id in expired)
            {
                if (_quarantined.Remove(id, out var entry))
                    entry.ClearSensitiveBuffers();
            }
        }
    }

    private bool RemoveEdgesForControllerLocked(string controllerDeviceId)
    {
        List<(string ControllerId, string CompanionId)>? keys = null;
        foreach (var key in _peerEdges.Keys)
        {
            if (string.Equals(key.ControllerId, controllerDeviceId, StringComparison.Ordinal))
            {
                keys ??= [];
                keys.Add(key);
            }
        }

        if (keys is null)
            return false;

        foreach (var key in keys)
            _peerEdges.Remove(key);

        return true;
    }

    private PersistedDocument ReadDocument(string filePath)
    {
        _verifyPathAccess?.Invoke(filePath);
        byte[] cipher;
        using (var file = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (file.Length is < 1 or > MaximumSealedFileBytes)
                throw new LanRelayException("LAN_ADMISSION_STORE_CORRUPT", 500);
            cipher = new byte[(int)file.Length];
            file.ReadExactly(cipher);
        }

        byte[]? clear = null;
        try
        {
            clear = _protector.Unprotect(cipher, SealPurpose);
            var doc = JsonSerializer.Deserialize<PersistedDocument>(clear, JsonOptions)
                ?? throw new LanRelayException("LAN_ADMISSION_STORE_CORRUPT", 500);

            if (doc.Version != DocumentVersion
                || doc.Controllers is null
                || doc.PeerEdges is null
                || doc.Controllers.Count > MaximumAdmittedControllers
                || doc.PeerEdges.Count > MaximumAdmittedControllers * 4)
            {
                throw new LanRelayException("LAN_ADMISSION_STORE_CORRUPT", 500);
            }

            var seenIds = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in doc.Controllers)
            {
                if (!LanRelayWire.IsDeviceId(item.ControllerDeviceId) || !seenIds.Add(item.ControllerDeviceId))
                    throw new LanRelayException("LAN_ADMISSION_STORE_CORRUPT", 500);

                var computed = LanRelayWire.ValidateAndComputeP256SpkiDeviceId(item.ControllerSpkiBase64, out _, "LAN_ADMISSION_STORE_CORRUPT");
                if (!string.Equals(computed, item.ControllerDeviceId, StringComparison.Ordinal))
                    throw new LanRelayException("LAN_ADMISSION_STORE_CORRUPT", 500);
            }

            foreach (var edge in doc.PeerEdges)
            {
                if (!LanRelayWire.IsDeviceId(edge.ControllerDeviceId)
                    || !LanRelayWire.IsDeviceId(edge.CompanionDeviceId)
                    || string.Equals(edge.ControllerDeviceId, edge.CompanionDeviceId, StringComparison.Ordinal)
                    || !seenIds.Contains(edge.ControllerDeviceId))
                {
                    throw new LanRelayException("LAN_ADMISSION_STORE_CORRUPT", 500);
                }
            }

            return doc;
        }
        catch (Exception ex) when (ex is not LanRelayException)
        {
            throw new LanRelayException("LAN_ADMISSION_STORE_CORRUPT", ex, 500);
        }
        finally
        {
            if (clear is not null)
                CryptographicOperations.ZeroMemory(clear);
        }
    }

    private void LoadDocumentLocked(PersistedDocument doc)
    {
        _controllers.Clear();
        _peerEdges.Clear();

        foreach (var item in doc.Controllers)
        {
            _ = LanRelayWire.ValidateAndComputeP256SpkiDeviceId(item.ControllerSpkiBase64, out var spkiBytes, "LAN_ADMISSION_STORE_CORRUPT");
            _controllers[item.ControllerDeviceId] = new IdentityEntry(item.ControllerDeviceId, item.ControllerSpkiBase64, spkiBytes, item.AdmittedAtUtc);
        }

        foreach (var edge in doc.PeerEdges)
            _peerEdges[(edge.ControllerDeviceId, edge.CompanionDeviceId)] = edge.CreatedAtUtc;
    }

    private void PersistLocked()
    {
        var doc = new PersistedDocument(
            DocumentVersion,
            _controllers.Values
                .OrderBy(static c => c.DeviceId, StringComparer.Ordinal)
                .Select(static c => new AdmittedControllerRecord(c.DeviceId, c.SpkiBase64, c.AdmittedAtUtc))
                .ToList(),
            _peerEdges
                .OrderBy(static e => e.Key.ControllerId, StringComparer.Ordinal)
                .ThenBy(static e => e.Key.CompanionId, StringComparer.Ordinal)
                .Select(static e => new AdmittedPeerEdgeRecord(e.Key.ControllerId, e.Key.CompanionId, e.Value))
                .ToList());

        var clear = JsonSerializer.SerializeToUtf8Bytes(doc, JsonOptions);
        byte[] cipher;
        try
        {
            cipher = _protector.Protect(clear, SealPurpose);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }

        _verifyPathAccess?.Invoke(_path);
        _verifyPathAccess?.Invoke(_path + ".pending");
        using (var file = new FileStream(_path + ".pending", FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            file.Write(cipher);
            file.Flush(flushToDisk: true);
        }
        File.Move(_path + ".pending", _path, overwrite: true);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            foreach (var entry in _quarantined.Values)
                entry.ClearSensitiveBuffers();
            _quarantined.Clear();
            _lease.Dispose();
        }
    }
}
