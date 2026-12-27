using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record DirectEnrollmentRequest(
    int Version,
    Guid InvitationId,
    string ProofHmacBase64,
    string ControllerName,
    string ControllerDeviceId,
    string ControllerSpkiBase64,
    Guid PairingId,
    Guid GrantId,
    Guid FileGrantId,
    Guid RdpGrantId,
    bool AllowWindows10TLS12,
    string ControllerSignatureBase64)
{
    internal bool SameLockedParameters(DirectEnrollmentRequest other)
        => InvitationId == other.InvitationId
            && string.Equals(ControllerName, other.ControllerName, StringComparison.Ordinal)
            && string.Equals(ControllerDeviceId, other.ControllerDeviceId, StringComparison.Ordinal)
            && string.Equals(ControllerSpkiBase64, other.ControllerSpkiBase64, StringComparison.Ordinal)
            && PairingId == other.PairingId
            && GrantId == other.GrantId
            && FileGrantId == other.FileGrantId
            && RdpGrantId == other.RdpGrantId
            && AllowWindows10TLS12 == other.AllowWindows10TLS12;
}

public sealed record DirectEnrollmentResponse(
    int Version,
    string Status,
    long? BoundAtUnixSeconds,
    long? ExpiresAtUnixSeconds,
    string? CompanionSignatureBase64)
{
    public static DirectEnrollmentResponse Pending() => new(1, "pending", null, null, null);
    public static DirectEnrollmentResponse Rejected() => new(1, "rejected", null, null, null);
    public static DirectEnrollmentResponse Expired() => new(1, "expired", null, null, null);

    public static DirectEnrollmentResponse Bound(long boundAtUnixSeconds, long expiresAtUnixSeconds, string companionSignatureBase64)
    {
        if (boundAtUnixSeconds is < 1 or > DirectCompanionLimits.MaximumUnixSeconds
            || expiresAtUnixSeconds is < 1 or > DirectCompanionLimits.MaximumUnixSeconds
            || expiresAtUnixSeconds <= boundAtUnixSeconds)
        {
            throw new LanRelayException("DIRECT_ENROLL_RESPONSE_INVALID", 500);
        }
        _ = LanRelayWire.DecodeCanonicalBase64Exact(companionSignatureBase64, 64, "DIRECT_ENROLL_RESPONSE_INVALID");
        return new DirectEnrollmentResponse(1, "bound", boundAtUnixSeconds, expiresAtUnixSeconds, companionSignatureBase64);
    }

    public byte[] SerializeToUtf8Bytes()
    {
        var buffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(buffer, new JsonWriterOptions
        {
            Indented = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            // All 5 keys are ALWAYS emitted (null when pending/rejected/expired) per DirectEnrollmentWire.Response.
            writer.WriteStartObject();
            if (BoundAtUnixSeconds.HasValue)
                writer.WriteNumber("boundAtUnixSeconds", BoundAtUnixSeconds.Value);
            else
                writer.WriteNull("boundAtUnixSeconds");

            if (CompanionSignatureBase64 is not null)
                writer.WriteString("companionSignatureBase64", CompanionSignatureBase64);
            else
                writer.WriteNull("companionSignatureBase64");

            if (ExpiresAtUnixSeconds.HasValue)
                writer.WriteNumber("expiresAtUnixSeconds", ExpiresAtUnixSeconds.Value);
            else
                writer.WriteNull("expiresAtUnixSeconds");

            writer.WriteString("status", Status);
            writer.WriteNumber("version", Version);
            writer.WriteEndObject();
        }
        return buffer.WrittenSpan.ToArray();
    }
}

public static class DirectEnrollmentWire
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private static readonly string[] RequestKeys =
    [
        "version",
        "invitationId",
        "proofHmacBase64",
        "controllerName",
        "controllerDeviceId",
        "controllerSpkiBase64",
        "pairingId",
        "grantId",
        "fileGrantId",
        "rdpGrantId",
        "allowWindows10TLS12",
        "controllerSignatureBase64",
    ];

    private static readonly string[] ResponseKeys =
    [
        "version",
        "status",
        "boundAtUnixSeconds",
        "expiresAtUnixSeconds",
        "companionSignatureBase64",
    ];

    public static byte[] BuildRequestTranscript(
        Guid invitationId,
        string companionDeviceId,
        string controllerDeviceId,
        string controllerName,
        Guid pairingId,
        Guid grantId,
        Guid fileGrantId,
        Guid rdpGrantId,
        bool allowWindows10Tls12)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "jts-direct-enroll-v1",
            "1",
            invitationId.ToString("D"),
            companionDeviceId,
            controllerDeviceId,
            controllerName,
            pairingId.ToString("D"),
            grantId.ToString("D"),
            fileGrantId.ToString("D"),
            rdpGrantId.ToString("D"),
            allowWindows10Tls12 ? "1" : "0"));

    public static byte[] BuildAckTranscript(
        Guid invitationId,
        string companionDeviceId,
        string controllerDeviceId,
        Guid pairingId,
        Guid grantId,
        Guid fileGrantId,
        Guid rdpGrantId,
        long boundAtUnixSeconds,
        long expiresAtUnixSeconds)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "jts-direct-enroll-ack-v1",
            "1",
            invitationId.ToString("D"),
            companionDeviceId,
            controllerDeviceId,
            pairingId.ToString("D"),
            grantId.ToString("D"),
            fileGrantId.ToString("D"),
            rdpGrantId.ToString("D"),
            boundAtUnixSeconds.ToString(CultureInfo.InvariantCulture),
            expiresAtUnixSeconds.ToString(CultureInfo.InvariantCulture)));

    public static string ComputeHmacBase64(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> transcript)
        => Convert.ToBase64String(HMACSHA256.HashData(secret, transcript));

    public static byte[] DeriveDiscoverySecret(string companionDeviceId, Guid invitationId)
    {
        if (!LanRelayWire.IsDeviceId(companionDeviceId) || invitationId == Guid.Empty)
            throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);

        return SHA256.HashData(Encoding.UTF8.GetBytes(
            $"jts-direct-discovery-v1\n{companionDeviceId}\n{invitationId:D}"));
    }

    public static string ComputeSasCode(
        string companionSpkiBase64,
        string controllerSpkiBase64,
        ReadOnlySpan<byte> requestTranscript)
    {
        if (string.IsNullOrEmpty(companionSpkiBase64)
            || string.IsNullOrEmpty(controllerSpkiBase64)
            || requestTranscript.IsEmpty)
        {
            throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);
        }

        var transcriptText = StrictUtf8.GetString(requestTranscript);
        var sasInput = Encoding.UTF8.GetBytes(
            $"jts-direct-sas-v1\n{companionSpkiBase64}\n{controllerSpkiBase64}\n{transcriptText}");
        var digest = SHA256.HashData(sasInput);
        var codeInt = BinaryPrimitives.ReadUInt32BigEndian(digest.AsSpan(0, 4)) % 1_000_000u;
        return string.Create(CultureInfo.InvariantCulture, $"{codeInt / 1000u:D3} {codeInt % 1000u:D3}");
    }

    public static async Task<byte[]> ReadFrameAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is < 1 or > DirectCompanionLimits.MaximumEnrollFrameBytes)
            throw new LanRelayException("DIRECT_ENROLL_FRAME_LIMIT", 413);

        var payload = new byte[(int)length];
        await stream.ReadExactlyAsync(payload, cancellationToken).ConfigureAwait(false);
        return payload;
    }

    public static async Task WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> payload, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (payload.IsEmpty || payload.Length > DirectCompanionLimits.MaximumEnrollFrameBytes)
            throw new LanRelayException("DIRECT_ENROLL_FRAME_LIMIT", 413);

        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)payload.Length);
        await stream.WriteAsync(header, cancellationToken).ConfigureAwait(false);
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static DirectEnrollmentRequest ParseRequest(
        ReadOnlyMemory<byte> utf8Json,
        out byte[] proofHmacBytes,
        out byte[] controllerSpkiBytes,
        out byte[] controllerSignatureBytes)
    {
        if (utf8Json.IsEmpty || utf8Json.Length > DirectCompanionLimits.MaximumEnrollFrameBytes)
            throw new LanRelayException("DIRECT_ENROLL_FRAME_LIMIT", 413);

        using var doc = LanRelayWire.ParseStrictJson(utf8Json);
        var root = doc.RootElement;
        LanRelayWire.RequireExactProperties(root, RequestKeys);

        var version = LanRelayWire.GetRequiredInt32(root, "version");
        if (version != 1)
            throw new LanRelayException("DIRECT_ENROLL_VERSION_UNSUPPORTED", 400);

        var invitationId = LanRelayWire.ParseCanonicalUuid(
            LanRelayWire.GetRequiredString(root, "invitationId", 36),
            "DIRECT_ENROLL_REQUEST_INVALID");

        var proofHmacBase64 = LanRelayWire.GetRequiredString(root, "proofHmacBase64", 128);
        proofHmacBytes = LanRelayWire.DecodeCanonicalBase64Exact(proofHmacBase64, 32, "DIRECT_ENROLL_REQUEST_INVALID");

        var controllerName = LanRelayWire.GetRequiredString(root, "controllerName", 512);
        var trimmedName = controllerName.Trim();
        if (trimmedName.Length == 0
            || !string.Equals(trimmedName, controllerName, StringComparison.Ordinal)
            || StrictUtf8.GetByteCount(trimmedName) > 128
            || trimmedName.Any(char.IsControl))
        {
            throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);
        }

        var controllerDeviceId = LanRelayWire.GetRequiredString(root, "controllerDeviceId", 64);
        if (!LanRelayWire.IsDeviceId(controllerDeviceId))
            throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);

        var controllerSpkiBase64 = LanRelayWire.GetRequiredString(root, "controllerSpkiBase64", 1024);
        var derivedControllerId = DirectPairingInvitation.ValidateCanonicalP256Spki(controllerSpkiBase64, "DIRECT_ENROLL_REQUEST_INVALID");
        if (!string.Equals(derivedControllerId, controllerDeviceId, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);
        controllerSpkiBytes = LanRelayWire.DecodeCanonicalBase64(controllerSpkiBase64, 512, "DIRECT_ENROLL_REQUEST_INVALID");

        var pairingId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "pairingId", 36), "DIRECT_ENROLL_REQUEST_INVALID");
        var grantId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "grantId", 36), "DIRECT_ENROLL_REQUEST_INVALID");
        var fileGrantId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "fileGrantId", 36), "DIRECT_ENROLL_REQUEST_INVALID");
        var rdpGrantId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "rdpGrantId", 36), "DIRECT_ENROLL_REQUEST_INVALID");
        if (new HashSet<Guid> { pairingId, grantId, fileGrantId, rdpGrantId }.Count != 4)
            throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);

        var allowTls12 = DirectPairingInvitation.GetRequiredBoolean(root, "allowWindows10TLS12", "DIRECT_ENROLL_REQUEST_INVALID");
        var controllerSignatureBase64 = LanRelayWire.GetRequiredString(root, "controllerSignatureBase64", 256);
        controllerSignatureBytes = LanRelayWire.DecodeCanonicalBase64Exact(controllerSignatureBase64, 64, "DIRECT_ENROLL_REQUEST_INVALID");

        return new DirectEnrollmentRequest(
            version,
            invitationId,
            proofHmacBase64,
            controllerName,
            controllerDeviceId,
            controllerSpkiBase64,
            pairingId,
            grantId,
            fileGrantId,
            rdpGrantId,
            allowTls12,
            controllerSignatureBase64);
    }

    public static DirectEnrollmentResponse ParseResponse(ReadOnlyMemory<byte> utf8Json)
    {
        if (utf8Json.IsEmpty || utf8Json.Length > DirectCompanionLimits.MaximumEnrollFrameBytes)
            throw new LanRelayException("DIRECT_ENROLL_FRAME_LIMIT", 413);

        using var doc = LanRelayWire.ParseStrictJson(utf8Json);
        var root = doc.RootElement;
        LanRelayWire.RequireExactProperties(root, ResponseKeys);

        var version = LanRelayWire.GetRequiredInt32(root, "version");
        if (version != 1)
            throw new LanRelayException("DIRECT_ENROLL_VERSION_UNSUPPORTED", 400);

        var status = LanRelayWire.GetRequiredString(root, "status", 32);
        var boundAt = GetNullableInt64(root, "boundAtUnixSeconds");
        var expiresAt = GetNullableInt64(root, "expiresAtUnixSeconds");
        var signature = GetNullableString(root, "companionSignatureBase64", 256);

        return status switch
        {
            "pending" or "rejected" or "expired" when boundAt is null && expiresAt is null && signature is null
                => new DirectEnrollmentResponse(1, status, null, null, null),
            "bound" when boundAt is { } b && expiresAt is { } e && signature is { } s
                => DirectEnrollmentResponse.Bound(b, e, s),
            _ => throw new LanRelayException("DIRECT_ENROLL_RESPONSE_INVALID", 400),
        };
    }

    private static long? GetNullableInt64(JsonElement obj, string name)
    {
        if (!obj.TryGetProperty(name, out var prop))
            throw new LanRelayException("DIRECT_ENROLL_RESPONSE_INVALID", 400);
        if (prop.ValueKind == JsonValueKind.Null)
            return null;
        if (prop.ValueKind != JsonValueKind.Number || !prop.TryGetInt64(out var value))
            throw new LanRelayException("DIRECT_ENROLL_RESPONSE_INVALID", 400);
        return value;
    }

    private static string? GetNullableString(JsonElement obj, string name, int maxLength)
    {
        if (!obj.TryGetProperty(name, out var prop))
            throw new LanRelayException("DIRECT_ENROLL_RESPONSE_INVALID", 400);
        if (prop.ValueKind == JsonValueKind.Null)
            return null;
        return LanRelayWire.GetRequiredString(obj, name, maxLength);
    }
}

public sealed record DirectInvitationSnapshot(
    Guid InvitationId,
    string Status,
    long InvitationExpiresAtUnixSeconds,
    bool AllowWindows10TLS12,
    string? ControllerName,
    string? ControllerDeviceId,
    Guid? PairingId,
    Guid? ControlGrantId,
    Guid? FileGrantId,
    Guid? RdpGrantId,
    long? BoundAtUnixSeconds,
    long? PairingExpiresAtUnixSeconds,
    string? PendingSasCode = null);

public sealed record DirectApprovalReceipt(
    Guid InvitationId,
    string ControllerName,
    string ControllerDeviceId,
    Guid PairingId,
    Guid ControlGrantId,
    Guid FileGrantId,
    Guid RdpGrantId,
    long BoundAtUnixSeconds,
    long ExpiresAtUnixSeconds,
    string CompanionSignatureBase64);

/// <summary>
/// Coordinates <c>jtswin://pair/...</c> invitations, cryptographic poll verification,
/// explicit local Windows operator Approve/Reject, durable grant/pairing commits, and signed <c>jts-direct-enroll-ack-v1</c> receipts.
/// </summary>
public sealed class DirectEnrollmentCoordinator : IDisposable
{
    public const int MaximumTrackedInvitations = 64;
    public const long DefaultDiscoveryLifetimeSeconds = 120;
    public static readonly TimeSpan DefaultGrantLifetime = TimeSpan.FromDays(3650);

    private sealed class InvitationEntry : IDisposable
    {
        public DirectPairingInvitation? Invitation { get; }
        public Guid InvitationId { get; }
        public bool IsDiscovery { get; }
        public long ExpiresAtUnixSeconds { get; }
        public bool AllowWindows10TLS12 { get; }
        public byte[] SecretBytes { get; }
        public DateTimeOffset CreatedAt { get; }
        public string State { get; set; } = "pending";
        public DirectEnrollmentRequest? LockedRequest { get; set; }
        public string? SasCode { get; set; }
        public DirectEnrollmentResponse? BoundResponse { get; set; }
        public DirectApprovalReceipt? BoundReceipt { get; set; }

        public InvitationEntry(DirectPairingInvitation invitation, DateTimeOffset createdAt)
        {
            Invitation = invitation;
            InvitationId = invitation.InvitationUuid;
            IsDiscovery = false;
            ExpiresAtUnixSeconds = invitation.ExpiresAtUnixSeconds;
            AllowWindows10TLS12 = invitation.AllowWindows10TLS12;
            SecretBytes = invitation.DecodeSecretBytes();
            CreatedAt = createdAt;
        }

        public InvitationEntry(
            Guid invitationId,
            byte[] ownedSecretBytes,
            long expiresAtUnixSeconds,
            bool allowWindows10Tls12,
            DateTimeOffset createdAt)
        {
            Invitation = null;
            InvitationId = invitationId;
            IsDiscovery = true;
            ExpiresAtUnixSeconds = expiresAtUnixSeconds;
            AllowWindows10TLS12 = allowWindows10Tls12;
            SecretBytes = ownedSecretBytes;
            CreatedAt = createdAt;
        }

        public void Dispose() => CryptographicOperations.ZeroMemory(SecretBytes);
    }

    private readonly object _stateGate = new();
    private readonly SemaphoreSlim _commitGate = new(1, 1);
    private readonly Dictionary<Guid, InvitationEntry> _invitations = [];
    private readonly RelayEndpointIdentity _identity;
    private readonly string _companionSpkiBase64;
    private readonly DurableRelayPairingStore _pairings;
    private readonly DurableControlGrantStore _controlGrants;
    private readonly DurableDesktopGrantStore? _desktopGrants;
    private readonly Func<string, Guid, CancellationToken, ValueTask>? _activatePairing;
    private readonly string[] _allowedJobKinds;
    private readonly TimeSpan _grantLifetime;
    private readonly TimeProvider _clock;
    private int _allowDiscoveryTls12;
    private bool _disposed;

    public string CompanionDeviceId => _identity.DeviceId;
    public string CompanionSpkiBase64 => _companionSpkiBase64;
    public bool AllowDiscoveryPairing { get; init; } = true;

    public bool AllowDiscoveryTls12
    {
        get => Volatile.Read(ref _allowDiscoveryTls12) != 0;
        set => Interlocked.Exchange(ref _allowDiscoveryTls12, value ? 1 : 0);
    }

    public event Action<DirectInvitationSnapshot>? PendingApprovalLocked;
    public event Action<Guid>? PendingApprovalResolved;

    public DirectEnrollmentCoordinator(
        RelayEndpointIdentity identity,
        DurableRelayPairingStore pairings,
        DurableControlGrantStore controlGrants,
        DurableDesktopGrantStore? desktopGrants = null,
        Func<string, Guid, CancellationToken, ValueTask>? activatePairing = null,
        string? companionSpkiBase64 = null,
        IEnumerable<string>? allowedJobKinds = null,
        TimeSpan? grantLifetime = null,
        TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(pairings);
        ArgumentNullException.ThrowIfNull(controlGrants);
        if (!string.Equals(pairings.LocalDeviceId, identity.DeviceId, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_ENROLL_IDENTITY_MISMATCH", 400);

        var derivedSpkiBase64 = companionSpkiBase64 ?? ExportCertificateSpkiBase64(identity.Certificate);
        var derivedId = DirectPairingInvitation.ValidateCanonicalP256Spki(derivedSpkiBase64, "DIRECT_ENROLL_IDENTITY_MISMATCH");
        if (!string.Equals(derivedId, identity.DeviceId, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_ENROLL_IDENTITY_MISMATCH", 400);

        var kinds = (allowedJobKinds ?? ["powershell.v1"]).Distinct(StringComparer.Ordinal).ToArray();
        if (kinds.Length is < 1 or > 32)
            throw new ArgumentException("At least one valid job kind is required.", nameof(allowedJobKinds));

        var effectiveLifetime = grantLifetime ?? DefaultGrantLifetime;
        if (effectiveLifetime <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(grantLifetime));

        _identity = identity;
        _companionSpkiBase64 = derivedSpkiBase64;
        _pairings = pairings;
        _controlGrants = controlGrants;
        _desktopGrants = desktopGrants;
        _activatePairing = activatePairing;
        _allowedJobKinds = kinds;
        _grantLifetime = effectiveLifetime;
        _clock = clock ?? TimeProvider.System;
    }

    public DirectPairingInvitation CreateInvitation(
        string name,
        string host,
        ushort port = DirectCompanionLimits.DefaultPort,
        bool allowWindows10Tls12 = false,
        TimeSpan? lifetime = null)
    {
        var duration = lifetime ?? TimeSpan.FromSeconds(DirectCompanionLimits.DefaultInvitationLifetimeSeconds);
        if (duration <= TimeSpan.Zero || duration > TimeSpan.FromDays(7))
            throw new ArgumentOutOfRangeException(nameof(lifetime), "Invitation lifetime must be between 1 second and 7 days.");

        var now = _clock.GetUtcNow();
        var expiresAtUnix = now.ToUnixTimeSeconds() + Math.Max(1L, (long)duration.TotalSeconds);
        var invitation = DirectPairingInvitation.Create(
            name: name,
            host: host,
            companionDeviceId: _identity.DeviceId,
            companionSpkiBase64: _companionSpkiBase64,
            port: port,
            allowWindows10TLS12: allowWindows10Tls12,
            expiresAtUnixSeconds: expiresAtUnix,
            clock: _clock);

        RegisterInvitation(invitation);
        return invitation;
    }

    public void RegisterInvitation(DirectPairingInvitation invitation)
    {
        ArgumentNullException.ThrowIfNull(invitation);
        if (!string.Equals(invitation.CompanionDeviceId, _identity.DeviceId, StringComparison.Ordinal)
            || !string.Equals(invitation.CompanionSpkiBase64, _companionSpkiBase64, StringComparison.Ordinal))
        {
            throw new LanRelayException("DIRECT_ENROLL_IDENTITY_MISMATCH", 400);
        }

        var now = _clock.GetUtcNow();
        var nowUnix = now.ToUnixTimeSeconds();
        lock (_stateGate)
        {
            CheckDisposed();
            if (_invitations.ContainsKey(invitation.InvitationUuid))
                throw new LanRelayException("DIRECT_INVITATION_CONFLICT", 409);

            PruneStaleInvitationsLocked(nowUnix);
            if (_invitations.Count >= MaximumTrackedInvitations)
                throw new LanRelayException("DIRECT_INVITATION_CAPACITY_EXCEEDED", 429);

            _invitations.Add(invitation.InvitationUuid, new InvitationEntry(invitation, now));
        }
    }

    public RelayTlsPolicy GetEnrollmentTlsPolicy(Guid invitationId, bool defaultAllowTls12 = false)
    {
        lock (_stateGate)
        {
            CheckDisposed();
            if (_invitations.TryGetValue(invitationId, out var entry))
                return entry.AllowWindows10TLS12 ? RelayTlsPolicy.ExplicitWindows10Tls12 : RelayTlsPolicy.Tls13;
        }

        if (AllowDiscoveryPairing)
            return (AllowDiscoveryTls12 || defaultAllowTls12) ? RelayTlsPolicy.ExplicitWindows10Tls12 : RelayTlsPolicy.Tls13;

        return defaultAllowTls12 ? RelayTlsPolicy.ExplicitWindows10Tls12 : RelayTlsPolicy.Tls13;
    }

    public DirectInvitationSnapshot? GetInvitationStatus(Guid invitationId)
    {
        var nowUnix = _clock.GetUtcNow().ToUnixTimeSeconds();
        lock (_stateGate)
        {
            CheckDisposed();
            if (!_invitations.TryGetValue(invitationId, out var entry))
                return null;
            return ToSnapshotLocked(entry, nowUnix);
        }
    }

    public IReadOnlyList<DirectInvitationSnapshot> ListPendingApprovals()
    {
        var nowUnix = _clock.GetUtcNow().ToUnixTimeSeconds();
        lock (_stateGate)
        {
            CheckDisposed();
            var list = new List<DirectInvitationSnapshot>();
            foreach (var entry in _invitations.Values)
            {
                var snap = ToSnapshotLocked(entry, nowUnix);
                if (string.Equals(snap.Status, "pending", StringComparison.Ordinal) && snap.ControllerDeviceId is not null)
                    list.Add(snap);
            }
            return list;
        }
    }

    public byte[] HandlePoll(Guid preambleInvitationId, ReadOnlyMemory<byte> requestUtf8Json)
    {
        if (preambleInvitationId == Guid.Empty)
            throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);

        var request = DirectEnrollmentWire.ParseRequest(
            requestUtf8Json,
            out var proofHmacBytes,
            out var controllerSpkiBytes,
            out var controllerSignatureBytes);

        try
        {
            if (request.InvitationId != preambleInvitationId
                || string.Equals(request.ControllerDeviceId, _identity.DeviceId, StringComparison.Ordinal))
            {
                throw new LanRelayException("DIRECT_ENROLL_REQUEST_INVALID", 400);
            }

            var requestTranscript = DirectEnrollmentWire.BuildRequestTranscript(
                request.InvitationId,
                _identity.DeviceId,
                request.ControllerDeviceId,
                request.ControllerName,
                request.PairingId,
                request.GrantId,
                request.FileGrantId,
                request.RdpGrantId,
                request.AllowWindows10TLS12);

            // Always verify controller's self-signature first before consulting invitation table.
            if (!LanRelayWire.VerifyP256Signature(controllerSpkiBytes, requestTranscript, controllerSignatureBytes))
                throw new LanRelayException("DIRECT_ENROLL_SIGNATURE_INVALID", 401);

            var now = _clock.GetUtcNow();
            var nowUnix = now.ToUnixTimeSeconds();
            DirectInvitationSnapshot? newlyLockedSnapshot = null;
            Guid? newlyExpiredLockedId = null;
            byte[] serializedReply;

            lock (_stateGate)
            {
                CheckDisposed();
                if (_invitations.TryGetValue(request.InvitationId, out var entry))
                {
                    var expectedHmac = HMACSHA256.HashData(entry.SecretBytes, requestTranscript);
                    var hmacValid = CryptographicOperations.FixedTimeEquals(expectedHmac, proofHmacBytes);
                    CryptographicOperations.ZeroMemory(expectedHmac);
                    if (!hmacValid)
                        throw new LanRelayException("DIRECT_ENROLL_HMAC_INVALID", 401);

                    if (!entry.AllowWindows10TLS12 && request.AllowWindows10TLS12)
                        throw new LanRelayException("DIRECT_ENROLL_TLS_DOWNGRADE_REJECTED", 403);

                    if (entry.LockedRequest is not null && !entry.LockedRequest.SameLockedParameters(request))
                        throw new LanRelayException("DIRECT_ENROLL_REQUEST_CONFLICT", 409);

                    if (string.Equals(entry.State, "bound", StringComparison.Ordinal) && entry.BoundResponse is not null)
                        return entry.BoundResponse.SerializeToUtf8Bytes();

                    if (string.Equals(entry.State, "rejected", StringComparison.Ordinal))
                        return DirectEnrollmentResponse.Rejected().SerializeToUtf8Bytes();

                    if (nowUnix >= entry.ExpiresAtUnixSeconds || string.Equals(entry.State, "expired", StringComparison.Ordinal))
                    {
                        if (!string.Equals(entry.State, "expired", StringComparison.Ordinal) && entry.LockedRequest is not null)
                            newlyExpiredLockedId = entry.InvitationId;
                        entry.State = "expired";
                        serializedReply = DirectEnrollmentResponse.Expired().SerializeToUtf8Bytes();
                    }
                    else
                    {
                        if (entry.LockedRequest is null)
                        {
                            entry.LockedRequest = request;
                            entry.SasCode = DirectEnrollmentWire.ComputeSasCode(
                                _companionSpkiBase64,
                                request.ControllerSpkiBase64,
                                requestTranscript);
                            newlyLockedSnapshot = ToSnapshotLocked(entry, nowUnix);
                        }

                        serializedReply = DirectEnrollmentResponse.Pending().SerializeToUtf8Bytes();
                    }
                }
                else
                {
                    if (!AllowDiscoveryPairing)
                        return DirectEnrollmentResponse.Expired().SerializeToUtf8Bytes();

                    var discoveryKey = DirectEnrollmentWire.DeriveDiscoverySecret(_identity.DeviceId, request.InvitationId);
                    var ownershipTransferred = false;
                    try
                    {
                        var expectedHmac = HMACSHA256.HashData(discoveryKey, requestTranscript);
                        var hmacValid = CryptographicOperations.FixedTimeEquals(expectedHmac, proofHmacBytes);
                        CryptographicOperations.ZeroMemory(expectedHmac);
                        if (!hmacValid)
                            throw new LanRelayException("DIRECT_ENROLL_HMAC_INVALID", 401);

                        var allowDiscoveryTls12 = AllowDiscoveryTls12;
                        if (!allowDiscoveryTls12 && request.AllowWindows10TLS12)
                            throw new LanRelayException("DIRECT_ENROLL_TLS_DOWNGRADE_REJECTED", 403);

                        if (HasActivePairing(request.ControllerDeviceId, now))
                            throw new LanRelayException("DIRECT_ENROLL_PEER_ALREADY_PAIRED", 409);

                        foreach (var candidate in _invitations.Values)
                        {
                            if (string.Equals(candidate.State, "pending", StringComparison.Ordinal)
                                && nowUnix >= candidate.ExpiresAtUnixSeconds)
                            {
                                candidate.State = "expired";
                            }
                        }

                        // Anti-spam / anti-popup-flooding: at most 1 active pending discovery session at a time.
                        var anotherDiscoveryPending = _invitations.Values.Any(e =>
                            e.IsDiscovery
                            && e.InvitationId != request.InvitationId
                            && string.Equals(e.State, "pending", StringComparison.Ordinal)
                            && nowUnix < e.ExpiresAtUnixSeconds);
                        if (anotherDiscoveryPending)
                            return DirectEnrollmentResponse.Rejected().SerializeToUtf8Bytes();

                        PruneStaleInvitationsLocked(nowUnix);
                        if (_invitations.Count >= MaximumTrackedInvitations)
                            throw new LanRelayException("DIRECT_INVITATION_CAPACITY_EXCEEDED", 429);

                        var discoveryEntry = new InvitationEntry(
                            request.InvitationId,
                            discoveryKey,
                            nowUnix + DefaultDiscoveryLifetimeSeconds,
                            allowDiscoveryTls12,
                            now)
                        {
                            LockedRequest = request,
                            SasCode = DirectEnrollmentWire.ComputeSasCode(
                                _companionSpkiBase64,
                                request.ControllerSpkiBase64,
                                requestTranscript),
                        };
                        _invitations.Add(request.InvitationId, discoveryEntry);
                        ownershipTransferred = true;
                        newlyLockedSnapshot = ToSnapshotLocked(discoveryEntry, nowUnix);
                        serializedReply = DirectEnrollmentResponse.Pending().SerializeToUtf8Bytes();
                    }
                    finally
                    {
                        if (!ownershipTransferred)
                            CryptographicOperations.ZeroMemory(discoveryKey);
                    }
                }
            }

            if (newlyExpiredLockedId is { } expiredId)
                NotifyPendingResolvedSafe(expiredId);

            if (newlyLockedSnapshot is not null)
                NotifyPendingLockedSafe(newlyLockedSnapshot);

            return serializedReply;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(proofHmacBytes);
        }
    }

    public DirectInvitationSnapshot Reject(Guid invitationId)
    {
        if (invitationId == Guid.Empty)
            throw new LanRelayException("DIRECT_ENROLL_NOT_FOUND", 404);

        var nowUnix = _clock.GetUtcNow().ToUnixTimeSeconds();
        DirectInvitationSnapshot snapshot;
        var hadLockedRequest = false;
        lock (_stateGate)
        {
            CheckDisposed();
            if (!_invitations.TryGetValue(invitationId, out var entry))
                throw new LanRelayException("DIRECT_ENROLL_NOT_FOUND", 404);

            if (string.Equals(entry.State, "bound", StringComparison.Ordinal))
                throw new LanRelayException("DIRECT_ENROLL_ALREADY_BOUND", 409);

            hadLockedRequest = entry.LockedRequest is not null;
            if (nowUnix >= entry.ExpiresAtUnixSeconds || string.Equals(entry.State, "expired", StringComparison.Ordinal))
            {
                entry.State = "expired";
                snapshot = ToSnapshotLocked(entry, nowUnix);
            }
            else
            {
                entry.State = "rejected";
                snapshot = ToSnapshotLocked(entry, nowUnix);
            }
        }

        if (hadLockedRequest)
            NotifyPendingResolvedSafe(invitationId);

        return snapshot;
    }

    public async Task<DirectApprovalReceipt> ApproveAsync(Guid invitationId, CancellationToken cancellationToken = default)
    {
        if (invitationId == Guid.Empty)
            throw new LanRelayException("DIRECT_ENROLL_NOT_FOUND", 404);

        await _commitGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            DirectEnrollmentRequest lockedRequest;
            var now = _clock.GetUtcNow();
            var nowUnix = now.ToUnixTimeSeconds();

            lock (_stateGate)
            {
                CheckDisposed();
                if (!_invitations.TryGetValue(invitationId, out var entry))
                    throw new LanRelayException("DIRECT_ENROLL_NOT_FOUND", 404);

                if (string.Equals(entry.State, "bound", StringComparison.Ordinal) && entry.BoundReceipt is not null)
                    return entry.BoundReceipt;

                if (string.Equals(entry.State, "rejected", StringComparison.Ordinal))
                    throw new LanRelayException("DIRECT_ENROLL_REJECTED", 409);

                if (nowUnix >= entry.ExpiresAtUnixSeconds || string.Equals(entry.State, "expired", StringComparison.Ordinal))
                {
                    entry.State = "expired";
                    throw new LanRelayException("DIRECT_ENROLL_EXPIRED", 410);
                }

                lockedRequest = entry.LockedRequest
                    ?? throw new LanRelayException("DIRECT_ENROLL_REQUEST_PENDING", 409);
            }

            await ValidateNoConflictsAndCleanExpiredEpochAsync(lockedRequest, now, cancellationToken).ConfigureAwait(false);

            var boundAtUnixSeconds = Math.Clamp(nowUnix, 1L, DirectCompanionLimits.MaximumUnixSeconds - 1);
            var lifetimeSeconds = Math.Max(1L, (long)_grantLifetime.TotalSeconds);
            var expiresAtUnixSeconds = boundAtUnixSeconds > DirectCompanionLimits.MaximumUnixSeconds - lifetimeSeconds
                ? DirectCompanionLimits.MaximumUnixSeconds
                : boundAtUnixSeconds + lifetimeSeconds;
            var expiresAt = DateTimeOffset.FromUnixTimeSeconds(expiresAtUnixSeconds);
            var tlsPolicy = lockedRequest.AllowWindows10TLS12
                ? RelayTlsPolicy.ExplicitWindows10Tls12
                : RelayTlsPolicy.Tls13;

            var controlGrant = new ControlGrant(
                lockedRequest.ControllerDeviceId,
                lockedRequest.GrantId,
                expiresAt,
                Enum.GetValues<ControlOperation>(),
                _allowedJobKinds,
                allowDisconnected: true);
            _controlGrants.ApproveLocally(controlGrant);

            var devicePairing = new RelayDevicePairing(
                lockedRequest.PairingId,
                lockedRequest.ControllerDeviceId,
                tlsPolicy,
                expiresAt,
                [RelayLane.Control, RelayLane.File, RelayLane.Rdp],
                new Dictionary<RelayLane, IReadOnlyList<Guid>>
                {
                    [RelayLane.Control] = [lockedRequest.GrantId],
                    [RelayLane.File] = [lockedRequest.FileGrantId],
                    [RelayLane.Rdp] = [lockedRequest.RdpGrantId],
                });
            _pairings.ApproveLocally(devicePairing, lockedRequest.ControllerDeviceId);

            if (_activatePairing is not null)
                await _activatePairing(lockedRequest.ControllerDeviceId, lockedRequest.PairingId, cancellationToken).ConfigureAwait(false);

            var ackTranscript = DirectEnrollmentWire.BuildAckTranscript(
                invitationId,
                _identity.DeviceId,
                lockedRequest.ControllerDeviceId,
                lockedRequest.PairingId,
                lockedRequest.GrantId,
                lockedRequest.FileGrantId,
                lockedRequest.RdpGrantId,
                boundAtUnixSeconds,
                expiresAtUnixSeconds);
            var signatureBytes = _identity.SignDirectEnrollmentAcknowledgement(ackTranscript);
            var signatureBase64 = Convert.ToBase64String(signatureBytes);

            var response = DirectEnrollmentResponse.Bound(boundAtUnixSeconds, expiresAtUnixSeconds, signatureBase64);
            var receipt = new DirectApprovalReceipt(
                invitationId,
                lockedRequest.ControllerName,
                lockedRequest.ControllerDeviceId,
                lockedRequest.PairingId,
                lockedRequest.GrantId,
                lockedRequest.FileGrantId,
                lockedRequest.RdpGrantId,
                boundAtUnixSeconds,
                expiresAtUnixSeconds,
                signatureBase64);

            lock (_stateGate)
            {
                CheckDisposed();
                if (_invitations.TryGetValue(invitationId, out var entry))
                {
                    entry.State = "bound";
                    entry.BoundResponse = response;
                    entry.BoundReceipt = receipt;
                }
            }

            NotifyPendingResolvedSafe(invitationId);
            return receipt;
        }
        finally
        {
            _commitGate.Release();
        }
    }

    private async Task ValidateNoConflictsAndCleanExpiredEpochAsync(
        DirectEnrollmentRequest req,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        var activePairing = await _pairings.FindAsync(req.ControllerDeviceId, cancellationToken).ConfigureAwait(false);
        if (activePairing is not null && activePairing.PairingId != req.PairingId)
            throw new LanRelayException("DIRECT_ENROLL_PEER_ALREADY_PAIRED", 409);

        for (var offset = 0; offset < 4096; offset += 64)
        {
            var page = _pairings.ListLocally(offset, 64);
            foreach (var record in page)
            {
                if (record.PairingId == req.PairingId && record.RevokedAt is not null)
                    throw new LanRelayException("DIRECT_ENROLL_PAIRING_CONFLICT", 409);
                if (record.PairingId == req.PairingId && !string.Equals(record.ControllerDeviceId, req.ControllerDeviceId, StringComparison.Ordinal))
                    throw new LanRelayException("DIRECT_ENROLL_PAIRING_CONFLICT", 409);
                if (string.Equals(record.ControllerDeviceId, req.ControllerDeviceId, StringComparison.Ordinal)
                    && record.RevokedAt is null
                    && record.PairingId != req.PairingId)
                {
                    if (record.Policy is not null && record.Policy.ExpiresAt <= now)
                        await _pairings.RevokeAsync(req.ControllerDeviceId, record.PairingId, cancellationToken).ConfigureAwait(false);
                    else
                        throw new LanRelayException("DIRECT_ENROLL_PEER_ALREADY_PAIRED", 409);
                }
            }
            if (page.Count < 64)
                break;
        }

        foreach (var existingGrant in _controlGrants.ListLocally())
        {
            if (existingGrant.GrantId == req.GrantId)
            {
                if (existingGrant.RevokedAt is not null || !string.Equals(existingGrant.OwnerDeviceId, req.ControllerDeviceId, StringComparison.Ordinal))
                    throw new LanRelayException("DIRECT_ENROLL_GRANT_CONFLICT", 409);
            }
            if (existingGrant.GrantId == req.FileGrantId
                || existingGrant.GrantId == req.RdpGrantId
                || existingGrant.GrantId == req.PairingId)
            {
                throw new LanRelayException("DIRECT_ENROLL_GRANT_CONFLICT", 409);
            }
        }

        if (_desktopGrants is not null)
        {
            foreach (var desktopRecord in _desktopGrants.ListLocally())
            {
                if (desktopRecord.DesktopGrantId == req.GrantId
                    || desktopRecord.DesktopGrantId == req.FileGrantId
                    || desktopRecord.DesktopGrantId == req.RdpGrantId
                    || desktopRecord.DesktopGrantId == req.PairingId)
                {
                    throw new LanRelayException("DIRECT_ENROLL_GRANT_CONFLICT", 409);
                }
            }
        }
    }

    private bool HasActivePairing(string controllerDeviceId, DateTimeOffset now)
    {
        for (var offset = 0; offset < 4096; offset += 64)
        {
            var page = _pairings.ListLocally(offset, 64);
            foreach (var record in page)
            {
                if (string.Equals(record.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal)
                    && record.RevokedAt is null
                    && record.ApprovedAt <= now
                    && (record.Policy is null || record.Policy.ExpiresAt > now))
                {
                    return true;
                }
            }

            if (page.Count < 64)
                break;
        }

        return false;
    }

    private void NotifyPendingLockedSafe(DirectInvitationSnapshot snapshot)
    {
        try
        {
            PendingApprovalLocked?.Invoke(snapshot);
        }
        catch
        {
            // Observers must never disrupt cryptographic enrollment responses.
        }
    }

    private void NotifyPendingResolvedSafe(Guid invitationId)
    {
        try
        {
            PendingApprovalResolved?.Invoke(invitationId);
        }
        catch
        {
        }
    }

    private static DirectInvitationSnapshot ToSnapshotLocked(InvitationEntry entry, long nowUnix)
    {
        var status = entry.State;
        if (string.Equals(status, "pending", StringComparison.Ordinal) && nowUnix >= entry.ExpiresAtUnixSeconds)
        {
            entry.State = "expired";
            status = "expired";
        }

        var req = entry.LockedRequest;
        var pendingSas = string.Equals(status, "pending", StringComparison.Ordinal) ? entry.SasCode : null;
        return new DirectInvitationSnapshot(
            entry.InvitationId,
            status,
            entry.ExpiresAtUnixSeconds,
            entry.AllowWindows10TLS12,
            req?.ControllerName,
            req?.ControllerDeviceId,
            req?.PairingId,
            req?.GrantId,
            req?.FileGrantId,
            req?.RdpGrantId,
            entry.BoundReceipt?.BoundAtUnixSeconds,
            entry.BoundReceipt?.ExpiresAtUnixSeconds,
            pendingSas);
    }

    private void PruneStaleInvitationsLocked(long nowUnix)
    {
        if (_invitations.Count < MaximumTrackedInvitations)
            return;

        // Evict oldest expired/rejected invitations first, then oldest completed invitations beyond 10 minutes.
        var candidate = _invitations.Values
            .Where(e => string.Equals(e.State, "expired", StringComparison.Ordinal)
                || string.Equals(e.State, "rejected", StringComparison.Ordinal)
                || (!string.Equals(e.State, "bound", StringComparison.Ordinal) && nowUnix >= e.ExpiresAtUnixSeconds))
            .OrderBy(e => e.CreatedAt)
            .FirstOrDefault()
            ?? _invitations.Values
                .Where(e => string.Equals(e.State, "bound", StringComparison.Ordinal) && nowUnix >= e.ExpiresAtUnixSeconds + 600)
                .OrderBy(e => e.CreatedAt)
                .FirstOrDefault();

        if (candidate is not null)
        {
            _invitations.Remove(candidate.InvitationId);
            candidate.Dispose();
        }
    }

    internal static string ExportCertificateSpkiBase64(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        using var key = certificate.GetECDsaPublicKey()
            ?? throw new LanRelayException("DIRECT_ENROLL_IDENTITY_INVALID", 400);
        return Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
    }

    private void CheckDisposed() => ObjectDisposedException.ThrowIf(_disposed, this);

    public void Dispose()
    {
        lock (_stateGate)
        {
            if (_disposed)
                return;
            _disposed = true;
            foreach (var entry in _invitations.Values)
                entry.Dispose();
            _invitations.Clear();
        }
        _commitGate.Dispose();
    }
}
