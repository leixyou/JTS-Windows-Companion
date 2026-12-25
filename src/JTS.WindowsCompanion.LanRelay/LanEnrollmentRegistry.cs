using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using JTS.WindowsCompanion.Runtime;

namespace JTS.WindowsCompanion.LanRelay;

internal sealed record LanStoredClaim(
    string PeerSPKIBase64,
    string PeerDeviceId,
    string ResponseBase64,
    string SignatureBase64,
    string ClaimHash);

internal sealed record LanStoredConfirmation(
    int Version,
    string RelayOrigin,
    string InvitationId,
    string ControllerDeviceId,
    string PeerDeviceId,
    string ClaimHash,
    long ConfirmedAtUnixSeconds,
    long ExpiresAtUnixSeconds,
    string SignatureBase64);

internal sealed record LanRevocationRequestModel(
    int Version,
    string RevocationId,
    string RelayOrigin,
    string ControllerDeviceId,
    string PeerDeviceId,
    string PairingId,
    string GrantId,
    string FileGrantId,
    string RdpGrantId,
    long RequestedAtUnixSeconds,
    string SignatureBase64);

internal sealed record LanRevocationReceiptModel(
    int Version,
    string RevocationId,
    string RequestHash,
    string ControllerDeviceId,
    string PeerDeviceId,
    long RevokedAtUnixSeconds,
    string SignatureBase64);

/// <summary>
/// Implements <c>enrollment-v1</c> + <c>security-v2</c> signed confirmation and signed revocation mailbox
/// for <see cref="EmbeddedLanRelayServer"/>.
/// </summary>
internal sealed class LanEnrollmentRegistry : IDisposable
{
    public const string DefaultFileName = "lan-mailbox.sealed";
    private const int DocumentVersion = 1;
    private const int MaxStoredEnrollments = 256;
    private const int MaxPendingRevocationsPerCompanion = 128;
    private const int MaxSealedBytes = 4 * 1024 * 1024;
    private static readonly byte[] SealPurpose = Encoding.UTF8.GetBytes("JTS-LAN-MAILBOX-V1");

    private static readonly JsonSerializerOptions StorageJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
    };

    private static readonly JsonSerializerOptions WireJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private sealed class InvitationEntry
    {
        public required Guid InvitationId { get; init; }
        public required string ControllerDeviceId { get; init; }
        public required string ClaimTokenHash { get; init; }
        public required string OfferBase64 { get; init; }
        public required long ExpiresAtUnixSeconds { get; init; }
        public required string State { get; set; }
        public bool IsQuarantined { get; set; }
        public LanStoredClaim? Claim { get; set; }
        public LanStoredConfirmation? Confirmation { get; set; }
    }

    private sealed class RevocationEntry
    {
        public required string RevocationId { get; init; }
        public required string RequestHash { get; init; }
        public required string State { get; set; }
        public required LanRevocationRequestModel Revocation { get; init; }
        public required string ControllerSPKIBase64 { get; init; }
        public LanRevocationReceiptModel? Receipt { get; set; }
    }

    private sealed record PersistedInvitation(
        Guid InvitationId,
        string ControllerDeviceId,
        string ClaimTokenHash,
        string OfferBase64,
        long ExpiresAtUnixSeconds,
        string State,
        LanStoredClaim? Claim,
        LanStoredConfirmation? Confirmation);

    private sealed record PersistedRevocation(
        string RevocationId,
        string RequestHash,
        string State,
        LanRevocationRequestModel Revocation,
        string ControllerSPKIBase64,
        LanRevocationReceiptModel? Receipt);

    private sealed record PersistedMailbox(
        int Version,
        List<PersistedInvitation> Invitations,
        List<PersistedRevocation> Revocations);

    private readonly string _canonicalOrigin;
    private readonly LanControllerAdmissionStore _admissions;
    private readonly TimeProvider _clock;
    private readonly Action<string, string> _onEdgeRevoked;
    private readonly string? _expectedLocalCompanionDeviceId;
    private readonly string? _storagePath;
    private readonly ITaskPayloadProtector? _protector;
    private readonly Action<string>? _verifyPathAccess;
    private readonly FileStream? _lease;
    private readonly object _gate = new();
    private readonly Dictionary<Guid, InvitationEntry> _invitations = [];
    private readonly Dictionary<string, RevocationEntry> _revocations = new(StringComparer.Ordinal);
    private bool _disposed;

    internal LanEnrollmentRegistry(
        string canonicalOrigin,
        LanControllerAdmissionStore admissions,
        TimeProvider clock,
        Action<string, string> onEdgeRevoked,
        string? expectedLocalCompanionDeviceId = null,
        string? storagePath = null,
        ITaskPayloadProtector? protector = null,
        Action<string>? verifyPathAccess = null)
    {
        _canonicalOrigin = canonicalOrigin;
        _admissions = admissions;
        _clock = clock;
        _onEdgeRevoked = onEdgeRevoked;
        _expectedLocalCompanionDeviceId = expectedLocalCompanionDeviceId;
        _verifyPathAccess = verifyPathAccess;

        if (!string.IsNullOrWhiteSpace(storagePath))
        {
            ArgumentNullException.ThrowIfNull(protector);
            _storagePath = Path.GetFullPath(storagePath);
            _protector = protector;
            var dir = Path.GetDirectoryName(_storagePath);
            if (!string.IsNullOrEmpty(dir))
                Directory.CreateDirectory(dir);

            _verifyPathAccess?.Invoke(_storagePath);
            _verifyPathAccess?.Invoke(_storagePath + ".lease");
            _verifyPathAccess?.Invoke(_storagePath + ".pending");
            _lease = new FileStream(_storagePath + ".lease", FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            try
            {
                if (File.Exists(_storagePath + ".pending"))
                {
                    _ = ReadMailboxFromDisk(_storagePath + ".pending");
                    File.Move(_storagePath + ".pending", _storagePath, overwrite: true);
                }
                if (File.Exists(_storagePath))
                {
                    var doc = ReadMailboxFromDisk(_storagePath);
                    LoadMailboxLocked(doc);
                }
            }
            catch
            {
                _lease.Dispose();
                throw;
            }
        }
    }

    internal bool HasPendingRevocationsForPair(string controllerDeviceId, string companionDeviceId)
    {
        lock (_gate)
        {
            return HasPendingRevocationsLocked(controllerDeviceId, companionDeviceId);
        }
    }

    internal byte[] HandleControllerEnrollment(VerifiedAuthEnvelope auth)
    {
        if (!auth.IsController)
            throw new LanRelayException("RELAY_CONTROLLER_REQUIRED", 403);

        using var doc = LanRelayWire.ParseStrictJson(auth.PayloadBytes);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

        var action = LanRelayWire.GetRequiredString(root, "action", 32);

        if (auth.IsQuarantinedCreate)
        {
            return action switch
            {
                "create" => HandleCreate(root, auth, isQuarantined: true),
                "status" => HandleQuarantinedPendingStatus(root, auth.DeviceId),
                _ => throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403),
            };
        }

        return action switch
        {
            "create" => HandleCreate(root, auth, isQuarantined: false),
            "status" => HandleStatus(root, auth.DeviceId),
            "cancel" => HandleCancel(root, auth.DeviceId),
            "confirm" => HandleConfirm(root, auth.DeviceId),
            "revoke" => HandleLegacyRevoke(root, auth.DeviceId),
            _ => throw new LanRelayException("ENROLLMENT_ACTION_INVALID", 400),
        };
    }

    internal byte[] HandleTokenOffer(ReadOnlyMemory<byte> requestBody)
        => HandleTokenLookup(requestBody, allowWhileQuarantined: true);

    internal byte[] HandleTokenReceipt(ReadOnlyMemory<byte> requestBody)
        => HandleTokenLookup(requestBody, allowWhileQuarantined: false);

    internal byte[] HandleTokenClaim(ReadOnlyMemory<byte> requestBody)
    {
        using var doc = LanRelayWire.ParseStrictJson(requestBody);
        var root = doc.RootElement;
        LanRelayWire.RequireExactProperties(root, "invitationId", "claimTokenBase64", "peerSPKIBase64", "responseBase64", "signatureBase64");

        var invitationId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "invitationId", 36), "ENROLLMENT_PAYLOAD_INVALID");
        var claimTokenBase64 = LanRelayWire.GetRequiredString(root, "claimTokenBase64", 64);
        var peerSpkiBase64 = LanRelayWire.GetRequiredString(root, "peerSPKIBase64", 1024);
        var responseBase64 = LanRelayWire.GetRequiredString(root, "responseBase64", 16384);
        var signatureBase64 = LanRelayWire.GetRequiredString(root, "signatureBase64", 128);

        var tokenHash = VerifyAndHashClaimToken(claimTokenBase64);
        var peerDeviceId = LanRelayWire.ValidateAndComputeP256SpkiDeviceId(peerSpkiBase64, out var peerSpkiBytes, "ENROLLMENT_SPKI_INVALID");
        var responseBytes = LanRelayWire.DecodeCanonicalBase64(responseBase64, LanRelayWire.MaximumEnrollmentCiphertextBytes, "ENROLLMENT_PAYLOAD_INVALID");
        if (responseBytes.Length < 28)
            throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);
        var signatureBytes = LanRelayWire.DecodeCanonicalBase64Exact(signatureBase64, 64, "ENROLLMENT_SIGNATURE_INVALID");

        if (_expectedLocalCompanionDeviceId is not null && !string.Equals(peerDeviceId, _expectedLocalCompanionDeviceId, StringComparison.Ordinal))
            throw new LanRelayException("ENROLLMENT_PEER_NOT_LOCAL_COMPANION", 403);

        lock (_gate)
        {
            var entry = RequireInvitationWithTokenLocked(invitationId, tokenHash);
            if (entry.IsQuarantined)
                throw new LanRelayException("LAN_CONTROLLER_NOT_ADMITTED", 403);

            if (string.Equals(peerDeviceId, entry.ControllerDeviceId, StringComparison.Ordinal))
                throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

            var offerBytes = LanRelayWire.DecodeCanonicalBase64(entry.OfferBase64, LanRelayWire.MaximumEnrollmentCiphertextBytes, "ENROLLMENT_PAYLOAD_INVALID");
            var claimTranscript = BuildClaimTranscript(entry.InvitationId, entry.ControllerDeviceId, offerBytes, responseBytes, peerDeviceId);
            if (!LanRelayWire.VerifyP256Signature(peerSpkiBytes, claimTranscript, signatureBytes))
                throw new LanRelayException("ENROLLMENT_SIGNATURE_INVALID", 403);

            var claimHash = LanRelayWire.Sha256Hex(claimTranscript);
            var proposedClaim = new LanStoredClaim(peerSpkiBase64, peerDeviceId, responseBase64, signatureBase64, claimHash);

            var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();

            if (entry.State is "claimed" or "bound")
            {
                if (entry.Claim is not null
                    && string.Equals(entry.Claim.PeerSPKIBase64, proposedClaim.PeerSPKIBase64, StringComparison.Ordinal)
                    && string.Equals(entry.Claim.ResponseBase64, proposedClaim.ResponseBase64, StringComparison.Ordinal)
                    && string.Equals(entry.Claim.SignatureBase64, proposedClaim.SignatureBase64, StringComparison.Ordinal)
                    && string.Equals(entry.Claim.ClaimHash, proposedClaim.ClaimHash, StringComparison.Ordinal))
                {
                    if (entry.State == "claimed" && entry.ExpiresAtUnixSeconds <= nowSeconds)
                    {
                        entry.State = "expired";
                        PersistLocked();
                        throw new LanRelayException("ENROLLMENT_INVITATION_EXPIRED", 409);
                    }
                    return SerializeInvitationView(entry);
                }

                throw new LanRelayException("ENROLLMENT_CLAIM_CONFLICT", 409);
            }

            RefreshExpiryLocked(entry, nowSeconds);
            if (entry.State != "pending")
                throw new LanRelayException("ENROLLMENT_INVITATION_CLOSED", 409);

            entry.Claim = proposedClaim;
            entry.State = "claimed";
            PersistLocked();
            return SerializeInvitationView(entry);
        }
    }

    internal string PromoteQuarantinedController(Guid invitationId, string controllerSpkiBase64)
    {
        string controllerDeviceId;
        try
        {
            controllerDeviceId = _admissions.PromoteQuarantinedController(invitationId, controllerSpkiBase64);
        }
        catch (LanRelayException ex) when (string.Equals(ex.Code, "LAN_QUARANTINE_SIGNATURE_INVALID", StringComparison.Ordinal))
        {
            lock (_gate)
            {
                _invitations.Remove(invitationId);
            }
            throw;
        }

        lock (_gate)
        {
            if (_invitations.TryGetValue(invitationId, out var entry))
            {
                entry.IsQuarantined = false;
                PersistLocked();
            }
        }

        return controllerDeviceId;
    }

    internal string PromoteQuarantinedWithEnrollmentCode(string enrollmentCodeUri)
    {
        var (origin, invitationId, secret) = ParseEnrollmentCodeUri(enrollmentCodeUri);
        byte[]? claimToken = null;
        byte[]? offerKey = null;
        byte[]? offerPlaintext = null;
        try
        {
            if (!string.Equals(origin, _canonicalOrigin, StringComparison.Ordinal))
                throw new LanRelayException("ENROLLMENT_ORIGIN_MISMATCH", 400);

            var salt = Encoding.UTF8.GetBytes($"JTS-PAIR-1\n{invitationId:D}");
            claimToken = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.UTF8.GetBytes("relay-claim"));
            var tokenHash = LanRelayWire.Sha256Hex(claimToken);

            string offerBase64;
            lock (_gate)
            {
                var entry = RequireInvitationWithTokenLocked(invitationId, tokenHash);
                offerBase64 = entry.OfferBase64;
            }

            var offerCipher = LanRelayWire.DecodeCanonicalBase64(offerBase64, LanRelayWire.MaximumEnrollmentCiphertextBytes, "ENROLLMENT_PAYLOAD_INVALID");
            if (offerCipher.Length < 28)
                throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

            offerKey = HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.UTF8.GetBytes("offer"));
            offerPlaintext = new byte[offerCipher.Length - 28];
            var aad = Encoding.UTF8.GetBytes($"JTS-PAIR-1\n{invitationId:D}\noffer");
            try
            {
                using var aes = new AesGcm(offerKey, 16);
                aes.Decrypt(
                    offerCipher.AsSpan(0, 12),
                    offerCipher.AsSpan(12, offerPlaintext.Length),
                    offerCipher.AsSpan(12 + offerPlaintext.Length, 16),
                    offerPlaintext,
                    aad);
            }
            catch (CryptographicException ex)
            {
                throw new LanRelayException("ENROLLMENT_OFFER_DECRYPT_FAILED", ex, 403);
            }

            using var offerJson = LanRelayWire.ParseStrictJson(offerPlaintext);
            var offerRoot = offerJson.RootElement;
            LanRelayWire.RequireExactProperties(offerRoot, "version", "relayOrigin", "requestBase64", "requestSha256");
            if (LanRelayWire.GetRequiredInt32(offerRoot, "version") != 1
                || !string.Equals(LanRelayWire.GetRequiredString(offerRoot, "relayOrigin", 2048), _canonicalOrigin, StringComparison.Ordinal))
            {
                throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);
            }

            var requestBytes = LanRelayWire.DecodeCanonicalBase64(
                LanRelayWire.GetRequiredString(offerRoot, "requestBase64", 16384),
                LanRelayWire.MaximumAuthenticatedPayloadBytes,
                "ENROLLMENT_PAYLOAD_INVALID");
            if (!string.Equals(LanRelayWire.Sha256Hex(requestBytes), LanRelayWire.GetRequiredString(offerRoot, "requestSha256", 64), StringComparison.Ordinal))
                throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

            using var requestJson = LanRelayWire.ParseStrictJson(requestBytes);
            var controllerSpkiBase64 = LanRelayWire.GetRequiredString(requestJson.RootElement, "controllerSPKIBase64", 1024);
            return PromoteQuarantinedController(invitationId, controllerSpkiBase64);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (claimToken is not null) CryptographicOperations.ZeroMemory(claimToken);
            if (offerKey is not null) CryptographicOperations.ZeroMemory(offerKey);
            if (offerPlaintext is not null) CryptographicOperations.ZeroMemory(offerPlaintext);
        }
    }

    internal byte[] HandleRevocations(VerifiedAuthEnvelope auth)
    {
        using var doc = LanRelayWire.ParseStrictJson(auth.PayloadBytes);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object)
            throw new LanRelayException("REVOCATION_PAYLOAD_INVALID", 400);

        var action = LanRelayWire.GetRequiredString(root, "action", 32);
        return action switch
        {
            "submit" => HandleRevocationSubmit(root, auth),
            "status" => HandleRevocationStatus(root, auth.DeviceId),
            "poll" => HandleRevocationPoll(root, auth),
            "complete" => HandleRevocationComplete(root, auth),
            _ => throw new LanRelayException("REVOCATION_ACTION_INVALID", 400),
        };
    }

    private byte[] HandleCreate(JsonElement root, VerifiedAuthEnvelope auth, bool isQuarantined)
    {
        LanRelayWire.RequireExactProperties(root, "action", "invitationId", "claimTokenHash", "offerBase64", "expiresAtUnixSeconds");

        var invitationId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "invitationId", 36), "ENROLLMENT_PAYLOAD_INVALID");
        var claimTokenHash = LanRelayWire.GetRequiredString(root, "claimTokenHash", 64);
        if (!LanRelayWire.IsDeviceId(claimTokenHash))
            throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

        var offerBase64 = LanRelayWire.GetRequiredString(root, "offerBase64", 16384);
        var offerBytes = LanRelayWire.DecodeCanonicalBase64(offerBase64, LanRelayWire.MaximumEnrollmentCiphertextBytes, "ENROLLMENT_PAYLOAD_INVALID");
        if (offerBytes.Length < 28)
            throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

        var expiresAtSeconds = LanRelayWire.GetRequiredInt64(root, "expiresAtUnixSeconds");
        var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();

        lock (_gate)
        {
            if (_invitations.TryGetValue(invitationId, out var existing))
            {
                if (isQuarantined || existing.IsQuarantined)
                    throw new LanRelayException("ENROLLMENT_INVITATION_CONFLICT", 409);

                if (!string.Equals(existing.ControllerDeviceId, auth.DeviceId, StringComparison.Ordinal))
                    throw new LanRelayException("ENROLLMENT_CONTROLLER_FORBIDDEN", 403);

                if (!string.Equals(existing.ClaimTokenHash, claimTokenHash, StringComparison.Ordinal)
                    || !string.Equals(existing.OfferBase64, offerBase64, StringComparison.Ordinal)
                    || existing.ExpiresAtUnixSeconds != expiresAtSeconds)
                {
                    throw new LanRelayException("ENROLLMENT_INVITATION_CONFLICT", 409);
                }

                RefreshExpiryLocked(existing, nowSeconds);
                return SerializeInvitationView(existing);
            }

            var delta = expiresAtSeconds - nowSeconds;
            if (delta is < 300 or > 1800)
                throw new LanRelayException("ENROLLMENT_EXPIRY_OUT_OF_RANGE", 400);

            EnsureInvitationCapacityLocked(nowSeconds);

            if (isQuarantined)
            {
                _admissions.StageQuarantinedInvitation(
                    invitationId,
                    auth.DeviceId,
                    auth.RawTranscript,
                    auth.RawSignature64,
                    DateTimeOffset.FromUnixTimeSeconds(expiresAtSeconds));
            }

            var created = new InvitationEntry
            {
                InvitationId = invitationId,
                ControllerDeviceId = auth.DeviceId,
                ClaimTokenHash = claimTokenHash,
                OfferBase64 = offerBase64,
                ExpiresAtUnixSeconds = expiresAtSeconds,
                State = "pending",
                IsQuarantined = isQuarantined,
            };
            _invitations[invitationId] = created;

            if (!isQuarantined)
                PersistLocked();

            return SerializeInvitationView(created);
        }
    }

    private byte[] HandleStatus(JsonElement root, string controllerDeviceId)
    {
        LanRelayWire.RequireExactProperties(root, "action", "invitationId");
        var invitationId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "invitationId", 36), "ENROLLMENT_PAYLOAD_INVALID");

        lock (_gate)
        {
            var entry = RequireControllerOwnedInvitationLocked(invitationId, controllerDeviceId);
            RefreshExpiryLocked(entry, _clock.GetUtcNow().ToUnixTimeSeconds());
            return SerializeInvitationView(entry);
        }
    }

    private byte[] HandleQuarantinedPendingStatus(JsonElement root, string controllerDeviceId)
    {
        LanRelayWire.RequireExactProperties(root, "action", "invitationId");
        var invitationId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "invitationId", 36), "ENROLLMENT_PAYLOAD_INVALID");

        lock (_gate)
        {
            if (!_invitations.TryGetValue(invitationId, out var entry))
                throw new LanRelayException("ENROLLMENT_NOT_FOUND", 404);

            if (!entry.IsQuarantined
                || !string.Equals(entry.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal)
                || !string.Equals(entry.State, "pending", StringComparison.Ordinal))
            {
                throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403);
            }

            RefreshExpiryLocked(entry, _clock.GetUtcNow().ToUnixTimeSeconds());
            return SerializeInvitationView(entry);
        }
    }

    private byte[] HandleCancel(JsonElement root, string controllerDeviceId)
    {
        LanRelayWire.RequireExactProperties(root, "action", "invitationId");
        var invitationId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "invitationId", 36), "ENROLLMENT_PAYLOAD_INVALID");

        lock (_gate)
        {
            var entry = RequireControllerOwnedInvitationLocked(invitationId, controllerDeviceId);
            var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
            RefreshExpiryLocked(entry, nowSeconds);

            if (entry.State == "cancelled")
                return SerializeInvitationView(entry);

            if (entry.State == "bound")
                throw new LanRelayException("ENROLLMENT_ALREADY_BOUND", 409);

            if (entry.State == "expired")
                return SerializeInvitationView(entry);

            entry.State = "cancelled";
            PersistLocked();
            return SerializeInvitationView(entry);
        }
    }

    private byte[] HandleConfirm(JsonElement root, string controllerDeviceId)
    {
        LanRelayWire.RequireExactProperties(root, "action", "invitationId", "claimHash", "confirmation");
        var invitationId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "invitationId", 36), "ENROLLMENT_PAYLOAD_INVALID");
        var claimHash = LanRelayWire.GetRequiredString(root, "claimHash", 64);
        if (!LanRelayWire.IsDeviceId(claimHash))
            throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

        var confElement = root.GetProperty("confirmation");
        var confirmation = ParseConfirmation(confElement);

        if (!_admissions.TryGetAdmittedIdentity(controllerDeviceId, out _, out var controllerSpkiBytes, out var isController) || !isController)
            throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403);

        lock (_gate)
        {
            var entry = RequireControllerOwnedInvitationLocked(invitationId, controllerDeviceId);
            if (entry.State == "bound")
            {
                if (entry.Claim is not null
                    && entry.Confirmation is not null
                    && string.Equals(claimHash, entry.Claim.ClaimHash, StringComparison.Ordinal)
                    && ConfirmationEquals(entry.Confirmation, confirmation))
                {
                    return SerializeInvitationView(entry);
                }
                throw new LanRelayException("ENROLLMENT_CONFIRM_CONFLICT", 409);
            }

            var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
            RefreshExpiryLocked(entry, nowSeconds);

            if (entry.State != "claimed" || entry.Claim is null)
                throw new LanRelayException("ENROLLMENT_NOT_CLAIMED", 409);

            if (HasPendingRevocationsLocked(controllerDeviceId, entry.Claim.PeerDeviceId))
                throw new LanRelayException("RELAY_REVOCATION_PENDING", 409);

            if (confirmation.Version != 2
                || !string.Equals(confirmation.RelayOrigin, _canonicalOrigin, StringComparison.Ordinal)
                || !string.Equals(confirmation.InvitationId, entry.InvitationId.ToString("D"), StringComparison.Ordinal)
                || !string.Equals(confirmation.ControllerDeviceId, entry.ControllerDeviceId, StringComparison.Ordinal)
                || !string.Equals(confirmation.PeerDeviceId, entry.Claim.PeerDeviceId, StringComparison.Ordinal)
                || !string.Equals(confirmation.ClaimHash, claimHash, StringComparison.Ordinal)
                || !string.Equals(confirmation.ClaimHash, entry.Claim.ClaimHash, StringComparison.Ordinal)
                || confirmation.ExpiresAtUnixSeconds != entry.ExpiresAtUnixSeconds
                || confirmation.ConfirmedAtUnixSeconds < 1
                || confirmation.ConfirmedAtUnixSeconds >= entry.ExpiresAtUnixSeconds
                || confirmation.ConfirmedAtUnixSeconds > nowSeconds + 30)
            {
                throw new LanRelayException("ENROLLMENT_CONFIRMATION_INVALID", 400);
            }

            var signatureBytes = LanRelayWire.DecodeCanonicalBase64Exact(confirmation.SignatureBase64, 64, "ENROLLMENT_CONFIRMATION_INVALID");
            var transcript = BuildConfirmationTranscript(confirmation);
            if (!LanRelayWire.VerifyP256Signature(controllerSpkiBytes, transcript, signatureBytes))
                throw new LanRelayException("ENROLLMENT_CONFIRMATION_INVALID", 403);

            // Atomically bind reciprocal admission and persist signed confirmation.
            _ = _admissions.RegisterLocalCompanion(entry.Claim.PeerSPKIBase64);
            _admissions.AddPeerEdge(entry.ControllerDeviceId, entry.Claim.PeerDeviceId);
            entry.Confirmation = confirmation;
            entry.State = "bound";
            PersistLocked();
            return SerializeInvitationView(entry);
        }
    }

    private byte[] HandleLegacyRevoke(JsonElement root, string controllerDeviceId)
    {
        LanRelayWire.RequireExactProperties(root, "action", "peerDeviceId");
        var peerDeviceId = LanRelayWire.GetRequiredString(root, "peerDeviceId", 64);
        if (!LanRelayWire.IsDeviceId(peerDeviceId) || string.Equals(peerDeviceId, controllerDeviceId, StringComparison.Ordinal))
            throw new LanRelayException("ENROLLMENT_PAYLOAD_INVALID", 400);

        lock (_gate)
        {
            _ = _admissions.RemovePeerEdge(controllerDeviceId, peerDeviceId);
            CancelUnboundInvitationsForPairLocked(controllerDeviceId, peerDeviceId);
            PersistLocked();
        }

        _onEdgeRevoked(controllerDeviceId, peerDeviceId);
        return JsonSerializer.SerializeToUtf8Bytes(new { peerDeviceId, state = "revoked" }, WireJsonOptions);
    }

    private byte[] HandleTokenLookup(ReadOnlyMemory<byte> requestBody, bool allowWhileQuarantined)
    {
        using var doc = LanRelayWire.ParseStrictJson(requestBody);
        var root = doc.RootElement;
        LanRelayWire.RequireExactProperties(root, "invitationId", "claimTokenBase64");

        var invitationId = LanRelayWire.ParseCanonicalUuid(LanRelayWire.GetRequiredString(root, "invitationId", 36), "ENROLLMENT_PAYLOAD_INVALID");
        var claimTokenBase64 = LanRelayWire.GetRequiredString(root, "claimTokenBase64", 64);
        var tokenHash = VerifyAndHashClaimToken(claimTokenBase64);

        lock (_gate)
        {
            var entry = RequireInvitationWithTokenLocked(invitationId, tokenHash);
            if (!allowWhileQuarantined && entry.IsQuarantined)
                throw new LanRelayException("LAN_CONTROLLER_NOT_ADMITTED", 403);

            RefreshExpiryLocked(entry, _clock.GetUtcNow().ToUnixTimeSeconds());
            return SerializeInvitationView(entry);
        }
    }

    private byte[] HandleRevocationSubmit(JsonElement root, VerifiedAuthEnvelope auth)
    {
        if (!auth.IsController || auth.SpkiBase64 is null)
            throw new LanRelayException("REVOCATION_CONTROLLER_REQUIRED", 403);

        LanRelayWire.RequireExactProperties(root, "action", "revocation");
        var request = ParseRevocationRequest(root.GetProperty("revocation"));

        if (request.Version != 2
            || !string.Equals(request.RelayOrigin, _canonicalOrigin, StringComparison.Ordinal)
            || !string.Equals(request.ControllerDeviceId, auth.DeviceId, StringComparison.Ordinal)
            || !LanRelayWire.IsDeviceId(request.PeerDeviceId)
            || string.Equals(request.PeerDeviceId, request.ControllerDeviceId, StringComparison.Ordinal)
            || request.RequestedAtUnixSeconds is < 1 or > 253402300799)
        {
            throw new LanRelayException("REVOCATION_VERIFICATION_FAILED", 400);
        }

        _ = LanRelayWire.ParseCanonicalUuid(request.RevocationId, "REVOCATION_VERIFICATION_FAILED");
        var pId = LanRelayWire.ParseCanonicalUuid(request.PairingId, "REVOCATION_VERIFICATION_FAILED");
        var gId = LanRelayWire.ParseCanonicalUuid(request.GrantId, "REVOCATION_VERIFICATION_FAILED");
        var fId = LanRelayWire.ParseCanonicalUuid(request.FileGrantId, "REVOCATION_VERIFICATION_FAILED");
        var rId = LanRelayWire.ParseCanonicalUuid(request.RdpGrantId, "REVOCATION_VERIFICATION_FAILED");
        if (new[] { pId, gId, fId, rId }.Distinct().Count() != 4)
            throw new LanRelayException("REVOCATION_VERIFICATION_FAILED", 400);

        if (!_admissions.TryGetAdmittedIdentity(auth.DeviceId, out var controllerSpkiBase64, out var controllerSpkiBytes, out var isController) || !isController)
            throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403);

        var signatureBytes = LanRelayWire.DecodeCanonicalBase64Exact(request.SignatureBase64, 64, "REVOCATION_VERIFICATION_FAILED");
        var transcript = BuildRevocationRequestTranscript(request);
        if (!LanRelayWire.VerifyP256Signature(controllerSpkiBytes, transcript, signatureBytes))
            throw new LanRelayException("REVOCATION_VERIFICATION_FAILED", 403);

        byte[] combined = [.. transcript, .. signatureBytes];
        var requestHash = LanRelayWire.Sha256Hex(combined);

        bool shouldCutEdge;
        byte[] responseJson;

        lock (_gate)
        {
            if (_revocations.TryGetValue(request.RevocationId, out var existing))
            {
                if (!string.Equals(existing.RequestHash, requestHash, StringComparison.Ordinal)
                    || !RevocationRequestEquals(existing.Revocation, request))
                {
                    throw new LanRelayException("REVOCATION_CONFLICT", 409);
                }

                // Replaying an old completed submit must NOT cut a newer edge (security-v2 line 140).
                shouldCutEdge = string.Equals(existing.State, "pending", StringComparison.Ordinal);
                if (shouldCutEdge)
                {
                    _ = _admissions.RemovePeerEdge(request.ControllerDeviceId, request.PeerDeviceId);
                    CancelUnboundInvitationsForPairLocked(request.ControllerDeviceId, request.PeerDeviceId);
                }
                responseJson = SerializeRevocationView(existing);
            }
            else
            {
                var companionPendingCount = _revocations.Values.Count(r =>
                    string.Equals(r.State, "pending", StringComparison.Ordinal)
                    && string.Equals(r.Revocation.PeerDeviceId, request.PeerDeviceId, StringComparison.Ordinal));

                if (companionPendingCount >= MaxPendingRevocationsPerCompanion)
                    throw new LanRelayException("REVOCATION_MAILBOX_FULL", 429);

                EnsureRevocationCapacityLocked();

                var created = new RevocationEntry
                {
                    RevocationId = request.RevocationId,
                    RequestHash = requestHash,
                    State = "pending",
                    Revocation = request,
                    ControllerSPKIBase64 = controllerSpkiBase64,
                };
                _revocations[request.RevocationId] = created;
                _ = _admissions.RemovePeerEdge(request.ControllerDeviceId, request.PeerDeviceId);
                CancelUnboundInvitationsForPairLocked(request.ControllerDeviceId, request.PeerDeviceId);
                PersistLocked();
                shouldCutEdge = true;
                responseJson = SerializeRevocationView(created);
            }
        }

        if (shouldCutEdge)
            _onEdgeRevoked(request.ControllerDeviceId, request.PeerDeviceId);

        return responseJson;
    }

    private byte[] HandleRevocationStatus(JsonElement root, string callerDeviceId)
    {
        LanRelayWire.RequireExactProperties(root, "action", "revocationId");
        var revocationIdText = LanRelayWire.GetRequiredString(root, "revocationId", 36);
        _ = LanRelayWire.ParseCanonicalUuid(revocationIdText, "REVOCATION_PAYLOAD_INVALID");

        lock (_gate)
        {
            if (!_revocations.TryGetValue(revocationIdText, out var entry))
                throw new LanRelayException("REVOCATION_NOT_FOUND", 404);

            if (!string.Equals(callerDeviceId, entry.Revocation.ControllerDeviceId, StringComparison.Ordinal)
                && !string.Equals(callerDeviceId, entry.Revocation.PeerDeviceId, StringComparison.Ordinal))
            {
                throw new LanRelayException("REVOCATION_FORBIDDEN", 403);
            }

            return SerializeRevocationView(entry);
        }
    }

    private byte[] HandleRevocationPoll(JsonElement root, VerifiedAuthEnvelope auth)
    {
        LanRelayWire.RequireExactProperties(root, "action");
        if (auth.IsController)
            throw new LanRelayException("REVOCATION_COMPANION_REQUIRED", 403);

        lock (_gate)
        {
            var pending = _revocations.Values
                .Where(r => string.Equals(r.State, "pending", StringComparison.Ordinal)
                    && string.Equals(r.Revocation.PeerDeviceId, auth.DeviceId, StringComparison.Ordinal))
                .OrderBy(static r => r.Revocation.RequestedAtUnixSeconds)
                .Take(32)
                .Select(BuildRevocationViewObject)
                .ToArray();

            return JsonSerializer.SerializeToUtf8Bytes(new { revocations = pending }, WireJsonOptions);
        }
    }

    private byte[] HandleRevocationComplete(JsonElement root, VerifiedAuthEnvelope auth)
    {
        if (auth.IsController)
            throw new LanRelayException("REVOCATION_COMPANION_REQUIRED", 403);

        LanRelayWire.RequireExactProperties(root, "action", "receipt");
        var receipt = ParseRevocationReceipt(root.GetProperty("receipt"));
        _ = LanRelayWire.ParseCanonicalUuid(receipt.RevocationId, "REVOCATION_PAYLOAD_INVALID");

        if (!_admissions.TryGetAdmittedIdentity(auth.DeviceId, out _, out var peerSpkiBytes, out var isController) || isController)
            throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403);

        lock (_gate)
        {
            if (!_revocations.TryGetValue(receipt.RevocationId, out var entry))
                throw new LanRelayException("REVOCATION_NOT_FOUND", 404);

            if (!string.Equals(entry.Revocation.PeerDeviceId, auth.DeviceId, StringComparison.Ordinal))
                throw new LanRelayException("REVOCATION_FORBIDDEN", 403);

            if (string.Equals(entry.State, "complete", StringComparison.Ordinal))
            {
                if (entry.Receipt is not null && RevocationReceiptEquals(entry.Receipt, receipt))
                    return SerializeRevocationView(entry);

                throw new LanRelayException("REVOCATION_RECEIPT_CONFLICT", 409);
            }

            if (receipt.Version != 2
                || !string.Equals(receipt.RevocationId, entry.RevocationId, StringComparison.Ordinal)
                || !string.Equals(receipt.RequestHash, entry.RequestHash, StringComparison.Ordinal)
                || !string.Equals(receipt.ControllerDeviceId, entry.Revocation.ControllerDeviceId, StringComparison.Ordinal)
                || !string.Equals(receipt.PeerDeviceId, entry.Revocation.PeerDeviceId, StringComparison.Ordinal)
                || receipt.RevokedAtUnixSeconds is < 1 or > 253402300799)
            {
                throw new LanRelayException("REVOCATION_RECEIPT_INVALID", 400);
            }

            var signatureBytes = LanRelayWire.DecodeCanonicalBase64Exact(receipt.SignatureBase64, 64, "REVOCATION_RECEIPT_INVALID");
            var transcript = BuildRevocationReceiptTranscript(receipt);
            if (!LanRelayWire.VerifyP256Signature(peerSpkiBytes, transcript, signatureBytes))
                throw new LanRelayException("REVOCATION_RECEIPT_INVALID", 403);

            entry.Receipt = receipt;
            entry.State = "complete";
            PersistLocked();
            return SerializeRevocationView(entry);
        }
    }

    private InvitationEntry RequireControllerOwnedInvitationLocked(Guid invitationId, string controllerDeviceId)
    {
        if (!_invitations.TryGetValue(invitationId, out var entry))
            throw new LanRelayException("ENROLLMENT_NOT_FOUND", 404);

        if (entry.IsQuarantined)
            throw new LanRelayException("LAN_CONTROLLER_NOT_ADMITTED", 403);

        if (!string.Equals(entry.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal))
            throw new LanRelayException("ENROLLMENT_CONTROLLER_FORBIDDEN", 403);

        return entry;
    }

    private InvitationEntry RequireInvitationWithTokenLocked(Guid invitationId, string tokenHash)
    {
        if (!_invitations.TryGetValue(invitationId, out var entry))
            throw new LanRelayException("ENROLLMENT_NOT_FOUND", 404);

        var expectedBytes = Encoding.ASCII.GetBytes(entry.ClaimTokenHash);
        var actualBytes = Encoding.ASCII.GetBytes(tokenHash);
        if (!CryptographicOperations.FixedTimeEquals(expectedBytes, actualBytes))
            throw new LanRelayException("ENROLLMENT_TOKEN_INVALID", 403);

        return entry;
    }

    private void RefreshExpiryLocked(InvitationEntry entry, long nowSeconds)
    {
        if (entry.State is "pending" or "claimed" && entry.ExpiresAtUnixSeconds <= nowSeconds)
        {
            entry.State = "expired";
            if (entry.IsQuarantined)
                _admissions.RemoveQuarantinedInvitation(entry.InvitationId);
            else
                PersistLocked();
        }
    }

    private bool HasPendingRevocationsLocked(string controllerDeviceId, string companionDeviceId)
        => _revocations.Values.Any(r =>
            string.Equals(r.State, "pending", StringComparison.Ordinal)
            && string.Equals(r.Revocation.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal)
            && string.Equals(r.Revocation.PeerDeviceId, companionDeviceId, StringComparison.Ordinal));

    private void CancelUnboundInvitationsForPairLocked(string controllerDeviceId, string companionDeviceId)
    {
        foreach (var inv in _invitations.Values)
        {
            if (string.Equals(inv.ControllerDeviceId, controllerDeviceId, StringComparison.Ordinal)
                && inv.State is "pending" or "claimed"
                && (inv.Claim is null || string.Equals(inv.Claim.PeerDeviceId, companionDeviceId, StringComparison.Ordinal)))
            {
                inv.State = "cancelled";
            }
        }
    }

    private void EnsureInvitationCapacityLocked(long nowSeconds)
    {
        if (_invitations.Count < MaxStoredEnrollments)
            return;

        foreach (var item in _invitations.Values.ToArray())
        {
            RefreshExpiryLocked(item, nowSeconds);
            if (item.State is "expired" or "cancelled")
                _invitations.Remove(item.InvitationId);
            if (_invitations.Count < MaxStoredEnrollments)
                return;
        }

        throw new LanRelayException("ENROLLMENT_CAPACITY_EXCEEDED", 429);
    }

    private void EnsureRevocationCapacityLocked()
    {
        if (_revocations.Count < MaxStoredEnrollments)
            return;

        // Never discard pending revocations; only oldest completed revocations may be reclaimed if full.
        var oldestCompleted = _revocations.Values
            .Where(static r => string.Equals(r.State, "complete", StringComparison.Ordinal))
            .OrderBy(static r => r.Revocation.RequestedAtUnixSeconds)
            .FirstOrDefault();

        if (oldestCompleted is not null)
        {
            _revocations.Remove(oldestCompleted.RevocationId);
            return;
        }

        throw new LanRelayException("REVOCATION_MAILBOX_FULL", 429);
    }

    private static string VerifyAndHashClaimToken(string claimTokenBase64)
    {
        var claimTokenBytes = LanRelayWire.DecodeCanonicalBase64Exact(claimTokenBase64, 32, "ENROLLMENT_TOKEN_INVALID");
        try
        {
            return LanRelayWire.Sha256Hex(claimTokenBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(claimTokenBytes);
        }
    }

    private static byte[] SerializeInvitationView(InvitationEntry entry)
    {
        var claimObj = entry.Claim is null
            ? null
            : new
            {
                peerSPKIBase64 = entry.Claim.PeerSPKIBase64,
                responseBase64 = entry.Claim.ResponseBase64,
                signatureBase64 = entry.Claim.SignatureBase64,
                claimHash = entry.Claim.ClaimHash,
            };

        return JsonSerializer.SerializeToUtf8Bytes(new
        {
            invitationId = entry.InvitationId.ToString("D"),
            controllerDeviceId = entry.ControllerDeviceId,
            state = entry.State,
            expiresAtUnixSeconds = entry.ExpiresAtUnixSeconds,
            offerBase64 = entry.OfferBase64,
            claim = claimObj,
            confirmation = entry.Confirmation,
        }, WireJsonOptions);
    }

    private static object BuildRevocationViewObject(RevocationEntry entry) => new
    {
        revocationId = entry.RevocationId,
        requestHash = entry.RequestHash,
        state = entry.State,
        revocation = entry.Revocation,
        controllerSPKIBase64 = entry.ControllerSPKIBase64,
        receipt = string.Equals(entry.State, "complete", StringComparison.Ordinal) ? entry.Receipt : null,
    };

    private static byte[] SerializeRevocationView(RevocationEntry entry)
        => JsonSerializer.SerializeToUtf8Bytes(BuildRevocationViewObject(entry), WireJsonOptions);

    private static LanStoredConfirmation ParseConfirmation(JsonElement element)
    {
        LanRelayWire.RequireExactProperties(
            element,
            "version",
            "relayOrigin",
            "invitationId",
            "controllerDeviceId",
            "peerDeviceId",
            "claimHash",
            "confirmedAtUnixSeconds",
            "expiresAtUnixSeconds",
            "signatureBase64");

        return new LanStoredConfirmation(
            LanRelayWire.GetRequiredInt32(element, "version"),
            LanRelayWire.GetRequiredString(element, "relayOrigin", 2048),
            LanRelayWire.GetRequiredString(element, "invitationId", 36),
            LanRelayWire.GetRequiredString(element, "controllerDeviceId", 64),
            LanRelayWire.GetRequiredString(element, "peerDeviceId", 64),
            LanRelayWire.GetRequiredString(element, "claimHash", 64),
            LanRelayWire.GetRequiredInt64(element, "confirmedAtUnixSeconds"),
            LanRelayWire.GetRequiredInt64(element, "expiresAtUnixSeconds"),
            LanRelayWire.GetRequiredString(element, "signatureBase64", 128));
    }

    private static LanRevocationRequestModel ParseRevocationRequest(JsonElement element)
    {
        LanRelayWire.RequireExactProperties(
            element,
            "version",
            "revocationId",
            "relayOrigin",
            "controllerDeviceId",
            "peerDeviceId",
            "pairingId",
            "grantId",
            "fileGrantId",
            "rdpGrantId",
            "requestedAtUnixSeconds",
            "signatureBase64");

        return new LanRevocationRequestModel(
            LanRelayWire.GetRequiredInt32(element, "version"),
            LanRelayWire.GetRequiredString(element, "revocationId", 36),
            LanRelayWire.GetRequiredString(element, "relayOrigin", 2048),
            LanRelayWire.GetRequiredString(element, "controllerDeviceId", 64),
            LanRelayWire.GetRequiredString(element, "peerDeviceId", 64),
            LanRelayWire.GetRequiredString(element, "pairingId", 36),
            LanRelayWire.GetRequiredString(element, "grantId", 36),
            LanRelayWire.GetRequiredString(element, "fileGrantId", 36),
            LanRelayWire.GetRequiredString(element, "rdpGrantId", 36),
            LanRelayWire.GetRequiredInt64(element, "requestedAtUnixSeconds"),
            LanRelayWire.GetRequiredString(element, "signatureBase64", 128));
    }

    private static LanRevocationReceiptModel ParseRevocationReceipt(JsonElement element)
    {
        LanRelayWire.RequireExactProperties(
            element,
            "version",
            "revocationId",
            "requestHash",
            "controllerDeviceId",
            "peerDeviceId",
            "revokedAtUnixSeconds",
            "signatureBase64");

        return new LanRevocationReceiptModel(
            LanRelayWire.GetRequiredInt32(element, "version"),
            LanRelayWire.GetRequiredString(element, "revocationId", 36),
            LanRelayWire.GetRequiredString(element, "requestHash", 64),
            LanRelayWire.GetRequiredString(element, "controllerDeviceId", 64),
            LanRelayWire.GetRequiredString(element, "peerDeviceId", 64),
            LanRelayWire.GetRequiredInt64(element, "revokedAtUnixSeconds"),
            LanRelayWire.GetRequiredString(element, "signatureBase64", 128));
    }

    private static bool ConfirmationEquals(LanStoredConfirmation a, LanStoredConfirmation b)
        => a == b;

    private static bool RevocationRequestEquals(LanRevocationRequestModel a, LanRevocationRequestModel b)
        => a == b;

    private static bool RevocationReceiptEquals(LanRevocationReceiptModel a, LanRevocationReceiptModel b)
        => a == b;

    internal static byte[] BuildClaimTranscript(Guid invitationId, string controllerDeviceId, ReadOnlySpan<byte> offerBytes, ReadOnlySpan<byte> responseBytes, string peerDeviceId)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-PAIR-1",
            invitationId.ToString("D"),
            controllerDeviceId,
            LanRelayWire.Sha256Hex(offerBytes),
            LanRelayWire.Sha256Hex(responseBytes),
            peerDeviceId));

    internal static byte[] BuildConfirmationTranscript(LanStoredConfirmation confirmation)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-PAIR-CONFIRM-2",
            confirmation.RelayOrigin,
            confirmation.InvitationId,
            confirmation.ControllerDeviceId,
            confirmation.PeerDeviceId,
            confirmation.ClaimHash,
            confirmation.ConfirmedAtUnixSeconds.ToString(CultureInfo.InvariantCulture),
            confirmation.ExpiresAtUnixSeconds.ToString(CultureInfo.InvariantCulture)));

    internal static byte[] BuildRevocationRequestTranscript(LanRevocationRequestModel request)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-PAIR-REVOKE-2",
            request.RevocationId,
            request.RelayOrigin,
            request.ControllerDeviceId,
            request.PeerDeviceId,
            request.PairingId,
            request.GrantId,
            request.FileGrantId,
            request.RdpGrantId,
            request.RequestedAtUnixSeconds.ToString(CultureInfo.InvariantCulture)));

    internal static byte[] BuildRevocationReceiptTranscript(LanRevocationReceiptModel receipt)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-PAIR-REVOKED-2",
            receipt.RevocationId,
            receipt.RequestHash,
            receipt.ControllerDeviceId,
            receipt.PeerDeviceId,
            receipt.RevokedAtUnixSeconds.ToString(CultureInfo.InvariantCulture)));

    private static (string CanonicalOrigin, Guid InvitationId, byte[] Secret) ParseEnrollmentCodeUri(string text)
    {
        const string prefix = "jts-pair://enroll?";
        if (string.IsNullOrEmpty(text)
            || text.Length > 4096
            || !text.StartsWith(prefix, StringComparison.Ordinal)
            || text.Any(char.IsControl))
        {
            throw new LanRelayException("ENROLLMENT_CODE_INVALID", 400);
        }

        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var part in text[prefix.Length..].Split('&'))
        {
            var pair = part.Split('=');
            if (pair.Length != 2 || pair[0] is not ("relay" or "id" or "key") || !fields.TryAdd(pair[0], pair[1]))
                throw new LanRelayException("ENROLLMENT_CODE_INVALID", 400);
        }
        if (fields.Count != 3)
            throw new LanRelayException("ENROLLMENT_CODE_INVALID", 400);

        var encodedOrigin = fields["relay"];
        for (var i = 0; i < encodedOrigin.Length; i++)
        {
            if (encodedOrigin[i] == '%'
                && (i + 2 >= encodedOrigin.Length || !Uri.IsHexDigit(encodedOrigin[++i]) || !Uri.IsHexDigit(encodedOrigin[++i])))
            {
                throw new LanRelayException("ENROLLMENT_CODE_INVALID", 400);
            }
        }

        var decodedOrigin = Uri.UnescapeDataString(encodedOrigin);
        var canonicalOrigin = LanRelayWire.CanonicalizeOrigin(decodedOrigin);
        if (!string.Equals(decodedOrigin, canonicalOrigin, StringComparison.Ordinal))
            throw new LanRelayException("ENROLLMENT_CODE_INVALID", 400);

        var invitationId = LanRelayWire.ParseCanonicalUuid(fields["id"], "ENROLLMENT_CODE_INVALID");
        var secret = LanRelayWire.DecodeCanonicalBase64UrlUnpadded(fields["key"], 32, "ENROLLMENT_CODE_INVALID");
        return (canonicalOrigin, invitationId, secret);
    }

    private PersistedMailbox ReadMailboxFromDisk(string path)
    {
        _verifyPathAccess?.Invoke(path);
        byte[] cipher;
        using (var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            if (file.Length is < 1 or > MaxSealedBytes)
                throw new LanRelayException("LAN_MAILBOX_STORE_CORRUPT", 500);
            cipher = new byte[(int)file.Length];
            file.ReadExactly(cipher);
        }

        byte[]? clear = null;
        try
        {
            clear = _protector!.Unprotect(cipher, SealPurpose);
            var doc = JsonSerializer.Deserialize<PersistedMailbox>(clear, StorageJsonOptions)
                ?? throw new LanRelayException("LAN_MAILBOX_STORE_CORRUPT", 500);

            if (doc.Version != DocumentVersion || doc.Invitations is null || doc.Revocations is null)
                throw new LanRelayException("LAN_MAILBOX_STORE_CORRUPT", 500);

            return doc;
        }
        catch (Exception ex) when (ex is not LanRelayException)
        {
            throw new LanRelayException("LAN_MAILBOX_STORE_CORRUPT", ex, 500);
        }
        finally
        {
            if (clear is not null)
                CryptographicOperations.ZeroMemory(clear);
        }
    }

    private void LoadMailboxLocked(PersistedMailbox doc)
    {
        _invitations.Clear();
        _revocations.Clear();

        foreach (var inv in doc.Invitations)
        {
            _invitations[inv.InvitationId] = new InvitationEntry
            {
                InvitationId = inv.InvitationId,
                ControllerDeviceId = inv.ControllerDeviceId,
                ClaimTokenHash = inv.ClaimTokenHash,
                OfferBase64 = inv.OfferBase64,
                ExpiresAtUnixSeconds = inv.ExpiresAtUnixSeconds,
                State = inv.State,
                IsQuarantined = false,
                Claim = inv.Claim,
                Confirmation = inv.Confirmation,
            };

            if (string.Equals(inv.State, "bound", StringComparison.Ordinal)
                && inv.Claim is not null
                && !_admissions.IsAdmittedDevice(inv.Claim.PeerDeviceId))
            {
                _ = _admissions.RegisterLocalCompanion(inv.Claim.PeerSPKIBase64);
            }
        }

        foreach (var rev in doc.Revocations)
        {
            _revocations[rev.RevocationId] = new RevocationEntry
            {
                RevocationId = rev.RevocationId,
                RequestHash = rev.RequestHash,
                State = rev.State,
                Revocation = rev.Revocation,
                ControllerSPKIBase64 = rev.ControllerSPKIBase64,
                Receipt = rev.Receipt,
            };
        }
    }

    private void PersistLocked()
    {
        if (_storagePath is null || _protector is null)
            return;

        var doc = new PersistedMailbox(
            DocumentVersion,
            _invitations.Values
                .Where(static i => !i.IsQuarantined)
                .Select(static i => new PersistedInvitation(
                    i.InvitationId,
                    i.ControllerDeviceId,
                    i.ClaimTokenHash,
                    i.OfferBase64,
                    i.ExpiresAtUnixSeconds,
                    i.State,
                    i.Claim,
                    i.Confirmation))
                .ToList(),
            _revocations.Values
                .Select(static r => new PersistedRevocation(
                    r.RevocationId,
                    r.RequestHash,
                    r.State,
                    r.Revocation,
                    r.ControllerSPKIBase64,
                    r.Receipt))
                .ToList());

        var clear = JsonSerializer.SerializeToUtf8Bytes(doc, StorageJsonOptions);
        byte[] cipher;
        try
        {
            cipher = _protector.Protect(clear, SealPurpose);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clear);
        }

        _verifyPathAccess?.Invoke(_storagePath);
        _verifyPathAccess?.Invoke(_storagePath + ".pending");
        using (var file = new FileStream(_storagePath + ".pending", FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough))
        {
            file.Write(cipher);
            file.Flush(flushToDisk: true);
        }
        File.Move(_storagePath + ".pending", _storagePath, overwrite: true);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _lease?.Dispose();
        }
    }
}
