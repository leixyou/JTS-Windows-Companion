using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace JTS.WindowsCompanion.LanRelay;

internal sealed record ChallengeResponsePayload(
    string ChallengeId,
    string NonceBase64,
    long ExpiresAtUnixSeconds);

internal sealed record VerifiedAuthEnvelope(
    string DeviceId,
    bool IsController,
    bool IsQuarantinedCreate,
    string? SpkiBase64,
    byte[] PayloadBytes,
    byte[] RawTranscript,
    byte[] RawSignature64);

/// <summary>
/// Stateless 60-second single-use HMAC-SHA256 challenge service with bounded post-verification replay state
/// and <c>JTS-RELAY-AUTH-V2</c> signature verification bound to the exact canonical <c>https://&lt;host&gt;:&lt;port&gt;</c> origin.
/// </summary>
internal sealed class LanChallengeService : IDisposable
{
    private const byte TokenVersion = 2;
    private const int TokenByteLength = 1 + 8 + 16 + 32; // 57 bytes => 76 unpadded base64url chars
    private const int ChallengeLifetimeSeconds = 60;
    private const int MaxReplayEntries = 8192;

    private readonly string _canonicalOrigin;
    private readonly LanControllerAdmissionStore _admissions;
    private readonly TimeProvider _clock;
    private readonly byte[] _macKey = new byte[32];
    private readonly byte[] _nonceKey = new byte[32];
    private readonly object _replayGate = new();
    private readonly Dictionary<string, long> _consumed = new(StringComparer.Ordinal);
    private bool _disposed;

    internal LanChallengeService(string canonicalOrigin, LanControllerAdmissionStore admissions, TimeProvider clock)
    {
        _canonicalOrigin = canonicalOrigin;
        _admissions = admissions;
        _clock = clock;
        RandomNumberGenerator.Fill(_macKey);
        RandomNumberGenerator.Fill(_nonceKey);
    }

    internal ChallengeResponsePayload IssueChallenge(ReadOnlyMemory<byte> requestBody)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        using var json = LanRelayWire.ParseStrictJson(requestBody);
        var root = json.RootElement;
        LanRelayWire.RequireExactProperties(root, "deviceId", "operation");

        var deviceId = LanRelayWire.GetRequiredString(root, "deviceId", 64);
        var operation = LanRelayWire.GetRequiredString(root, "operation", 32);

        if (!LanRelayWire.IsDeviceId(deviceId))
            throw new LanRelayException("RELAY_DEVICE_ID_INVALID", 400);

        if (!LanRelayWire.IsOperationName(operation))
            throw new LanRelayException("RELAY_OPERATION_INVALID", 400);

        if (!_admissions.CanIssueChallenge(deviceId, operation))
            throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403);

        var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
        var expiresAtSeconds = nowSeconds + ChallengeLifetimeSeconds;

        Span<byte> token = stackalloc byte[TokenByteLength];
        token[0] = TokenVersion;
        BinaryPrimitives.WriteInt64BigEndian(token.Slice(1, 8), expiresAtSeconds);
        RandomNumberGenerator.Fill(token.Slice(9, 16));

        ComputeTokenMac(token[..25], deviceId, operation, token.Slice(25, 32));

        var challengeId = LanRelayWire.EncodeBase64UrlUnpadded(token);
        Span<byte> nonceBytes = stackalloc byte[32];
        HMACSHA256.HashData(_nonceKey, token, nonceBytes);
        var nonceBase64 = Convert.ToBase64String(nonceBytes);

        CryptographicOperations.ZeroMemory(token);
        CryptographicOperations.ZeroMemory(nonceBytes);

        return new ChallengeResponsePayload(challengeId, nonceBase64, expiresAtSeconds);
    }

    internal VerifiedAuthEnvelope VerifyAndConsume(string expectedOperation, ReadOnlyMemory<byte> requestBody)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        using var json = LanRelayWire.ParseStrictJson(requestBody);
        var root = json.RootElement;
        LanRelayWire.RequireExactProperties(root, "deviceId", "challengeId", "payloadBase64", "signatureBase64");

        var deviceId = LanRelayWire.GetRequiredString(root, "deviceId", 64);
        if (!LanRelayWire.IsDeviceId(deviceId))
            throw new LanRelayException("RELAY_DEVICE_ID_INVALID", 400);

        var challengeId = LanRelayWire.GetRequiredString(root, "challengeId", 128);
        var payloadBase64 = LanRelayWire.GetRequiredString(root, "payloadBase64", 24_576);
        var signatureBase64 = LanRelayWire.GetRequiredString(root, "signatureBase64", 128);

        var payloadBytes = LanRelayWire.DecodeCanonicalBase64(payloadBase64, LanRelayWire.MaximumAuthenticatedPayloadBytes, "RELAY_PAYLOAD_INVALID");
        var signatureBytes = LanRelayWire.DecodeCanonicalBase64Exact(signatureBase64, 64, "RELAY_SIGNATURE_INVALID");
        var tokenBytes = LanRelayWire.DecodeCanonicalBase64UrlUnpadded(challengeId, TokenByteLength, "RELAY_CHALLENGE_INVALID");

        try
        {
            if (tokenBytes[0] != TokenVersion)
                throw new LanRelayException("RELAY_CHALLENGE_INVALID", 401);

            var expiresAtSeconds = BinaryPrimitives.ReadInt64BigEndian(tokenBytes.AsSpan(1, 8));
            var nowSeconds = _clock.GetUtcNow().ToUnixTimeSeconds();
            if (expiresAtSeconds <= nowSeconds || expiresAtSeconds > nowSeconds + ChallengeLifetimeSeconds + 5)
                throw new LanRelayException("RELAY_CHALLENGE_EXPIRED", 401);

            Span<byte> expectedMac = stackalloc byte[32];
            ComputeTokenMac(tokenBytes.AsSpan(0, 25), deviceId, expectedOperation, expectedMac);
            if (!CryptographicOperations.FixedTimeEquals(expectedMac, tokenBytes.AsSpan(25, 32)))
                throw new LanRelayException("RELAY_CHALLENGE_INVALID", 401);

            if (IsAlreadyConsumed(challengeId, nowSeconds))
                throw new LanRelayException("RELAY_CHALLENGE_REPLAYED", 401);

            Span<byte> nonceBytes = stackalloc byte[32];
            HMACSHA256.HashData(_nonceKey, tokenBytes, nonceBytes);
            var nonceBase64 = Convert.ToBase64String(nonceBytes);
            CryptographicOperations.ZeroMemory(nonceBytes);

            var payloadHash = LanRelayWire.Sha256Hex(payloadBytes);
            var transcript = BuildAuthV2Transcript(_canonicalOrigin, deviceId, expectedOperation, challengeId, nonceBase64, payloadHash);

            if (_admissions.TryGetAdmittedIdentity(deviceId, out var spkiBase64, out var spkiBytes, out var isController))
            {
                if (!LanRelayWire.VerifyP256Signature(spkiBytes, transcript, signatureBytes))
                    throw new LanRelayException("RELAY_AUTH_SIGNATURE_INVALID", 401);

                // Consume replay state ONLY after valid cryptographic proof so invalid proofs cannot exhaust replay state.
                ConsumeChallengeOrThrow(challengeId, expiresAtSeconds, nowSeconds);
                return new VerifiedAuthEnvelope(deviceId, isController, IsQuarantinedCreate: false, spkiBase64, payloadBytes, transcript, signatureBytes);
            }

            // Unadmitted device: fail closed unless inside an active Pairing Window performing enrollment "create" (or read-only "status" on its own pending quarantined invitation).
            if (!string.Equals(expectedOperation, "enrollment", StringComparison.Ordinal) || !_admissions.IsPairingWindowActive)
                throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403);

            using (var payloadDoc = LanRelayWire.ParseStrictJson(payloadBytes))
            {
                if (payloadDoc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object
                    || !payloadDoc.RootElement.TryGetProperty("action", out var actionProp)
                    || actionProp.ValueKind != System.Text.Json.JsonValueKind.String
                    || actionProp.GetString() is not ("create" or "status"))
                {
                    throw new LanRelayException("RELAY_DEVICE_NOT_ADMITTED", 403);
                }
            }

            ConsumeChallengeOrThrow(challengeId, expiresAtSeconds, nowSeconds);
            return new VerifiedAuthEnvelope(deviceId, IsController: true, IsQuarantinedCreate: true, SpkiBase64: null, payloadBytes, transcript, signatureBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tokenBytes);
        }
    }

    internal static byte[] BuildAuthV2Transcript(
        string canonicalOrigin,
        string deviceId,
        string operation,
        string challengeId,
        string nonceBase64,
        string payloadHash)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "JTS-RELAY-AUTH-V2",
            canonicalOrigin,
            deviceId,
            operation,
            challengeId,
            nonceBase64,
            payloadHash));

    private void ComputeTokenMac(ReadOnlySpan<byte> header25, string deviceId, string operation, Span<byte> destination32)
    {
        var deviceByteCount = Encoding.UTF8.GetByteCount(deviceId);
        var opByteCount = Encoding.UTF8.GetByteCount(operation);
        Span<byte> input = stackalloc byte[25 + deviceByteCount + 1 + opByteCount];
        header25.CopyTo(input);
        var offset = 25;
        offset += Encoding.UTF8.GetBytes(deviceId, input[offset..]);
        input[offset++] = 0;
        _ = Encoding.UTF8.GetBytes(operation, input[offset..]);
        HMACSHA256.HashData(_macKey, input, destination32);
    }

    private bool IsAlreadyConsumed(string challengeId, long nowSeconds)
    {
        lock (_replayGate)
        {
            if (_consumed.TryGetValue(challengeId, out var exp))
            {
                if (exp > nowSeconds)
                    return true;
                _consumed.Remove(challengeId);
            }
            return false;
        }
    }

    private void ConsumeChallengeOrThrow(string challengeId, long expiresAtSeconds, long nowSeconds)
    {
        lock (_replayGate)
        {
            if (_consumed.TryGetValue(challengeId, out var existingExp))
            {
                if (existingExp > nowSeconds)
                    throw new LanRelayException("RELAY_CHALLENGE_REPLAYED", 401);
                _consumed.Remove(challengeId);
            }

            if (_consumed.Count >= MaxReplayEntries)
            {
                List<string>? expired = null;
                foreach (var pair in _consumed)
                {
                    if (pair.Value <= nowSeconds)
                    {
                        expired ??= [];
                        expired.Add(pair.Key);
                    }
                }

                if (expired is not null)
                {
                    foreach (var key in expired)
                        _consumed.Remove(key);
                }

                if (_consumed.Count >= MaxReplayEntries)
                    throw new LanRelayException("RELAY_REPLAY_CACHE_EXHAUSTED", 429);
            }

            _consumed[challengeId] = expiresAtSeconds;
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_macKey);
        CryptographicOperations.ZeroMemory(_nonceKey);
        lock (_replayGate)
        {
            _consumed.Clear();
        }
    }
}
