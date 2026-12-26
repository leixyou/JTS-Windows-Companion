using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;

namespace JTS.WindowsCompanion.Control;

public sealed record DesktopGrantProof(
    int Version,
    string RelayOrigin,
    string TargetBinding,
    string CompanionDeviceId,
    string ControllerDeviceId,
    Guid PairingId,
    Guid ControlGrantId,
    Guid DesktopGrantId,
    long IssuedAtUnixSeconds,
    long ExpiresAtUnixSeconds,
    string ControllerSpkiBase64,
    string SignatureBase64)
{
    public const string DirectLocalOrigin = "direct://local";
    public const long MaximumLifetimeSeconds = 366L * 86400L;
    public const long MaximumIssueSkewSeconds = 120L;

    public byte[] TranscriptBytes()
        => DesktopGrantWire.BuildProofTranscript(
            Version,
            RelayOrigin,
            TargetBinding,
            CompanionDeviceId,
            ControllerDeviceId,
            PairingId,
            ControlGrantId,
            DesktopGrantId,
            IssuedAtUnixSeconds,
            ExpiresAtUnixSeconds,
            ControllerSpkiBase64);

    public string ComputeProofSha256()
        => Convert.ToHexStringLower(SHA256.HashData(TranscriptBytes()));

    public static DesktopGrantProof ParseAndVerify(ReadOnlySpan<byte> utf8Json, bool allowLoopbackDevelopmentHttp = false)
    {
        if (utf8Json.IsEmpty || utf8Json.Length > ControlWire.MaximumFrameBytes)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        if (utf8Json.Length >= 3 && utf8Json[0] == 0xEF && utf8Json[1] == 0xBB && utf8Json[2] == 0xBF)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        try { _ = DesktopGrantWire.StrictUtf8.GetString(utf8Json); }
        catch (ArgumentException) { throw new ControlProtocolException("DESKTOP_GRANT_INVALID"); }

        using var doc = ControlWire.Parse(utf8Json.ToArray());
        return ParseAndVerify(doc.RootElement, allowLoopbackDevelopmentHttp);
    }

    public static DesktopGrantProof ParseAndVerify(JsonElement element, bool allowLoopbackDevelopmentHttp = false)
    {
        DesktopGrantWire.RequireFields(element,
            "version",
            "relayOrigin",
            "targetBinding",
            "companionDeviceId",
            "controllerDeviceId",
            "pairingId",
            "controlGrantId",
            "desktopGrantId",
            "issuedAtUnixSeconds",
            "expiresAtUnixSeconds",
            "controllerSpkiBase64",
            "signatureBase64");

        var version = DesktopGrantWire.RequireInteger(element, "version");
        if (version != 1)
            throw new ControlProtocolException("DESKTOP_GRANT_VERSION_UNSUPPORTED");

        var relayOrigin = DesktopGrantWire.RequireCanonicalOrigin(
            DesktopGrantWire.RequireText(element, "relayOrigin", 2048),
            allowLoopbackDevelopmentHttp);
        var targetBinding = DesktopGrantWire.RequireHex64(element, "targetBinding");
        var companionDeviceId = DesktopGrantWire.RequireHex64(element, "companionDeviceId");
        var controllerDeviceId = DesktopGrantWire.RequireHex64(element, "controllerDeviceId");
        if (companionDeviceId == controllerDeviceId)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");

        var pairingId = DesktopGrantWire.RequireUuid(element, "pairingId");
        var controlGrantId = DesktopGrantWire.RequireUuid(element, "controlGrantId");
        var desktopGrantId = DesktopGrantWire.RequireUuid(element, "desktopGrantId");
        if (pairingId == controlGrantId || desktopGrantId == pairingId || desktopGrantId == controlGrantId)
            throw new ControlProtocolException("DESKTOP_GRANT_CONFLICT");

        var issuedAt = DesktopGrantWire.RequireUnixSeconds(element, "issuedAtUnixSeconds");
        var expiresAt = DesktopGrantWire.RequireUnixSeconds(element, "expiresAtUnixSeconds");
        if (expiresAt <= issuedAt || expiresAt - issuedAt > MaximumLifetimeSeconds)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");

        var controllerSpkiBase64 = DesktopGrantWire.RequireText(element, "controllerSpkiBase64", 1024);
        var spkiBytes = DesktopGrantWire.DecodeCanonicalP256Spki(controllerSpkiBase64, out var derivedControllerId);
        if (!string.Equals(derivedControllerId, controllerDeviceId, StringComparison.Ordinal))
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");

        var signatureBase64 = DesktopGrantWire.RequireText(element, "signatureBase64", 256);
        var signatureBytes = DesktopGrantWire.DecodeCanonicalBase64Exact(signatureBase64, 64, "DESKTOP_GRANT_INVALID");

        var proof = new DesktopGrantProof(
            (int)version,
            relayOrigin,
            targetBinding,
            companionDeviceId,
            controllerDeviceId,
            pairingId,
            controlGrantId,
            desktopGrantId,
            issuedAt,
            expiresAt,
            controllerSpkiBase64,
            signatureBase64);

        var transcript = proof.TranscriptBytes();
        if (!DesktopGrantWire.VerifyP256Signature(spkiBytes, transcript, signatureBytes))
            throw new ControlProtocolException("DESKTOP_GRANT_SIGNATURE_INVALID");

        return proof;
    }
}

public sealed record DesktopGrantAcknowledgement(
    [property: JsonPropertyName("version")] int Version,
    [property: JsonPropertyName("desktopGrantId")] Guid DesktopGrantId,
    [property: JsonPropertyName("pairingId")] Guid PairingId,
    [property: JsonPropertyName("targetBinding")] string TargetBinding,
    [property: JsonPropertyName("companionDeviceId")] string CompanionDeviceId,
    [property: JsonPropertyName("controllerDeviceId")] string ControllerDeviceId,
    [property: JsonPropertyName("proofSha256")] string ProofSha256,
    [property: JsonPropertyName("committedAtUnixSeconds")] long CommittedAtUnixSeconds,
    [property: JsonPropertyName("signatureBase64")] string SignatureBase64)
{
    public byte[] TranscriptBytes()
        => BuildTranscriptBytes(
            Version,
            DesktopGrantId,
            PairingId,
            TargetBinding,
            CompanionDeviceId,
            ControllerDeviceId,
            ProofSha256,
            CommittedAtUnixSeconds);

    public static byte[] BuildTranscriptBytes(
        int version,
        Guid desktopGrantId,
        Guid pairingId,
        string targetBinding,
        string companionDeviceId,
        string controllerDeviceId,
        string proofSha256,
        long committedAtUnixSeconds)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "jts-desktop-grant-ack-v1",
            version.ToString(CultureInfo.InvariantCulture),
            desktopGrantId.ToString("D"),
            pairingId.ToString("D"),
            targetBinding,
            companionDeviceId,
            controllerDeviceId,
            proofSha256,
            committedAtUnixSeconds.ToString(CultureInfo.InvariantCulture)));

    public static DesktopGrantAcknowledgement ParseAndVerify(JsonElement element, string expectedCompanionSpkiBase64)
    {
        DesktopGrantWire.RequireFields(element,
            "version",
            "desktopGrantId",
            "pairingId",
            "targetBinding",
            "companionDeviceId",
            "controllerDeviceId",
            "proofSha256",
            "committedAtUnixSeconds",
            "signatureBase64");

        var version = DesktopGrantWire.RequireInteger(element, "version");
        if (version != 1)
            throw new ControlProtocolException("DESKTOP_GRANT_VERSION_UNSUPPORTED");

        var desktopGrantId = DesktopGrantWire.RequireUuid(element, "desktopGrantId");
        var pairingId = DesktopGrantWire.RequireUuid(element, "pairingId");
        if (desktopGrantId == pairingId)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");

        var targetBinding = DesktopGrantWire.RequireHex64(element, "targetBinding");
        var companionDeviceId = DesktopGrantWire.RequireHex64(element, "companionDeviceId");
        var controllerDeviceId = DesktopGrantWire.RequireHex64(element, "controllerDeviceId");
        if (companionDeviceId == controllerDeviceId)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");

        var proofSha256 = DesktopGrantWire.RequireHex64(element, "proofSha256");
        var committedAt = DesktopGrantWire.RequireUnixSeconds(element, "committedAtUnixSeconds");
        var signatureBase64 = DesktopGrantWire.RequireText(element, "signatureBase64", 256);
        var signatureBytes = DesktopGrantWire.DecodeCanonicalBase64Exact(signatureBase64, 64, "DESKTOP_GRANT_INVALID");

        var spkiBytes = DesktopGrantWire.DecodeCanonicalP256Spki(expectedCompanionSpkiBase64, out var derivedCompanionId);
        if (!string.Equals(derivedCompanionId, companionDeviceId, StringComparison.Ordinal))
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");

        var ack = new DesktopGrantAcknowledgement(
            (int)version,
            desktopGrantId,
            pairingId,
            targetBinding,
            companionDeviceId,
            controllerDeviceId,
            proofSha256,
            committedAt,
            signatureBase64);

        if (!DesktopGrantWire.VerifyP256Signature(spkiBytes, ack.TranscriptBytes(), signatureBytes))
            throw new ControlProtocolException("DESKTOP_GRANT_SIGNATURE_INVALID");

        return ack;
    }
}

public sealed record DesktopGrantBinding(
    Guid DesktopGrantId,
    Guid PairingId,
    Guid ControlGrantId,
    string RelayOrigin,
    string TargetBinding,
    string CompanionDeviceId,
    string ControllerDeviceId,
    string ProofSha256,
    long IssuedAtUnixSeconds,
    long ExpiresAtUnixSeconds,
    long CommittedAtUnixSeconds,
    string? AckSignatureBase64)
{
    public DateTimeOffset IssuedAt => DateTimeOffset.FromUnixTimeSeconds(IssuedAtUnixSeconds);
    public DateTimeOffset ExpiresAt => DateTimeOffset.FromUnixTimeSeconds(ExpiresAtUnixSeconds);
    public DateTimeOffset CommittedAt => DateTimeOffset.FromUnixTimeSeconds(CommittedAtUnixSeconds);

    public bool MatchesProof(DesktopGrantProof proof, string proofSha256)
    {
        ArgumentNullException.ThrowIfNull(proof);
        return DesktopGrantId == proof.DesktopGrantId
            && PairingId == proof.PairingId
            && ControlGrantId == proof.ControlGrantId
            && string.Equals(RelayOrigin, proof.RelayOrigin, StringComparison.Ordinal)
            && string.Equals(TargetBinding, proof.TargetBinding, StringComparison.Ordinal)
            && string.Equals(CompanionDeviceId, proof.CompanionDeviceId, StringComparison.Ordinal)
            && string.Equals(ControllerDeviceId, proof.ControllerDeviceId, StringComparison.Ordinal)
            && string.Equals(ProofSha256, proofSha256, StringComparison.Ordinal)
            && IssuedAtUnixSeconds == proof.IssuedAtUnixSeconds
            && ExpiresAtUnixSeconds == proof.ExpiresAtUnixSeconds;
    }
}

/// <summary>Local authority record for one desktop sidecar grant or its tombstone.</summary>
public sealed record DesktopPolicyRecord(
    string ControllerDeviceId,
    Guid DesktopGrantId,
    Guid? PairingId,
    DesktopGrantBinding? Grant,
    DateTimeOffset? CommittedAt,
    DateTimeOffset? RevokedAt);

public interface IDesktopAuthorizationHandler
{
    Task<DesktopGrantAcknowledgement> AuthorizeAsync(
        string authenticatedOwner,
        Guid controlGrantId,
        JsonElement parameters,
        CancellationToken cancellationToken);
}

public sealed class DesktopAuthorizationHandler : IDesktopAuthorizationHandler
{
    public const string DirectLocalOrigin = DesktopGrantProof.DirectLocalOrigin;

    private readonly string? _expectedRelayOrigin;
    private readonly RelayEndpointIdentity _identity;
    private readonly DurableRelayPairingStore _pairings;
    private readonly IControlGrantProvider _controlGrants;
    private readonly DurableDesktopGrantStore _desktopGrants;
    private readonly TimeProvider _clock;
    private readonly bool _allowLoopbackDevelopmentHttp;
    private readonly bool _allowDirectLocalOrigin;

    public string? ExpectedRelayOrigin => _expectedRelayOrigin;
    public bool AllowDirectLocalOrigin => _allowDirectLocalOrigin;

    public DesktopAuthorizationHandler(
        string? relayOrigin,
        RelayEndpointIdentity identity,
        DurableRelayPairingStore pairings,
        IControlGrantProvider controlGrants,
        DurableDesktopGrantStore desktopGrants,
        TimeProvider? clock = null,
        bool allowLoopbackDevelopmentHttp = false,
        bool allowDirectLocalOrigin = false)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(pairings);
        ArgumentNullException.ThrowIfNull(controlGrants);
        ArgumentNullException.ThrowIfNull(desktopGrants);
        if (!string.Equals(pairings.LocalDeviceId, identity.DeviceId, StringComparison.Ordinal))
            throw new ControlProtocolException("CONTROL_PAIRING_LOCAL_IDENTITY_MISMATCH");

        if (relayOrigin is null)
        {
            if (!allowDirectLocalOrigin)
                throw new ControlProtocolException("DESKTOP_GRANT_ORIGIN_INVALID");
            _expectedRelayOrigin = null;
        }
        else if (allowDirectLocalOrigin && string.Equals(relayOrigin, DirectLocalOrigin, StringComparison.Ordinal))
        {
            _expectedRelayOrigin = null;
        }
        else
        {
            _expectedRelayOrigin = DesktopGrantWire.NormalizeConfiguredOrigin(relayOrigin, allowLoopbackDevelopmentHttp);
        }

        _identity = identity;
        _pairings = pairings;
        _controlGrants = controlGrants;
        _desktopGrants = desktopGrants;
        _clock = clock ?? TimeProvider.System;
        _allowLoopbackDevelopmentHttp = allowLoopbackDevelopmentHttp;
        _allowDirectLocalOrigin = allowDirectLocalOrigin;
    }

    public async Task<DesktopGrantAcknowledgement> AuthorizeAsync(
        string authenticatedOwner,
        Guid controlGrantId,
        JsonElement parameters,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var proof = DesktopGrantProof.ParseAndVerify(parameters, _allowLoopbackDevelopmentHttp);
        var proofSha256 = proof.ComputeProofSha256();
        var now = _clock.GetUtcNow();
        var nowUnixSeconds = now.ToUnixTimeSeconds();
        var proofExpiresAt = DateTimeOffset.FromUnixTimeSeconds(proof.ExpiresAtUnixSeconds);

        // 1. Check DurableDesktopGrantStore first for 3.0.0-desktop.3 idempotency & post-120s lost-ack recovery.
        var existing = _desktopGrants.FindRecord(proof.DesktopGrantId);
        if (existing is not null)
        {
            if (existing.RevokedAt is not null)
                throw new ControlProtocolException("DESKTOP_GRANT_REVOKED");
            if (existing.Grant is null || !existing.Grant.MatchesProof(proof, proofSha256))
                throw new ControlProtocolException("DESKTOP_GRANT_CONFLICT");

            RequireLocalBindings(proof, authenticatedOwner, controlGrantId);
            if (existing.Grant.ExpiresAtUnixSeconds <= nowUnixSeconds || existing.Grant.ExpiresAt <= now)
                throw new ControlProtocolException("DESKTOP_GRANT_EXPIRED");

            await RequireActiveParentAsync(authenticatedOwner, proof, proofExpiresAt, checkDistinctGrantIds: false, cancellationToken).ConfigureAwait(false);
            return SignAndPersistAcknowledgement(existing.Grant);
        }

        // 2. New proof validation.
        RequireLocalBindings(proof, authenticatedOwner, controlGrantId);
        await RequireActiveParentAsync(authenticatedOwner, proof, proofExpiresAt, checkDistinctGrantIds: true, cancellationToken).ConfigureAwait(false);

        if (Math.Abs(nowUnixSeconds - proof.IssuedAtUnixSeconds) > DesktopGrantProof.MaximumIssueSkewSeconds)
            throw new ControlProtocolException("DESKTOP_GRANT_TIME_REJECTED");

        if (proof.ExpiresAtUnixSeconds <= nowUnixSeconds || proofExpiresAt <= now)
            throw new ControlProtocolException("DESKTOP_GRANT_EXPIRED");

        // 3. Commit durably, recheck parent policy, then sign acknowledgement.
        var committed = _desktopGrants.CommitProof(proof, proofSha256, nowUnixSeconds);
        var grant = committed.Grant ?? throw new ControlProtocolException("DESKTOP_GRANT_REVOKED");

        try
        {
            await RequireActiveParentAsync(authenticatedOwner, proof, proofExpiresAt, checkDistinctGrantIds: false, cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await _desktopGrants.RevokeAsync(authenticatedOwner, proof.DesktopGrantId, CancellationToken.None).ConfigureAwait(false);
            throw;
        }

        return SignAndPersistAcknowledgement(grant);
    }

    private void RequireLocalBindings(DesktopGrantProof proof, string authenticatedOwner, Guid requestControlGrantId)
    {
        var originAllowed = (_expectedRelayOrigin is not null && string.Equals(proof.RelayOrigin, _expectedRelayOrigin, StringComparison.Ordinal))
            || (_allowDirectLocalOrigin && string.Equals(proof.RelayOrigin, DirectLocalOrigin, StringComparison.Ordinal));
        if (!string.Equals(proof.ControllerDeviceId, authenticatedOwner, StringComparison.Ordinal)
            || proof.ControlGrantId != requestControlGrantId
            || !string.Equals(proof.CompanionDeviceId, _identity.DeviceId, StringComparison.Ordinal)
            || !originAllowed)
        {
            throw new ControlProtocolException("DESKTOP_GRANT_BINDING_MISMATCH");
        }
    }

    private async Task RequireActiveParentAsync(
        string authenticatedOwner,
        DesktopGrantProof proof,
        DateTimeOffset proofExpiresAt,
        bool checkDistinctGrantIds,
        CancellationToken cancellationToken)
    {
        var pairing = await _pairings.FindAsync(authenticatedOwner, cancellationToken).ConfigureAwait(false);
        if (pairing is null
            || pairing.PairingId != proof.PairingId
            || !pairing.AllowedLanes.Contains(RelayLane.Control)
            || !pairing.GrantsFor(RelayLane.Control).Contains(proof.ControlGrantId))
        {
            throw new ControlProtocolException("CONTROL_GRANT_REJECTED");
        }

        if (checkDistinctGrantIds)
        {
            foreach (var lane in pairing.AllowedLanes)
            {
                if (pairing.GrantsFor(lane).Contains(proof.DesktopGrantId))
                    throw new ControlProtocolException("DESKTOP_GRANT_CONFLICT");
            }

            if (_controlGrants is DurableControlGrantStore durableControlGrants
                && durableControlGrants.ListLocally().Any(r => r.GrantId == proof.DesktopGrantId))
            {
                throw new ControlProtocolException("DESKTOP_GRANT_CONFLICT");
            }
            else if (await _controlGrants.FindAsync(authenticatedOwner, proof.DesktopGrantId, cancellationToken).ConfigureAwait(false) is not null)
            {
                throw new ControlProtocolException("DESKTOP_GRANT_CONFLICT");
            }
        }

        var controlGrant = await _controlGrants.FindAsync(authenticatedOwner, proof.ControlGrantId, cancellationToken).ConfigureAwait(false);
        var now = _clock.GetUtcNow();
        if (controlGrant is null
            || !string.Equals(controlGrant.OwnerDeviceId, authenticatedOwner, StringComparison.Ordinal)
            || controlGrant.GrantId != proof.ControlGrantId
            || controlGrant.ExpiresAt <= now
            || !controlGrant.Allows(ControlOperation.Status))
        {
            throw new ControlProtocolException("CONTROL_GRANT_REJECTED");
        }

        var parentExpiresAt = pairing.ExpiresAt < controlGrant.ExpiresAt ? pairing.ExpiresAt : controlGrant.ExpiresAt;
        if (proofExpiresAt > parentExpiresAt)
            throw new ControlProtocolException("DESKTOP_GRANT_EXPIRY_REJECTED");
    }

    private DesktopGrantAcknowledgement SignAndPersistAcknowledgement(DesktopGrantBinding grant)
    {
        var transcript = DesktopGrantAcknowledgement.BuildTranscriptBytes(
            1,
            grant.DesktopGrantId,
            grant.PairingId,
            grant.TargetBinding,
            grant.CompanionDeviceId,
            grant.ControllerDeviceId,
            grant.ProofSha256,
            grant.CommittedAtUnixSeconds);

        var signatureBase64 = grant.AckSignatureBase64;
        if (signatureBase64 is null)
        {
            var signatureBytes = _identity.SignDesktopGrantAcknowledgement(transcript);
            signatureBase64 = Convert.ToBase64String(signatureBytes);
            _desktopGrants.SaveAcknowledgementSignature(grant.ControllerDeviceId, grant.DesktopGrantId, signatureBase64);
        }

        return new DesktopGrantAcknowledgement(
            1,
            grant.DesktopGrantId,
            grant.PairingId,
            grant.TargetBinding,
            grant.CompanionDeviceId,
            grant.ControllerDeviceId,
            grant.ProofSha256,
            grant.CommittedAtUnixSeconds,
            signatureBase64);
    }
}

internal static class DesktopGrantWire
{
    internal const string P256CurveOid = "1.2.840.10045.3.1.7";
    internal static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    internal static byte[] BuildProofTranscript(
        int version,
        string relayOrigin,
        string targetBinding,
        string companionDeviceId,
        string controllerDeviceId,
        Guid pairingId,
        Guid controlGrantId,
        Guid desktopGrantId,
        long issuedAtUnixSeconds,
        long expiresAtUnixSeconds,
        string controllerSpkiBase64)
        => Encoding.UTF8.GetBytes(string.Join('\n',
            "jts-desktop-grant-v1",
            version.ToString(CultureInfo.InvariantCulture),
            relayOrigin,
            targetBinding,
            companionDeviceId,
            controllerDeviceId,
            pairingId.ToString("D"),
            controlGrantId.ToString("D"),
            desktopGrantId.ToString("D"),
            issuedAtUnixSeconds.ToString(CultureInfo.InvariantCulture),
            expiresAtUnixSeconds.ToString(CultureInfo.InvariantCulture),
            controllerSpkiBase64));

    internal static void RequireFields(JsonElement node, params string[] expected)
    {
        if (node.ValueKind != JsonValueKind.Object)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        var remaining = expected.ToHashSet(StringComparer.Ordinal);
        foreach (var prop in node.EnumerateObject())
        {
            if (!remaining.Remove(prop.Name))
                throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        }
        if (remaining.Count != 0)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
    }

    internal static string RequireText(JsonElement node, string key, int maximumLength)
    {
        if (!node.TryGetProperty(key, out var value)
            || value.ValueKind != JsonValueKind.String
            || value.GetString() is not { Length: > 0 } text
            || text.Length > maximumLength
            || text.Any(char.IsControl))
        {
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        }
        return text;
    }

    internal static string RequireHex64(JsonElement node, string key)
    {
        var text = RequireText(node, key, 64);
        if (!IsHex64(text))
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        return text;
    }

    internal static bool IsHex64(string? value)
        => value is { Length: 64 } && value.All(static c => c is (>= '0' and <= '9') or (>= 'a' and <= 'f'));

    internal static Guid RequireUuid(JsonElement node, string key)
    {
        var text = RequireText(node, key, 36);
        if (!Guid.TryParseExact(text, "D", out var id) || id == Guid.Empty || !string.Equals(id.ToString("D"), text, StringComparison.Ordinal))
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        return id;
    }

    internal static long RequireInteger(JsonElement node, string key)
    {
        if (!node.TryGetProperty(key, out var value) || value.ValueKind != JsonValueKind.Number || !value.TryGetInt64(out var result))
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        return result;
    }

    internal static long RequireUnixSeconds(JsonElement node, string key)
    {
        var seconds = RequireInteger(node, key);
        if (seconds is < 1 or > 253402300799)
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        return seconds;
    }

    internal static string RequireCanonicalOrigin(string text, bool allowLoopbackDevelopmentHttp)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 2048 || text.EndsWith('/') || text.Any(char.IsControl))
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        if (string.Equals(text, DesktopGrantProof.DirectLocalOrigin, StringComparison.Ordinal))
            return DesktopGrantProof.DirectLocalOrigin;
        return ParseOriginCore(text, allowTrailingSlashInput: false, allowLoopbackDevelopmentHttp, "DESKTOP_GRANT_INVALID");
    }

    internal static string NormalizeConfiguredOrigin(string text, bool allowLoopbackDevelopmentHttp)
        => ParseOriginCore(text, allowTrailingSlashInput: true, allowLoopbackDevelopmentHttp, "DESKTOP_GRANT_ORIGIN_INVALID");

    private static string ParseOriginCore(string text, bool allowTrailingSlashInput, bool allowLoopbackDevelopmentHttp, string errorCode)
    {
        if (string.IsNullOrEmpty(text) || text.Length > 2048 || text.Any(char.IsControl)
            || !Uri.TryCreate(text, UriKind.Absolute, out var uri)
            || uri.UserInfo.Length != 0
            || uri.Query.Length != 0
            || uri.Fragment.Length != 0
            || !string.Equals(uri.AbsolutePath, "/", StringComparison.Ordinal)
            || uri.Host.Length == 0
            || uri.Port is < 1 or > 65535)
        {
            throw new ControlProtocolException(errorCode);
        }

        var isHttps = string.Equals(uri.Scheme, "https", StringComparison.Ordinal);
        var isLoopbackHttp = allowLoopbackDevelopmentHttp
            && string.Equals(uri.Scheme, "http", StringComparison.Ordinal)
            && ((IPAddress.TryParse(uri.DnsSafeHost, out var ip) && IPAddress.IsLoopback(ip))
                || string.Equals(uri.DnsSafeHost, "localhost", StringComparison.Ordinal));
        if (!isHttps && !isLoopbackHttp)
            throw new ControlProtocolException(errorCode);

        var normalized = uri.GetLeftPart(UriPartial.Authority);
        if (!string.Equals(text, normalized, StringComparison.Ordinal)
            && !(allowTrailingSlashInput && string.Equals(text, normalized + "/", StringComparison.Ordinal)))
        {
            throw new ControlProtocolException(errorCode);
        }

        return normalized;
    }

    internal static byte[] DecodeCanonicalBase64(string text, int maximumBytes, string errorCode)
    {
        if (string.IsNullOrEmpty(text) || text.Length > maximumBytes * 2 + 8)
            throw new ControlProtocolException(errorCode);
        byte[] bytes;
        try { bytes = Convert.FromBase64String(text); }
        catch (FormatException) { throw new ControlProtocolException(errorCode); }
        if (bytes.Length == 0 || bytes.Length > maximumBytes || !string.Equals(Convert.ToBase64String(bytes), text, StringComparison.Ordinal))
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new ControlProtocolException(errorCode);
        }
        return bytes;
    }

    internal static byte[] DecodeCanonicalBase64Exact(string text, int exactBytes, string errorCode)
    {
        var bytes = DecodeCanonicalBase64(text, exactBytes, errorCode);
        if (bytes.Length != exactBytes)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new ControlProtocolException(errorCode);
        }
        return bytes;
    }

    internal static byte[] DecodeCanonicalP256Spki(string spkiBase64, out string deviceId)
    {
        var spkiBytes = DecodeCanonicalBase64(spkiBase64, 512, "DESKTOP_GRANT_INVALID");
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spkiBytes, out var bytesRead);
            if (bytesRead != spkiBytes.Length || key.KeySize != 256)
                throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
            var parameters = key.ExportParameters(includePrivateParameters: false);
            if (!string.Equals(parameters.Curve.Oid?.Value, P256CurveOid, StringComparison.Ordinal))
                throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
            var canonicalSpki = key.ExportSubjectPublicKeyInfo();
            if (!canonicalSpki.AsSpan().SequenceEqual(spkiBytes))
                throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        }
        catch (CryptographicException)
        {
            throw new ControlProtocolException("DESKTOP_GRANT_INVALID");
        }

        deviceId = Convert.ToHexStringLower(SHA256.HashData(spkiBytes));
        return spkiBytes;
    }

    internal static bool VerifyP256Signature(ReadOnlySpan<byte> spkiBytes, ReadOnlySpan<byte> transcript, ReadOnlySpan<byte> signature64)
    {
        if (signature64.Length != 64 || spkiBytes.IsEmpty || spkiBytes.Length > 512)
            return false;
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(spkiBytes, out var bytesRead);
            if (bytesRead != spkiBytes.Length || key.KeySize != 256)
                return false;
            var parameters = key.ExportParameters(includePrivateParameters: false);
            if (!string.Equals(parameters.Curve.Oid?.Value, P256CurveOid, StringComparison.Ordinal))
                return false;
            return key.VerifyData(transcript, signature64, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
