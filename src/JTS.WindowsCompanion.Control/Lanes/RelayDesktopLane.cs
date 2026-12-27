using System.Buffers.Binary;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.Control;

public sealed record DesktopBrokerSessionContext(
    string OwnerDeviceId,
    Guid PairingId,
    Guid ControlGrantId,
    Guid DesktopGrantId,
    string TargetBinding)
{
    public DesktopBrokerSessionContext Validate()
    {
        if (!DesktopGrantWire.IsHex64(OwnerDeviceId)
            || !DesktopGrantWire.IsHex64(TargetBinding)
            || PairingId == Guid.Empty
            || ControlGrantId == Guid.Empty
            || DesktopGrantId == Guid.Empty
            || PairingId == ControlGrantId
            || DesktopGrantId == PairingId
            || DesktopGrantId == ControlGrantId)
        {
            throw new ArgumentException("Exact desktop broker session bindings are required.");
        }
        return this;
    }
}

public static class DirectPairingPromptDecisions
{
    public const string Approved = "approved";
    public const string Rejected = "rejected";
    public const string Expired = "expired";
    public const string Unavailable = "unavailable";

    public static bool IsValid(string? value)
        => value is Approved or Rejected or Expired or Unavailable;
}

public sealed record DirectPairingPromptRequest(
    Guid InvitationId,
    string ControllerName,
    string ControllerDeviceId,
    string SasCode,
    long ExpiresAtUnixSeconds)
{
    public DirectPairingPromptRequest Validate()
    {
        if (InvitationId == Guid.Empty
            || string.IsNullOrWhiteSpace(ControllerName)
            || !string.Equals(ControllerName.Trim(), ControllerName, StringComparison.Ordinal)
            || ControllerName.Any(char.IsControl)
            || Encoding.UTF8.GetByteCount(ControllerName) > 128
            || !DesktopGrantWire.IsHex64(ControllerDeviceId)
            || !IsCanonicalSasCode(SasCode)
            || ExpiresAtUnixSeconds <= 0)
        {
            throw new ArgumentException("Exact sanitized direct pairing prompt parameters are required.");
        }

        return this;
    }

    public static bool IsCanonicalSasCode(string? sasCode)
        => sasCode is { Length: 7 }
            && char.IsAsciiDigit(sasCode[0])
            && char.IsAsciiDigit(sasCode[1])
            && char.IsAsciiDigit(sasCode[2])
            && sasCode[3] == ' '
            && char.IsAsciiDigit(sasCode[4])
            && char.IsAsciiDigit(sasCode[5])
            && char.IsAsciiDigit(sasCode[6]);
}

public interface IDesktopBrokerClient
{
    Task ServeSessionAsync(Stream laneStream, DesktopBrokerSessionContext context, CancellationToken cancellationToken);
    ValueTask RevokeAndDrainOwnerAsync(string ownerDeviceId, Guid? pairingId, CancellationToken cancellationToken);

    Task<string> PromptDirectPairingApprovalAsync(
        DirectPairingPromptRequest request,
        CancellationToken cancellationToken = default)
        => Task.FromResult(DirectPairingPromptDecisions.Unavailable);

    Task<SelfUpdateStatusSnapshot> CheckSelfUpdateAsync(CancellationToken cancellationToken = default)
        => Task.FromException<SelfUpdateStatusSnapshot>(new ControlProtocolException(SelfUpdateErrorCodes.Unavailable));

    Task<SelfUpdateStatusSnapshot> ApplySelfUpdateAsync(CancellationToken cancellationToken = default)
        => Task.FromException<SelfUpdateStatusSnapshot>(new ControlProtocolException(SelfUpdateErrorCodes.Unavailable));
}

/// <summary>Portable Named Pipe client speaking the `JTSCompanionDesktopBroker25` v1 handshake contract.</summary>
public sealed class NamedPipeDesktopBrokerClient : IDesktopBrokerClient
{
    public const string DefaultPipeName = "JTSCompanionDesktopBroker25";
    internal const int MaximumHandshakeFrameBytes = 16 * 1024;
    internal const int StreamBufferBytes = 64 * 1024;

    private readonly string _pipeName;
    private readonly TimeSpan _connectTimeout;
    private readonly TimeSpan _handshakeTimeout;

    public NamedPipeDesktopBrokerClient(
        string pipeName = DefaultPipeName,
        TimeSpan? connectTimeout = null,
        TimeSpan? handshakeTimeout = null)
    {
        if (string.IsNullOrWhiteSpace(pipeName) || pipeName.Length > 128 || pipeName.Contains('\\') || pipeName.Contains('/'))
            throw new ArgumentException("A local desktop broker pipe name is required.", nameof(pipeName));
        _pipeName = pipeName;
        _connectTimeout = connectTimeout ?? TimeSpan.FromSeconds(5);
        _handshakeTimeout = handshakeTimeout ?? TimeSpan.FromSeconds(10);
    }

    public async Task ServeSessionAsync(Stream laneStream, DesktopBrokerSessionContext context, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(laneStream);
        ArgumentNullException.ThrowIfNull(context);
        context.Validate();

        await using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        using (var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            connectDeadline.CancelAfter(_connectTimeout);
            await pipe.ConnectAsync(connectDeadline.Token).ConfigureAwait(false);
        }

        using (var handshakeDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            handshakeDeadline.CancelAfter(_handshakeTimeout);
            var openCommand = JsonSerializer.SerializeToUtf8Bytes(new
            {
                version = 1,
                command = "openSession",
                ownerDeviceId = context.OwnerDeviceId,
                pairingId = context.PairingId.ToString("D"),
                controlGrantId = context.ControlGrantId.ToString("D"),
                desktopGrantId = context.DesktopGrantId.ToString("D"),
                targetBinding = context.TargetBinding,
            });
            await WriteHandshakeFrameAsync(pipe, openCommand, handshakeDeadline.Token).ConfigureAwait(false);
            await ReadAndVerifyHandshakeReplyAsync(pipe, "DESKTOP_BROKER_SESSION_REJECTED", handshakeDeadline.Token).ConfigureAwait(false);
        }

        using var pumpStop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var toBroker = PumpAsync(laneStream, pipe, pumpStop.Token);
        var fromBroker = PumpAsync(pipe, laneStream, pumpStop.Token);
        try
        {
            var completed = await Task.WhenAny(toBroker, fromBroker).ConfigureAwait(false);
            await completed.ConfigureAwait(false);
        }
        finally
        {
            pumpStop.Cancel();
            try { pipe.Dispose(); } catch { }
            try { await Task.WhenAll(toBroker, fromBroker).ConfigureAwait(false); }
            catch (Exception error) when (error is IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }

    public async ValueTask RevokeAndDrainOwnerAsync(string ownerDeviceId, Guid? pairingId, CancellationToken cancellationToken)
    {
        if (!DesktopGrantWire.IsHex64(ownerDeviceId))
            throw new ArgumentException("An exact 64-hex owner device ID is required.", nameof(ownerDeviceId));
        if (pairingId == Guid.Empty)
            throw new ArgumentException("Pairing ID cannot be Guid.Empty.", nameof(pairingId));

        await using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        using (var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            connectDeadline.CancelAfter(_connectTimeout);
            await pipe.ConnectAsync(connectDeadline.Token).ConfigureAwait(false);
        }

        using var drainDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        drainDeadline.CancelAfter(_handshakeTimeout);
        var revokeCommand = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            command = "revokeAndDrain",
            ownerDeviceId,
            pairingId = pairingId?.ToString("D"),
        });
        await WriteHandshakeFrameAsync(pipe, revokeCommand, drainDeadline.Token).ConfigureAwait(false);
        await ReadAndVerifyHandshakeReplyAsync(pipe, "DESKTOP_BROKER_DRAIN_FAILED", drainDeadline.Token).ConfigureAwait(false);
    }

    public async Task<string> PromptDirectPairingApprovalAsync(
        DirectPairingPromptRequest request,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        request.Validate();

        var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (request.ExpiresAtUnixSeconds <= nowUnix)
            return DirectPairingPromptDecisions.Expired;

        await using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectDeadline.CancelAfter(_connectTimeout);
            await pipe.ConnectAsync(connectDeadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException)
        {
            return DirectPairingPromptDecisions.Unavailable;
        }

        using (var handshakeDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            handshakeDeadline.CancelAfter(_handshakeTimeout);
            var promptCommand = JsonSerializer.SerializeToUtf8Bytes(new
            {
                version = 1,
                command = "promptDirectPairing",
                invitationId = request.InvitationId.ToString("D"),
                controllerName = request.ControllerName,
                controllerDeviceId = request.ControllerDeviceId,
                sasCode = request.SasCode,
                expiresAtUnixSeconds = request.ExpiresAtUnixSeconds,
            });
            await WriteHandshakeFrameAsync(pipe, promptCommand, handshakeDeadline.Token).ConfigureAwait(false);
            await ReadAndVerifyHandshakeReplyAsync(pipe, "DESKTOP_BROKER_PROMPT_REJECTED", handshakeDeadline.Token).ConfigureAwait(false);
        }

        var remainingSeconds = Math.Clamp(request.ExpiresAtUnixSeconds - DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 10, 5L, 600L);
        using var decisionDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        decisionDeadline.CancelAfter(TimeSpan.FromSeconds(remainingSeconds));
        using var closePipeOnCancel = cancellationToken.Register(() =>
        {
            try { pipe.Dispose(); } catch { }
        });

        try
        {
            return await ReadPromptDecisionReplyAsync(pipe, decisionDeadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (ObjectDisposedException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (IOException) when (cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return DirectPairingPromptDecisions.Expired;
        }
        catch (IOException)
        {
            return DirectPairingPromptDecisions.Unavailable;
        }
    }

    public Task<SelfUpdateStatusSnapshot> CheckSelfUpdateAsync(CancellationToken cancellationToken = default)
        => ExecuteSelfUpdateBrokerCommandAsync("updateCheck", cancellationToken);

    public Task<SelfUpdateStatusSnapshot> ApplySelfUpdateAsync(CancellationToken cancellationToken = default)
        => ExecuteSelfUpdateBrokerCommandAsync("updateApply", cancellationToken);

    private async Task<SelfUpdateStatusSnapshot> ExecuteSelfUpdateBrokerCommandAsync(
        string command,
        CancellationToken cancellationToken)
    {
        await using var pipe = new NamedPipeClientStream(".", _pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
        try
        {
            using var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            connectDeadline.CancelAfter(_connectTimeout);
            await pipe.ConnectAsync(connectDeadline.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException)
        {
            throw new ControlProtocolException(SelfUpdateErrorCodes.Unavailable);
        }

        using var opDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        opDeadline.CancelAfter(TimeSpan.FromSeconds(14));

        var requestBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            command,
        });
        await WriteHandshakeFrameAsync(pipe, requestBytes, opDeadline.Token).ConfigureAwait(false);
        await ReadAndVerifyHandshakeReplyAsync(pipe, SelfUpdateErrorCodes.Unavailable, opDeadline.Token).ConfigureAwait(false);
        return await ReadUpdateStatusReplyAsync(pipe, opDeadline.Token).ConfigureAwait(false);
    }

    private static async Task<SelfUpdateStatusSnapshot> ReadUpdateStatusReplyAsync(Stream pipe, CancellationToken token)
    {
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header, token).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is < 1 or > MaximumHandshakeFrameBytes)
            throw new ControlProtocolException("DESKTOP_BROKER_FRAME_LIMIT");

        var body = new byte[length];
        await pipe.ReadExactlyAsync(body, token).ConfigureAwait(false);
        if (body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF)
            throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID");
        try { _ = DesktopGrantWire.StrictUtf8.GetString(body); }
        catch (ArgumentException) { throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID"); }

        using var doc = ControlWire.Parse(body);
        var root = doc.RootElement;
        ControlWire.Fields(
            root,
            "version",
            "repository",
            "currentVersion",
            "currentReleaseId",
            "currentSequence",
            "updateAvailable",
            "latestVersion",
            "latestReleaseId",
            "latestSequence",
            "state",
            "progressPercent",
            "lastErrorCode",
            "lastCheckedAtUtc",
            "lastUpdatedAtUtc");

        if (ControlWire.Integer(root, "version") != 1)
            throw new ControlProtocolException("DESKTOP_BROKER_VERSION_UNSUPPORTED");

        var repository = ControlWire.Text(root, "repository", 128);
        var currentVersion = ControlWire.Text(root, "currentVersion", 64);
        var currentReleaseId = ControlWire.Text(root, "currentReleaseId", 64);
        var currentSequence = ControlWire.Integer(root, "currentSequence");
        var updateAvailable = ControlWire.Boolean(root, "updateAvailable");
        var latestVersion = ReadOptionalText(root, "latestVersion", 64);
        var latestReleaseId = ReadOptionalText(root, "latestReleaseId", 64);
        var latestSequence = ReadOptionalInteger(root, "latestSequence");
        var state = ControlWire.Text(root, "state", 32);
        var progressPercent = checked((int)ControlWire.Integer(root, "progressPercent"));
        var lastErrorCode = ReadOptionalText(root, "lastErrorCode", 64);
        var lastCheckedAtUtc = ReadOptionalText(root, "lastCheckedAtUtc", 64);
        var lastUpdatedAtUtc = ReadOptionalText(root, "lastUpdatedAtUtc", 64);

        if (currentSequence < 0
            || (latestSequence.HasValue && latestSequence.Value < 1)
            || !SelfUpdateStates.IsValid(state)
            || progressPercent is < 0 or > 100
            || (lastErrorCode is not null && !SelfUpdateErrorCodes.IsValidCode(lastErrorCode)))
        {
            throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID");
        }

        return new SelfUpdateStatusSnapshot(
            repository,
            currentVersion,
            currentReleaseId,
            currentSequence,
            updateAvailable,
            latestVersion,
            latestReleaseId,
            latestSequence,
            state,
            progressPercent,
            lastErrorCode,
            lastCheckedAtUtc,
            lastUpdatedAtUtc);
    }

    private static string? ReadOptionalText(JsonElement root, string key, int maximumLength)
    {
        var prop = root.GetProperty(key);
        return prop.ValueKind switch
        {
            JsonValueKind.Null => null,
            JsonValueKind.String => ControlWire.Text(root, key, maximumLength),
            _ => throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID"),
        };
    }

    private static long? ReadOptionalInteger(JsonElement root, string key)
    {
        var prop = root.GetProperty(key);
        return prop.ValueKind switch
        {
            JsonValueKind.Null => null,
            JsonValueKind.Number => ControlWire.Integer(root, key),
            _ => throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID"),
        };
    }

    private static async Task<string> ReadPromptDecisionReplyAsync(Stream pipe, CancellationToken token)
    {
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header, token).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is < 1 or > MaximumHandshakeFrameBytes)
            throw new ControlProtocolException("DESKTOP_BROKER_FRAME_LIMIT");

        var body = new byte[length];
        await pipe.ReadExactlyAsync(body, token).ConfigureAwait(false);
        if (body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF)
            throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID");
        try { _ = DesktopGrantWire.StrictUtf8.GetString(body); }
        catch (ArgumentException) { throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID"); }

        using var doc = ControlWire.Parse(body);
        var root = doc.RootElement;
        ControlWire.Fields(root, "version", "decision");
        if (ControlWire.Integer(root, "version") != 1)
            throw new ControlProtocolException("DESKTOP_BROKER_VERSION_UNSUPPORTED");

        var decision = ControlWire.Text(root, "decision", 32);
        if (!DirectPairingPromptDecisions.IsValid(decision))
            throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID");

        return decision;
    }

    private static async Task WriteHandshakeFrameAsync(Stream pipe, byte[] payload, CancellationToken token)
    {
        if (payload.Length is < 1 or > MaximumHandshakeFrameBytes)
            throw new ControlProtocolException("DESKTOP_BROKER_FRAME_LIMIT");
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)payload.Length);
        await pipe.WriteAsync(header, token).ConfigureAwait(false);
        await pipe.WriteAsync(payload, token).ConfigureAwait(false);
        await pipe.FlushAsync(token).ConfigureAwait(false);
    }

    private static async Task ReadAndVerifyHandshakeReplyAsync(Stream pipe, string fallbackErrorCode, CancellationToken token)
    {
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header, token).ConfigureAwait(false);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        if (length is < 1 or > MaximumHandshakeFrameBytes)
            throw new ControlProtocolException("DESKTOP_BROKER_FRAME_LIMIT");

        var body = new byte[length];
        await pipe.ReadExactlyAsync(body, token).ConfigureAwait(false);
        if (body.Length >= 3 && body[0] == 0xEF && body[1] == 0xBB && body[2] == 0xBF)
            throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID");
        try { _ = DesktopGrantWire.StrictUtf8.GetString(body); }
        catch (ArgumentException) { throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID"); }

        using var doc = ControlWire.Parse(body);
        var root = doc.RootElement;
        ControlWire.Fields(root, "version", "ok", "errorCode");
        if (ControlWire.Integer(root, "version") != 1)
            throw new ControlProtocolException("DESKTOP_BROKER_VERSION_UNSUPPORTED");

        var ok = ControlWire.Boolean(root, "ok");
        var errorProp = root.GetProperty("errorCode");
        string? errorCode = errorProp.ValueKind switch
        {
            JsonValueKind.Null => null,
            JsonValueKind.String => ControlWire.Text(root, "errorCode", 128),
            _ => throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID"),
        };

        if (ok)
        {
            if (errorCode is not null)
                throw new ControlProtocolException("DESKTOP_BROKER_PROTOCOL_INVALID");
            return;
        }

        throw new ControlProtocolException(errorCode ?? fallbackErrorCode);
    }

    private static async Task PumpAsync(Stream source, Stream destination, CancellationToken token)
    {
        var buffer = new byte[StreamBufferBytes];
        while (true)
        {
            var read = await source.ReadAsync(buffer, token).ConfigureAwait(false);
            if (read == 0)
                break;
            await destination.WriteAsync(buffer.AsMemory(0, read), token).ConfigureAwait(false);
            await destination.FlushAsync(token).ConfigureAwait(false);
        }
    }
}

/// <summary>Authenticated `desktop` relay lane handler verifying sidecar + parent epoch + Status control grant.</summary>
public sealed class RelayDesktopLane : ICompanionRelayLaneHandler
{
    private readonly DurableRelayPairingStore _pairings;
    private readonly IControlGrantProvider _controlGrants;
    private readonly DurableDesktopGrantStore _desktopGrants;
    private readonly IDesktopBrokerClient _broker;
    private readonly TimeProvider _clock;

    public RelayDesktopLane(
        DurableRelayPairingStore pairings,
        IControlGrantProvider controlGrants,
        DurableDesktopGrantStore desktopGrants,
        IDesktopBrokerClient broker,
        TimeProvider? clock = null)
    {
        _pairings = pairings ?? throw new ArgumentNullException(nameof(pairings));
        _controlGrants = controlGrants ?? throw new ArgumentNullException(nameof(controlGrants));
        _desktopGrants = desktopGrants ?? throw new ArgumentNullException(nameof(desktopGrants));
        _broker = broker ?? throw new ArgumentNullException(nameof(broker));
        _clock = clock ?? TimeProvider.System;
    }

    public async Task ServeAsync(Stream stream, string ownerDeviceId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var request = await LaneRequest.ReadAsync(stream, cancellationToken).ConfigureAwait(false)
            ?? throw new ControlProtocolException("LANE_OPEN_REQUIRED");

        DesktopBrokerSessionContext context;
        try
        {
            request.RequireOpen("desktop.open");
            context = await AuthorizeSessionAsync(ownerDeviceId, request.GrantId, cancellationToken).ConfigureAwait(false);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(TimeSpan.FromSeconds(10));
            context = await AuthorizeSessionAsync(ownerDeviceId, request.GrantId, deadline.Token).ConfigureAwait(false);
            await request.ReplyAsync(stream, new { ready = true }, null, deadline.Token).ConfigureAwait(false);
        }
        catch (ControlProtocolException protocol)
        {
            await request.ReplyAsync(stream, null, protocol.Code, cancellationToken).ConfigureAwait(false);
            return;
        }

        using var stop = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var session = _broker.ServeSessionAsync(stream, context, stop.Token);
        var monitor = MonitorAsync(context, stop.Token);
        try
        {
            var first = await Task.WhenAny(session, monitor).ConfigureAwait(false);
            stop.Cancel();
            await first.ConfigureAwait(false);
        }
        finally
        {
            stop.Cancel();
            try { await Task.WhenAll(session, monitor).ConfigureAwait(false); }
            catch (Exception error) when (error is ControlProtocolException or IOException or OperationCanceledException or ObjectDisposedException) { }
        }
    }

    private async Task MonitorAsync(DesktopBrokerSessionContext expected, CancellationToken token)
    {
        while (true)
        {
            await Task.Delay(TimeSpan.FromSeconds(2), _clock, token).ConfigureAwait(false);
            var current = await AuthorizeSessionAsync(expected.OwnerDeviceId, expected.DesktopGrantId, token).ConfigureAwait(false);
            if (current != expected)
                throw new ControlProtocolException("LANE_GRANT_REQUIRED");
        }
    }

    private async Task<DesktopBrokerSessionContext> AuthorizeSessionAsync(
        string ownerDeviceId,
        Guid desktopGrantId,
        CancellationToken token)
    {
        var desktopGrant = await _desktopGrants.FindActiveAsync(ownerDeviceId, desktopGrantId, token).ConfigureAwait(false)
            ?? throw new ControlProtocolException("LANE_GRANT_REQUIRED");

        var pairing = await _pairings.FindAsync(ownerDeviceId, token).ConfigureAwait(false);
        var now = _clock.GetUtcNow();
        if (pairing is null
            || pairing.PairingId != desktopGrant.PairingId
            || pairing.ExpiresAt <= now
            || !pairing.AllowedLanes.Contains(RelayLane.Control)
            || !pairing.GrantsFor(RelayLane.Control).Contains(desktopGrant.ControlGrantId))
        {
            throw new ControlProtocolException("LANE_GRANT_REQUIRED");
        }

        var controlGrant = await _controlGrants.FindAsync(ownerDeviceId, desktopGrant.ControlGrantId, token).ConfigureAwait(false);
        if (controlGrant is null
            || !string.Equals(controlGrant.OwnerDeviceId, ownerDeviceId, StringComparison.Ordinal)
            || controlGrant.GrantId != desktopGrant.ControlGrantId
            || controlGrant.ExpiresAt <= now
            || !controlGrant.Allows(ControlOperation.Status))
        {
            throw new ControlProtocolException("LANE_GRANT_REQUIRED");
        }

        return new DesktopBrokerSessionContext(
            ownerDeviceId,
            desktopGrant.PairingId,
            desktopGrant.ControlGrantId,
            desktopGrant.DesktopGrantId,
            desktopGrant.TargetBinding).Validate();
    }
}
