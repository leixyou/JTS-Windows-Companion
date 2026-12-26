using System.Buffers;
using System.Buffers.Binary;
using System.Text.Encodings.Web;
using System.Text.Json;
using JTS.WindowsCompanion.Relay;

namespace JTS.WindowsCompanion.LanRelay;

public enum DirectPreambleKind : byte
{
    Lane = 1,
    Enroll = 2,
}

public sealed record DirectLanePreamble
{
    public Guid SessionId { get; }
    public RelayLane Lane { get; }
    public string ControllerDeviceId { get; }
    public string CompanionDeviceId { get; }

    public DirectLanePreamble(Guid sessionId, RelayLane lane, string controllerDeviceId, string companionDeviceId)
    {
        if (sessionId == Guid.Empty
            || !Enum.IsDefined(lane)
            || !LanRelayWire.IsDeviceId(controllerDeviceId)
            || !LanRelayWire.IsDeviceId(companionDeviceId)
            || string.Equals(controllerDeviceId, companionDeviceId, StringComparison.Ordinal))
        {
            throw new LanRelayException("DIRECT_PREAMBLE_INVALID", 400);
        }

        SessionId = sessionId;
        Lane = lane;
        ControllerDeviceId = controllerDeviceId;
        CompanionDeviceId = companionDeviceId;
    }

    public RelayBinding ToRelayBinding()
        => new(SessionId, Lane, ControllerDeviceId, CompanionDeviceId);
}

public sealed record DirectEnrollPreamble
{
    public Guid InvitationId { get; }
    public string CompanionDeviceId { get; }

    public DirectEnrollPreamble(Guid invitationId, string companionDeviceId)
    {
        if (invitationId == Guid.Empty || !LanRelayWire.IsDeviceId(companionDeviceId))
            throw new LanRelayException("DIRECT_PREAMBLE_INVALID", 400);

        InvitationId = invitationId;
        CompanionDeviceId = companionDeviceId;
    }
}

/// <summary>
/// Unauthenticated 8-byte <c>JTSD</c> TCP routing hint sent prior to domain-separated pinned TLS.
/// Never trusted on its own: inner TLS verifies the peer SPKI and exchanges encrypted lane bindings or proofs.
/// </summary>
public sealed record DirectPreamble
{
    private static readonly string[] LaneKeys = ["sessionId", "lane", "controllerDeviceId", "companionDeviceId"];
    private static readonly string[] EnrollKeys = ["invitationId", "companionDeviceId"];

    public DirectPreambleKind Kind { get; }
    public DirectLanePreamble? Lane { get; }
    public DirectEnrollPreamble? Enroll { get; }

    private DirectPreamble(DirectPreambleKind kind, DirectLanePreamble? lane, DirectEnrollPreamble? enroll)
    {
        Kind = kind;
        Lane = lane;
        Enroll = enroll;
    }

    public static DirectPreamble ForLane(DirectLanePreamble lane)
    {
        ArgumentNullException.ThrowIfNull(lane);
        return new DirectPreamble(DirectPreambleKind.Lane, lane, null);
    }

    public static DirectPreamble ForEnroll(DirectEnrollPreamble enroll)
    {
        ArgumentNullException.ThrowIfNull(enroll);
        return new DirectPreamble(DirectPreambleKind.Enroll, null, enroll);
    }

    public byte[] Encode()
    {
        var bodyBuffer = new ArrayBufferWriter<byte>(256);
        using (var writer = new Utf8JsonWriter(bodyBuffer, new JsonWriterOptions
        {
            Indented = false,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        }))
        {
            writer.WriteStartObject();
            if (Kind == DirectPreambleKind.Lane)
            {
                var lane = Lane ?? throw new LanRelayException("DIRECT_PREAMBLE_INVALID", 400);
                writer.WriteString("companionDeviceId", lane.CompanionDeviceId);
                writer.WriteString("controllerDeviceId", lane.ControllerDeviceId);
                writer.WriteString("lane", LaneToWireName(lane.Lane));
                writer.WriteString("sessionId", lane.SessionId.ToString("D"));
            }
            else if (Kind == DirectPreambleKind.Enroll)
            {
                var enroll = Enroll ?? throw new LanRelayException("DIRECT_PREAMBLE_INVALID", 400);
                writer.WriteString("companionDeviceId", enroll.CompanionDeviceId);
                writer.WriteString("invitationId", enroll.InvitationId.ToString("D"));
            }
            else
            {
                throw new LanRelayException("DIRECT_PREAMBLE_INVALID", 400);
            }
            writer.WriteEndObject();
        }

        var body = bodyBuffer.WrittenSpan;
        if (body.IsEmpty || body.Length > DirectCompanionLimits.MaximumPreambleBytes)
            throw new LanRelayException("DIRECT_PREAMBLE_FRAME_LIMIT", 413);

        var frame = new byte[DirectCompanionLimits.PreambleHeaderBytes + body.Length];
        DirectCompanionLimits.PreambleMagic.CopyTo(frame.AsSpan(0, 4));
        frame[4] = DirectCompanionLimits.PreambleVersion;
        frame[5] = (byte)Kind;
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(6, 2), (ushort)body.Length);
        body.CopyTo(frame.AsSpan(DirectCompanionLimits.PreambleHeaderBytes));
        return frame;
    }

    public async Task WriteAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);
        var encoded = Encode();
        await stream.WriteAsync(encoded, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static async Task<DirectPreamble> ReadAsync(Stream stream, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var header = new byte[DirectCompanionLimits.PreambleHeaderBytes];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);

        if (!header.AsSpan(0, 4).SequenceEqual(DirectCompanionLimits.PreambleMagic))
            throw new LanRelayException("DIRECT_PREAMBLE_MAGIC_INVALID", 400);

        if (header[4] != DirectCompanionLimits.PreambleVersion)
            throw new LanRelayException("DIRECT_PREAMBLE_VERSION_UNSUPPORTED", 400);

        var rawKind = header[5];
        if (rawKind is not ((byte)DirectPreambleKind.Lane or (byte)DirectPreambleKind.Enroll))
            throw new LanRelayException("DIRECT_PREAMBLE_KIND_INVALID", 400);

        var length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(6, 2));
        if (length is < 1 or > DirectCompanionLimits.MaximumPreambleBytes)
            throw new LanRelayException("DIRECT_PREAMBLE_FRAME_LIMIT", 413);

        var body = new byte[length];
        await stream.ReadExactlyAsync(body, cancellationToken).ConfigureAwait(false);

        using var doc = LanRelayWire.ParseStrictJson(body);
        var root = doc.RootElement;

        if (rawKind == (byte)DirectPreambleKind.Lane)
        {
            LanRelayWire.RequireExactProperties(root, LaneKeys);
            var sessionIdText = LanRelayWire.GetRequiredString(root, "sessionId", 36);
            var sessionId = LanRelayWire.ParseCanonicalUuid(sessionIdText, "DIRECT_PREAMBLE_INVALID");
            var laneText = LanRelayWire.GetRequiredString(root, "lane", 16);
            var lane = ParseLaneWireName(laneText);
            var controllerId = LanRelayWire.GetRequiredString(root, "controllerDeviceId", 64);
            var companionId = LanRelayWire.GetRequiredString(root, "companionDeviceId", 64);
            return ForLane(new DirectLanePreamble(sessionId, lane, controllerId, companionId));
        }
        else
        {
            LanRelayWire.RequireExactProperties(root, EnrollKeys);
            var invitationIdText = LanRelayWire.GetRequiredString(root, "invitationId", 36);
            var invitationId = LanRelayWire.ParseCanonicalUuid(invitationIdText, "DIRECT_PREAMBLE_INVALID");
            var companionId = LanRelayWire.GetRequiredString(root, "companionDeviceId", 64);
            return ForEnroll(new DirectEnrollPreamble(invitationId, companionId));
        }
    }

    internal static string LaneToWireName(RelayLane lane) => lane switch
    {
        RelayLane.Control => "control",
        RelayLane.File => "file",
        RelayLane.Rdp => "rdp",
        RelayLane.Desktop => "desktop",
        _ => throw new LanRelayException("DIRECT_PREAMBLE_INVALID", 400),
    };

    internal static RelayLane ParseLaneWireName(string value) => value switch
    {
        "control" => RelayLane.Control,
        "file" => RelayLane.File,
        "rdp" => RelayLane.Rdp,
        "desktop" => RelayLane.Desktop,
        _ => throw new LanRelayException("DIRECT_PREAMBLE_INVALID", 400),
    };
}
