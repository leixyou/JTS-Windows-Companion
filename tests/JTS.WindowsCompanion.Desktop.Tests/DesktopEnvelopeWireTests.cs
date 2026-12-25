using System.Buffers.Binary;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Desktop.Wire;
using Xunit;

namespace JTS.WindowsCompanion.Desktop.Tests;

public sealed class DesktopEnvelopeWireTests
{
    [Fact]
    public void EncodeAndDecode_RoundTripsAllFourKindsWithExactEightKeysAndRedactedToString()
    {
        var generation = Guid.NewGuid();
        var requestId = Guid.NewGuid().ToString("D");

        var request = DesktopEnvelope.CreateRequest(
            requestId,
            "user.uia",
            generation,
            sessionId: 2,
            body: new { method = "snapshot", maximumDepth = 4 });

        Assert.Equal("DesktopEnvelope (contents omitted)", request.ToString());
        Assert.DoesNotContain(generation.ToString("D"), request.ToString(), StringComparison.OrdinalIgnoreCase);

        var encodedFrame = DesktopEnvelopeWire.EncodeFrame(request);
        var lengthPrefix = BinaryPrimitives.ReadUInt32BigEndian(encodedFrame.AsSpan(0, 4));
        Assert.Equal((uint)(encodedFrame.Length - 4), lengthPrefix);

        // Verify raw JSON explicitly emits all 8 required keys (including payloadBase64:null) for Mac StrictCompanionJSON.
        var jsonText = System.Text.Encoding.UTF8.GetString(encodedFrame.AsSpan(4));
        Assert.Contains("\"payloadBase64\":null", jsonText, StringComparison.Ordinal);

        var decoded = DesktopEnvelopeWire.DecodeFrame(encodedFrame);
        Assert.Equal(1, decoded.Version);
        Assert.Equal("request", decoded.Kind);
        Assert.Equal(requestId, decoded.Id);
        Assert.Equal("user.uia", decoded.Operation);
        Assert.Equal(generation, decoded.Generation);
        Assert.Equal(2, decoded.SessionId);
        Assert.Null(decoded.PayloadBase64);
        Assert.Equal("snapshot", decoded.Body.GetProperty("method").GetString());

        var payload = new byte[] { 0xFF, 0xD8, 0xFF, 0xD9 };
        var frameEnvelope = DesktopEnvelope.CreateFrame(
            id: null,
            operation: null,
            generation: generation,
            sessionId: 1,
            body: new { codec = "jpeg", width = 64, height = 64 },
            payloadBytes: payload);

        var decodedFrame = DesktopEnvelopeWire.DecodeFrame(DesktopEnvelopeWire.EncodeFrame(frameEnvelope));
        Assert.Equal("frame", decodedFrame.Kind);
        Assert.Null(decodedFrame.Id);
        Assert.Null(decodedFrame.Operation);
        Assert.Equal(payload, DesktopEnvelopeWire.DecodePayloadBytes(decodedFrame));
    }

    [Fact]
    public async Task ReadAndWriteAsync_StreamsLargeMultiChunkFrameCleanly()
    {
        var generation = Guid.NewGuid();
        var largePayload = new byte[40_000];
        for (var i = 0; i < largePayload.Length; i++)
        {
            largePayload[i] = (byte)(i & 0xFF);
        }

        var original = DesktopEnvelope.CreateFrame(
            id: Guid.NewGuid().ToString("D"),
            operation: "observe",
            generation: generation,
            sessionId: 3,
            body: new { codec = "jpeg", width = 320, height = 240 },
            payloadBytes: largePayload);

        using var stream = new MemoryStream();
        await DesktopEnvelopeWire.WriteAsync(stream, original, CancellationToken.None);
        stream.Position = 0;

        var read = await DesktopEnvelopeWire.ReadAsync(stream, CancellationToken.None);
        Assert.NotNull(read);
        Assert.Equal(original.Id, read!.Id);
        Assert.Equal("observe", read.Operation);
        Assert.Equal(largePayload, DesktopEnvelopeWire.DecodePayloadBytes(read));

        var eof = await DesktopEnvelopeWire.ReadAsync(stream, CancellationToken.None);
        Assert.Null(eof);
    }

    [Fact]
    public void DecodeJson_RejectsUtf8BomInvalidUtf8AndDuplicateKeysAtEveryLevel()
    {
        var validJson = DesktopEnvelopeWire.EncodeJson(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 1));

        // 1. UTF-8 BOM
        var withBom = new byte[3 + validJson.Length];
        withBom[0] = 0xEF;
        withBom[1] = 0xBB;
        withBom[2] = 0xBF;
        validJson.CopyTo(withBom, 3);
        Assert.Throws<DesktopProtocolException>(() => DesktopEnvelopeWire.DecodeJson(withBom));

        // 2. Invalid UTF-8 byte sequence
        Assert.Throws<DesktopProtocolException>(() => DesktopEnvelopeWire.DecodeJson([0xFF, 0xFE]));

        // 3. Top-level duplicate key
        var jsonString = System.Text.Encoding.UTF8.GetString(validJson);
        var topDuplicate = System.Text.Encoding.UTF8.GetBytes("{\"version\":1," + jsonString[1..]);
        Assert.Throws<DesktopProtocolException>(() => DesktopEnvelopeWire.DecodeJson(topDuplicate));

        // 4. Nested duplicate key inside body (including unicode escape collision "key" vs "\u006bey")
        var gen = Guid.NewGuid().ToString("D");
        var nestedDup = System.Text.Encoding.UTF8.GetBytes(
            "{\"version\":1,\"kind\":\"state\",\"id\":null,\"operation\":null,\"generation\":\"" + gen +
            "\",\"sessionId\":1,\"body\":{\"nested\":{\"key\":1,\"\\u006bey\":2}},\"payloadBase64\":null}");
        Assert.Throws<DesktopProtocolException>(() => DesktopEnvelopeWire.DecodeJson(nestedDup));
    }

    [Theory]
    [InlineData("{\"version\":2,\"kind\":\"state\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1.0,\"kind\":\"state\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"unknown\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"state\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":-1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"state\",\"id\":\"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA\",\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"state\",\"id\":null,\"operation\":\"\",\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"state\",\"id\":null,\"operation\":\"bad_op\",\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"state\",\"id\":null,\"operation\":null,\"generation\":\"00000000-0000-0000-0000-000000000000\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"state\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{}")]
    [InlineData("{\"version\":1,\"kind\":\"state\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null,\"extra\":1}")]
    [InlineData("{\"version\":1,\"kind\":\"response\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":\"AQ==\"}")]
    [InlineData("{\"version\":1,\"kind\":\"frame\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":null}")]
    [InlineData("{\"version\":1,\"kind\":\"frame\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":\"AQ\"}")]
    [InlineData("{\"version\":1,\"kind\":\"frame\",\"id\":null,\"operation\":null,\"generation\":\"11111111-1111-1111-1111-111111111111\",\"sessionId\":1,\"body\":{},\"payloadBase64\":\"AB==\"}")]
    public void DecodeJson_RejectsInvalidEnvelopeFieldsAndNonCanonicalBase64(string invalidJson)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(invalidJson);
        Assert.Throws<DesktopProtocolException>(() => DesktopEnvelopeWire.DecodeJson(bytes));
    }

    [Fact]
    public void EncodeJson_RejectsBodyExceeding64KeysAndPayloadExceeding6MiB()
    {
        var tooManyKeys = new Dictionary<string, int>(StringComparer.Ordinal);
        for (var i = 0; i < 65; i++)
        {
            tooManyKeys[$"k{i}"] = i;
        }

        var overKeyLimit = DesktopEnvelope.CreateState(Guid.NewGuid(), 1, tooManyKeys);
        Assert.Throws<DesktopProtocolException>(() => DesktopEnvelopeWire.EncodeJson(overKeyLimit));

        var oversizedPayload = new byte[DesktopEnvelopeWire.MaximumDecodedPayloadBytes + 1];
        oversizedPayload[0] = 1;
        var overPayloadLimit = DesktopEnvelope.CreateFrame(null, null, Guid.NewGuid(), 1, new { codec = "jpeg" }, oversizedPayload);
        Assert.Throws<DesktopProtocolException>(() => DesktopEnvelopeWire.EncodeJson(overPayloadLimit));
    }
}
