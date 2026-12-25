using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace JTS.WindowsCompanion.LanRelay;

internal sealed record LanHttpRequest(
    string Method,
    string RawTarget,
    string Path,
    string HttpVersion,
    IReadOnlyDictionary<string, string> Headers,
    byte[] Body,
    bool KeepAlive);

/// <summary>
/// Bounded byte-accurate HTTP/1.1 reader/writer that never over-reads past WebSocket 101 upgrades.
/// </summary>
internal sealed class LanHttpConnection
{
    private const int MaxHeaderLines = 64;
    private const int ReadScratchSize = 4096;
    private const string WebSocketAcceptGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    private readonly Stream _inner;
    private readonly byte[] _buffer = new byte[LanRelayWire.MaximumHttpHeaderBytes + ReadScratchSize];
    private int _offset;
    private int _count;

    internal LanHttpConnection(Stream inner)
    {
        _inner = inner;
    }

    internal async Task<LanHttpRequest?> ReadRequestAsync(CancellationToken cancellationToken)
    {
        var headerEndIndex = await ReadUntilHeaderTerminatorAsync(cancellationToken).ConfigureAwait(false);
        if (headerEndIndex < 0)
            return null;

        var headerLength = headerEndIndex - _offset;
        var headerText = Encoding.ASCII.GetString(_buffer, _offset, headerLength);
        ConsumeBufferedBytes(headerLength + 4); // include \r\n\r\n

        var lines = headerText.Split("\r\n", StringSplitOptions.None);
        if (lines.Length == 0 || lines.Length > MaxHeaderLines + 1)
            throw new LanRelayException("HTTP_HEADER_COUNT_INVALID", 400);

        var requestLineParts = lines[0].Split(' ');
        if (requestLineParts.Length != 3)
            throw new LanRelayException("HTTP_REQUEST_LINE_INVALID", 400);

        var method = requestLineParts[0];
        var rawTarget = requestLineParts[1];
        var version = requestLineParts[2];

        if (method.Length is 0 or > 16
            || rawTarget.Length is 0 or > 1024
            || !rawTarget.StartsWith('/')
            || rawTarget.Any(char.IsControl)
            || version is not ("HTTP/1.1" or "HTTP/1.0"))
        {
            throw new LanRelayException("HTTP_REQUEST_LINE_INVALID", 400);
        }

        var queryIndex = rawTarget.IndexOf('?', StringComparison.Ordinal);
        var path = queryIndex >= 0 ? rawTarget[..queryIndex] : rawTarget;

        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var contentLengthValues = new List<string>();

        for (var i = 1; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Length == 0)
                continue;

            var colon = line.IndexOf(':', StringComparison.Ordinal);
            if (colon <= 0)
                throw new LanRelayException("HTTP_HEADER_MALFORMED", 400);

            var name = line[..colon];
            if (name.Any(static c => char.IsWhiteSpace(c) || char.IsControl(c)))
                throw new LanRelayException("HTTP_HEADER_MALFORMED", 400);

            var value = line[(colon + 1)..].Trim();
            if (value.Any(static c => c is '\r' or '\n' or '\0'))
                throw new LanRelayException("HTTP_HEADER_MALFORMED", 400);

            if (string.Equals(name, "Content-Length", StringComparison.OrdinalIgnoreCase))
                contentLengthValues.Add(value);

            if (headers.TryGetValue(name, out var existing))
            {
                if (string.Equals(name, "Authorization", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(name, "Host", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(name, "Sec-WebSocket-Key", StringComparison.OrdinalIgnoreCase))
                {
                    throw new LanRelayException("HTTP_DUPLICATE_CRITICAL_HEADER", 400);
                }
                headers[name] = existing + ", " + value;
            }
            else
            {
                headers[name] = value;
            }
        }

        if (string.Equals(version, "HTTP/1.1", StringComparison.Ordinal) && !headers.ContainsKey("Host"))
            throw new LanRelayException("HTTP_HOST_REQUIRED", 400);

        var hasTransferEncoding = headers.TryGetValue("Transfer-Encoding", out var transferEncoding);
        var hasContentLength = contentLengthValues.Count > 0;

        // RFC 9112 Section 6.1: reject messages containing both Transfer-Encoding and Content-Length.
        if (hasTransferEncoding && hasContentLength)
            throw new LanRelayException("HTTP_AMBIGUOUS_FRAMING", 400);

        if (headers.TryGetValue("Expect", out var expectValue))
        {
            if (!string.Equals(expectValue, "100-continue", StringComparison.OrdinalIgnoreCase))
                throw new LanRelayException("HTTP_EXPECTATION_FAILED", 417);

            await WriteRawAsciiAsync("HTTP/1.1 100 Continue\r\n\r\n", cancellationToken).ConfigureAwait(false);
        }

        byte[] body;
        if (hasTransferEncoding)
        {
            if (!string.Equals(transferEncoding, "chunked", StringComparison.OrdinalIgnoreCase))
                throw new LanRelayException("HTTP_TRANSFER_ENCODING_UNSUPPORTED", 501);

            body = await ReadChunkedBodyAsync(cancellationToken).ConfigureAwait(false);
        }
        else if (hasContentLength)
        {
            if (contentLengthValues.Count > 1 && contentLengthValues.Distinct(StringComparer.Ordinal).Count() > 1)
                throw new LanRelayException("HTTP_AMBIGUOUS_CONTENT_LENGTH", 400);

            if (!int.TryParse(contentLengthValues[0], NumberStyles.None, CultureInfo.InvariantCulture, out var contentLength) || contentLength < 0)
                throw new LanRelayException("HTTP_CONTENT_LENGTH_INVALID", 400);

            if (contentLength > LanRelayWire.MaximumHttpBodyBytes)
                throw new LanRelayException("RELAY_REQUEST_TOO_LARGE", 413);

            body = contentLength == 0 ? [] : await ReadExactBytesAsync(contentLength, cancellationToken).ConfigureAwait(false);
        }
        else
        {
            body = [];
        }

        var keepAlive = string.Equals(version, "HTTP/1.1", StringComparison.Ordinal);
        if (headers.TryGetValue("Connection", out var connectionHeader))
        {
            if (HeaderContainsToken(connectionHeader, "close"))
                keepAlive = false;
            else if (HeaderContainsToken(connectionHeader, "keep-alive"))
                keepAlive = true;
        }

        return new LanHttpRequest(method, rawTarget, path, version, headers, body, keepAlive);
    }

    internal async Task WriteJsonResponseAsync(
        int statusCode,
        ReadOnlyMemory<byte> jsonBody,
        bool keepAlive,
        CancellationToken cancellationToken)
    {
        var reason = GetReasonPhrase(statusCode);
        var connectionValue = keepAlive ? "keep-alive" : "close";
        var header = string.Create(
            CultureInfo.InvariantCulture,
            $"HTTP/1.1 {statusCode} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {jsonBody.Length}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: {connectionValue}\r\n\r\n");

        var headerBytes = Encoding.ASCII.GetBytes(header);
        await _inner.WriteAsync(headerBytes, cancellationToken).ConfigureAwait(false);
        if (!jsonBody.IsEmpty)
            await _inner.WriteAsync(jsonBody, cancellationToken).ConfigureAwait(false);
        await _inner.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    internal async Task<Stream> CompleteWebSocketUpgradeAsync(LanHttpRequest request, CancellationToken cancellationToken)
    {
        if (!string.Equals(request.HttpVersion, "HTTP/1.1", StringComparison.Ordinal)
            || !request.Headers.TryGetValue("Upgrade", out var upgrade)
            || !string.Equals(upgrade, "websocket", StringComparison.OrdinalIgnoreCase)
            || !request.Headers.TryGetValue("Connection", out var connection)
            || !HeaderContainsToken(connection, "Upgrade")
            || !request.Headers.TryGetValue("Sec-WebSocket-Version", out var wsVersion)
            || !string.Equals(wsVersion, "13", StringComparison.Ordinal)
            || !request.Headers.TryGetValue("Sec-WebSocket-Key", out var wsKey))
        {
            throw new LanRelayException("RELAY_WEBSOCKET_UPGRADE_REQUIRED", 400);
        }

        byte[] decodedKey;
        try { decodedKey = Convert.FromBase64String(wsKey); }
        catch (FormatException) { throw new LanRelayException("RELAY_WEBSOCKET_KEY_INVALID", 400); }

        if (decodedKey.Length != 16)
            throw new LanRelayException("RELAY_WEBSOCKET_KEY_INVALID", 400);

#pragma warning disable CA5350 // RFC 6455 Section 4.2.2 mandates SHA-1 for Sec-WebSocket-Accept
        var acceptHash = SHA1.HashData(Encoding.ASCII.GetBytes(wsKey + WebSocketAcceptGuid));
#pragma warning restore CA5350
        var acceptValue = Convert.ToBase64String(acceptHash);

        var responseHeader =
            $"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {acceptValue}\r\n\r\n";

        await WriteRawAsciiAsync(responseHeader, cancellationToken).ConfigureAwait(false);
        return DetachStream();
    }

    private Stream DetachStream()
    {
        if (_count == 0)
            return _inner;

        var prefix = new byte[_count];
        Buffer.BlockCopy(_buffer, _offset, prefix, 0, _count);
        _offset = 0;
        _count = 0;
        return new PrefixedStream(prefix, _inner);
    }

    private async Task WriteRawAsciiAsync(string ascii, CancellationToken cancellationToken)
    {
        var bytes = Encoding.ASCII.GetBytes(ascii);
        await _inner.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
        await _inner.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private async Task<int> ReadUntilHeaderTerminatorAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            var found = FindCrlfCrlf(_buffer, _offset, _count);
            if (found >= 0)
                return found;

            if (_count >= LanRelayWire.MaximumHttpHeaderBytes)
                throw new LanRelayException("HTTP_HEADERS_TOO_LARGE", 431);

            CompactBufferIfNeeded();
            var freeOffset = _offset + _count;
            var maxToRead = Math.Min(ReadScratchSize, _buffer.Length - freeOffset);
            var read = await _inner.ReadAsync(_buffer.AsMemory(freeOffset, maxToRead), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (_count == 0)
                    return -1;
                throw new LanRelayException("HTTP_INCOMPLETE_HEADERS", 400);
            }

            _count += read;
        }
    }

    private async Task<byte[]> ReadExactBytesAsync(int length, CancellationToken cancellationToken)
    {
        var output = new byte[length];
        var copied = 0;

        if (_count > 0)
        {
            var take = Math.Min(_count, length);
            Buffer.BlockCopy(_buffer, _offset, output, 0, take);
            ConsumeBufferedBytes(take);
            copied += take;
        }

        while (copied < length)
        {
            var read = await _inner.ReadAsync(output.AsMemory(copied, length - copied), cancellationToken).ConfigureAwait(false);
            if (read == 0)
                throw new LanRelayException("HTTP_UNEXPECTED_EOF", 400);
            copied += read;
        }

        return output;
    }

    private async Task<byte[]> ReadChunkedBodyAsync(CancellationToken cancellationToken)
    {
        using var body = new MemoryStream();
        while (true)
        {
            var sizeLine = await ReadAsciiLineAsync(maxLength: 64, cancellationToken).ConfigureAwait(false);
            var semi = sizeLine.IndexOf(';', StringComparison.Ordinal);
            var hexPart = (semi >= 0 ? sizeLine[..semi] : sizeLine).Trim();
            if (hexPart.Length is 0 or > 8
                || !int.TryParse(hexPart, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var chunkSize)
                || chunkSize < 0)
            {
                throw new LanRelayException("HTTP_CHUNK_SIZE_INVALID", 400);
            }

            if (chunkSize == 0)
            {
                // Drain optional trailers up to empty line, strictly bounded.
                var trailerLines = 0;
                while (true)
                {
                    var trailer = await ReadAsciiLineAsync(maxLength: 512, cancellationToken).ConfigureAwait(false);
                    if (trailer.Length == 0)
                        break;
                    if (++trailerLines > 16)
                        throw new LanRelayException("HTTP_TRAILERS_TOO_LARGE", 400);
                }
                return body.ToArray();
            }

            if (body.Length + chunkSize > LanRelayWire.MaximumHttpBodyBytes)
                throw new LanRelayException("RELAY_REQUEST_TOO_LARGE", 413);

            var chunkBytes = await ReadExactBytesAsync(chunkSize, cancellationToken).ConfigureAwait(false);
            body.Write(chunkBytes, 0, chunkBytes.Length);

            var crlf = await ReadExactBytesAsync(2, cancellationToken).ConfigureAwait(false);
            if (crlf[0] != (byte)'\r' || crlf[1] != (byte)'\n')
                throw new LanRelayException("HTTP_CHUNK_MALFORMED", 400);
        }
    }

    private async Task<string> ReadAsciiLineAsync(int maxLength, CancellationToken cancellationToken)
    {
        while (true)
        {
            var end = FindCrlf(_buffer, _offset, _count);
            if (end >= 0)
            {
                var length = end - _offset;
                if (length > maxLength)
                    throw new LanRelayException("HTTP_LINE_TOO_LONG", 400);
                var line = Encoding.ASCII.GetString(_buffer, _offset, length);
                ConsumeBufferedBytes(length + 2);
                return line;
            }

            if (_count > maxLength + 2)
                throw new LanRelayException("HTTP_LINE_TOO_LONG", 400);

            CompactBufferIfNeeded();
            var freeOffset = _offset + _count;
            var read = await _inner.ReadAsync(_buffer.AsMemory(freeOffset, Math.Min(1024, _buffer.Length - freeOffset)), cancellationToken).ConfigureAwait(false);
            if (read == 0)
                throw new LanRelayException("HTTP_UNEXPECTED_EOF", 400);
            _count += read;
        }
    }

    private void ConsumeBufferedBytes(int count)
    {
        _offset += count;
        _count -= count;
        if (_count == 0)
            _offset = 0;
    }

    private void CompactBufferIfNeeded()
    {
        if (_offset == 0)
            return;
        if (_count > 0)
            Buffer.BlockCopy(_buffer, _offset, _buffer, 0, _count);
        _offset = 0;
    }

    private static int FindCrlfCrlf(byte[] buffer, int offset, int count)
    {
        var limit = offset + count - 4;
        for (var i = offset; i <= limit; i++)
        {
            if (buffer[i] == (byte)'\r'
                && buffer[i + 1] == (byte)'\n'
                && buffer[i + 2] == (byte)'\r'
                && buffer[i + 3] == (byte)'\n')
            {
                return i;
            }
        }
        return -1;
    }

    private static int FindCrlf(byte[] buffer, int offset, int count)
    {
        var limit = offset + count - 2;
        for (var i = offset; i <= limit; i++)
        {
            if (buffer[i] == (byte)'\r' && buffer[i + 1] == (byte)'\n')
                return i;
        }
        return -1;
    }

    internal static bool HeaderContainsToken(string headerValue, string token)
    {
        foreach (var part in headerValue.Split(','))
        {
            if (string.Equals(part.Trim(), token, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static string GetReasonPhrase(int statusCode) => statusCode switch
    {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        417 => "Expectation Failed",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "Error",
    };

    private sealed class PrefixedStream(byte[] prefix, Stream inner) : Stream
    {
        private int _prefixOffset;

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);

        public override int Read(byte[] buffer, int offset, int count)
            => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (buffer.IsEmpty)
                return 0;

            if (_prefixOffset < prefix.Length)
            {
                var take = Math.Min(buffer.Length, prefix.Length - _prefixOffset);
                prefix.AsMemory(_prefixOffset, take).CopyTo(buffer);
                _prefixOffset += take;
                return take;
            }

            return await inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => inner.WriteAsync(buffer, offset, count, cancellationToken);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
                inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
