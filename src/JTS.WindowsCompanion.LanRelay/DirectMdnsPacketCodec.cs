using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record DirectMdnsQuestion(
    string Name,
    ushort Type,
    ushort Class,
    bool UnicastResponseRequested);

public sealed record DirectMdnsParsedQuery(
    ushort TransactionId,
    IReadOnlyList<DirectMdnsQuestion> Questions);

public sealed record DirectMdnsResourceRecord(
    string Name,
    ushort Type,
    ushort Class,
    bool CacheFlush,
    uint TtlSeconds,
    byte[] RData)
{
    public string? TryDecodeDomainTarget()
    {
        return DirectMdnsPacketCodec.TryReadDomainName(RData, 0, out var target, out var next)
            && next == RData.Length
            ? target
            : null;
    }

    public (ushort Priority, ushort Weight, ushort Port, string Target)? TryDecodeSrv()
    {
        if (Type != DirectMdnsPacketCodec.TypeSrv || RData.Length < 7)
            return null;

        var priority = BinaryPrimitives.ReadUInt16BigEndian(RData.AsSpan(0, 2));
        var weight = BinaryPrimitives.ReadUInt16BigEndian(RData.AsSpan(2, 2));
        var port = BinaryPrimitives.ReadUInt16BigEndian(RData.AsSpan(4, 2));
        if (!DirectMdnsPacketCodec.TryReadDomainName(RData, 6, out var target, out var next) || next != RData.Length)
            return null;

        return (priority, weight, port, target);
    }

    public IPAddress? TryDecodeIpv4Address()
        => Type == DirectMdnsPacketCodec.TypeA && RData.Length == 4
            ? new IPAddress(RData)
            : null;

    public IReadOnlyList<string>? TryDecodeTxtStrings()
    {
        if (Type != DirectMdnsPacketCodec.TypeTxt)
            return null;

        var list = new List<string>();
        var offset = 0;
        while (offset < RData.Length)
        {
            int len = RData[offset++];
            if (offset + len > RData.Length)
                return null;

            list.Add(Encoding.UTF8.GetString(RData.AsSpan(offset, len)));
            offset += len;
        }

        return list;
    }
}

public sealed record DirectMdnsParsedResponse(
    ushort TransactionId,
    ushort Flags,
    IReadOnlyList<DirectMdnsResourceRecord> Answers,
    IReadOnlyList<DirectMdnsResourceRecord> Additionals);

public sealed record DirectMdnsServiceAdvertisement(
    string CompanionDeviceId,
    string CompanionSpkiBase64,
    string DisplayName,
    ushort LanPort,
    bool AllowWindows10Tls12,
    string? HostName = null)
{
    public string SanitizedDisplayName { get; } = DirectMdnsPacketCodec.SanitizeTxtDisplayName(DisplayName, CompanionDeviceId);
    public string InstanceLabel { get; } = DirectMdnsPacketCodec.SanitizeInstanceLabel(DisplayName, CompanionDeviceId);
    public string HostLabel { get; } = DirectMdnsPacketCodec.SanitizeHostLabel(HostName ?? DisplayName, CompanionDeviceId);
    public string ServiceInstanceDomain => $"{InstanceLabel}.{DirectMdnsPacketCodec.ServiceTypeDomain}";
    public string HostDomain => $"{HostLabel}.local.";

    public IReadOnlyList<string> BuildTxtEntries() =>
    [
        "v=1",
        $"id={CompanionDeviceId}",
        $"spki={CompanionSpkiBase64}",
        $"name={SanitizedDisplayName}",
        string.Create(CultureInfo.InvariantCulture, $"port={LanPort}"),
        $"tls12={(AllowWindows10Tls12 ? "1" : "0")}",
    ];
}

/// <summary>
/// Pure managed RFC 6762 / RFC 6763 DNS-SD mDNS packet encoder and decoder for <c>_jts-direct._tcp.local.</c>.
/// Supports incoming DNS name compression pointers in multi-question queries (e.g. macOS <c>mDNSResponder</c>),
/// <c>QU</c> unicast-response flags, cache-flush bits on unique records, and <c>TTL = 0</c> goodbye packets.
/// </summary>
public static class DirectMdnsPacketCodec
{
    public const int MdnsPort = 5353;
    public const uint DefaultTtlSeconds = 120;
    public const string DnsSdServicesMetaDomain = "_services._dns-sd._udp.local.";
    public const string ServiceTypeDomain = "_jts-direct._tcp.local.";

    public const ushort TypeA = 1;
    public const ushort TypePtr = 12;
    public const ushort TypeTxt = 16;
    public const ushort TypeSrv = 33;
    public const ushort TypeAny = 255;

    public const ushort ClassIn = 1;
    public const ushort ClassAny = 255;
    public const ushort CacheFlushOrUnicastFlag = 0x8000;
    public const ushort AuthoritativeResponseFlags = 0x8400; // QR=1, AA=1

    public static readonly IPAddress MulticastIpv4Address = IPAddress.Parse("224.0.0.251");

    private const int HeaderBytes = 12;
    private const int MaximumQuestionsPerPacket = 64;
    private const int MaximumCompressionJumps = 16;
    private const int MaximumDomainByteLength = 255;
    private const int MaximumDnsLabelBytes = 63;

    public static string SanitizeTxtDisplayName(string? displayName, string companionDeviceId)
    {
        var fallback = FallbackHostOrDisplayLabel(companionDeviceId);
        if (string.IsNullOrWhiteSpace(displayName))
            return fallback;

        var sb = new StringBuilder(displayName.Length);
        foreach (var rune in displayName.Trim().EnumerateRunes())
        {
            if (Rune.IsControl(rune))
                sb.Append('-');
            else
                sb.Append(rune.ToString());
        }

        var cleaned = sb.ToString().Trim();
        if (cleaned.Length == 0)
            return fallback;

        return TruncateUtf8OnRuneBoundary(cleaned, MaximumDnsLabelBytes);
    }

    public static string SanitizeInstanceLabel(string? displayName, string companionDeviceId)
    {
        var fallback = FallbackHostOrDisplayLabel(companionDeviceId);
        var source = string.IsNullOrWhiteSpace(displayName) ? fallback : displayName.Trim();

        var sb = new StringBuilder(source.Length);
        foreach (var rune in source.EnumerateRunes())
        {
            if (Rune.IsControl(rune) || rune.Value == '.')
                sb.Append('-');
            else
                sb.Append(rune.ToString());
        }

        var cleaned = sb.ToString().Trim();
        if (cleaned.Length == 0)
            return fallback;

        var truncated = TruncateUtf8OnRuneBoundary(cleaned, MaximumDnsLabelBytes).Trim();
        return truncated.Length == 0 ? fallback : truncated;
    }

    public static string SanitizeHostLabel(string? hostName, string companionDeviceId)
    {
        var fallback = FallbackHostLabel(companionDeviceId);
        if (string.IsNullOrWhiteSpace(hostName))
            return fallback;

        var sb = new StringBuilder(Math.Min(hostName.Length, MaximumDnsLabelBytes));
        var previousHyphen = false;
        var hasAlphaNum = false;

        foreach (var ch in hostName.Trim())
        {
            if (ch is >= 'A' and <= 'Z')
            {
                sb.Append((char)(ch - 'A' + 'a'));
                previousHyphen = false;
                hasAlphaNum = true;
            }
            else if (ch is >= 'a' and <= 'z' or >= '0' and <= '9')
            {
                sb.Append(ch);
                previousHyphen = false;
                hasAlphaNum = true;
            }
            else if (!previousHyphen && sb.Length > 0)
            {
                sb.Append('-');
                previousHyphen = true;
            }

            if (sb.Length >= MaximumDnsLabelBytes)
                break;
        }

        while (sb.Length > 0 && sb[^1] == '-')
            sb.Length--;

        return hasAlphaNum && sb.Length > 0 ? sb.ToString() : fallback;
    }

    public static byte[] BuildAnnouncementPacket(
        DirectMdnsServiceAdvertisement service,
        IPAddress interfaceIpv4,
        uint ttlSeconds = DefaultTtlSeconds)
    {
        ValidateServiceAndInterface(service, interfaceIpv4);

        var answers = new List<DirectMdnsResourceRecord>(5);
        if (ttlSeconds > 0)
        {
            // Shared DNS-SD service enumeration meta-record (cache-flush = false).
            answers.Add(CreatePtrRecord(DnsSdServicesMetaDomain, ServiceTypeDomain, DefaultTtlSeconds));
        }

        answers.Add(CreatePtrRecord(ServiceTypeDomain, service.ServiceInstanceDomain, ttlSeconds));
        answers.Add(CreateSrvRecord(service.ServiceInstanceDomain, service.LanPort, service.HostDomain, ttlSeconds));
        answers.Add(CreateTxtRecord(service.ServiceInstanceDomain, service.BuildTxtEntries(), ttlSeconds));
        answers.Add(CreateARecord(service.HostDomain, interfaceIpv4, ttlSeconds));

        return EncodeResponsePacket(transactionId: 0, answers, additionals: []);
    }

    public static byte[] BuildGoodbyePacket(
        DirectMdnsServiceAdvertisement service,
        IPAddress interfaceIpv4)
        => BuildAnnouncementPacket(service, interfaceIpv4, ttlSeconds: 0);

    public static byte[] BuildQueryPacket(
        string questionName,
        ushort qtype = TypePtr,
        bool unicastResponse = false,
        ushort transactionId = 0)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(questionName);

        var writer = new ArrayBufferWriter<byte>(128);
        var header = writer.GetSpan(HeaderBytes);
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0); // standard query
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 1); // QDCOUNT = 1
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[8..10], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[10..12], 0);
        writer.Advance(HeaderBytes);

        WriteDomainName(writer, questionName);
        var tail = writer.GetSpan(4);
        BinaryPrimitives.WriteUInt16BigEndian(tail[0..2], qtype);
        var qclass = (ushort)(ClassIn | (unicastResponse ? CacheFlushOrUnicastFlag : 0));
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..4], qclass);
        writer.Advance(4);

        return writer.WrittenSpan.ToArray();
    }

    public static bool TryParseQuery(ReadOnlySpan<byte> datagram, out DirectMdnsParsedQuery? query)
    {
        query = null;
        if (datagram.Length < HeaderBytes)
            return false;

        var id = BinaryPrimitives.ReadUInt16BigEndian(datagram[0..2]);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(datagram[2..4]);

        // Must be a query (QR == 0) with standard OPCODE == 0.
        if ((flags & 0x8000) != 0 || (flags & 0x7800) != 0)
            return false;

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(datagram[4..6]);
        if (qdCount == 0 || qdCount > MaximumQuestionsPerPacket)
            return false;

        var questions = new List<DirectMdnsQuestion>(qdCount);
        var offset = HeaderBytes;
        for (var i = 0; i < qdCount; i++)
        {
            if (!TryReadDomainName(datagram, offset, out var qname, out offset))
                return false;

            if (offset + 4 > datagram.Length)
                return false;

            var qtype = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(offset, 2));
            var rawClass = BinaryPrimitives.ReadUInt16BigEndian(datagram.Slice(offset + 2, 2));
            offset += 4;

            var unicastRequested = (rawClass & CacheFlushOrUnicastFlag) != 0;
            var qclass = (ushort)(rawClass & ~CacheFlushOrUnicastFlag);
            questions.Add(new DirectMdnsQuestion(qname, qtype, qclass, unicastRequested));
        }

        query = new DirectMdnsParsedQuery(id, questions);
        return true;
    }

    public static bool TryBuildQueryResponse(
        DirectMdnsParsedQuery query,
        DirectMdnsServiceAdvertisement service,
        IPAddress interfaceIpv4,
        out byte[]? unicastResponseBytes,
        out byte[]? multicastResponseBytes,
        uint ttlSeconds = DefaultTtlSeconds,
        ushort responseTransactionIdForUnicast = 0)
    {
        ArgumentNullException.ThrowIfNull(query);
        ValidateServiceAndInterface(service, interfaceIpv4);

        unicastResponseBytes = null;
        multicastResponseBytes = null;

        var unicastAnswers = new List<DirectMdnsResourceRecord>();
        var unicastAdditionals = new List<DirectMdnsResourceRecord>();
        var multicastAnswers = new List<DirectMdnsResourceRecord>();
        var multicastAdditionals = new List<DirectMdnsResourceRecord>();

        foreach (var q in query.Questions)
        {
            if (q.Class is not (ClassIn or ClassAny))
                continue;

            var targetAnswers = q.UnicastResponseRequested ? unicastAnswers : multicastAnswers;
            var targetAdditionals = q.UnicastResponseRequested ? unicastAdditionals : multicastAdditionals;

            if (DomainEquals(q.Name, DnsSdServicesMetaDomain))
            {
                if (q.Type is TypePtr or TypeAny)
                {
                    AddUniqueRecord(targetAnswers, CreatePtrRecord(DnsSdServicesMetaDomain, ServiceTypeDomain, ttlSeconds));
                }
            }
            else if (DomainEquals(q.Name, ServiceTypeDomain))
            {
                if (q.Type is TypePtr or TypeAny)
                {
                    AddUniqueRecord(targetAnswers, CreatePtrRecord(ServiceTypeDomain, service.ServiceInstanceDomain, ttlSeconds));
                    AddUniqueRecord(targetAdditionals, CreateSrvRecord(service.ServiceInstanceDomain, service.LanPort, service.HostDomain, ttlSeconds));
                    AddUniqueRecord(targetAdditionals, CreateTxtRecord(service.ServiceInstanceDomain, service.BuildTxtEntries(), ttlSeconds));
                    AddUniqueRecord(targetAdditionals, CreateARecord(service.HostDomain, interfaceIpv4, ttlSeconds));
                }
            }
            else if (DomainEquals(q.Name, service.ServiceInstanceDomain))
            {
                if (q.Type is TypeSrv or TypeAny)
                {
                    AddUniqueRecord(targetAnswers, CreateSrvRecord(service.ServiceInstanceDomain, service.LanPort, service.HostDomain, ttlSeconds));
                    AddUniqueRecord(targetAdditionals, CreateARecord(service.HostDomain, interfaceIpv4, ttlSeconds));
                }

                if (q.Type is TypeTxt or TypeAny)
                {
                    AddUniqueRecord(targetAnswers, CreateTxtRecord(service.ServiceInstanceDomain, service.BuildTxtEntries(), ttlSeconds));
                }
            }
            else if (DomainEquals(q.Name, service.HostDomain))
            {
                if (q.Type is TypeA or TypeAny)
                {
                    AddUniqueRecord(targetAnswers, CreateARecord(service.HostDomain, interfaceIpv4, ttlSeconds));
                }
            }
        }

        PruneDuplicateAdditionals(unicastAnswers, unicastAdditionals);
        PruneDuplicateAdditionals(multicastAnswers, multicastAdditionals);

        if (unicastAnswers.Count > 0)
            unicastResponseBytes = EncodeResponsePacket(responseTransactionIdForUnicast, unicastAnswers, unicastAdditionals);

        if (multicastAnswers.Count > 0)
            multicastResponseBytes = EncodeResponsePacket(0, multicastAnswers, multicastAdditionals);

        return unicastResponseBytes is not null || multicastResponseBytes is not null;
    }

    public static bool TryParseResponse(ReadOnlySpan<byte> datagram, out DirectMdnsParsedResponse? response)
    {
        response = null;
        if (datagram.Length < HeaderBytes)
            return false;

        var id = BinaryPrimitives.ReadUInt16BigEndian(datagram[0..2]);
        var flags = BinaryPrimitives.ReadUInt16BigEndian(datagram[2..4]);
        if ((flags & 0x8000) == 0)
            return false;

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(datagram[4..6]);
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(datagram[6..8]);
        var nsCount = BinaryPrimitives.ReadUInt16BigEndian(datagram[8..10]);
        var arCount = BinaryPrimitives.ReadUInt16BigEndian(datagram[10..12]);

        var offset = HeaderBytes;
        for (var i = 0; i < qdCount; i++)
        {
            if (!TryReadDomainName(datagram, offset, out _, out offset) || offset + 4 > datagram.Length)
                return false;
            offset += 4;
        }

        var answers = new List<DirectMdnsResourceRecord>(anCount);
        for (var i = 0; i < anCount; i++)
        {
            if (!TryReadResourceRecord(datagram, ref offset, out var record))
                return false;
            answers.Add(record!);
        }

        for (var i = 0; i < nsCount; i++)
        {
            if (!TryReadResourceRecord(datagram, ref offset, out _))
                return false;
        }

        var additionals = new List<DirectMdnsResourceRecord>(arCount);
        for (var i = 0; i < arCount; i++)
        {
            if (!TryReadResourceRecord(datagram, ref offset, out var record))
                return false;
            additionals.Add(record!);
        }

        response = new DirectMdnsParsedResponse(id, flags, answers, additionals);
        return true;
    }

    public static bool TryReadDomainName(ReadOnlySpan<byte> packet, int startOffset, out string domainName, out int nextOffset)
    {
        domainName = string.Empty;
        nextOffset = startOffset;

        if ((uint)startOffset >= (uint)packet.Length)
            return false;

        var labels = new List<string>(6);
        var current = startOffset;
        var jumped = false;
        var jumpCount = 0;
        var totalDecodedBytes = 0;

        while (true)
        {
            if ((uint)current >= (uint)packet.Length)
                return false;

            var lenOrPtr = packet[current];
            if (lenOrPtr == 0)
            {
                current++;
                if (!jumped)
                    nextOffset = current;
                break;
            }

            var prefixBits = lenOrPtr & 0xC0;
            if (prefixBits == 0xC0)
            {
                if (current + 1 >= packet.Length)
                    return false;

                var pointerTarget = ((lenOrPtr & 0x3F) << 8) | packet[current + 1];
                if (pointerTarget >= packet.Length || pointerTarget == current)
                    return false;

                if (!jumped)
                {
                    nextOffset = current + 2;
                    jumped = true;
                }

                if (++jumpCount > MaximumCompressionJumps)
                    return false;

                current = pointerTarget;
                continue;
            }

            if (prefixBits != 0 || lenOrPtr > MaximumDnsLabelBytes)
                return false;

            current++;
            if (current + lenOrPtr > packet.Length)
                return false;

            totalDecodedBytes += lenOrPtr + 1;
            if (totalDecodedBytes > MaximumDomainByteLength)
                return false;

            string label;
            try
            {
                label = Encoding.UTF8.GetString(packet.Slice(current, lenOrPtr));
            }
            catch (DecoderFallbackException)
            {
                return false;
            }

            labels.Add(label);
            current += lenOrPtr;
        }

        domainName = labels.Count == 0 ? "." : string.Join('.', labels) + ".";
        return true;
    }

    internal static byte[] EncodeResponsePacket(
        ushort transactionId,
        IReadOnlyList<DirectMdnsResourceRecord> answers,
        IReadOnlyList<DirectMdnsResourceRecord> additionals)
    {
        var writer = new ArrayBufferWriter<byte>(512);
        var header = writer.GetSpan(HeaderBytes);
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], transactionId);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], AuthoritativeResponseFlags);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 0); // QDCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], checked((ushort)answers.Count));
        BinaryPrimitives.WriteUInt16BigEndian(header[8..10], 0); // NSCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(header[10..12], checked((ushort)additionals.Count));
        writer.Advance(HeaderBytes);

        foreach (var rr in answers)
            WriteResourceRecord(writer, rr);

        foreach (var rr in additionals)
            WriteResourceRecord(writer, rr);

        return writer.WrittenSpan.ToArray();
    }

    private static DirectMdnsResourceRecord CreatePtrRecord(string ownerDomain, string targetDomain, uint ttlSeconds)
    {
        var rdataWriter = new ArrayBufferWriter<byte>(128);
        WriteDomainName(rdataWriter, targetDomain);
        return new DirectMdnsResourceRecord(
            NormalizeDomain(ownerDomain),
            TypePtr,
            ClassIn,
            CacheFlush: false, // PTR records are shared DNS-SD sets (cache-flush MUST NOT be set).
            ttlSeconds,
            rdataWriter.WrittenSpan.ToArray());
    }

    private static DirectMdnsResourceRecord CreateSrvRecord(string ownerDomain, ushort port, string targetHostDomain, uint ttlSeconds)
    {
        var rdataWriter = new ArrayBufferWriter<byte>(128);
        var fixedFields = rdataWriter.GetSpan(6);
        BinaryPrimitives.WriteUInt16BigEndian(fixedFields[0..2], 0); // priority = 0
        BinaryPrimitives.WriteUInt16BigEndian(fixedFields[2..4], 0); // weight = 0
        BinaryPrimitives.WriteUInt16BigEndian(fixedFields[4..6], port);
        rdataWriter.Advance(6);
        WriteDomainName(rdataWriter, targetHostDomain);

        return new DirectMdnsResourceRecord(
            NormalizeDomain(ownerDomain),
            TypeSrv,
            ClassIn,
            CacheFlush: true,
            ttlSeconds,
            rdataWriter.WrittenSpan.ToArray());
    }

    private static DirectMdnsResourceRecord CreateTxtRecord(string ownerDomain, IReadOnlyList<string> entries, uint ttlSeconds)
    {
        var rdataWriter = new ArrayBufferWriter<byte>(384);
        foreach (var entry in entries)
        {
            var bytes = Encoding.UTF8.GetBytes(entry);
            if (bytes.Length > 255)
                throw new LanRelayException("DIRECT_MDNS_TXT_TOO_LARGE", 400);

            var span = rdataWriter.GetSpan(1 + bytes.Length);
            span[0] = (byte)bytes.Length;
            bytes.CopyTo(span[1..]);
            rdataWriter.Advance(1 + bytes.Length);
        }

        return new DirectMdnsResourceRecord(
            NormalizeDomain(ownerDomain),
            TypeTxt,
            ClassIn,
            CacheFlush: true,
            ttlSeconds,
            rdataWriter.WrittenSpan.ToArray());
    }

    private static DirectMdnsResourceRecord CreateARecord(string hostDomain, IPAddress ipv4, uint ttlSeconds)
    {
        var addrBytes = ipv4.GetAddressBytes();
        if (addrBytes.Length != 4)
            throw new ArgumentException("An IPv4 address is required for an mDNS A record.", nameof(ipv4));

        return new DirectMdnsResourceRecord(
            NormalizeDomain(hostDomain),
            TypeA,
            ClassIn,
            CacheFlush: true,
            ttlSeconds,
            addrBytes);
    }

    private static void WriteResourceRecord(IBufferWriter<byte> writer, DirectMdnsResourceRecord record)
    {
        WriteDomainName(writer, record.Name);
        var meta = writer.GetSpan(10 + record.RData.Length);
        BinaryPrimitives.WriteUInt16BigEndian(meta[0..2], record.Type);
        var wireClass = (ushort)(record.Class | (record.CacheFlush ? CacheFlushOrUnicastFlag : 0));
        BinaryPrimitives.WriteUInt16BigEndian(meta[2..4], wireClass);
        BinaryPrimitives.WriteUInt32BigEndian(meta[4..8], record.TtlSeconds);
        BinaryPrimitives.WriteUInt16BigEndian(meta[8..10], checked((ushort)record.RData.Length));
        record.RData.CopyTo(meta[10..]);
        writer.Advance(10 + record.RData.Length);
    }

    private static bool TryReadResourceRecord(ReadOnlySpan<byte> packet, ref int offset, out DirectMdnsResourceRecord? record)
    {
        record = null;
        if (!TryReadDomainName(packet, offset, out var name, out offset))
            return false;

        if (offset + 10 > packet.Length)
            return false;

        var type = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset, 2));
        var rawClass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 2, 2));
        var ttl = BinaryPrimitives.ReadUInt32BigEndian(packet.Slice(offset + 4, 4));
        var rdLength = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(offset + 8, 2));
        offset += 10;

        if (offset + rdLength > packet.Length)
            return false;

        var rdata = packet.Slice(offset, rdLength).ToArray();
        offset += rdLength;

        var cacheFlush = (rawClass & CacheFlushOrUnicastFlag) != 0;
        var rrClass = (ushort)(rawClass & ~CacheFlushOrUnicastFlag);
        record = new DirectMdnsResourceRecord(name, type, rrClass, cacheFlush, ttl, rdata);
        return true;
    }

    internal static void WriteDomainName(IBufferWriter<byte> writer, string domainName)
    {
        var trimmed = domainName.Trim().TrimEnd('.');
        if (trimmed.Length == 0)
        {
            var root = writer.GetSpan(1);
            root[0] = 0;
            writer.Advance(1);
            return;
        }

        var totalBytes = 1;
        foreach (var label in trimmed.Split('.'))
        {
            var utf8 = Encoding.UTF8.GetBytes(label);
            if (utf8.Length is < 1 or > MaximumDnsLabelBytes)
                throw new LanRelayException("DIRECT_MDNS_LABEL_INVALID", 400);

            totalBytes += 1 + utf8.Length;
            if (totalBytes > MaximumDomainByteLength)
                throw new LanRelayException("DIRECT_MDNS_NAME_TOO_LONG", 400);

            var span = writer.GetSpan(1 + utf8.Length);
            span[0] = (byte)utf8.Length;
            utf8.CopyTo(span[1..]);
            writer.Advance(1 + utf8.Length);
        }

        var zero = writer.GetSpan(1);
        zero[0] = 0;
        writer.Advance(1);
    }

    private static void AddUniqueRecord(List<DirectMdnsResourceRecord> list, DirectMdnsResourceRecord candidate)
    {
        foreach (var existing in list)
        {
            if (existing.Type == candidate.Type
                && DomainEquals(existing.Name, candidate.Name)
                && existing.RData.AsSpan().SequenceEqual(candidate.RData))
            {
                return;
            }
        }

        list.Add(candidate);
    }

    private static void PruneDuplicateAdditionals(
        List<DirectMdnsResourceRecord> answers,
        List<DirectMdnsResourceRecord> additionals)
    {
        additionals.RemoveAll(add => answers.Any(ans =>
            ans.Type == add.Type
            && DomainEquals(ans.Name, add.Name)
            && ans.RData.AsSpan().SequenceEqual(add.RData)));
    }

    private static void ValidateServiceAndInterface(DirectMdnsServiceAdvertisement service, IPAddress interfaceIpv4)
    {
        ArgumentNullException.ThrowIfNull(service);
        ArgumentNullException.ThrowIfNull(interfaceIpv4);
        if (interfaceIpv4.AddressFamily != AddressFamily.InterNetwork)
            throw new ArgumentException("mDNS A record requires an IPv4 interface address.", nameof(interfaceIpv4));
        if (!LanRelayWire.IsDeviceId(service.CompanionDeviceId))
            throw new LanRelayException("DIRECT_MDNS_DEVICE_ID_INVALID", 400);
        if (service.LanPort == 0)
            throw new LanRelayException("DIRECT_MDNS_PORT_INVALID", 400);
    }

    private static bool DomainEquals(string a, string b)
        => string.Equals(NormalizeDomain(a), NormalizeDomain(b), StringComparison.OrdinalIgnoreCase);

    private static string NormalizeDomain(string domain)
    {
        var trimmed = domain.Trim();
        return trimmed.EndsWith('.') ? trimmed : trimmed + ".";
    }

    private static string TruncateUtf8OnRuneBoundary(string input, int maxUtf8Bytes)
    {
        if (Encoding.UTF8.GetByteCount(input) <= maxUtf8Bytes)
            return input;

        var sb = new StringBuilder();
        var usedBytes = 0;
        foreach (var rune in input.EnumerateRunes())
        {
            var runeBytes = rune.Utf8SequenceLength;
            if (usedBytes + runeBytes > maxUtf8Bytes)
                break;

            sb.Append(rune.ToString());
            usedBytes += runeBytes;
        }

        return sb.ToString();
    }

    private static string FallbackHostLabel(string companionDeviceId)
    {
        var prefix = !string.IsNullOrWhiteSpace(companionDeviceId) && companionDeviceId.Length >= 8
            ? companionDeviceId[..8].ToLowerInvariant()
            : "windows";
        return $"jts-{prefix}";
    }

    private static string FallbackHostOrDisplayLabel(string companionDeviceId)
    {
        var machine = Environment.MachineName?.Trim();
        if (!string.IsNullOrWhiteSpace(machine))
        {
            var clean = new StringBuilder();
            foreach (var rune in machine.EnumerateRunes())
            {
                if (!Rune.IsControl(rune) && rune.Value != '.')
                    clean.Append(rune.ToString());
            }

            var truncated = TruncateUtf8OnRuneBoundary(clean.ToString().Trim(), MaximumDnsLabelBytes);
            if (truncated.Length > 0)
                return truncated;
        }

        return FallbackHostLabel(companionDeviceId);
    }
}
