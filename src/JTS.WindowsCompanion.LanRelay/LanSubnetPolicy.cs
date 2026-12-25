using System.Net;
using System.Net.Sockets;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record LanSubnetPolicyOptions
{
    public bool AllowPublicInterfaces { get; init; }
    public int MaxConcurrentConnectionsPerIp { get; init; } = 24;
    public int MaxTotalConcurrentConnections { get; init; } = 128;
    public int MaxConnectionsPerIpPerWindow { get; init; } = 120;
    public int MaxRequestsPerIpPerWindow { get; init; } = 300;
    public int MaxTrackedIpEntries { get; init; } = 512;
    public TimeSpan RateWindow { get; init; } = TimeSpan.FromMinutes(1);

    internal void Validate()
    {
        if (MaxConcurrentConnectionsPerIp is < 1 or > 256
            || MaxTotalConcurrentConnections < MaxConcurrentConnectionsPerIp
            || MaxTotalConcurrentConnections > 2048
            || MaxConnectionsPerIpPerWindow is < 1 or > 10_000
            || MaxRequestsPerIpPerWindow is < 1 or > 50_000
            || MaxTrackedIpEntries is < 4 or > 16_384
            || RateWindow <= TimeSpan.Zero
            || RateWindow > TimeSpan.FromHours(1))
        {
            throw new ArgumentException("Invalid LAN subnet policy bounds.");
        }
    }
}

public sealed class LanConnectionLease : IDisposable
{
    private readonly LanSubnetPolicy _owner;
    private int _disposed;

    internal LanConnectionLease(LanSubnetPolicy owner, IPAddress normalizedAddress)
    {
        _owner = owner;
        NormalizedAddress = normalizedAddress;
    }

    public IPAddress NormalizedAddress { get; }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
            _owner.ReleaseConnection(NormalizedAddress);
    }
}

/// <summary>
/// Enforces private-LAN/loopback IP admission (normalizing IPv4-mapped IPv6 to prevent dual-stack bypass)
/// and bounded per-IP concurrency and rate limits prior to TLS/HTTP processing.
/// </summary>
public sealed class LanSubnetPolicy
{
    private sealed class IpState
    {
        public int ActiveConnections;
        public int WindowConnections;
        public DateTimeOffset ConnectionWindowStart;
        public int WindowRequests;
        public DateTimeOffset RequestWindowStart;
        public DateTimeOffset LastTouchedAt;
    }

    private readonly LanSubnetPolicyOptions _options;
    private readonly TimeProvider _clock;
    private readonly object _gate = new();
    private readonly Dictionary<IPAddress, IpState> _states = [];
    private int _totalActiveConnections;

    public LanSubnetPolicy(LanSubnetPolicyOptions? options = null, TimeProvider? clock = null)
    {
        _options = options ?? new LanSubnetPolicyOptions();
        _options.Validate();
        _clock = clock ?? TimeProvider.System;
    }

    public LanSubnetPolicyOptions Options => _options;

    public static IPAddress Normalize(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);

        if (address.IsIPv4MappedToIPv6)
            return address.MapToIPv4();

        if (address.AddressFamily == AddressFamily.InterNetworkV6 && address.ScopeId != 0)
            return new IPAddress(address.GetAddressBytes());

        return address;
    }

    public static bool IsPrivateLanOrLoopback(IPAddress? address)
    {
        if (address is null)
            return false;

        var normalized = Normalize(address);
        if (normalized.AddressFamily == AddressFamily.InterNetwork)
        {
            Span<byte> b = stackalloc byte[4];
            if (!normalized.TryWriteBytes(b, out var written) || written != 4)
                return false;

            // Reject 0.0.0.0/8, multicast 224.0.0.0/4, broadcast 255.255.255.255
            if (b[0] == 0 || b[0] >= 224)
                return false;

            // Loopback: 127.0.0.0/8
            if (b[0] == 127)
                return true;

            // RFC 1918: 10.0.0.0/8
            if (b[0] == 10)
                return true;

            // RFC 1918: 172.16.0.0/12 (172.16.x.x .. 172.31.x.x)
            if (b[0] == 172 && (b[1] & 0xF0) == 16)
                return true;

            // RFC 1918: 192.168.0.0/16
            if (b[0] == 192 && b[1] == 168)
                return true;

            // RFC 3927 Link-Local: 169.254.0.0/16
            if (b[0] == 169 && b[1] == 254)
                return true;

            return false;
        }

        if (normalized.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (IPAddress.IPv6Loopback.Equals(normalized))
                return true;

            if (IPAddress.IPv6Any.Equals(normalized))
                return false;

            Span<byte> b = stackalloc byte[16];
            if (!normalized.TryWriteBytes(b, out var written) || written != 16)
                return false;

            // Reject deprecated IPv4-compatible IPv6 (0:0:0:0:0:0:w.x.y.z) so ::8.8.8.8 can never bypass filters.
            var firstTwelveZero = true;
            for (var i = 0; i < 12; i++)
            {
                if (b[i] != 0)
                {
                    firstTwelveZero = false;
                    break;
                }
            }
            if (firstTwelveZero)
                return false;

            // RFC 4193 Unique Local Address (ULA): fc00::/7 (0xFC or 0xFD)
            if ((b[0] & 0xFE) == 0xFC)
                return true;

            // IPv6 Link-Local: fe80::/10 (1111 1110 10xx xxxx)
            if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80)
                return true;

            return false;
        }

        return false;
    }

    public bool IsAllowedAddress(IPAddress? address)
    {
        if (address is null)
            return false;

        var normalized = Normalize(address);
        if (IPAddress.Any.Equals(normalized) || IPAddress.IPv6Any.Equals(normalized) || IPAddress.Broadcast.Equals(normalized))
            return false;

        if (_options.AllowPublicInterfaces)
        {
            if (normalized.AddressFamily == AddressFamily.InterNetwork)
            {
                Span<byte> b = stackalloc byte[4];
                return normalized.TryWriteBytes(b, out var written) && written == 4 && b[0] != 0 && b[0] < 224;
            }
            if (normalized.AddressFamily == AddressFamily.InterNetworkV6)
            {
                Span<byte> b = stackalloc byte[16];
                return normalized.TryWriteBytes(b, out var written) && written == 16 && b[0] != 0xFF;
            }
            return false;
        }

        return IsPrivateLanOrLoopback(normalized);
    }

    public bool TryAcquireConnection(IPAddress? remoteAddress, out LanConnectionLease? lease, out string rejectionCode)
    {
        lease = null;
        if (remoteAddress is null || !IsAllowedAddress(remoteAddress))
        {
            rejectionCode = "LAN_SUBNET_FORBIDDEN";
            return false;
        }

        var normalized = Normalize(remoteAddress);
        var now = _clock.GetUtcNow();

        lock (_gate)
        {
            if (_totalActiveConnections >= _options.MaxTotalConcurrentConnections)
            {
                rejectionCode = "LAN_CONNECTION_CAPACITY_EXCEEDED";
                return false;
            }

            if (!TryGetOrCreateStateLocked(normalized, now, out var state))
            {
                rejectionCode = "LAN_IP_TABLE_EXHAUSTED";
                return false;
            }

            if (state.ActiveConnections >= _options.MaxConcurrentConnectionsPerIp)
            {
                rejectionCode = "LAN_IP_CONCURRENCY_EXCEEDED";
                return false;
            }

            if (now - state.ConnectionWindowStart >= _options.RateWindow)
            {
                state.ConnectionWindowStart = now;
                state.WindowConnections = 0;
            }

            if (state.WindowConnections >= _options.MaxConnectionsPerIpPerWindow)
            {
                rejectionCode = "LAN_IP_RATE_LIMITED";
                return false;
            }

            state.WindowConnections++;
            state.ActiveConnections++;
            state.LastTouchedAt = now;
            _totalActiveConnections++;
            rejectionCode = string.Empty;
            lease = new LanConnectionLease(this, normalized);
            return true;
        }
    }

    public bool TryConsumeRequestQuota(IPAddress? remoteAddress)
    {
        if (remoteAddress is null || !IsAllowedAddress(remoteAddress))
            return false;

        var normalized = Normalize(remoteAddress);
        var now = _clock.GetUtcNow();

        lock (_gate)
        {
            if (!TryGetOrCreateStateLocked(normalized, now, out var state))
                return false;

            if (now - state.RequestWindowStart >= _options.RateWindow)
            {
                state.RequestWindowStart = now;
                state.WindowRequests = 0;
            }

            if (state.WindowRequests >= _options.MaxRequestsPerIpPerWindow)
                return false;

            state.WindowRequests++;
            state.LastTouchedAt = now;
            return true;
        }
    }

    internal void ReleaseConnection(IPAddress normalizedAddress)
    {
        lock (_gate)
        {
            if (_totalActiveConnections > 0)
                _totalActiveConnections--;

            if (_states.TryGetValue(normalizedAddress, out var state) && state.ActiveConnections > 0)
            {
                state.ActiveConnections--;
                state.LastTouchedAt = _clock.GetUtcNow();
            }
        }
    }

    private bool TryGetOrCreateStateLocked(IPAddress normalized, DateTimeOffset now, out IpState state)
    {
        if (_states.TryGetValue(normalized, out var existing))
        {
            state = existing;
            return true;
        }

        if (_states.Count >= _options.MaxTrackedIpEntries)
        {
            List<IPAddress>? evict = null;
            foreach (var pair in _states)
            {
                if (pair.Value.ActiveConnections == 0 && now - pair.Value.LastTouchedAt >= _options.RateWindow)
                {
                    evict ??= [];
                    evict.Add(pair.Key);
                }
            }

            if (evict is not null)
            {
                foreach (var key in evict)
                    _states.Remove(key);
            }

            if (_states.Count >= _options.MaxTrackedIpEntries)
            {
                state = null!;
                return false;
            }
        }

        state = new IpState
        {
            ConnectionWindowStart = now,
            RequestWindowStart = now,
            LastTouchedAt = now,
        };
        _states[normalized] = state;
        return true;
    }
}
