using System.Net;
using Xunit;

namespace JTS.WindowsCompanion.LanRelay.Tests;

public sealed class LanSubnetPolicyTests
{
    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("127.255.255.254", true)]
    [InlineData("::1", true)]
    [InlineData("10.0.0.1", true)]
    [InlineData("10.255.255.254", true)]
    [InlineData("172.16.0.1", true)]
    [InlineData("172.31.255.254", true)]
    [InlineData("192.168.0.1", true)]
    [InlineData("192.168.254.99", true)]
    [InlineData("169.254.12.34", true)]
    [InlineData("fc00::1", true)]
    [InlineData("fd12:3456:789a::42", true)]
    [InlineData("fe80::1", true)]
    [InlineData("febf:ffff::1", true)]
    [InlineData("::ffff:192.168.1.25", true)]
    [InlineData("::ffff:10.1.2.3", true)]
    [InlineData("::ffff:127.0.0.1", true)]
    [InlineData("8.8.8.8", false)]
    [InlineData("1.1.1.1", false)]
    [InlineData("::ffff:8.8.8.8", false)]
    [InlineData("::ffff:172.32.0.1", false)]
    [InlineData("172.15.255.255", false)]
    [InlineData("172.32.0.0", false)]
    [InlineData("192.167.255.255", false)]
    [InlineData("192.169.0.1", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("0.0.0.0", false)]
    [InlineData("::", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("ff02::1", false)]
    [InlineData("2001:4860:4860::8888", false)]
    [InlineData("fec0::1", false)]
    [InlineData("fe00::1", false)]
    public void DefaultPolicyAllowsOnlyPrivateLinkLocalUlaAndLoopback(string ipText, bool expectedAllowed)
    {
        var policy = new LanSubnetPolicy();
        var ip = IPAddress.Parse(ipText);
        Assert.Equal(expectedAllowed, policy.IsAllowedAddress(ip));
    }

    [Fact]
    public void DeprecatedIpv4CompatibleIpv6CannotBypassFilter()
    {
        var policy = new LanSubnetPolicy();
        // 0:0:0:0:0:0:8.8.8.8 (deprecated IPv4-compatible IPv6)
        var compatPublic = new IPAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8]);
        var compatPrivate = new IPAddress([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1]);

        Assert.False(policy.IsAllowedAddress(compatPublic));
        Assert.False(policy.IsAllowedAddress(compatPrivate));
    }

    [Fact]
    public void Ipv4MappedIpv6NormalizesIntoSameRateAndConcurrencyBucketAsIpv4()
    {
        var clock = new FakeTimeProvider();
        var policy = new LanSubnetPolicy(new LanSubnetPolicyOptions
        {
            MaxConcurrentConnectionsPerIp = 2,
            MaxTotalConcurrentConnections = 8,
            MaxConnectionsPerIpPerWindow = 3,
            RateWindow = TimeSpan.FromMinutes(1),
        }, clock);

        var ipv4 = IPAddress.Parse("192.168.10.50");
        var mapped = IPAddress.Parse("::ffff:192.168.10.50");

        Assert.True(policy.TryAcquireConnection(ipv4, out var lease1, out _));
        Assert.True(policy.TryAcquireConnection(mapped, out var lease2, out _));

        // 3rd concurrent connection from same logical IP (via IPv4-mapped IPv6) must hit concurrency limit of 2!
        Assert.False(policy.TryAcquireConnection(mapped, out var blockedConcurrency, out var concurrencyReason));
        Assert.Null(blockedConcurrency);
        Assert.Equal("LAN_IP_CONCURRENCY_EXCEEDED", concurrencyReason);

        lease1!.Dispose();

        // 3rd connection in window now succeeds after releasing lease1
        Assert.True(policy.TryAcquireConnection(ipv4, out var lease3, out _));
        lease2!.Dispose();
        lease3!.Dispose();

        // 4th connection attempt in the same 1-minute window hits rate limit of 3
        Assert.False(policy.TryAcquireConnection(mapped, out var blockedRate, out var rateReason));
        Assert.Null(blockedRate);
        Assert.Equal("LAN_IP_RATE_LIMITED", rateReason);

        // Advancing past rate window resets quota
        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.True(policy.TryAcquireConnection(ipv4, out var leaseAfterReset, out _));
        leaseAfterReset!.Dispose();
    }

    [Fact]
    public void BoundedIpTableEvictsIdleExpiredEntriesAndFailsClosedWhenSaturated()
    {
        var clock = new FakeTimeProvider();
        var policy = new LanSubnetPolicy(new LanSubnetPolicyOptions
        {
            MaxConcurrentConnectionsPerIp = 2,
            MaxTotalConcurrentConnections = 16,
            MaxTrackedIpEntries = 4,
            RateWindow = TimeSpan.FromMinutes(1),
        }, clock);

        for (var i = 1; i <= 4; i++)
        {
            Assert.True(policy.TryAcquireConnection(IPAddress.Parse($"192.168.1.{i}"), out var lease, out _));
            lease!.Dispose();
        }

        // 5th distinct IP within active window fails closed when table is bounded to 4
        Assert.False(policy.TryAcquireConnection(IPAddress.Parse("192.168.1.5"), out _, out var reason));
        Assert.Equal("LAN_IP_TABLE_EXHAUSTED", reason);

        // After window expires, idle entries are evicted so new IP succeeds
        clock.Advance(TimeSpan.FromSeconds(61));
        Assert.True(policy.TryAcquireConnection(IPAddress.Parse("192.168.1.5"), out var lease5, out _));
        lease5!.Dispose();
    }
}
