using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record DirectMdnsAdvertiserOptions
{
    public required string CompanionDeviceId { get; init; }
    public required string CompanionSpkiBase64 { get; init; }
    public ushort LanPort { get; init; } = DirectCompanionLimits.DefaultPort;
    public string? DisplayName { get; init; }
    public string? HostName { get; init; }
    public bool AllowWindows10Tls12 { get; init; }
    public IPAddress? FilterBindAddress { get; init; }
    public int MdnsPort { get; init; } = DirectMdnsPacketCodec.MdnsPort;
    public uint TtlSeconds { get; init; } = DirectMdnsPacketCodec.DefaultTtlSeconds;
    public TimeSpan PeriodicAnnounceInterval { get; init; } = TimeSpan.FromSeconds(45);
    public TimeSpan InterfaceRescanInterval { get; init; } = TimeSpan.FromSeconds(30);
    public Func<IReadOnlyList<IPAddress>>? InterfaceAddressesProvider { get; init; }
}

/// <summary>
/// Pure managed RFC 6762 / RFC 6763 DNS-SD mDNS responder for <c>_jts-direct._tcp.local.</c> over UDP <c>5353</c>.
/// Binds non-exclusive <c>SO_REUSEADDR</c> sockets per active private-LAN IPv4 interface so it coexists cleanly with
/// Windows <c>Dnscache</c>, Chrome, and Bonjour, auto-recovers across Wi-Fi reconnects every 30s, announces at
/// <c>0ms</c>, <c>+1000ms</c>, <c>+3000ms</c>, and every <c>45s</c>, answers <c>PTR</c>/<c>SRV</c>/<c>TXT</c>/<c>A</c>/<c>ANY</c>
/// queries (<c>QU</c> unicast or multicast), and emits <c>TTL = 0</c> goodbye packets on clean stop.
/// </summary>
public sealed class DirectMdnsAdvertiser : IDisposable, IAsyncDisposable
{
    private const int MaximumUdpDatagramBytes = 9000;

    private sealed class InterfaceBinding : IDisposable
    {
        public IPAddress Address { get; }
        public Socket Socket { get; }
        public CancellationTokenSource ReceiveCts { get; }
        public Task? ReceiveTask { get; set; }
        private int _disposed;

        public InterfaceBinding(IPAddress address, Socket socket, CancellationToken parentToken)
        {
            Address = address;
            Socket = socket;
            ReceiveCts = CancellationTokenSource.CreateLinkedTokenSource(parentToken);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            try { ReceiveCts.Cancel(); } catch { }
            try { Socket.Dispose(); } catch { }
            ReceiveCts.Dispose();
        }
    }

    private readonly DirectMdnsAdvertiserOptions _options;
    private readonly IPEndPoint _multicastEndpoint;
    private readonly object _gate = new();
    private readonly Dictionary<IPAddress, InterfaceBinding> _bindings = [];
    private readonly CancellationTokenSource _stopCts = new();

    private volatile DirectMdnsServiceAdvertisement _advertisement;
    private Task? _backgroundLoopTask;
    private bool _started;
    private int _disposed;

    public DirectMdnsAdvertiser(DirectMdnsAdvertiserOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!LanRelayWire.IsDeviceId(options.CompanionDeviceId))
            throw new LanRelayException("DIRECT_MDNS_DEVICE_ID_INVALID", 400);

        var derivedId = DirectPairingInvitation.ValidateCanonicalP256Spki(options.CompanionSpkiBase64, "DIRECT_MDNS_SPKI_INVALID");
        if (!string.Equals(derivedId, options.CompanionDeviceId, StringComparison.Ordinal))
            throw new LanRelayException("DIRECT_MDNS_SPKI_MISMATCH", 400);

        if (options.LanPort == 0)
            throw new ArgumentOutOfRangeException(nameof(options), "LanPort must be 1..65535.");
        if (options.MdnsPort is < 1 or > 65535)
            throw new ArgumentOutOfRangeException(nameof(options), "MdnsPort must be 1..65535.");
        if (options.TtlSeconds == 0)
            throw new ArgumentOutOfRangeException(nameof(options), "TtlSeconds must be >= 1.");

        _options = options;
        _multicastEndpoint = new IPEndPoint(DirectMdnsPacketCodec.MulticastIpv4Address, options.MdnsPort);
        var displayName = string.IsNullOrWhiteSpace(options.DisplayName) ? Environment.MachineName : options.DisplayName.Trim();
        var hostName = string.IsNullOrWhiteSpace(options.HostName) ? Environment.MachineName : options.HostName.Trim();
        _advertisement = new DirectMdnsServiceAdvertisement(
            options.CompanionDeviceId,
            options.CompanionSpkiBase64,
            displayName,
            options.LanPort,
            options.AllowWindows10Tls12,
            hostName);
    }

    public DirectMdnsServiceAdvertisement CurrentAdvertisement => _advertisement;

    public IReadOnlyList<IPAddress> ActiveInterfaceAddresses
    {
        get
        {
            lock (_gate)
            {
                return [.. _bindings.Keys];
            }
        }
    }

    public void SetAllowWindows10Tls12(bool allowWindows10Tls12)
    {
        var current = _advertisement;
        if (current.AllowWindows10Tls12 == allowWindows10Tls12)
            return;

        _advertisement = current with { AllowWindows10Tls12 = allowWindows10Tls12 };
        if (_started && Volatile.Read(ref _disposed) == 0)
        {
            _ = Task.Run(() => BroadcastAnnouncementAsync(ttlSeconds: _options.TtlSeconds), CancellationToken.None);
        }
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        lock (_gate)
        {
            if (_started)
                throw new InvalidOperationException("DirectMdnsAdvertiser is already started.");
            _started = true;
        }

        ReconcileInterfaces(announceNewInterfaces: false);
        _backgroundLoopTask = Task.Run(() => RunLifecycleLoopAsync(_stopCts.Token), CancellationToken.None);
    }

    public async Task StopAsync()
    {
        InterfaceBinding[] snapshot;
        Task? lifecycleTask;
        lock (_gate)
        {
            if (!_started)
                return;
            _started = false;
            snapshot = [.. _bindings.Values];
            _bindings.Clear();
            lifecycleTask = _backgroundLoopTask;
            _backgroundLoopTask = null;
        }

        // Emit TTL=0 goodbye packet on every bound interface BEFORE cancelling sockets.
        var ad = _advertisement;
        foreach (var binding in snapshot)
        {
            try
            {
                var goodbye = DirectMdnsPacketCodec.BuildGoodbyePacket(ad, binding.Address);
                _ = await binding.Socket.SendToAsync(goodbye, SocketFlags.None, _multicastEndpoint).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort goodbye multicast on shutdown.
            }
        }

        try { await _stopCts.CancelAsync().ConfigureAwait(false); } catch { }

        foreach (var binding in snapshot)
            binding.Dispose();

        foreach (var binding in snapshot)
        {
            if (binding.ReceiveTask is not null)
            {
                try { await binding.ReceiveTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
                catch { }
            }
        }

        if (lifecycleTask is not null)
        {
            try { await lifecycleTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch { }
        }
    }

    public static IReadOnlyList<IPAddress> DiscoverEligiblePrivateLanIpv4Interfaces(IPAddress? filterBindAddress = null)
    {
        if (filterBindAddress is not null)
        {
            var normalizedBind = LanSubnetPolicy.Normalize(filterBindAddress);
            if (!IPAddress.Any.Equals(normalizedBind) && !IPAddress.IPv6Any.Equals(normalizedBind))
            {
                // Explicit loopback bind (e.g. 127.0.0.1 in unit tests) must not advertise onto physical LAN NICs.
                if (normalizedBind.AddressFamily != AddressFamily.InterNetwork
                    || IPAddress.IsLoopback(normalizedBind)
                    || !LanSubnetPolicy.IsPrivateLanOrLoopback(normalizedBind))
                {
                    return [];
                }

                return EnumerateActivePrivateNonLoopbackIpv4()
                    .Where(ip => ip.Equals(normalizedBind))
                    .ToArray();
            }
        }

        return EnumerateActivePrivateNonLoopbackIpv4();
    }

    private static IReadOnlyList<IPAddress> EnumerateActivePrivateNonLoopbackIpv4()
    {
        try
        {
            var results = new List<IPAddress>();
            var seen = new HashSet<IPAddress>();

            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel
                    || !nic.SupportsMulticast)
                {
                    continue;
                }

                IPInterfaceProperties props;
                try
                {
                    props = nic.GetIPProperties();
                }
                catch (NetworkInformationException)
                {
                    continue;
                }

                foreach (var unicast in props.UnicastAddresses)
                {
                    var addr = unicast.Address;
                    if (addr.AddressFamily == AddressFamily.InterNetwork
                        && !IPAddress.IsLoopback(addr)
                        && LanSubnetPolicy.IsPrivateLanOrLoopback(addr)
                        && seen.Add(addr))
                    {
                        results.Add(addr);
                    }
                }
            }

            return results;
        }
        catch (NetworkInformationException)
        {
            return [];
        }
    }

    private async Task RunLifecycleLoopAsync(CancellationToken cancellationToken)
    {
        try
        {
            // Initial RFC 6762 §8.3 announcement burst: 0ms, +1000ms, +3000ms (i.e. +2000ms after the 1000ms one).
            await BroadcastAnnouncementAsync(_options.TtlSeconds).ConfigureAwait(false);

            await Task.Delay(TimeSpan.FromMilliseconds(1000), cancellationToken).ConfigureAwait(false);
            await BroadcastAnnouncementAsync(_options.TtlSeconds).ConfigureAwait(false);

            await Task.Delay(TimeSpan.FromMilliseconds(2000), cancellationToken).ConfigureAwait(false);
            await BroadcastAnnouncementAsync(_options.TtlSeconds).ConfigureAwait(false);

            var nextAnnounceAt = DateTimeOffset.UtcNow + _options.PeriodicAnnounceInterval;
            var nextRescanAt = DateTimeOffset.UtcNow + _options.InterfaceRescanInterval;

            while (!cancellationToken.IsCancellationRequested)
            {
                var now = DateTimeOffset.UtcNow;
                var nextWake = nextAnnounceAt < nextRescanAt ? nextAnnounceAt : nextRescanAt;
                var wait = nextWake - now;
                if (wait > TimeSpan.Zero)
                    await Task.Delay(wait, cancellationToken).ConfigureAwait(false);

                now = DateTimeOffset.UtcNow;
                if (now >= nextRescanAt)
                {
                    ReconcileInterfaces(announceNewInterfaces: true);
                    nextRescanAt = now + _options.InterfaceRescanInterval;
                }

                if (now >= nextAnnounceAt)
                {
                    await BroadcastAnnouncementAsync(_options.TtlSeconds).ConfigureAwait(false);
                    nextAnnounceAt = DateTimeOffset.UtcNow + _options.PeriodicAnnounceInterval;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
        }
    }

    private void ReconcileInterfaces(bool announceNewInterfaces)
    {
        if (Volatile.Read(ref _disposed) != 0)
            return;

        IReadOnlyList<IPAddress> desiredList;
        try
        {
            desiredList = _options.InterfaceAddressesProvider is not null
                ? _options.InterfaceAddressesProvider()
                : DiscoverEligiblePrivateLanIpv4Interfaces(_options.FilterBindAddress);
        }
        catch
        {
            return;
        }

        var desiredSet = desiredList
            .Where(static ip => ip is not null && ip.AddressFamily == AddressFamily.InterNetwork)
            .ToHashSet();

        var toDispose = new List<InterfaceBinding>();
        var newlyAdded = new List<InterfaceBinding>();

        lock (_gate)
        {
            if (!_started || Volatile.Read(ref _disposed) != 0)
                return;

            foreach (var existingIp in _bindings.Keys.ToArray())
            {
                if (!desiredSet.Contains(existingIp))
                {
                    if (_bindings.Remove(existingIp, out var stale))
                        toDispose.Add(stale);
                }
            }

            foreach (var ip in desiredSet)
            {
                if (_bindings.ContainsKey(ip))
                    continue;

                if (TryCreateInterfaceSocket(ip, _options.MdnsPort, out var socket))
                {
                    var binding = new InterfaceBinding(ip, socket!, _stopCts.Token);
                    binding.ReceiveTask = Task.Run(() => ReceiveLoopAsync(binding), CancellationToken.None);
                    _bindings[ip] = binding;
                    newlyAdded.Add(binding);
                }
            }
        }

        foreach (var stale in toDispose)
            stale.Dispose();

        if (announceNewInterfaces && newlyAdded.Count > 0)
        {
            var ad = _advertisement;
            foreach (var added in newlyAdded)
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var pkt = DirectMdnsPacketCodec.BuildAnnouncementPacket(ad, added.Address, _options.TtlSeconds);
                        _ = await added.Socket.SendToAsync(pkt, SocketFlags.None, _multicastEndpoint, added.ReceiveCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                    }
                }, CancellationToken.None);
            }
        }
    }

    private static bool TryCreateInterfaceSocket(IPAddress interfaceIpv4, int mdnsPort, out Socket? createdSocket)
    {
        createdSocket = null;
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        try
        {
            socket.ExclusiveAddressUse = false;
            socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
            socket.Bind(new IPEndPoint(interfaceIpv4, mdnsPort));

            socket.SetSocketOption(
                SocketOptionLevel.IP,
                SocketOptionName.AddMembership,
                new MulticastOption(DirectMdnsPacketCodec.MulticastIpv4Address, interfaceIpv4));
            socket.SetSocketOption(
                SocketOptionLevel.IP,
                SocketOptionName.MulticastInterface,
                interfaceIpv4.GetAddressBytes());
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastLoopback, true);
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastTimeToLive, 255);
            socket.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.IpTimeToLive, 255);

            createdSocket = socket;
            return true;
        }
        catch
        {
            try { socket.Dispose(); } catch { }
            return false;
        }
    }

    private async Task BroadcastAnnouncementAsync(uint ttlSeconds)
    {
        InterfaceBinding[] snapshot;
        lock (_gate)
        {
            if (!_started || _bindings.Count == 0)
                return;
            snapshot = [.. _bindings.Values];
        }

        var ad = _advertisement;
        foreach (var binding in snapshot)
        {
            try
            {
                var packet = DirectMdnsPacketCodec.BuildAnnouncementPacket(ad, binding.Address, ttlSeconds);
                _ = await binding.Socket.SendToAsync(packet, SocketFlags.None, _multicastEndpoint, binding.ReceiveCts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Ignore transient adapter errors; the 30s rescan reconciles dropped adapters.
            }
        }
    }

    private async Task ReceiveLoopAsync(InterfaceBinding binding)
    {
        var buffer = new byte[MaximumUdpDatagramBytes];
        var anyRemote = new IPEndPoint(IPAddress.Any, 0);

        while (!binding.ReceiveCts.IsCancellationRequested)
        {
            SocketReceiveFromResult received;
            try
            {
                received = await binding.Socket.ReceiveFromAsync(
                    buffer,
                    SocketFlags.None,
                    anyRemote,
                    binding.ReceiveCts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (binding.ReceiveCts.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (binding.ReceiveCts.IsCancellationRequested)
                    break;
                continue;
            }

            if (received.ReceivedBytes <= 0 || received.RemoteEndPoint is not IPEndPoint remoteIpEndPoint)
                continue;

            // Only answer queries from private-LAN or loopback peers.
            if (!LanSubnetPolicy.IsPrivateLanOrLoopback(remoteIpEndPoint.Address))
                continue;

            if (!DirectMdnsPacketCodec.TryParseQuery(buffer.AsSpan(0, received.ReceivedBytes), out var query) || query is null)
                continue;

            var isLegacyUnicastQuery = remoteIpEndPoint.Port != _options.MdnsPort;
            var unicastTxId = isLegacyUnicastQuery ? query.TransactionId : (ushort)0;

            if (!DirectMdnsPacketCodec.TryBuildQueryResponse(
                query,
                _advertisement,
                binding.Address,
                out var unicastBytes,
                out var multicastBytes,
                _options.TtlSeconds,
                unicastTxId))
            {
                continue;
            }

            if (unicastBytes is not null)
            {
                try
                {
                    _ = await binding.Socket.SendToAsync(unicastBytes, SocketFlags.None, remoteIpEndPoint, binding.ReceiveCts.Token).ConfigureAwait(false);
                }
                catch
                {
                }
            }

            if (multicastBytes is not null)
            {
                try
                {
                    _ = await binding.Socket.SendToAsync(multicastBytes, SocketFlags.None, _multicastEndpoint, binding.ReceiveCts.Token).ConfigureAwait(false);
                }
                catch
                {
                }

                // RFC 6762 §6.7: When a legacy DNS/UDP tool queries from a port != 5353 without setting QU,
                // also send a direct unicast reply echoing TransactionId so ephemeral-port probes receive it directly.
                if (isLegacyUnicastQuery && unicastBytes is null)
                {
                    try
                    {
                        var legacyReply = query.TransactionId == 0
                            ? multicastBytes
                            : RewriteTransactionId(multicastBytes, query.TransactionId);
                        _ = await binding.Socket.SendToAsync(legacyReply, SocketFlags.None, remoteIpEndPoint, binding.ReceiveCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                    }
                }
            }
        }
    }

    private static byte[] RewriteTransactionId(byte[] packet, ushort transactionId)
    {
        var copy = (byte[])packet.Clone();
        copy[0] = (byte)(transactionId >> 8);
        copy[1] = (byte)(transactionId & 0xFF);
        return copy;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        await StopAsync().ConfigureAwait(false);
        _stopCts.Dispose();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        StopAsync().GetAwaiter().GetResult();
        _stopCts.Dispose();
    }
}
