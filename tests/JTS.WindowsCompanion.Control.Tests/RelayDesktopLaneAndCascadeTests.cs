using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using Xunit;

namespace JTS.WindowsCompanion.Control.Tests;

public sealed class RelayDesktopLaneAndCascadeTests
{
    [Fact]
    public async Task RelayDesktopLaneValidatesAllThreeStoresStreamsFramesAndCutsOffWithinTwoSecondsOnRevocation()
    {
        await using var env = new DesktopLaneEnvironment();
        var desktopGrantId = env.CommitDesktopGrant();

        // 1. Wrong operation or unknown grant fails closed before invoking broker
        await using (var rejectedConn = await env.ConnectLaneAsync())
        {
            var wrongOp = await rejectedConn.SendOpenAsync("file.open", desktopGrantId);
            Assert.False(wrongOp.GetProperty("ok").GetBoolean());
            Assert.Equal("LANE_OPEN_REQUIRED", wrongOp.GetProperty("errorCode").GetString());
        }
        await using (var missingGrantConn = await env.ConnectLaneAsync())
        {
            var missing = await missingGrantConn.SendOpenAsync("desktop.open", Guid.NewGuid());
            Assert.False(missing.GetProperty("ok").GetBoolean());
            Assert.Equal("LANE_GRANT_REQUIRED", missing.GetProperty("errorCode").GetString());
        }
        Assert.Empty(env.Broker.Sessions);

        // 2. Valid desktop.open replies { ready: true }, passes exact DesktopBrokerSessionContext, and bridges frames
        await using var live = await env.ConnectLaneAsync();
        var openReply = await live.SendOpenAsync("desktop.open", desktopGrantId);
        Assert.True(openReply.GetProperty("ok").GetBoolean());
        Assert.True(openReply.GetProperty("result").GetProperty("ready").GetBoolean());

        var brokerSession = await env.Broker.NextSessionAsync();
        Assert.Equal(env.ControllerDeviceId, brokerSession.Context.OwnerDeviceId);
        Assert.Equal(env.PairingId, brokerSession.Context.PairingId);
        Assert.Equal(env.ControlGrantId, brokerSession.Context.ControlGrantId);
        Assert.Equal(desktopGrantId, brokerSession.Context.DesktopGrantId);
        Assert.Equal(env.TargetBinding, brokerSession.Context.TargetBinding);

        var ping = Encoding.UTF8.GetBytes("desktop-envelope-frame-ping");
        await live.Stream.WriteAsync(ping);
        await live.Stream.FlushAsync();
        var echoed = new byte[ping.Length];
        await live.Stream.ReadExactlyAsync(echoed);
        Assert.Equal(ping, echoed);

        // 3. Live 2-second monitor loop cancels broker session immediately upon DesktopGrant revocation
        await env.DesktopGrants.RevokeAsync(env.ControllerDeviceId, desktopGrantId);
        await brokerSession.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(4));
        var cutOff = await Assert.ThrowsAsync<ControlProtocolException>(() => live.ServerTask.WaitAsync(TimeSpan.FromSeconds(4)));
        Assert.Equal("LANE_GRANT_REQUIRED", cutOff.Code);
    }

    [Theory]
    [InlineData("parent-pairing")]
    [InlineData("parent-control-grant")]
    public async Task RelayDesktopLaneTwoSecondMonitorCutsOffWhenParentPairingOrControlGrantIsRevoked(string target)
    {
        await using var env = new DesktopLaneEnvironment();
        var desktopGrantId = env.CommitDesktopGrant();

        await using var live = await env.ConnectLaneAsync();
        var openReply = await live.SendOpenAsync("desktop.open", desktopGrantId);
        Assert.True(openReply.GetProperty("ok").GetBoolean());
        var brokerSession = await env.Broker.NextSessionAsync();

        if (target == "parent-pairing")
            await env.Pairings.RevokeAsync(env.ControllerDeviceId, env.PairingId);
        else
            await env.ControlGrants.RevokeAsync(env.ControllerDeviceId, env.ControlGrantId, CancellationToken.None);

        await brokerSession.Cancelled.Task.WaitAsync(TimeSpan.FromSeconds(4));
        var cutOff = await Assert.ThrowsAsync<ControlProtocolException>(() => live.ServerTask.WaitAsync(TimeSpan.FromSeconds(4)));
        Assert.Equal("LANE_GRANT_REQUIRED", cutOff.Code);
    }

    [Fact]
    public async Task NamedPipeDesktopBrokerClientAgreesWithDesktopServiceBrokerWireContract()
    {
        var pipeName = "JTSDesktopBrokerTest-" + Guid.NewGuid().ToString("N");
        var context = new DesktopBrokerSessionContext(
            new string('a', 64),
            Guid.Parse("12345678-1234-4abc-8def-123456789abc"),
            Guid.Parse("22345678-1234-4abc-8def-123456789abc"),
            Guid.Parse("32345678-1234-4abc-8def-123456789abc"),
            new string('f', 64));

        var client = new NamedPipeDesktopBrokerClient(pipeName, TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(5));
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        // 1. Verify openSession handshake + bidirectional DesktopEnvelopeWire frame pumping
        var openServerTask = Task.Run(async () =>
        {
            await using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 2, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
            await server.WaitForConnectionAsync(cts.Token);

            using var cmdDoc = await ReadPipeJsonFrameAsync(server, cts.Token);
            var cmd = cmdDoc.RootElement;
            Assert.Equal(1, cmd.GetProperty("version").GetInt32());
            Assert.Equal("openSession", cmd.GetProperty("command").GetString());
            Assert.Equal(context.OwnerDeviceId, cmd.GetProperty("ownerDeviceId").GetString());
            Assert.Equal(context.PairingId.ToString("D"), cmd.GetProperty("pairingId").GetString());
            Assert.Equal(context.ControlGrantId.ToString("D"), cmd.GetProperty("controlGrantId").GetString());
            Assert.Equal(context.DesktopGrantId.ToString("D"), cmd.GetProperty("desktopGrantId").GetString());
            Assert.Equal(context.TargetBinding, cmd.GetProperty("targetBinding").GetString());

            await WritePipeJsonFrameAsync(server, new { version = 1, ok = true, errorCode = (string?)null }, cts.Token);

            var inbound = new byte[32];
            await server.ReadExactlyAsync(inbound, cts.Token);
            await server.WriteAsync(inbound, cts.Token);
            await server.FlushAsync(cts.Token);
        }, cts.Token);

        using var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        using var laneController = new TcpClient();
        await laneController.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)tcpListener.LocalEndpoint).Port, cts.Token);
        using var laneAccepted = await tcpListener.AcceptTcpClientAsync(cts.Token);

        var sessionTask = client.ServeSessionAsync(laneAccepted.GetStream(), context, cts.Token);
        var framePayload = RandomNumberGenerator.GetBytes(32);
        await laneController.GetStream().WriteAsync(framePayload, cts.Token);
        await laneController.GetStream().FlushAsync(cts.Token);

        var frameEcho = new byte[32];
        await laneController.GetStream().ReadExactlyAsync(frameEcho, cts.Token);
        Assert.Equal(framePayload, frameEcho);
        await openServerTask;
        laneController.Close();
        await sessionTask;

        // 2. Verify revokeAndDrain handshake (with pairingId and with null pairingId)
        foreach (var pairingId in new Guid?[] { context.PairingId, null })
        {
            var drainServerTask = Task.Run(async () =>
            {
                await using var server = new NamedPipeServerStream(pipeName, PipeDirection.InOut, 2, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                await server.WaitForConnectionAsync(cts.Token);
                using var cmdDoc = await ReadPipeJsonFrameAsync(server, cts.Token);
                var cmd = cmdDoc.RootElement;
                Assert.Equal(1, cmd.GetProperty("version").GetInt32());
                Assert.Equal("revokeAndDrain", cmd.GetProperty("command").GetString());
                Assert.Equal(context.OwnerDeviceId, cmd.GetProperty("ownerDeviceId").GetString());
                if (pairingId is { } expectedPid)
                    Assert.Equal(expectedPid.ToString("D"), cmd.GetProperty("pairingId").GetString());
                else
                    Assert.Equal(JsonValueKind.Null, cmd.GetProperty("pairingId").ValueKind);

                await WritePipeJsonFrameAsync(server, new { version = 1, ok = true, errorCode = (string?)null }, cts.Token);
            }, cts.Token);

            await client.RevokeAndDrainOwnerAsync(context.OwnerDeviceId, pairingId, cts.Token);
            await drainServerTask;
        }
    }

    [Fact]
    public async Task RelayControlServicePermitsTwoConcurrentDesktopLanesWithLegacyThreeLanePairingAndCascadesRevocation()
    {
        await using var env = new DesktopLaneEnvironment();
        var connector = new DesktopTrackingConnector(env.CompanionDeviceId);
        var timing = new RelayControlTiming(
            TimeSpan.FromMilliseconds(10),
            TimeSpan.FromMilliseconds(40),
            TimeSpan.FromMilliseconds(20),
            TimeSpan.FromMilliseconds(100));

        await using var service = new CompanionRelayControlService(
            connector,
            env.Jobs,
            env.ControlGrants,
            new DurableControlRelayPairings(env.Pairings),
            new PolicyTestExecutor(),
            TimeProvider.System,
            timing,
            desktopGrants: env.DesktopGrants,
            desktopBroker: env.Broker);

        var releaseSessions = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        connector.OnServe = async (_, offer, trust, token) =>
        {
            if (offer.Binding.Lane == RelayLane.Desktop)
                Assert.True(trust.Allows(RelayLane.Desktop));
            await releaseSessions.Task.WaitAsync(token);
        };

        _ = service.RunAsync();

        // 1. Before any DesktopGrant exists in DurableDesktopGrantStore, Desktop offers are ignored even for a paired controller.
        var rejectedDesktopOffer = env.CreateOffer(RelayLane.Desktop);
        connector.Batches.Enqueue([rejectedDesktopOffer]);
        await RelayServiceFixture.Until(() => connector.PollCount >= 3);
        Assert.Empty(connector.ServedOffers);

        // 2. Commit sidecar DesktopGrant (parent v1 pairing still ONLY has AllowedLanes = [Control, File, Rdp]!).
        var desktopGrantId = env.CommitDesktopGrant();
        var primaryDesktop = env.CreateOffer(RelayLane.Desktop);
        var userDesktop = env.CreateOffer(RelayLane.Desktop);
        var thirdDesktop = env.CreateOffer(RelayLane.Desktop);
        var controlOffer = env.CreateOffer(RelayLane.Control);
        var fileOffer = env.CreateOffer(RelayLane.File);

        connector.PollOverride = _ => Task.FromResult<IReadOnlyList<RelayChannelOffer>>(
            [controlOffer, fileOffer, primaryDesktop, userDesktop, thirdDesktop]);

        // Up to 2 concurrent Desktop lanes (primary + bindUserSession) + Control + File = 4 active, 3rd Desktop deferred!
        await RelayServiceFixture.Until(() => connector.ServedOffers.Count == 4);
        Assert.Equal(2, connector.ServedOffers.Count(o => o.Binding.Lane == RelayLane.Desktop));
        Assert.DoesNotContain(connector.ServedOffers, o => o.Binding.SessionId == thirdDesktop.Binding.SessionId);

        // 3. RevokePairingAsync tombstones DurableDesktopGrantStore, cancels active Desktop streams, and awaits broker RevokeAndDrainOwnerAsync!
        connector.PollOverride = null;
        await service.RevokePairingAsync(env.ControllerDeviceId, env.PairingId);
        await RelayServiceFixture.Until(() => connector.ClosedCount == 4);

        var storedGrant = Assert.Single(env.DesktopGrants.ListLocally());
        Assert.Equal(desktopGrantId, storedGrant.DesktopGrantId);
        Assert.NotNull(storedGrant.RevokedAt);
        var drainCall = Assert.Single(env.Broker.Drains);
        Assert.Equal(env.ControllerDeviceId, drainCall.OwnerDeviceId);
        Assert.Equal(env.PairingId, drainCall.PairingId);
    }

    private static async Task<JsonDocument> ReadPipeJsonFrameAsync(Stream pipe, CancellationToken token)
    {
        var header = new byte[4];
        await pipe.ReadExactlyAsync(header, token);
        var len = BinaryPrimitives.ReadUInt32BigEndian(header);
        var body = new byte[len];
        await pipe.ReadExactlyAsync(body, token);
        return JsonDocument.Parse(body);
    }

    private static async Task WritePipeJsonFrameAsync(Stream pipe, object value, CancellationToken token)
    {
        var body = JsonSerializer.SerializeToUtf8Bytes(value);
        var header = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)body.Length);
        await pipe.WriteAsync(header, token);
        await pipe.WriteAsync(body, token);
        await pipe.FlushAsync(token);
    }

    private sealed class DesktopTrackingConnector(string deviceId) : IControlRelayConnector
    {
        public string DeviceId { get; } = deviceId;
        internal ConcurrentQueue<RelayChannelOffer[]> Batches { get; } = new();
        internal ConcurrentQueue<RelayChannelOffer> ServedOffers { get; } = new();
        internal Func<CancellationToken, Task<IReadOnlyList<RelayChannelOffer>>>? PollOverride;
        internal Func<CompanionControlHost, RelayChannelOffer, RelayPeerTrust, CancellationToken, Task>? OnServe;
        internal int PollCount, ClosedCount;

        public bool Supports(RelayLane lane) => true;
        public Task TouchPresenceAsync(CancellationToken token) => Task.CompletedTask;

        public Task<IReadOnlyList<RelayChannelOffer>> PollAsync(CancellationToken token)
        {
            Interlocked.Increment(ref PollCount);
            if (PollOverride is not null)
                return PollOverride(token);
            return Task.FromResult<IReadOnlyList<RelayChannelOffer>>(Batches.TryDequeue(out var batch) ? batch : []);
        }

        public async Task ServeAsync(CompanionControlHost host, RelayChannelOffer offer, RelayPeerTrust trust, CancellationToken token)
        {
            ServedOffers.Enqueue(offer);
            try
            {
                if (OnServe is not null)
                    await OnServe(host, offer, trust, token);
                else
                    await Task.Delay(Timeout.Infinite, token);
            }
            finally
            {
                Interlocked.Increment(ref ClosedCount);
            }
        }
    }

    private sealed class FakeDesktopBroker : IDesktopBrokerClient
    {
        internal sealed record ActiveSession(DesktopBrokerSessionContext Context, TaskCompletionSource Cancelled);
        internal ConcurrentQueue<ActiveSession> Sessions { get; } = new();
        internal ConcurrentQueue<(string OwnerDeviceId, Guid? PairingId)> Drains { get; } = new();
        private readonly SemaphoreSlim _sessionSignal = new(0);

        internal async Task<ActiveSession> NextSessionAsync()
        {
            await _sessionSignal.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(Sessions.TryDequeue(out var session));
            return session!;
        }

        public async Task ServeSessionAsync(Stream laneStream, DesktopBrokerSessionContext context, CancellationToken cancellationToken)
        {
            var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var reg = cancellationToken.Register(() => cancelled.TrySetResult());
            Sessions.Enqueue(new ActiveSession(context, cancelled));
            _sessionSignal.Release();

            var buffer = new byte[1024];
            while (true)
            {
                var read = await laneStream.ReadAsync(buffer, cancellationToken);
                if (read == 0)
                    break;
                await laneStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                await laneStream.FlushAsync(cancellationToken);
            }
        }

        public ValueTask RevokeAndDrainOwnerAsync(string ownerDeviceId, Guid? pairingId, CancellationToken cancellationToken)
        {
            Drains.Enqueue((ownerDeviceId, pairingId));
            return ValueTask.CompletedTask;
        }
    }

    private sealed class DesktopLaneConnection(TcpClient client, CancellationTokenSource stop, Task serverTask) : IAsyncDisposable
    {
        internal Stream Stream => client.GetStream();
        internal Task ServerTask => serverTask;

        internal async Task<JsonElement> SendOpenAsync(string operation, Guid grantId)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(new
            {
                version = 1,
                id = Guid.NewGuid().ToString("D"),
                operation,
                grantId = grantId.ToString("D"),
                parameters = new { },
            });
            await ControlWire.WriteAsync(Stream, bytes, stop.Token);
            var replyBytes = await ControlWire.ReadAsync(Stream, stop.Token) ?? throw new EndOfStreamException();
            using var doc = JsonDocument.Parse(replyBytes);
            return doc.RootElement.Clone();
        }

        public async ValueTask DisposeAsync()
        {
            stop.Cancel();
            client.Dispose();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(5)); }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or ControlProtocolException) { }
            stop.Dispose();
        }
    }

    private sealed class DesktopLaneEnvironment : IAsyncDisposable
    {
        private readonly DirectoryInfo _dir = Directory.CreateTempSubdirectory("jts-desktop-lane-");
        private readonly FixtureProtector _protector = new();
        private readonly ECDsa _controllerKey;
        private readonly System.Security.Cryptography.X509Certificates.X509Certificate2 _controllerCert;

        internal string ControllerDeviceId { get; }
        internal string ControllerSpkiBase64 { get; }
        internal string CompanionDeviceId { get; } = new('b', 64);
        internal string TargetBinding { get; } = new('e', 64);
        internal Guid PairingId { get; } = Guid.NewGuid();
        internal Guid ControlGrantId { get; } = Guid.NewGuid();
        internal Guid FileGrantId { get; } = Guid.NewGuid();
        internal Guid RdpGrantId { get; } = Guid.NewGuid();
        internal DurableRelayPairingStore Pairings { get; }
        internal DurableControlGrantStore ControlGrants { get; }
        internal DurableDesktopGrantStore DesktopGrants { get; }
        internal DurableJobStore Jobs { get; }
        internal FakeDesktopBroker Broker { get; } = new();
        internal RelayDesktopLane Lane { get; }

        internal DesktopLaneEnvironment()
        {
            (_controllerKey, _controllerCert, ControllerSpkiBase64, ControllerDeviceId) =
                DesktopGrantAuthorizationTests.CreateScalarIdentity(0);

            Pairings = DurableRelayPairingStore.CreateNew(Path.Combine(_dir.FullName, "pairings.sqlite"), CompanionDeviceId, _protector);
            ControlGrants = DurableControlGrantStore.CreateNew(Path.Combine(_dir.FullName, "control-grants.sqlite"), _protector);
            DesktopGrants = DurableDesktopGrantStore.CreateNew(Path.Combine(_dir.FullName, "desktop-grants.sqlite"), _protector);
            Jobs = DurableJobStore.CreateNew(Path.Combine(_dir.FullName, "jobs.sqlite"), _protector);

            // Standard v1 3-lane parent pairing (only Control, File, Rdp in AllowedLanes!)
            Pairings.ApproveLocally(new RelayDevicePairing(
                PairingId,
                ControllerDeviceId,
                RelayTlsPolicy.Tls13,
                DateTimeOffset.UtcNow.AddHours(2),
                [RelayLane.Control, RelayLane.File, RelayLane.Rdp],
                new Dictionary<RelayLane, IReadOnlyList<Guid>>
                {
                    [RelayLane.Control] = [ControlGrantId],
                    [RelayLane.File] = [FileGrantId],
                    [RelayLane.Rdp] = [RdpGrantId],
                }), ControllerDeviceId);

            ControlGrants.ApproveLocally(new ControlGrant(
                ControllerDeviceId,
                ControlGrantId,
                DateTimeOffset.UtcNow.AddHours(2),
                [ControlOperation.Status, ControlOperation.Submit, ControlOperation.Get, ControlOperation.Cancel, ControlOperation.Output],
                ["powershell.v1"],
                allowDisconnected: true));

            Lane = new RelayDesktopLane(Pairings, ControlGrants, DesktopGrants, Broker);
        }

        internal Guid CommitDesktopGrant()
        {
            var desktopGrantId = Guid.NewGuid();
            var now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            var transcript = DesktopGrantWire.BuildProofTranscript(
                1,
                "https://relay.example",
                TargetBinding,
                CompanionDeviceId,
                ControllerDeviceId,
                PairingId,
                ControlGrantId,
                desktopGrantId,
                now,
                now + 3600,
                ControllerSpkiBase64);
            var sig = Convert.ToBase64String(_controllerKey.SignData(
                transcript,
                HashAlgorithmName.SHA256,
                DSASignatureFormat.IeeeP1363FixedFieldConcatenation));
            var proof = new DesktopGrantProof(
                1,
                "https://relay.example",
                TargetBinding,
                CompanionDeviceId,
                ControllerDeviceId,
                PairingId,
                ControlGrantId,
                desktopGrantId,
                now,
                now + 3600,
                ControllerSpkiBase64,
                sig);
            DesktopGrants.CommitProof(proof, proof.ComputeProofSha256(), now);
            return desktopGrantId;
        }

        internal RelayChannelOffer CreateOffer(RelayLane lane)
            => new(new RelayBinding(Guid.NewGuid(), lane, ControllerDeviceId, CompanionDeviceId),
                new string('T', 43),
                DateTimeOffset.UtcNow.AddSeconds(30),
                new Uri("https://relay.example"));

        internal async Task<DesktopLaneConnection> ConnectLaneAsync()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port);
            var accepted = await listener.AcceptTcpClientAsync();
            var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var serverTask = Task.Run(async () =>
            {
                using (accepted)
                    await Lane.ServeAsync(accepted.GetStream(), ControllerDeviceId, stop.Token);
            });
            return new DesktopLaneConnection(client, stop, serverTask);
        }

        public ValueTask DisposeAsync()
        {
            Jobs.Dispose();
            DesktopGrants.Dispose();
            ControlGrants.Dispose();
            Pairings.Dispose();
            _controllerCert.Dispose();
            _controllerKey.Dispose();
            _protector.Dispose();
            _dir.Delete(true);
            return ValueTask.CompletedTask;
        }
    }
}
