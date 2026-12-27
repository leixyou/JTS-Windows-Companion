using System.Buffers;
using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Relay;
using JTS.WindowsCompanion.Runtime;
using Xunit;

namespace JTS.WindowsCompanion.LanRelay.Tests;

public sealed class DirectMdnsAndZeroPasteTests
{
    // Deterministic Cross-Platform Test Vector (NIST P-256 1*G and 2*G canonical DER SPKIs):
    private const string VectorCompanionSpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9Q==";
    private const string VectorCompanionDeviceId =
        "5cd252fb0ce8932436faf8ccd1040981b89ee4ad6b9fe9e2a2b7e71aacb27cd3";
    private const string VectorControllerSpkiBase64 =
        "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEfPJ7GI0DT36KUjgDBLUaw8CJaeJ38hs1pgtI/EdmmXgHd1UQ247QQCk9msafdDDbun2t5jzpgimeBLedInhz0Q==";
    private const string VectorControllerDeviceId =
        "dc0ce633dbcc913dafafa4b89ac44d8ce683fdfc3f60c8bdf21213b9f2b534ba";
    private const string VectorInvitationId = "7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1";
    private const string VectorControllerName = "Studio MacBook Pro";
    private const string VectorPairingId = "11111111-2222-4333-8444-555555555555";
    private const string VectorGrantId = "22222222-3333-4444-8555-666666666666";
    private const string VectorFileGrantId = "33333333-4444-4555-8666-777777777777";
    private const string VectorRdpGrantId = "44444444-5555-4666-8777-888888888888";
    private const string ExpectedDiscoveryKeyHex =
        "2d031cb3dc958d2f3afd717225f280fe17e4ac1c2fd09e52bfc9a61dba46778b";
    private const string ExpectedDiscoveryProofHmacBase64 =
        "ZcOt8HbxF2XOqWTZ5vf4qA2XI2DkHE/0cixmB6Inid0=";
    private const string ExpectedSasCode = "560 673";

    [Fact]
    public void DeterministicDiscoveryHmacAndSixDigitSasVectorMatchCrossPlatformContract()
    {
        Assert.Equal(
            VectorCompanionDeviceId,
            DirectPairingInvitation.ValidateCanonicalP256Spki(VectorCompanionSpkiBase64, "TEST"));
        Assert.Equal(
            VectorControllerDeviceId,
            DirectPairingInvitation.ValidateCanonicalP256Spki(VectorControllerSpkiBase64, "TEST"));

        var invitationGuid = Guid.ParseExact(VectorInvitationId, "D");
        var transcriptBytes = DirectEnrollmentWire.BuildRequestTranscript(
            invitationGuid,
            VectorCompanionDeviceId,
            VectorControllerDeviceId,
            VectorControllerName,
            Guid.ParseExact(VectorPairingId, "D"),
            Guid.ParseExact(VectorGrantId, "D"),
            Guid.ParseExact(VectorFileGrantId, "D"),
            Guid.ParseExact(VectorRdpGrantId, "D"),
            allowWindows10Tls12: false);

        var expectedTranscript =
            "jts-direct-enroll-v1\n" +
            "1\n" +
            "7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1\n" +
            "5cd252fb0ce8932436faf8ccd1040981b89ee4ad6b9fe9e2a2b7e71aacb27cd3\n" +
            "dc0ce633dbcc913dafafa4b89ac44d8ce683fdfc3f60c8bdf21213b9f2b534ba\n" +
            "Studio MacBook Pro\n" +
            "11111111-2222-4333-8444-555555555555\n" +
            "22222222-3333-4444-8555-666666666666\n" +
            "33333333-4444-4555-8666-777777777777\n" +
            "44444444-5555-4666-8777-888888888888\n" +
            "0";
        Assert.Equal(expectedTranscript, Encoding.UTF8.GetString(transcriptBytes));

        var discoveryKey = DirectEnrollmentWire.DeriveDiscoverySecret(VectorCompanionDeviceId, invitationGuid);
        Assert.Equal(ExpectedDiscoveryKeyHex, Convert.ToHexStringLower(discoveryKey));

        var proofHmacBase64 = DirectEnrollmentWire.ComputeHmacBase64(discoveryKey, transcriptBytes);
        Assert.Equal(ExpectedDiscoveryProofHmacBase64, proofHmacBase64);

        var sasCode = DirectEnrollmentWire.ComputeSasCode(
            VectorCompanionSpkiBase64,
            VectorControllerSpkiBase64,
            transcriptBytes);
        Assert.Equal(ExpectedSasCode, sasCode);

        // Changing either SPKI or transcript alters the 6-digit SAS code (MITM detection).
        var mitmSas = DirectEnrollmentWire.ComputeSasCode(
            VectorControllerSpkiBase64,
            VectorControllerSpkiBase64,
            transcriptBytes);
        Assert.NotEqual(ExpectedSasCode, mitmSas);

        // Cross-check exact Mac-side DirectTransportTests vectors (#93):
        var macInv1 = Guid.ParseExact("11111111-2222-4333-8444-555555555555", "D");
        var macPairing = Guid.ParseExact("aaaaaaaa-1111-4111-8111-111111111111", "D");
        var macGrant = Guid.ParseExact("bbbbbbbb-2222-4222-8222-222222222222", "D");
        var macFileGrant = Guid.ParseExact("cccccccc-3333-4333-8333-333333333333", "D");
        var macRdpGrant = Guid.ParseExact("dddddddd-4444-4444-8444-444444444444", "D");
        var macTranscript1 = DirectEnrollmentWire.BuildRequestTranscript(
            macInv1,
            VectorCompanionDeviceId,
            VectorControllerDeviceId,
            "Studio MacBook Pro",
            macPairing,
            macGrant,
            macFileGrant,
            macRdpGrant,
            allowWindows10Tls12: false);
        var macDiscoveryKey1 = DirectEnrollmentWire.DeriveDiscoverySecret(VectorCompanionDeviceId, macInv1);
        Assert.Equal("3bebe396869bfe5d6eeeeebf471a595c2caeb425bd11a0e753c1c2f821047cce", Convert.ToHexStringLower(macDiscoveryKey1));
        Assert.Equal("+Wt2TEFnP85ys27URHWLvAl303qnZycpZBovfNyuR3A=", DirectEnrollmentWire.ComputeHmacBase64(macDiscoveryKey1, macTranscript1));
        Assert.Equal("861 065", DirectEnrollmentWire.ComputeSasCode(VectorCompanionSpkiBase64, VectorControllerSpkiBase64, macTranscript1));

        // Leading-zero 6-digit SAS vector (#93 -> "054 030"):
        var macInv2 = Guid.ParseExact("00000040-2222-4333-8444-555555555555", "D");
        var macTranscript2 = DirectEnrollmentWire.BuildRequestTranscript(
            macInv2,
            VectorCompanionDeviceId,
            VectorControllerDeviceId,
            "Mac",
            macPairing,
            macGrant,
            macFileGrant,
            macRdpGrant,
            allowWindows10Tls12: true);
        Assert.Equal("054 030", DirectEnrollmentWire.ComputeSasCode(VectorCompanionSpkiBase64, VectorControllerSpkiBase64, macTranscript2));
    }

    [Fact]
    public void MdnsPacketCodecEncodesExactRecordsTxtKeysGoodbyeAndDecodesCompressedMultiQuestionQueries()
    {
        var ip = IPAddress.Parse("192.168.8.198");
        var ad = new DirectMdnsServiceAdvertisement(
            VectorCompanionDeviceId,
            VectorCompanionSpkiBase64,
            DisplayName: "DESKTOP.ST4DK9Q\tPro",
            LanPort: 49872,
            AllowWindows10Tls12: false,
            HostName: "DESKTOP-ST4DK9Q");

        Assert.Equal("DESKTOP-ST4DK9Q-Pro", ad.InstanceLabel);
        Assert.Equal("DESKTOP.ST4DK9Q-Pro", ad.SanitizedDisplayName);
        Assert.Equal("desktop-st4dk9q", ad.HostLabel);
        Assert.Equal("DESKTOP-ST4DK9Q-Pro._jts-direct._tcp.local.", ad.ServiceInstanceDomain);
        Assert.Equal("desktop-st4dk9q.local.", ad.HostDomain);

        // Unicode-only host fallback -> jts-<first8HexDeviceId>.local.
        Assert.Equal("jts-5cd252fb", DirectMdnsPacketCodec.SanitizeHostLabel("工作室电脑", VectorCompanionDeviceId));

        // Rune-boundary UTF-8 truncation <= 63 bytes (22 CJK characters * 3 bytes = 66 bytes -> truncates to 21 chars = 63 bytes)
        var longCjk = new string('中', 25);
        var truncatedLabel = DirectMdnsPacketCodec.SanitizeInstanceLabel(longCjk, VectorCompanionDeviceId);
        Assert.Equal(63, Encoding.UTF8.GetByteCount(truncatedLabel));
        Assert.Equal(21, truncatedLabel.Length);

        // 1. Unsolicited announcement packet verification
        var announceBytes = DirectMdnsPacketCodec.BuildAnnouncementPacket(ad, ip);
        Assert.True(DirectMdnsPacketCodec.TryParseResponse(announceBytes, out var announce));
        Assert.NotNull(announce);
        Assert.Equal(0, announce!.TransactionId);
        Assert.Equal(DirectMdnsPacketCodec.AuthoritativeResponseFlags, announce.Flags);
        Assert.Equal(5, announce.Answers.Count);

        var metaPtr = Assert.Single(announce.Answers, r => r.Type == DirectMdnsPacketCodec.TypePtr && r.Name == "_services._dns-sd._udp.local.");
        Assert.False(metaPtr.CacheFlush);
        Assert.Equal(120u, metaPtr.TtlSeconds);
        Assert.Equal("_jts-direct._tcp.local.", metaPtr.TryDecodeDomainTarget());

        var svcPtr = Assert.Single(announce.Answers, r => r.Type == DirectMdnsPacketCodec.TypePtr && r.Name == "_jts-direct._tcp.local.");
        Assert.False(svcPtr.CacheFlush);
        Assert.Equal(120u, svcPtr.TtlSeconds);
        Assert.Equal(ad.ServiceInstanceDomain, svcPtr.TryDecodeDomainTarget());

        var srv = Assert.Single(announce.Answers, r => r.Type == DirectMdnsPacketCodec.TypeSrv);
        Assert.True(srv.CacheFlush);
        Assert.Equal(120u, srv.TtlSeconds);
        Assert.Equal(((ushort)0, (ushort)0, (ushort)49872, "desktop-st4dk9q.local."), srv.TryDecodeSrv());

        var txt = Assert.Single(announce.Answers, r => r.Type == DirectMdnsPacketCodec.TypeTxt);
        Assert.True(txt.CacheFlush);
        Assert.Equal(120u, txt.TtlSeconds);
        Assert.Equal(
            [
                "v=1",
                $"id={VectorCompanionDeviceId}",
                $"spki={VectorCompanionSpkiBase64}",
                "name=DESKTOP.ST4DK9Q-Pro",
                "port=49872",
                "tls12=0",
            ],
            txt.TryDecodeTxtStrings());

        var aRecord = Assert.Single(announce.Answers, r => r.Type == DirectMdnsPacketCodec.TypeA);
        Assert.True(aRecord.CacheFlush);
        Assert.Equal(120u, aRecord.TtlSeconds);
        Assert.Equal("desktop-st4dk9q.local.", aRecord.Name);
        Assert.Equal(ip, aRecord.TryDecodeIpv4Address());

        // 2. Goodbye packet (TTL = 0)
        var goodbyeBytes = DirectMdnsPacketCodec.BuildGoodbyePacket(ad, ip);
        Assert.True(DirectMdnsPacketCodec.TryParseResponse(goodbyeBytes, out var goodbye));
        Assert.Equal(4, goodbye!.Answers.Count);
        Assert.All(goodbye.Answers, r => Assert.Equal(0u, r.TtlSeconds));

        // 3. Multi-question compressed macOS mDNSResponder packet (Q1: PTR QU=1 on _jts-direct._tcp.local.,
        //    Q2: ANY QM=0 with compression pointer to _jts-direct._tcp.local. suffix!)
        var compressedPacket = BuildCompressedTwoQuestionQuery(ad.InstanceLabel);
        Assert.True(DirectMdnsPacketCodec.TryParseQuery(compressedPacket, out var parsedQuery));
        Assert.Equal(2, parsedQuery!.Questions.Count);
        Assert.Equal("_jts-direct._tcp.local.", parsedQuery.Questions[0].Name);
        Assert.True(parsedQuery.Questions[0].UnicastResponseRequested);
        Assert.Equal(ad.ServiceInstanceDomain, parsedQuery.Questions[1].Name);
        Assert.False(parsedQuery.Questions[1].UnicastResponseRequested);

        Assert.True(DirectMdnsPacketCodec.TryBuildQueryResponse(
            parsedQuery,
            ad,
            ip,
            out var unicastRespBytes,
            out var multicastRespBytes));
        Assert.NotNull(unicastRespBytes);
        Assert.NotNull(multicastRespBytes);

        Assert.True(DirectMdnsPacketCodec.TryParseResponse(unicastRespBytes!, out var unicastResp));
        Assert.Contains(unicastResp!.Answers, r => r.Type == DirectMdnsPacketCodec.TypePtr);
        Assert.Contains(unicastResp.Additionals, r => r.Type == DirectMdnsPacketCodec.TypeTxt);
        Assert.Contains(unicastResp.Additionals, r => r.Type == DirectMdnsPacketCodec.TypeA);

        Assert.True(DirectMdnsPacketCodec.TryParseResponse(multicastRespBytes!, out var multicastResp));
        Assert.Contains(multicastResp!.Answers, r => r.Type == DirectMdnsPacketCodec.TypeSrv);
        Assert.Contains(multicastResp.Answers, r => r.Type == DirectMdnsPacketCodec.TypeTxt);

        // 4. Malicious cyclic DNS compression pointer loop (0xC0 0x0C pointing back to offset 12) must fail closed immediately!
        byte[] pointerBomb =
        [
            0x00, 0x00, 0x00, 0x00,
            0x00, 0x01, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01,
        ];
        Assert.False(DirectMdnsPacketCodec.TryParseQuery(pointerBomb, out _));
    }

    [Fact]
    public async Task DirectMdnsAdvertiserCoexistsOnSharedUdpPortAnswersUnicastQueriesAndUpdatesTls12()
    {
        // Reserve an ephemeral UDP port by binding a coexisting ReuseAddress socket first (simulating Windows Dnscache / Bonjour).
        using var coexistingSocket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        coexistingSocket.ExclusiveAddressUse = false;
        coexistingSocket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        coexistingSocket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var sharedPort = ((IPEndPoint)coexistingSocket.LocalEndPoint!).Port;

        await using var advertiser = new DirectMdnsAdvertiser(new DirectMdnsAdvertiserOptions
        {
            CompanionDeviceId = VectorCompanionDeviceId,
            CompanionSpkiBase64 = VectorCompanionSpkiBase64,
            LanPort = 49872,
            DisplayName = "DESKTOP-ST4DK9Q",
            HostName = "DESKTOP-ST4DK9Q",
            AllowWindows10Tls12 = false,
            MdnsPort = sharedPort,
            InterfaceAddressesProvider = static () => [IPAddress.Loopback],
        });

        advertiser.Start();
        Assert.Contains(IPAddress.Loopback, advertiser.ActiveInterfaceAddresses);

        using var querier = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        querier.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastInterface, IPAddress.Loopback.GetAddressBytes());
        querier.Client.SetSocketOption(SocketOptionLevel.IP, SocketOptionName.MulticastLoopback, true);
        var multicastTarget = new IPEndPoint(DirectMdnsPacketCodec.MulticastIpv4Address, sharedPort);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));

        // 1. Multicast query _jts-direct._tcp.local. PTR with QU=1 -> coexisting advertiser receives multicast and replies unicast directly to querier
        var ptrQuery = DirectMdnsPacketCodec.BuildQueryPacket(
            DirectMdnsPacketCodec.ServiceTypeDomain,
            DirectMdnsPacketCodec.TypePtr,
            unicastResponse: true);
        _ = await querier.SendAsync(ptrQuery, multicastTarget, cts.Token);

        var received = await querier.ReceiveAsync(cts.Token);
        Assert.True(DirectMdnsPacketCodec.TryParseResponse(received.Buffer, out var response1));
        var allRecords1 = response1!.Answers.Concat(response1.Additionals).ToArray();
        var ptr1 = Assert.Single(allRecords1, static r => r.Type == DirectMdnsPacketCodec.TypePtr);
        Assert.Equal("DESKTOP-ST4DK9Q._jts-direct._tcp.local.", ptr1.TryDecodeDomainTarget());

        var txt1 = Assert.Single(allRecords1, static r => r.Type == DirectMdnsPacketCodec.TypeTxt);
        var txtEntries1 = txt1.TryDecodeTxtStrings()!;
        Assert.Contains("tls12=0", txtEntries1);
        Assert.Contains($"id={VectorCompanionDeviceId}", txtEntries1);
        Assert.Contains($"spki={VectorCompanionSpkiBase64}", txtEntries1);

        var a1 = Assert.Single(allRecords1, static r => r.Type == DirectMdnsPacketCodec.TypeA);
        Assert.Equal(IPAddress.Loopback, a1.TryDecodeIpv4Address());

        // 2. Toggle AllowWindows10Tls12 -> subsequent multicast TXT query returns tls12=1
        advertiser.SetAllowWindows10Tls12(true);
        var txtQuery = DirectMdnsPacketCodec.BuildQueryPacket(
            "DESKTOP-ST4DK9Q._jts-direct._tcp.local.",
            DirectMdnsPacketCodec.TypeTxt,
            unicastResponse: true);
        _ = await querier.SendAsync(txtQuery, multicastTarget, cts.Token);

        var received2 = await querier.ReceiveAsync(cts.Token);
        Assert.True(DirectMdnsPacketCodec.TryParseResponse(received2.Buffer, out var response2));
        var txt2 = Assert.Single(response2!.Answers, static r => r.Type == DirectMdnsPacketCodec.TypeTxt);
        Assert.Contains("tls12=1", txt2.TryDecodeTxtStrings()!);

        await advertiser.StopAsync();
        Assert.Empty(advertiser.ActiveInterfaceAddresses);
    }

    [Fact]
    public async Task DiscoveryInitiatedEnrollmentBindsOverTlsExposesSasCodeAndEnforcesSinglePendingSessionLimit()
    {
        var dir = Directory.CreateTempSubdirectory("jts-zero-paste-enroll-");
        var protector = new TestAeadPayloadProtector();
        var clock = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(1_800_000_000));
        using var companion = new TestEndpointFixture("DESKTOP-ST4DK9Q");
        using var mac1 = new TestEndpointFixture("Studio MacBook Pro");
        using var mac2 = new TestEndpointFixture("Intruder MacBook Air");

        try
        {
            using var pairings = DurableRelayPairingStore.CreateNew(
                Path.Combine(dir.FullName, "pairings.sqlite"),
                companion.DeviceId,
                protector,
                clock: clock);
            using var controlGrants = DurableControlGrantStore.CreateNew(
                Path.Combine(dir.FullName, "control-grants.sqlite"),
                protector,
                clock: clock);
            using var jobs = DurableJobStore.CreateNew(
                Path.Combine(dir.FullName, "jobs.sqlite"),
                protector,
                clock: clock);

            var boundGrants = new DurableControlRelayPairings(pairings).BindGrants(controlGrants, clock);
            await using var controlHost = new CompanionControlHost(jobs, boundGrants, new NoopJobExecutor(), clock);

            DirectLanServer? serverRef = null;
            using var enrollment = new DirectEnrollmentCoordinator(
                companion.Identity,
                pairings,
                controlGrants,
                activatePairing: (owner, pid, token) =>
                    serverRef is not null ? serverRef.ActivatePairingAsync(owner, pid, token) : ValueTask.CompletedTask,
                companionSpkiBase64: companion.SpkiBase64,
                clock: clock);

            var lockedNotifications = new List<DirectInvitationSnapshot>();
            var resolvedNotifications = new List<Guid>();
            enrollment.PendingApprovalLocked += snap => lockedNotifications.Add(snap);
            enrollment.PendingApprovalResolved += id => resolvedNotifications.Add(id);

            await using var server = new DirectLanServer(
                new DirectLanServerOptions
                {
                    BindAddress = IPAddress.Loopback,
                    Port = 0,
                    Clock = clock,
                },
                companion.Identity,
                pairings,
                controlHost,
                enrollment);
            serverRef = server;
            server.Start();

            // 1. Mac 1 initiates discovery pairing (ZERO pre-existing invitation on Windows!)
            var inv1 = Guid.NewGuid();
            var pairing1 = Guid.NewGuid();
            var grant1 = Guid.NewGuid();
            var file1 = Guid.NewGuid();
            var rdp1 = Guid.NewGuid();

            var (poll1, expectedSas1) = await PollDiscoveryAsync(
                server.BoundPort, companion, mac1, "Studio MacBook Pro", inv1, pairing1, grant1, file1, rdp1, allowTls12: false);
            Assert.Equal("pending", poll1.Status);
            var locked1 = Assert.Single(lockedNotifications);
            Assert.Equal(inv1, locked1.InvitationId);
            Assert.Equal(expectedSas1, locked1.PendingSasCode);
            Assert.Equal(1_800_000_120L, locked1.InvitationExpiresAtUnixSeconds); // 120s discovery TTL

            // 2. Anti-popup-flooding: while inv1 is pending, Mac 2 attempting discovery with inv2 receives "rejected"
            //    and fires ZERO additional PendingApprovalLocked notifications!
            var inv2 = Guid.NewGuid();
            var (floodPoll, _) = await PollDiscoveryAsync(
                server.BoundPort, companion, mac2, "Intruder MacBook Air", inv2,
                Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), allowTls12: false);
            Assert.Equal("rejected", floodPoll.Status);
            Assert.Single(lockedNotifications);

            // 3. Subsequent 2-second poll from Mac 1 with the SAME inv1 stays "pending" without re-firing PendingApprovalLocked
            var (poll1Repeat, _) = await PollDiscoveryAsync(
                server.BoundPort, companion, mac1, "Studio MacBook Pro", inv1, pairing1, grant1, file1, rdp1, allowTls12: false);
            Assert.Equal("pending", poll1Repeat.Status);
            Assert.Single(lockedNotifications);

            // 4. Discovery session expires after 120 seconds -> Mac 1 receives "expired", unblocking a fresh discovery attempt!
            clock.Advance(TimeSpan.FromSeconds(121));
            var (expiredPoll, _) = await PollDiscoveryAsync(
                server.BoundPort, companion, mac1, "Studio MacBook Pro", inv1, pairing1, grant1, file1, rdp1, allowTls12: false);
            Assert.Equal("expired", expiredPoll.Status);
            Assert.Contains(inv1, resolvedNotifications);

            // 5. Fresh discovery attempt inv3 succeeds -> operator approves -> Mac 1 polls "bound" -> opens jts-direct-v1 control lane!
            var inv3 = Guid.NewGuid();
            var (poll3, expectedSas3) = await PollDiscoveryAsync(
                server.BoundPort, companion, mac1, "Studio MacBook Pro", inv3, pairing1, grant1, file1, rdp1, allowTls12: false);
            Assert.Equal("pending", poll3.Status);
            Assert.Equal(2, lockedNotifications.Count);
            Assert.Equal(expectedSas3, lockedNotifications[1].PendingSasCode);

            var receipt = await enrollment.ApproveAsync(inv3);
            Assert.Equal(pairing1, receipt.PairingId);
            Assert.Contains(inv3, resolvedNotifications);

            var (boundPoll, _) = await PollDiscoveryAsync(
                server.BoundPort, companion, mac1, "Studio MacBook Pro", inv3, pairing1, grant1, file1, rdp1, allowTls12: false);
            Assert.Equal("bound", boundPoll.Status);
            Assert.NotNull(boundPoll.CompanionSignatureBase64);

            // Already-paired Mac attempting another discovery session fails closed with DIRECT_ENROLL_PEER_ALREADY_PAIRED
            await Assert.ThrowsAnyAsync<Exception>(() => PollDiscoveryAsync(
                server.BoundPort, companion, mac1, "Studio MacBook Pro", Guid.NewGuid(),
                Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), allowTls12: false));

            // Verify bound jts-direct-v1 control lane works immediately!
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, server.BoundPort);
            var stream = tcp.GetStream();
            var lanePreamble = new DirectLanePreamble(Guid.NewGuid(), RelayLane.Control, mac1.DeviceId, companion.DeviceId);
            await DirectPreamble.ForLane(lanePreamble).WriteAsync(stream);
            await using var laneTls = await RelaySecureStream.AuthenticateAsync(
                stream,
                mac1.Identity,
                new RelayPeerTrust(companion.DeviceId, RelayTlsPolicy.Tls13, [RelayLane.Control]),
                lanePreamble.ToRelayBinding(),
                controller: true,
                applicationProtocol: RelaySecureStream.DirectApplicationProtocol);

            var reqPayload = JsonSerializer.SerializeToUtf8Bytes(new
            {
                version = 1,
                id = Guid.NewGuid().ToString("D"),
                operation = "device.status",
                grantId = grant1.ToString("D"),
                parameters = new { },
            });
            var lenBuf = new byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(lenBuf, (uint)reqPayload.Length);
            await laneTls.WriteAsync(lenBuf);
            await laneTls.WriteAsync(reqPayload);
            await laneTls.FlushAsync();

            await laneTls.ReadExactlyAsync(lenBuf);
            var replyBytes = new byte[BinaryPrimitives.ReadUInt32BigEndian(lenBuf)];
            await laneTls.ReadExactlyAsync(replyBytes);
            using var statusDoc = JsonDocument.Parse(replyBytes);
            Assert.True(statusDoc.RootElement.GetProperty("ok").GetBoolean());
        }
        finally
        {
            try { dir.Delete(recursive: true); } catch { }
        }
    }

    private static byte[] BuildCompressedTwoQuestionQuery(string instanceLabel)
    {
        var writer = new ArrayBufferWriter<byte>(128);
        var header = writer.GetSpan(12);
        BinaryPrimitives.WriteUInt16BigEndian(header[0..2], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[2..4], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[4..6], 2); // QDCOUNT = 2
        BinaryPrimitives.WriteUInt16BigEndian(header[6..8], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[8..10], 0);
        BinaryPrimitives.WriteUInt16BigEndian(header[10..12], 0);
        writer.Advance(12);

        // Question 1 starts at offset 12: _jts-direct._tcp.local. PTR QU=1
        const int serviceTypeOffset = 12;
        DirectMdnsPacketCodec.WriteDomainName(writer, DirectMdnsPacketCodec.ServiceTypeDomain);
        var q1Tail = writer.GetSpan(4);
        BinaryPrimitives.WriteUInt16BigEndian(q1Tail[0..2], DirectMdnsPacketCodec.TypePtr);
        BinaryPrimitives.WriteUInt16BigEndian(q1Tail[2..4], (ushort)(DirectMdnsPacketCodec.ClassIn | DirectMdnsPacketCodec.CacheFlushOrUnicastFlag));
        writer.Advance(4);

        // Question 2: <instanceLabel> + compression pointer 0xC00C to _jts-direct._tcp.local., ANY QM=0
        var labelBytes = Encoding.UTF8.GetBytes(instanceLabel);
        var q2Span = writer.GetSpan(1 + labelBytes.Length + 2 + 4);
        q2Span[0] = (byte)labelBytes.Length;
        labelBytes.CopyTo(q2Span[1..]);
        var ptrIdx = 1 + labelBytes.Length;
        q2Span[ptrIdx] = 0xC0;
        q2Span[ptrIdx + 1] = serviceTypeOffset;
        BinaryPrimitives.WriteUInt16BigEndian(q2Span.Slice(ptrIdx + 2, 2), DirectMdnsPacketCodec.TypeAny);
        BinaryPrimitives.WriteUInt16BigEndian(q2Span.Slice(ptrIdx + 4, 2), DirectMdnsPacketCodec.ClassIn);
        writer.Advance(1 + labelBytes.Length + 6);

        return writer.WrittenSpan.ToArray();
    }

    private static async Task<(DirectEnrollmentResponse Response, string SasCode)> PollDiscoveryAsync(
        int port,
        TestEndpointFixture companion,
        TestEndpointFixture controller,
        string controllerName,
        Guid invitationId,
        Guid pairingId,
        Guid grantId,
        Guid fileGrantId,
        Guid rdpGrantId,
        bool allowTls12)
    {
        var discoveryKey = DirectEnrollmentWire.DeriveDiscoverySecret(companion.DeviceId, invitationId);
        var transcript = DirectEnrollmentWire.BuildRequestTranscript(
            invitationId,
            companion.DeviceId,
            controller.DeviceId,
            controllerName,
            pairingId,
            grantId,
            fileGrantId,
            rdpGrantId,
            allowTls12);
        var sasCode = DirectEnrollmentWire.ComputeSasCode(companion.SpkiBase64, controller.SpkiBase64, transcript);
        var hmacBase64 = DirectEnrollmentWire.ComputeHmacBase64(discoveryKey, transcript);
        var sigBase64 = Convert.ToBase64String(controller.SignP1363(transcript));

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        await using var netStream = tcp.GetStream();

        var preamble = DirectPreamble.ForEnroll(new DirectEnrollPreamble(invitationId, companion.DeviceId));
        await preamble.WriteAsync(netStream);

        await using var tls = new SslStream(netStream, leaveInnerStreamOpen: false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            using var x509 = new X509Certificate2(cert);
            using var ecdsa = x509.GetECDsaPublicKey();
            return ecdsa is not null && CryptographicOperations.FixedTimeEquals(ecdsa.ExportSubjectPublicKeyInfo(), companion.SpkiBytes);
        });

        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "direct-discovery.jts.invalid",
            EnabledSslProtocols = allowTls12 ? SslProtocols.Tls12 : SslProtocols.Tls13,
            ApplicationProtocols = [new SslApplicationProtocol(DirectCompanionLimits.EnrollAlpn)],
            AllowRenegotiation = false,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
        });

        var reqBytes = JsonSerializer.SerializeToUtf8Bytes(new
        {
            version = 1,
            invitationId = invitationId.ToString("D"),
            proofHmacBase64 = hmacBase64,
            controllerName,
            controllerDeviceId = controller.DeviceId,
            controllerSpkiBase64 = controller.SpkiBase64,
            pairingId = pairingId.ToString("D"),
            grantId = grantId.ToString("D"),
            fileGrantId = fileGrantId.ToString("D"),
            rdpGrantId = rdpGrantId.ToString("D"),
            allowWindows10TLS12 = allowTls12,
            controllerSignatureBase64 = sigBase64,
        });

        await DirectEnrollmentWire.WriteFrameAsync(tls, reqBytes);
        var respBytes = await DirectEnrollmentWire.ReadFrameAsync(tls);
        return (DirectEnrollmentWire.ParseResponse(respBytes), sasCode);
    }

    private sealed class NoopJobExecutor : IJobExecutor
    {
        public ValueTask<JobExecutionResult> ExecuteAsync(
            JobBinding binding,
            ReadOnlyMemory<byte> payload,
            IJobOutputSink output,
            CancellationToken cancellationToken)
            => ValueTask.FromResult(new JobExecutionResult(true, "OK"));
    }
}
