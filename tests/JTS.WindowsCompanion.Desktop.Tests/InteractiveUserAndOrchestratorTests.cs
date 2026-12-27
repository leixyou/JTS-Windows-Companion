using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Automation;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Encoding;
using JTS.WindowsCompanion.Desktop.Input;
using JTS.WindowsCompanion.Desktop.UserSession;
using JTS.WindowsCompanion.Desktop.Wire;
using JTS.WindowsCompanion.Files;
using JTS.WindowsCompanion.Shell;
using Xunit;

namespace JTS.WindowsCompanion.Desktop.Tests;

public sealed class InteractiveUserAndOrchestratorTests
{
    [Theory]
    [InlineData("S-1-5-18", 1)]
    [InlineData("S-1-5-19", 1)]
    [InlineData("S-1-5-20", 1)]
    [InlineData("S-1-5-21-1000-2000-3000-1001", 0)]
    [InlineData("", 1)]
    public void InteractiveUserOperationsHost_HardRejectsSystemAndSessionZeroIdentities(string sid, int sessionId)
    {
        using var tempDir = new TempSharedDirectory();
        var sandbox = new FileSandbox([new FileRoot("shared", tempDir.Path)]);
        using var fileService = new SandboxedFileService(sandbox);
        var powerShell = new CurrentUserPowerShellExecutor(new CurrentUserShellPolicy(sandbox));

        var ex = Assert.Throws<DesktopOperationException>(() => new InteractiveUserOperationsHost(
            new FakeUiAutomationService(),
            powerShell,
            sandbox,
            fileService,
            new StaticUserIdentityProvider(sid, sessionId)));

        Assert.Equal(DesktopErrorCodes.UserIdentityNotVerified, ex.ErrorCode);
    }

    [Fact]
    public async Task InteractiveUserOperationsHost_DispatchesBindUiaCommandAndFilesWithExactMacResponseContracts()
    {
        using var tempDir = new TempSharedDirectory();
        var sandbox = new FileSandbox([new FileRoot("shared", tempDir.Path)]);
        using var fileService = new SandboxedFileService(sandbox);
        var powerShell = new CurrentUserPowerShellExecutor(new CurrentUserShellPolicy(sandbox));
        var fakeUia = new FakeUiAutomationService();
        const string UserSid = "S-1-5-21-111111111-222222222-333333333-1001";
        var now = new DateTimeOffset(2026, 10, 2, 12, 0, 0, TimeSpan.Zero);

        var host = new InteractiveUserOperationsHost(
            fakeUia,
            powerShell,
            sandbox,
            fileService,
            new StaticUserIdentityProvider(UserSid, SessionId: 2),
            clock: () => now);

        var generation = Guid.NewGuid();

        // 1. Calling user.uia before bindUserSession fails with DESKTOP_USER_NOT_BOUND.
        var unbound = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", generation, 2, new { method = "snapshot" }),
            CancellationToken.None);
        Assert.Equal(DesktopErrorCodes.UserNotBound, unbound.Body.GetProperty("errorCode").GetString());

        // 2. bindUserSession succeeds for matching sessionId.
        var bindReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "bindUserSession",
                generation,
                2,
                new { generation = generation.ToString("D"), sessionId = 2 }),
            CancellationToken.None);
        Assert.Equal("interactive-user", bindReply.Body.GetProperty("executionIdentity").GetString());
        Assert.Equal(UserSid, bindReply.Body.GetProperty("userSID").GetString());

        // 3. user.uia snapshot issues 60s observationID; invoke consumes it once; replay fails!
        var snapReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", generation, 2, new { method = "snapshot", maximumDepth = 4 }),
            CancellationToken.None);
        Assert.Equal("interactive-user", snapReply.Body.GetProperty("executionIdentity").GetString());
        Assert.Equal(UserSid, snapReply.Body.GetProperty("userSID").GetString());
        var uiaObsId = snapReply.Body.GetProperty("observationID").GetString()!;
        Assert.True(DesktopEnvelopeWire.TryParseLowercaseUuid(uiaObsId, out _));
        Assert.Equal(1, snapReply.Body.GetProperty("result").GetProperty("nodeCount").GetInt32());

        var invokeReqBody = new
        {
            method = "invoke",
            observationID = uiaObsId,
            selector = new { automationId = "OkButton", name = "OK", processId = 4242 },
        };
        var invokeReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", generation, 2, invokeReqBody),
            CancellationToken.None);
        Assert.True(invokeReply.Body.GetProperty("result").GetProperty("completed").GetBoolean());
        Assert.Equal(1, fakeUia.InvokeCount);

        var replayUia = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", generation, 2, invokeReqBody),
            CancellationToken.None);
        Assert.Equal(DesktopErrorCodes.UiaObservationStale, replayUia.Body.GetProperty("errorCode").GetString());

        // 4. user.uia find returns JSON Array in result + fresh observationID (matching CompanionDesktopMCPHandler.swift).
        var findReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.uia",
                generation,
                2,
                new { method = "find", selector = new { automationId = "OkButton" } }),
            CancellationToken.None);
        Assert.Equal(JsonValueKind.Array, findReply.Body.GetProperty("result").ValueKind);
        Assert.Equal(1, findReply.Body.GetProperty("result").GetArrayLength());

        // 4b. user.uia recursively sanitizes >4096 UTF-16 code units, embedded NULs, and surrogate-pair boundaries at index 4095!
        //     4095 'A' chars + NUL + "🚀" (2 UTF-16 code units: high surrogate at 4095, low at 4096) + trailing text:
        //     NUL is stripped, and "🚀" must NOT be split at index 4095, yielding exact 4095 'A' chars and valid strict UTF-8 wire encoding!
        var boundaryName = new string('A', 4095) + "\0🚀trailing";
        var exactFitEmojiName = new string('B', 4094) + "\0🚀trailing";
        var dirtyChild = new UiaElement(
            RuntimeId: "42\0.2",
            AutomationId: "\0\0",
            Name: exactFitEmojiName,
            ControlType: "Edit\0",
            ProcessId: 4242,
            IsEnabled: true,
            IsOffscreen: false,
            Bounds: new UiaBounds(0, 0, 50, 20),
            Children: []);
        fakeUia.CustomRoot = new UiaElement(
            RuntimeId: "42.1",
            AutomationId: "Doc_" + new string('X', 5000),
            Name: boundaryName,
            ControlType: "Document",
            ProcessId: 4242,
            IsEnabled: true,
            IsOffscreen: false,
            Bounds: new UiaBounds(0, 0, 500, 400),
            Children: [dirtyChild]);

        var sanitizedSnap = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", generation, 2, new { method = "snapshot" }),
            CancellationToken.None);
        // Verify full wire round-trip (proving strict UTF-8 without lone surrogates or NULs).
        var wireSanitized = DesktopEnvelopeWire.DecodeFrame(DesktopEnvelopeWire.EncodeFrame(sanitizedSnap));
        var rootJson = wireSanitized.Body.GetProperty("result").GetProperty("root");
        var sanitizedRootName = rootJson.GetProperty("name").GetString()!;
        Assert.Equal(4095, sanitizedRootName.Length);
        Assert.Equal(new string('A', 4095), sanitizedRootName);
        Assert.Equal(4096, rootJson.GetProperty("automationId").GetString()!.Length);

        var childJson = rootJson.GetProperty("children")[0];
        Assert.Equal("42.2", childJson.GetProperty("runtimeId").GetString());
        Assert.False(childJson.TryGetProperty("automationId", out var childAutoProp) && childAutoProp.ValueKind != JsonValueKind.Null);
        Assert.Equal("Edit", childJson.GetProperty("controlType").GetString());
        var childName = childJson.GetProperty("name").GetString()!;
        Assert.Equal(4096, childName.Length);
        Assert.EndsWith("🚀", childName, StringComparison.Ordinal);
        fakeUia.CustomRoot = null;

        // 5. user.command rejects requiresElevation with DESKTOP_ELEVATION_LEASE_UNAVAILABLE, and runs real PowerShell in default 'shared' root!
        var elevRejected = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.command",
                generation,
                2,
                new { script = "Write-Output 'hi'", requiresElevation = true }),
            CancellationToken.None);
        Assert.Equal(DesktopErrorCodes.ElevationLeaseUnavailable, elevRejected.Body.GetProperty("errorCode").GetString());

        var cmdReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.command",
                generation,
                2,
                new { script = "Write-Output 'desktop-ps-ok'" }),
            CancellationToken.None);
        Assert.Equal("interactive-user", cmdReply.Body.GetProperty("executionIdentity").GetString());
        var cmdResult = cmdReply.Body.GetProperty("result");
        Assert.Equal(0, cmdResult.GetProperty("exitCode").GetInt32());
        Assert.Contains("desktop-ps-ok", cmdResult.GetProperty("standardOutput").GetString(), StringComparison.Ordinal);
        Assert.False(cmdResult.GetProperty("timedOut").GetBoolean());

        // 6. user.files write (without expectedSha256, matching Mac CompanionDesktopActions.swift), list '.', stat, read, and >512 KiB rejection!
        var fileContent = System.Text.Encoding.UTF8.GetBytes("hello from non-rdp desktop!");
        var writeReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.files",
                generation,
                2,
                new
                {
                    method = "write",
                    relativePath = "notes.txt",
                    contentBase64 = Convert.ToBase64String(fileContent),
                    overwrite = true,
                }),
            CancellationToken.None);
        Assert.Equal("notes.txt", writeReply.Body.GetProperty("result").GetProperty("name").GetString());

        var listReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.files",
                generation,
                2,
                new { method = "list", relativePath = "." }),
            CancellationToken.None);
        Assert.Equal(1, listReply.Body.GetProperty("result").GetProperty("entries").GetArrayLength());

        var readReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.files",
                generation,
                2,
                new { method = "read", relativePath = "notes.txt" }),
            CancellationToken.None);
        var readBack = Convert.FromBase64String(readReply.Body.GetProperty("result").GetProperty("contentBase64").GetString()!);
        Assert.Equal(fileContent, readBack);

        var oversizedBase64 = Convert.ToBase64String(new byte[InteractiveUserOperationsHost.MaximumInlineFileBytes + 1]);
        var oversizedReply = await host.DispatchAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.files",
                generation,
                2,
                new { method = "write", relativePath = "big.bin", contentBase64 = oversizedBase64 }),
            CancellationToken.None);
        Assert.Equal(DesktopErrorCodes.BinaryTransferRequired, oversizedReply.Body.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task DesktopSessionOrchestrator_CoordinatesObserveStreamingDesktopSwitchAndDisconnectCleanup()
    {
        var probe = new FakeDesktopProbe();
        var inputBackend = new RecordingInputBackend();
        using var capturer = new SyntheticScreenCapturer();
        var jpegEncoder = new WicJpegSnapshotEncoder();
        using var h264Encoder = new MediaFoundationH264Encoder();

        await using var orchestrator = new DesktopSessionOrchestrator(
            capturer,
            jpegEncoder,
            h264Encoder,
            environmentProbe: probe,
            inputBackend: inputBackend,
            initialSessionId: 1);

        // 1. status
        var statusReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0));
        Assert.True(orchestrator.Channel.TryDequeueNext(out _));
        var gen = statusReply.Generation;
        Assert.Equal("ready", statusReply.Body.GetProperty("state").GetProperty("status").GetString());

        // 2. observe retains actionable observationID and returns JPEG frame
        var observeReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", gen, 1, new { retainObservation = true }));
        Assert.True(orchestrator.Channel.TryDequeueNext(out _));
        Assert.Equal("frame", observeReply.Kind);
        Assert.Equal("jpeg", observeReply.Body.GetProperty("codec").GetString());
        var actionableObsId = observeReply.Body.GetProperty("observationID").GetString()!;
        Assert.Equal(1, orchestrator.Observations.Count);

        // 3. Execute key down via actionable observationID -> held in journal
        var actionReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "action",
                gen,
                1,
                new { observationID = actionableObsId, kind = "key", virtualKey = 0x10, pressed = true }));
        Assert.True(orchestrator.Channel.TryDequeueNext(out _));
        Assert.True(actionReply.Body.GetProperty("accepted").GetBoolean());
        Assert.Contains((ushort)0x10, orchestrator.HeldInputs.HeldKeys);

        // 4. Start stream -> correlated response arrives BEFORE any pushed H.264 frame;
        //    pushed viewport frame observationIDs NEVER enter actionable ObservationLedger!
        var startReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "startStream", gen, 1, new { frameRate = 15 }));
        Assert.Equal("response", startReply.Kind);

        var stopReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "stopStream", gen, 1));
        Assert.Equal("response", stopReply.Kind);

        while (orchestrator.Channel.TryDequeueNext(out _))
        {
        }

        // Verify deterministic TryExecuteStreamTick congestion & priority preemption with real H.264 IDR + P frames:
        orchestrator.DesktopFollower.SetStreaming(true);
        typeof(DesktopSessionOrchestrator)
            .GetMethod("SetStreamingFlag", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
            .Invoke(orchestrator, [true]);

        // Tick 1 produces IDR keyframe in single video slot; Observations.Count stays 0!
        Assert.True(orchestrator.TryExecuteStreamTick());
        Assert.Equal(0, orchestrator.Observations.Count);

        // Tick 2 while video slot is still occupied returns false (skips encode rather than dropping P-frame!).
        Assert.False(orchestrator.TryExecuteStreamTick());

        // Enqueue an RPC status while IDR sits in video slot -> RPC status preempts video slot!
        _ = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", gen, 1));
        Assert.True(orchestrator.Channel.TryDequeueNext(out var preemptingRpc));
        Assert.Equal("response", preemptingRpc!.Kind);
        Assert.Equal("status", preemptingRpc.Operation);

        Assert.True(orchestrator.Channel.TryDequeueNext(out var pushedIdr));
        Assert.Equal("frame", pushedIdr!.Kind);
        Assert.Null(pushedIdr.Id);
        Assert.Equal("h264", pushedIdr.Body.GetProperty("codec").GetString());
        var idrNals = H264AnnexBNormalizer.ParseStrictAnnexBNals(DesktopEnvelopeWire.DecodePayloadBytes(pushedIdr));
        Assert.Equal(H264AnnexBNormalizer.NalTypeSps, idrNals[0][0] & 0x1F);

        // Next tick produces ordered P-frame now that video slot drained.
        Assert.True(orchestrator.TryExecuteStreamTick());
        Assert.True(orchestrator.Channel.TryDequeueNext(out var pushedNext));
        Assert.Equal("frame", pushedNext!.Kind);
        Assert.Equal("h264", pushedNext.Body.GetProperty("codec").GetString());

        await orchestrator.DisconnectAsync();
        Assert.Empty(orchestrator.HeldInputs.HeldKeys);
        Assert.Contains("keyUp:16", inputBackend.Events);
    }

    [Fact]
    public async Task DesktopSessionOrchestrator_RunSessionAsync_ProcessesFullDuplexPipeLoopbackAndReleasesHeldInputOnEof()
    {
        var pipeName = $"jts-desktop-test-{Guid.NewGuid():N}";
        using var serverPipe = new System.IO.Pipes.NamedPipeServerStream(
            pipeName,
            System.IO.Pipes.PipeDirection.InOut,
            1,
            System.IO.Pipes.PipeTransmissionMode.Byte,
            System.IO.Pipes.PipeOptions.Asynchronous);
        using var clientPipe = new System.IO.Pipes.NamedPipeClientStream(
            ".",
            pipeName,
            System.IO.Pipes.PipeDirection.InOut,
            System.IO.Pipes.PipeOptions.Asynchronous);

        var connectTask = serverPipe.WaitForConnectionAsync();
        await clientPipe.ConnectAsync(5_000);
        await connectTask;

        var probe = new FakeDesktopProbe();
        var inputBackend = new RecordingInputBackend();
        using var capturer = new SyntheticScreenCapturer();
        var jpegEncoder = new WicJpegSnapshotEncoder();
        using var h264Encoder = new MediaFoundationH264Encoder();

        await using var orchestrator = new DesktopSessionOrchestrator(
            capturer,
            jpegEncoder,
            h264Encoder,
            environmentProbe: probe,
            inputBackend: inputBackend,
            initialSessionId: 1);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var sessionTask = orchestrator.RunSessionAsync(serverPipe, cts.Token);

        // 1. status over duplex pipe
        var statusId = Guid.NewGuid().ToString("D");
        await DesktopEnvelopeWire.WriteAsync(
            clientPipe,
            DesktopEnvelope.CreateRequest(statusId, "status", Guid.NewGuid(), 0),
            cts.Token);
        var statusResp = await DesktopEnvelopeWire.ReadAsync(clientPipe, cts.Token);
        Assert.NotNull(statusResp);
        Assert.Equal(statusId, statusResp!.Id);
        var gen = statusResp.Generation;

        // 2. observe + hold left mouse button over duplex pipe
        var obsReqId = Guid.NewGuid().ToString("D");
        await DesktopEnvelopeWire.WriteAsync(
            clientPipe,
            DesktopEnvelope.CreateRequest(obsReqId, "observe", gen, 1, new { retainObservation = true }),
            cts.Token);
        var obsResp = await DesktopEnvelopeWire.ReadAsync(clientPipe, cts.Token);
        Assert.NotNull(obsResp);
        Assert.Equal("frame", obsResp!.Kind);
        var obsId = obsResp.Body.GetProperty("observationID").GetString()!;

        var actReqId = Guid.NewGuid().ToString("D");
        await DesktopEnvelopeWire.WriteAsync(
            clientPipe,
            DesktopEnvelope.CreateRequest(
                actReqId,
                "action",
                gen,
                1,
                new { observationID = obsId, kind = "pointerButton", x = 10, y = 10, button = "left", pressed = true }),
            cts.Token);
        var actResp = await DesktopEnvelopeWire.ReadAsync(clientPipe, cts.Token);
        Assert.NotNull(actResp);
        Assert.Equal(actReqId, actResp!.Id);

        // 3. Close client pipe (simulating relay/lane disconnect) -> session exits cleanly and releases held left button!
        clientPipe.Close();
        await sessionTask;

        Assert.Empty(orchestrator.HeldInputs.HeldMouseButtons);
        Assert.Contains("mouse:Left:up", inputBackend.Events);
    }

    [Fact]
    public async Task DesktopSessionOrchestrator_AdvertisesAndDispatchesManualInputWithoutTouchingObservationLedger()
    {
        var probe = new FakeDesktopProbe();
        var inputBackend = new RecordingInputBackend
        {
            VirtualScreen = new DesktopMonitorBounds(0, 0, 320, 240),
        };
        using var capturer = new SyntheticScreenCapturer();
        var jpegEncoder = new WicJpegSnapshotEncoder();
        using var h264Encoder = new MediaFoundationH264Encoder();

        await using var orchestrator = new DesktopSessionOrchestrator(
            capturer,
            jpegEncoder,
            h264Encoder,
            environmentProbe: probe,
            inputBackend: inputBackend,
            initialSessionId: 1);

        var statusReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0));
        Assert.True(orchestrator.Channel.TryDequeueNext(out _));
        Assert.True(statusReply.Body.GetProperty("state").GetProperty("capabilities").GetProperty("manualInput").GetBoolean());
        var gen = statusReply.Generation;

        // Valid generation dispatches manualInput directly without an observe round-trip and tracks held inputs.
        var manualReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "manualInput",
                gen,
                1,
                new
                {
                    kind = "pointerButton",
                    x = 160,
                    y = 120,
                    button = "left",
                    pressed = true,
                    frameWidth = 320,
                    frameHeight = 240,
                }));
        Assert.True(orchestrator.Channel.TryDequeueNext(out _));
        Assert.True(manualReply.Body.GetProperty("accepted").GetBoolean());
        Assert.Equal(0, orchestrator.Observations.Count);
        Assert.Contains(DesktopMouseButton.Left, orchestrator.HeldInputs.HeldMouseButtons);

        // Stale generation is rejected with DESKTOP_SESSION_CHANGED.
        var staleReply = await orchestrator.ProcessRequestAsync(
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "manualInput",
                Guid.NewGuid(),
                1,
                new { kind = "pointerMove", x = 10, y = 10 }));
        Assert.True(orchestrator.Channel.TryDequeueNext(out _));
        Assert.Equal(DesktopErrorCodes.SessionChanged, staleReply.Body.GetProperty("errorCode").GetString());

        await orchestrator.DisconnectAsync();
        Assert.Empty(orchestrator.HeldInputs.HeldMouseButtons);
        Assert.Contains("mouse:Left:up", inputBackend.Events);
    }

    private sealed class StaticUserIdentityProvider(string sid, int SessionId) : IUserIdentityProvider
    {
        public InteractiveUserIdentity GetCurrentIdentity() => new(sid, SessionId);
    }

    private sealed class FakeUiAutomationService : IUiAutomationService
    {
        public int InvokeCount { get; private set; }

        public UiaElement? CustomRoot { get; set; }

        private static readonly UiaElement SampleElement = new(
            RuntimeId: "42.1",
            AutomationId: "OkButton",
            Name: "OK",
            ControlType: "Button",
            ProcessId: 4242,
            IsEnabled: true,
            IsOffscreen: false,
            Bounds: new UiaBounds(10, 20, 100, 32),
            Children: []);

        public ValueTask<UiaSnapshot> SnapshotAsync(int maximumDepth, int maximumNodes, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new UiaSnapshot(CustomRoot ?? SampleElement, Truncated: false, NodeCount: CustomRoot is null ? 1 : 2));

        public ValueTask<IReadOnlyList<UiaElement>> FindAsync(UiaSelector selector, int maximumResults, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<UiaElement>>([CustomRoot ?? SampleElement]);

        public ValueTask InvokeAsync(UiaSelector selector, CancellationToken cancellationToken)
        {
            selector.ValidateForMutation();
            InvokeCount++;
            return ValueTask.CompletedTask;
        }

        public ValueTask SetValueAsync(UiaSelector selector, string value, CancellationToken cancellationToken)
        {
            selector.ValidateForMutation();
            return ValueTask.CompletedTask;
        }

        public ValueTask SelectAsync(UiaSelector selector, CancellationToken cancellationToken)
        {
            selector.ValidateForMutation();
            return ValueTask.CompletedTask;
        }

        public ValueTask<UiaElement> WaitAsync(UiaSelector selector, TimeSpan timeout, CancellationToken cancellationToken) =>
            ValueTask.FromResult(SampleElement);

        public async IAsyncEnumerable<UiaEvent> WatchAsync(
            UiaSelector? scope,
            IReadOnlyCollection<string> eventTypes,
            [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask;
            yield break;
        }
    }

    private sealed class SyntheticScreenCapturer : IScreenCapturer
    {
        private int _tick;
        private readonly DesktopMonitorDescriptor _monitor = new("DISPLAY1", 320, 240, 0, 0, 96, 96, IsPrimary: true);

        public DesktopMonitorDescriptor? SelectedMonitor => _monitor;

        public IReadOnlyList<DesktopMonitorDescriptor> EnumerateMonitors() => [_monitor];

        public DesktopMonitorDescriptor SelectMonitor(string monitorId) =>
            monitorId == _monitor.Id
                ? _monitor
                : throw new DesktopOperationException(DesktopErrorCodes.MonitorNotFound);

        public DesktopRawFrame CaptureFrame() =>
            MediaEncodingAndDesktopStateTests.CreateSyntheticQuadrantFrame(320, 240, (++_tick) * 16);

        public void Dispose()
        {
        }
    }

    private sealed class TempSharedDirectory : IDisposable
    {
        public TempSharedDirectory()
        {
            Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"jts-desktop-tests-{Guid.NewGuid():N}");
            Directory.CreateDirectory(Path);
        }

        public string Path { get; }

        public void Dispose()
        {
            if (Directory.Exists(Path))
            {
                Directory.Delete(Path, recursive: true);
            }
        }
    }
}
