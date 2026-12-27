using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.CompilerServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using JTS.WindowsCompanion.Automation;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Desktop.Encoding;
using JTS.WindowsCompanion.Desktop.Input;
using JTS.WindowsCompanion.Desktop.UserSession;
using JTS.WindowsCompanion.Desktop.Wire;
using JTS.WindowsCompanion.Files;
using JTS.WindowsCompanion.Shell;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace JTS.WindowsCompanion.DesktopService.Tests;

public sealed class DesktopBrokerIntegrationTests
{
    private static readonly string CurrentUserSid = WindowsIdentity.GetCurrent().User!.Value;

    [Fact]
    public async Task Broker_RejectsUnauthorizedCallerFailClosedWithoutTouchingChildProcesses()
    {
        await using var harness = await BrokerTestHarness.StartAsync(
            callerVerifier: new RejectingCallerVerifier(),
            userSessionAvailable: true);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var client = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
            harness.PipeName,
            TimeSpan.FromSeconds(5),
            expectedServerProcessId: (uint)Environment.ProcessId,
            cts.Token);

        var openReq = DesktopBrokerWire.EncodeOpenSessionRequest(CreateOpenRequest(new string('1', 64)));
        await DesktopBrokerWire.WriteRawFrameAsync(client, openReq, cts.Token);

        var reply = await DesktopBrokerWire.ReadResponseAsync(client, cts.Token);
        Assert.False(reply.Ok);
        Assert.Equal(DesktopBrokerErrorCodes.Unauthorized, reply.ErrorCode);
        Assert.Equal((uint)Environment.ProcessId, ((RejectingCallerVerifier)harness.CallerVerifier).ObservedClientPid);
        Assert.Equal(0, harness.Launcher.SessionHostLaunchCount);
        Assert.Equal(0, harness.Launcher.UserAgentLaunchCount);
    }

    [Fact]
    public async Task Broker_RoutesOpenSessionPrimaryAndSecondaryUserOperationsAndSelectSessionInvalidation()
    {
        await using var harness = await BrokerTestHarness.StartAsync(
            callerVerifier: new CurrentProcessCallerVerifier(),
            userSessionAvailable: true);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var owner = new string('a', 64);

        // 1. Connect primary desktop lane
        using var primaryPipe = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(owner), cts.Token);

        // status
        var statusReply = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
            cts.Token);
        Assert.Equal("response", statusReply.Kind);
        Assert.Equal(1, statusReply.SessionId);
        Assert.Equal("ready", statusReply.Body.GetProperty("state").GetProperty("status").GetString());
        var gen1 = statusReply.Generation;

        // sessions
        var sessionsReply = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "sessions", gen1, 1),
            cts.Token);
        Assert.Equal(2, sessionsReply.Body.GetProperty("sessions").GetArrayLength());

        // observe -> WIC JPEG frame + single-use actionable observationID
        var observeReply = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", gen1, 1, new { retainObservation = true }),
            cts.Token);
        Assert.Equal("frame", observeReply.Kind);
        Assert.Equal("jpeg", observeReply.Body.GetProperty("codec").GetString());
        var jpegBytes = DesktopEnvelopeWire.DecodePayloadBytes(observeReply);
        Assert.True(jpegBytes.Length > 64 && jpegBytes[0] == 0xFF && jpegBytes[1] == 0xD8);
        var obsId = observeReply.Body.GetProperty("observationID").GetString()!;

        // action (click) consumes observationID
        var actionReply = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "action",
                gen1,
                1,
                new { observationID = obsId, kind = "click", x = 40, y = 50, button = "left" }),
            cts.Token);
        Assert.True(actionReply.Body.GetProperty("accepted").GetBoolean());
        var host1 = harness.Launcher.GetHostInstance(1);
        Assert.Contains("mouse:Left:down", host1.InputBackend.Events);
        Assert.Contains("mouse:Left:up", host1.InputBackend.Events);

        // startStream -> correlated response arrives strictly BEFORE pushed H.264 IDR frame
        var startStreamId = Guid.NewGuid().ToString("D");
        await DesktopEnvelopeWire.WriteAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(startStreamId, "startStream", gen1, 1, new { frameRate = 15 }),
            cts.Token);

        var startResp = await DesktopEnvelopeWire.ReadAsync(primaryPipe, cts.Token);
        Assert.NotNull(startResp);
        Assert.Equal("response", startResp!.Kind);
        Assert.Equal(startStreamId, startResp.Id);
        Assert.True(startResp.Body.GetProperty("streaming").GetBoolean());

        var pushedH264 = await DesktopEnvelopeWire.ReadAsync(primaryPipe, cts.Token);
        Assert.NotNull(pushedH264);
        Assert.Equal("frame", pushedH264!.Kind);
        Assert.Null(pushedH264.Id);
        Assert.Equal("h264", pushedH264.Body.GetProperty("codec").GetString());
        var h264Nals = H264AnnexBNormalizer.ParseStrictAnnexBNals(DesktopEnvelopeWire.DecodePayloadBytes(pushedH264));
        Assert.Equal(H264AnnexBNormalizer.NalTypeSps, h264Nals[0][0] & 0x1F);

        // stopStream drains pending stream frames
        var stopStreamId = Guid.NewGuid().ToString("D");
        await DesktopEnvelopeWire.WriteAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(stopStreamId, "stopStream", gen1, 1),
            cts.Token);
        DesktopEnvelope? stopResp;
        do
        {
            stopResp = await DesktopEnvelopeWire.ReadAsync(primaryPipe, cts.Token);
            Assert.NotNull(stopResp);
        }
        while (stopResp!.Id != stopStreamId);
        Assert.False(stopResp.Body.GetProperty("streaming").GetBoolean());

        // 2. Connect concurrent secondary desktop lane for bindUserSession -> user.uia / user.command / user.files
        using var userPipe = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(owner), cts.Token);

        // Calling user.uia before bindUserSession fails closed with DESKTOP_USER_NOT_BOUND
        var unboundReply = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", gen1, 1, new { method = "snapshot" }),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.UserNotBound, unboundReply.Body.GetProperty("errorCode").GetString());
        Assert.Equal(0, harness.Launcher.UserAgentLaunchCount);

        // Calling bindUserSession with mismatched generation fails with DESKTOP_SESSION_CHANGED
        var staleGen = Guid.NewGuid();
        var badBindReply = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "bindUserSession",
                staleGen,
                1,
                new { generation = staleGen.ToString("D"), sessionId = 1 }),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.SessionChanged, badBindReply.Body.GetProperty("errorCode").GetString());

        // Valid bindUserSession launches --user-agent under interactive user identity (never S-1-5-18)
        var bindReply = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "bindUserSession",
                gen1,
                1,
                new { generation = gen1.ToString("D"), sessionId = 1 }),
            cts.Token);
        Assert.True(bindReply.Body.GetProperty("bound").GetBoolean());
        Assert.Equal("interactive-user", bindReply.Body.GetProperty("executionIdentity").GetString());
        Assert.NotEqual("S-1-5-18", bindReply.Body.GetProperty("userSID").GetString());
        Assert.Equal(1, harness.Launcher.UserAgentLaunchCount);

        // user.uia snapshot + invoke
        var uiaSnap = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", gen1, 1, new { method = "snapshot" }),
            cts.Token);
        var uiaObs = uiaSnap.Body.GetProperty("observationID").GetString()!;
        var uiaInvoke = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.uia",
                gen1,
                1,
                new
                {
                    method = "invoke",
                    observationID = uiaObs,
                    selector = new { automationId = "ApproveBtn", name = "Approve", processId = 1010 },
                }),
            cts.Token);
        Assert.True(uiaInvoke.Body.GetProperty("result").GetProperty("completed").GetBoolean());

        // user.command runs PowerShell in shared root
        var cmdReply = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.command",
                gen1,
                1,
                new { script = "Write-Output 'broker-user-agent-ok'" }),
            cts.Token);
        Assert.Equal("interactive-user", cmdReply.Body.GetProperty("executionIdentity").GetString());
        Assert.Contains(
            "broker-user-agent-ok",
            cmdReply.Body.GetProperty("result").GetProperty("standardOutput").GetString(),
            StringComparison.Ordinal);

        // user.files write + read in shared root
        var payload = Encoding.UTF8.GetBytes("broker-sandbox-data");
        var fileWrite = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "user.files",
                gen1,
                1,
                new
                {
                    method = "write",
                    relativePath = "hello.txt",
                    contentBase64 = Convert.ToBase64String(payload),
                    overwrite = true,
                }),
            cts.Token);
        Assert.Equal("hello.txt", fileWrite.Body.GetProperty("result").GetProperty("name").GetString());

        // 3. selectSession(2) switches primary lane to Session 2 and invalidates the old Session 1 user binding!
        var selectReply = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "selectSession",
                gen1,
                1,
                new { sessionId = 2 }),
            cts.Token);
        Assert.Equal(2, selectReply.SessionId);
        Assert.NotEqual(gen1, selectReply.Generation);

        var invalidatedUserCall = await SendAndReceiveAsync(
            userPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", gen1, 1, new { method = "snapshot" }),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.SessionChanged, invalidatedUserCall.Body.GetProperty("errorCode").GetString());
    }

    [Fact]
    public async Task LockedSession_ErrorNoToken_ReturnsUserSessionUnavailableWithoutLaunchingAsSystem()
    {
        // Part A: Direct Win32DesktopChildProcessLauncher verification with ERROR_NO_TOKEN (1008).
        var tempExe = Path.Combine(Path.GetTempPath(), $"jts-lock-test-{Guid.NewGuid():N}.exe");
        await File.WriteAllBytesAsync(tempExe, [0x4D, 0x5A]);
        try
        {
            var systemLaunchAttempted = false;
            using (var readLock = new FileStream(tempExe, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                var win32Launcher = new Win32DesktopChildProcessLauncher(
                    readLock,
                    new ErrorNoTokenWtsProvider(),
                    onSystemProcessLaunchAttempted: () => systemLaunchAttempted = true);

                var attempt = await win32Launcher.TryLaunchUserAgentAsync(
                    sessionId: 1,
                    sharedRootPath: Path.GetTempPath(),
                    CancellationToken.None);

                Assert.True(attempt.IsUserSessionUnavailable);
                Assert.Null(attempt.Connection);
                Assert.False(systemLaunchAttempted);
            }

            // Part B: End-to-end broker verification on a locked Winlogon session where WTSQueryUserToken yields ERROR_NO_TOKEN.
            await using var harness = await BrokerTestHarness.StartAsync(
                callerVerifier: new CurrentProcessCallerVerifier(),
                userSessionAvailable: false,
                desktopName: "Winlogon",
                hasInteractiveUser: false);

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            var owner = new string('c', 64);

            using var primaryPipe = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(owner), cts.Token);
            var statusReply = await SendAndReceiveAsync(
                primaryPipe,
                DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
                cts.Token);
            Assert.Equal("waitingForLogin", statusReply.Body.GetProperty("state").GetProperty("status").GetString());
            Assert.Equal("winlogon", statusReply.Body.GetProperty("state").GetProperty("desktop").GetString());
            var gen = statusReply.Generation;

            // Lock-screen capture (observe) still works via Session-N SYSTEM --session-host
            var obs = await SendAndReceiveAsync(
                primaryPipe,
                DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", gen, 1),
                cts.Token);
            Assert.Equal("frame", obs.Kind);

            // Secondary lane bindUserSession fails closed with DESKTOP_USER_SESSION_UNAVAILABLE and NEVER runs as SYSTEM!
            using var secondaryPipe = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(owner), cts.Token);
            var bindReply = await SendAndReceiveAsync(
                secondaryPipe,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "bindUserSession",
                    gen,
                    1,
                    new { generation = gen.ToString("D"), sessionId = 1 }),
                cts.Token);
            Assert.Equal("response", bindReply.Kind);
            Assert.Equal(DesktopErrorCodes.UserSessionUnavailable, bindReply.Body.GetProperty("errorCode").GetString());
            Assert.Equal(0, harness.Launcher.ActiveUserAgentCount);

            var followUpCmd = await SendAndReceiveAsync(
                secondaryPipe,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.command",
                    gen,
                    1,
                    new { script = "whoami" }),
                cts.Token);
            Assert.Equal(DesktopErrorCodes.UserNotBound, followUpCmd.Body.GetProperty("errorCode").GetString());
        }
        finally
        {
            if (File.Exists(tempExe))
            {
                File.Delete(tempExe);
            }
        }
    }

    [Fact]
    public async Task RevokeAndDrain_StopsStreamingReleasesHeldInputsAndTerminatesUserAgentBeforeReturningOk()
    {
        await using var harness = await BrokerTestHarness.StartAsync(
            callerVerifier: new CurrentProcessCallerVerifier(),
            userSessionAvailable: true,
            userAgentDrainDelay: TimeSpan.FromMilliseconds(120));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var owner = new string('d', 64);
        var pairingId = Guid.NewGuid();
        var openRequest = CreateOpenRequest(owner, pairingId);

        using var primaryPipe = await harness.OpenVerifiedSessionPipeAsync(openRequest, cts.Token);
        var status = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
            cts.Token);
        var gen = status.Generation;

        // Hold VK_SHIFT (0x10) and Left mouse button down in Session 1!
        var obs1 = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", gen, 1, new { retainObservation = true }),
            cts.Token);
        var obsId1 = obs1.Body.GetProperty("observationID").GetString()!;
        _ = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "action",
                gen,
                1,
                new { observationID = obsId1, kind = "key", virtualKey = 0x10, pressed = true }),
            cts.Token);

        var obs2 = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", gen, 1, new { retainObservation = true }),
            cts.Token);
        var obsId2 = obs2.Body.GetProperty("observationID").GetString()!;
        _ = await SendAndReceiveAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "action",
                gen,
                1,
                new { observationID = obsId2, kind = "pointerButton", x = 20, y = 20, button = "left", pressed = true }),
            cts.Token);

        var host1 = harness.Launcher.GetHostInstance(1);
        Assert.Contains((ushort)0x10, host1.Orchestrator.HeldInputs.HeldKeys);
        Assert.Contains(DesktopMouseButton.Left, host1.Orchestrator.HeldInputs.HeldMouseButtons);

        // Start viewport streaming on primary pipe
        var startId = Guid.NewGuid().ToString("D");
        await DesktopEnvelopeWire.WriteAsync(
            primaryPipe,
            DesktopEnvelope.CreateRequest(startId, "startStream", gen, 1, new { frameRate = 20 }),
            cts.Token);
        _ = await DesktopEnvelopeWire.ReadAsync(primaryPipe, cts.Token);
        Assert.True(host1.Orchestrator.IsStreaming);

        // Bind secondary user-agent session
        using var secondaryPipe = await harness.OpenVerifiedSessionPipeAsync(openRequest, cts.Token);
        var bindReply = await SendAndReceiveAsync(
            secondaryPipe,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "bindUserSession",
                gen,
                1,
                new { generation = gen.ToString("D"), sessionId = 1 }),
            cts.Token);
        Assert.True(bindReply.Body.GetProperty("bound").GetBoolean());
        Assert.Equal(1, harness.Launcher.ActiveUserAgentCount);

        // Issue revokeAndDrain on a 3rd broker connection and assert drain finishes BEFORE ok:true returns!
        using var revokePipe = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
            harness.PipeName,
            TimeSpan.FromSeconds(5),
            expectedServerProcessId: (uint)Environment.ProcessId,
            cts.Token);

        var revokeBytes = DesktopBrokerWire.EncodeRevokeAndDrainRequest(
            new DesktopBrokerRevokeAndDrainRequest(owner, pairingId));
        await DesktopBrokerWire.WriteRawFrameAsync(revokePipe, revokeBytes, cts.Token);

        var revokeReply = await DesktopBrokerWire.ReadResponseAsync(revokePipe, cts.Token);
        var replyReceivedTimestamp = Stopwatch.GetTimestamp();

        Assert.True(revokeReply.Ok);
        Assert.Null(revokeReply.ErrorCode);

        // Immediately upon receiving ok:true (with zero extra waiting!), verify every drain invariant is ALREADY satisfied:
        Assert.False(host1.Orchestrator.IsStreaming);
        Assert.Empty(host1.Orchestrator.HeldInputs.HeldKeys);
        Assert.Empty(host1.Orchestrator.HeldInputs.HeldMouseButtons);
        Assert.Contains("keyUp:16", host1.InputBackend.Events);
        Assert.Contains("mouse:Left:up", host1.InputBackend.Events);
        Assert.Equal(0, harness.Launcher.ActiveUserAgentCount);
        Assert.True(harness.Launcher.LastUserAgentTerminatedTimestamp > 0);
        Assert.True(harness.Launcher.LastUserAgentTerminatedTimestamp <= replyReceivedTimestamp);
    }

    [Fact]
    public async Task RealUserAgentSubprocess_SupervisedInKillOnCloseJobObject_ExecutesAndTerminatesCleanly()
    {
        var currentSessionId = Process.GetCurrentProcess().SessionId;
        if (currentSessionId < 1 || string.Equals(CurrentUserSid, "S-1-5-18", StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        var exePath = Path.Combine(AppContext.BaseDirectory, "JTS.WindowsCompanion.DesktopService.exe");
        var pipeName = $"JTSDesktopUser-{Guid.NewGuid():N}";
        var pipeSddl = DesktopNamedPipeSecurity.BuildPrivateUserAgentPipeSddl(CurrentUserSid, serverOwnerSid: CurrentUserSid);
        var sharedDir = Path.Combine(Path.GetTempPath(), $"jts-real-agent-{Guid.NewGuid():N}");
        Directory.CreateDirectory(sharedDir);

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            using var job = WindowsKillOnCloseJobObject.Create();
            await using var pipeServer = DesktopNamedPipeSecurity.CreateProtectedPipeServer(
                pipeName,
                pipeSddl,
                maxInstances: 1,
                firstInstance: true);

            using var child = Process.Start(new ProcessStartInfo(exePath)
            {
                ArgumentList =
                {
                    "--user-agent",
                    "--pipe",
                    pipeName,
                    "--session",
                    currentSessionId.ToString(System.Globalization.CultureInfo.InvariantCulture),
                    "--shared-root",
                    sharedDir,
                },
                CreateNoWindow = true,
                UseShellExecute = false,
            })!;

            job.AssignProcess(child.SafeHandle);
            await pipeServer.WaitForConnectionAsync(cts.Token);
            Assert.Equal((uint)child.Id, DesktopNamedPipeSecurity.RequireConnectedClientProcessId(pipeServer));

            var gen = Guid.NewGuid();
            var bindReply = await SendAndReceiveAsync(
                pipeServer,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "bindUserSession",
                    gen,
                    currentSessionId,
                    new { generation = gen.ToString("D"), sessionId = currentSessionId }),
                cts.Token);
            Assert.True(bindReply.Body.GetProperty("bound").GetBoolean());
            Assert.Equal(CurrentUserSid, bindReply.Body.GetProperty("userSID").GetString());

            // Execute a real user.command (PowerShell) and verify $env:USERNAME / $env:COMPUTERNAME survive environment scrubbing.
            var commandReply = await SendAndReceiveAsync(
                pipeServer,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.command",
                    gen,
                    currentSessionId,
                    new { script = "Write-Output \"LIVE-USER-OK:$($env:USERNAME):$($env:COMPUTERNAME)\"" }),
                cts.Token);
            Assert.Equal("interactive-user", commandReply.Body.GetProperty("executionIdentity").GetString());
            Assert.Equal(0, commandReply.Body.GetProperty("result").GetProperty("exitCode").GetInt32());
            Assert.Contains(
                $"LIVE-USER-OK:{Environment.UserName}:{Environment.MachineName}",
                commandReply.Body.GetProperty("result").GetProperty("standardOutput").GetString(),
                StringComparison.OrdinalIgnoreCase);

            // Execute a real user.uia desktop snapshot and verify exact declared nodeCount parity with Mac WindowsUIAResult.swift.
            var uiaReply = await SendAndReceiveAsync(
                pipeServer,
                DesktopEnvelope.CreateRequest(
                    Guid.NewGuid().ToString("D"),
                    "user.uia",
                    gen,
                    currentSessionId,
                    new { method = "snapshot", maximumDepth = 2, maximumNodes = 64 }),
                cts.Token);
            Assert.Equal("interactive-user", uiaReply.Body.GetProperty("executionIdentity").GetString());
            Assert.True(DesktopEnvelopeWire.TryParseLowercaseUuid(uiaReply.Body.GetProperty("observationID").GetString(), out _));
            var uiaResult = uiaReply.Body.GetProperty("result");
            var declaredNodes = uiaResult.GetProperty("nodeCount").GetInt32();
            Assert.InRange(declaredNodes, 1, 64);
            Assert.Equal(CountUiaJsonNodes(uiaResult.GetProperty("root")), declaredNodes);

            // Closing the KILL_ON_JOB_CLOSE job handle immediately terminates the child process in kernel.
            job.Dispose();
            await child.WaitForExitAsync(cts.Token);
            Assert.True(child.HasExited);

            static int CountUiaJsonNodes(JsonElement node)
            {
                var count = 1;
                foreach (var childElement in node.GetProperty("children").EnumerateArray())
                {
                    count += CountUiaJsonNodes(childElement);
                }

                return count;
            }
        }
        finally
        {
            if (Directory.Exists(sharedDir))
            {
                Directory.Delete(sharedDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Broker_EnforcesInternalOperationBlockOwnerBusyExclusivityAndPairingScopedRevoke()
    {
        await using var harness = await BrokerTestHarness.StartAsync(
            callerVerifier: new CurrentProcessCallerVerifier(),
            userSessionAvailable: true);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ownerA = new string('a', 64);
        var ownerB = new string('b', 64);
        var activePairing = Guid.NewGuid();
        var unrelatedPairing = Guid.NewGuid();

        using var primaryA = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(ownerA, activePairing), cts.Token);
        var statusA = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
            cts.Token);
        var genA = statusA.Generation;

        // 1. External callers MUST NOT be able to invoke internal.* broker<->host commands.
        var forgedInternal = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "internal.drain", genA, 1),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.OperationUnsupported, forgedInternal.Body.GetProperty("errorCode").GetString());

        // 2. A second distinct owner attempting primary desktop operations while ownerA is active gets DESKTOP_BUSY.
        using var primaryB = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(ownerB), cts.Token);
        var busyReply = await SendAndReceiveAsync(
            primaryB,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.Busy, busyReply.Body.GetProperty("errorCode").GetString());

        // 3. fillCredential on 'Default' desktop is rejected with CREDENTIAL_DESKTOP_MISMATCH.
        var obsDefault = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", genA, 1, new { retainObservation = true }),
            cts.Token);
        var obsDefaultId = obsDefault.Body.GetProperty("observationID").GetString()!;
        var mismatchFill = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "fillCredential",
                genA,
                1,
                new
                {
                    observationID = obsDefaultId,
                    purpose = "login",
                    credentialRef = "win-login",
                    secretBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("hunter2")),
                }),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.CredentialDesktopMismatch, mismatchFill.Body.GetProperty("errorCode").GetString());

        // 4. Revoking an unrelated pairingId for ownerA leaves activePairing untouched!
        using (var revokeOther = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
            harness.PipeName,
            TimeSpan.FromSeconds(5),
            expectedServerProcessId: (uint)Environment.ProcessId,
            cts.Token))
        {
            await DesktopBrokerWire.WriteRawFrameAsync(
                revokeOther,
                DesktopBrokerWire.EncodeRevokeAndDrainRequest(new DesktopBrokerRevokeAndDrainRequest(ownerA, unrelatedPairing)),
                cts.Token);
            var revReply = await DesktopBrokerWire.ReadResponseAsync(revokeOther, cts.Token);
            Assert.True(revReply.Ok);
        }

        // primaryA is still alive and responsive!
        var stillAlive = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", genA, 1),
            cts.Token);
        Assert.Equal("ready", stillAlive.Body.GetProperty("state").GetProperty("status").GetString());

        // 5. Revoking ownerA with pairingId: null drains and closes all ownerA sessions, freeing primary slot for ownerB!
        using (var revokeAll = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
            harness.PipeName,
            TimeSpan.FromSeconds(5),
            expectedServerProcessId: (uint)Environment.ProcessId,
            cts.Token))
        {
            await DesktopBrokerWire.WriteRawFrameAsync(
                revokeAll,
                DesktopBrokerWire.EncodeRevokeAndDrainRequest(new DesktopBrokerRevokeAndDrainRequest(ownerA, PairingId: null)),
                cts.Token);
            var revAllReply = await DesktopBrokerWire.ReadResponseAsync(revokeAll, cts.Token);
            Assert.True(revAllReply.Ok);
        }

        var nowAllowedB = await SendAndReceiveAsync(
            primaryB,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
            cts.Token);
        Assert.Equal("ready", nowAllowedB.Body.GetProperty("state").GetProperty("status").GetString());
    }

    [Fact]
    public async Task NormalPipeDisconnect_WithoutRevokeAndDrain_DrainsStreamHeldInputsUserAgentRejectsLingeringUserLaneAndFreesOwnerSlot()
    {
        await using var harness = await BrokerTestHarness.StartAsync(
            callerVerifier: new CurrentProcessCallerVerifier(),
            userSessionAvailable: true);

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ownerA = new string('1', 64);
        var ownerB = new string('2', 64);

        var primaryA = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(ownerA), cts.Token);
        using var secondaryA = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(ownerA), cts.Token);

        var statusA = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
            cts.Token);
        var genA = statusA.Generation;

        // 1. Hold Shift key & left mouse button down and start viewport streaming on Owner A's primary pipe.
        var obs1 = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", genA, 1, new { retainObservation = true }),
            cts.Token);
        _ = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "action",
                genA,
                1,
                new { observationID = obs1.Body.GetProperty("observationID").GetString(), kind = "key", virtualKey = 0x10, pressed = true }),
            cts.Token);

        var obs2 = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "observe", genA, 1, new { retainObservation = true }),
            cts.Token);
        _ = await SendAndReceiveAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "action",
                genA,
                1,
                new { observationID = obs2.Body.GetProperty("observationID").GetString(), kind = "pointerButton", x = 15, y = 15, button = "left", pressed = true }),
            cts.Token);

        var startId = Guid.NewGuid().ToString("D");
        await DesktopEnvelopeWire.WriteAsync(
            primaryA,
            DesktopEnvelope.CreateRequest(startId, "startStream", genA, 1, new { frameRate = 15 }),
            cts.Token);
        _ = await DesktopEnvelopeWire.ReadAsync(primaryA, cts.Token);

        // 2. Bind Owner A's secondary user-operations pipe.
        var bindA = await SendAndReceiveAsync(
            secondaryA,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "bindUserSession",
                genA,
                1,
                new { generation = genA.ToString("D"), sessionId = 1 }),
            cts.Token);
        Assert.True(bindA.Body.GetProperty("bound").GetBoolean());

        var host1 = harness.Launcher.GetHostInstance(1);
        Assert.True(host1.Orchestrator.IsStreaming);
        Assert.NotEmpty(host1.Orchestrator.HeldInputs.HeldKeys);
        Assert.NotEmpty(host1.Orchestrator.HeldInputs.HeldMouseButtons);
        Assert.Equal(1, harness.Launcher.ActiveUserAgentCount);

        // 3. Close Owner A's primary pipe normally (EOF without revokeAndDrain!).
        primaryA.Dispose();

        // Wait briefly for server EOF cleanup task to complete on the disconnected primary pipe.
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);
        while ((host1.Orchestrator.IsStreaming
                || host1.Orchestrator.HeldInputs.HeldKeys.Count > 0
                || host1.Orchestrator.HeldInputs.HeldMouseButtons.Count > 0
                || harness.Launcher.ActiveUserAgentCount > 0)
               && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(20, cts.Token);
        }

        Assert.False(host1.Orchestrator.IsStreaming);
        Assert.Empty(host1.Orchestrator.HeldInputs.HeldKeys);
        Assert.Empty(host1.Orchestrator.HeldInputs.HeldMouseButtons);
        Assert.Contains("keyUp:16", host1.InputBackend.Events);
        Assert.Contains("mouse:Left:up", host1.InputBackend.Events);
        Assert.Equal(0, harness.Launcher.ActiveUserAgentCount);

        // 4. Owner B can immediately claim the primary desktop slot (no leaked DESKTOP_BUSY!),
        //    AND even while Owner B is active on the same Session 1 (same generation UUID!), Owner A's
        //    lingering secondary user.* pipe is strictly rejected with DESKTOP_SESSION_CHANGED!
        using var primaryB = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(ownerB), cts.Token);
        var statusB = await SendAndReceiveAsync(
            primaryB,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", Guid.NewGuid(), 0),
            cts.Token);
        Assert.Equal("ready", statusB.Body.GetProperty("state").GetProperty("status").GetString());

        var lingeringUserCallA = await SendAndReceiveAsync(
            secondaryA,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "user.uia", genA, 1, new { method = "snapshot" }),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.SessionChanged, lingeringUserCallA.Body.GetProperty("errorCode").GetString());

        // 5. Verify secondary pipe normal disconnect also tears down --user-agent cleanly for Owner B.
        var genB = statusB.Generation;
        var secondaryB = await harness.OpenVerifiedSessionPipeAsync(CreateOpenRequest(ownerB), cts.Token);
        var bindB = await SendAndReceiveAsync(
            secondaryB,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "bindUserSession",
                genB,
                1,
                new { generation = genB.ToString("D"), sessionId = 1 }),
            cts.Token);
        Assert.True(bindB.Body.GetProperty("bound").GetBoolean());
        Assert.Equal(1, harness.Launcher.ActiveUserAgentCount);

        secondaryB.Dispose();
        deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);
        while (harness.Launcher.ActiveUserAgentCount > 0 && DateTimeOffset.UtcNow < deadline)
        {
            await Task.Delay(20, cts.Token);
        }

        Assert.Equal(0, harness.Launcher.ActiveUserAgentCount);

        // 6. Verify LaunchSessionHostAsync throwing DesktopOperationException returns structured error envelope without dropping pipe.
        harness.Launcher.NextSessionHostFailureCode = DesktopErrorCodes.SessionNotFound;
        var selectErr = await SendAndReceiveAsync(
            primaryB,
            DesktopEnvelope.CreateRequest(
                Guid.NewGuid().ToString("D"),
                "selectSession",
                genB,
                1,
                new { sessionId = 2 }),
            cts.Token);
        Assert.Equal(DesktopErrorCodes.SessionNotFound, selectErr.Body.GetProperty("errorCode").GetString());

        // Pipe remains alive for subsequent requests!
        var stillAliveB = await SendAndReceiveAsync(
            primaryB,
            DesktopEnvelope.CreateRequest(Guid.NewGuid().ToString("D"), "status", genB, 1),
            cts.Token);
        Assert.Equal("ready", stillAliveB.Body.GetProperty("state").GetProperty("status").GetString());
    }

    private static DesktopBrokerOpenSessionRequest CreateOpenRequest(string ownerDeviceId, Guid? pairingId = null) =>
        new(
            OwnerDeviceId: ownerDeviceId,
            PairingId: pairingId ?? Guid.NewGuid(),
            ControlGrantId: Guid.NewGuid(),
            DesktopGrantId: Guid.NewGuid(),
            TargetBinding: new string('f', 64));

    private static async Task<DesktopEnvelope> SendAndReceiveAsync(
        Stream pipe,
        DesktopEnvelope request,
        CancellationToken cancellationToken)
    {
        await DesktopEnvelopeWire.WriteAsync(pipe, request, cancellationToken);
        var response = await DesktopEnvelopeWire.ReadAsync(pipe, cancellationToken);
        Assert.NotNull(response);
        return response!;
    }

    private sealed class CurrentProcessCallerVerifier : IDesktopBrokerCallerVerifier
    {
        public void VerifyCaller(NamedPipeServerStream pipeServer)
        {
            var pid = DesktopNamedPipeSecurity.RequireConnectedClientProcessId(pipeServer);
            if (pid != (uint)Environment.ProcessId)
            {
                throw new UnauthorizedAccessException(DesktopBrokerErrorCodes.Unauthorized);
            }
        }
    }

    private sealed class RejectingCallerVerifier : IDesktopBrokerCallerVerifier
    {
        public uint ObservedClientPid { get; private set; }

        public void VerifyCaller(NamedPipeServerStream pipeServer)
        {
            ObservedClientPid = DesktopNamedPipeSecurity.RequireConnectedClientProcessId(pipeServer);
            throw new UnauthorizedAccessException(DesktopBrokerErrorCodes.Unauthorized);
        }
    }

    private sealed class ErrorNoTokenWtsProvider : IWtsUserTokenProvider
    {
        public bool TryQueryUserToken(int sessionId, out SafeAccessTokenHandle token, out int win32Error)
        {
            token = new SafeAccessTokenHandle(IntPtr.Zero);
            win32Error = Win32DesktopChildProcessLauncher.ErrorNoToken;
            return false;
        }
    }

    private sealed class BrokerTestHarness : IAsyncDisposable
    {
        private readonly CancellationTokenSource _serverCts;
        private readonly Task _serverTask;
        private readonly string _sharedDir;

        private BrokerTestHarness(
            string pipeName,
            string sharedDir,
            IDesktopBrokerCallerVerifier callerVerifier,
            InProcessPipeChildLauncher launcher,
            DesktopBrokerServiceHost broker,
            CancellationTokenSource serverCts,
            Task serverTask)
        {
            PipeName = pipeName;
            _sharedDir = sharedDir;
            CallerVerifier = callerVerifier;
            Launcher = launcher;
            Broker = broker;
            _serverCts = serverCts;
            _serverTask = serverTask;
        }

        public string PipeName { get; }

        public IDesktopBrokerCallerVerifier CallerVerifier { get; }

        public InProcessPipeChildLauncher Launcher { get; }

        public DesktopBrokerServiceHost Broker { get; }

        public static async Task<BrokerTestHarness> StartAsync(
            IDesktopBrokerCallerVerifier callerVerifier,
            bool userSessionAvailable,
            string desktopName = "Default",
            bool hasInteractiveUser = true,
            TimeSpan userAgentDrainDelay = default)
        {
            var pipeName = $"JTSCompanionDesktopBroker25-Test-{Guid.NewGuid():N}";
            var sharedDir = Path.Combine(Path.GetTempPath(), $"jts-broker-shared-{Guid.NewGuid():N}");
            Directory.CreateDirectory(sharedDir);

            var probe = new FakeMultiSessionEnvironmentProbe(desktopName, hasInteractiveUser);
            var launcher = new InProcessPipeChildLauncher(probe, userSessionAvailable, userAgentDrainDelay);

            var options = new DesktopBrokerServiceOptions(
                AuthoritySid: CurrentUserSid,
                PipeName: pipeName,
                SharedRootPath: sharedDir,
                ServerOwnerSid: CurrentUserSid);

            var broker = new DesktopBrokerServiceHost(options, callerVerifier, probe, launcher);
            var serverCts = new CancellationTokenSource();
            var readyTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var runTask = broker.RunAsync(() => readyTcs.TrySetResult(), serverCts.Token);
            await readyTcs.Task.WaitAsync(TimeSpan.FromSeconds(5));

            return new BrokerTestHarness(pipeName, sharedDir, callerVerifier, launcher, broker, serverCts, runTask);
        }

        public async Task<NamedPipeClientStream> OpenVerifiedSessionPipeAsync(
            DesktopBrokerOpenSessionRequest request,
            CancellationToken cancellationToken)
        {
            var client = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
                PipeName,
                TimeSpan.FromSeconds(5),
                expectedServerProcessId: (uint)Environment.ProcessId,
                cancellationToken);

            try
            {
                var bytes = DesktopBrokerWire.EncodeOpenSessionRequest(request);
                await DesktopBrokerWire.WriteRawFrameAsync(client, bytes, cancellationToken);
                var reply = await DesktopBrokerWire.ReadResponseAsync(client, cancellationToken);
                Assert.True(reply.Ok, $"Expected openSession ok=true, got errorCode={reply.ErrorCode}");
                return client;
            }
            catch
            {
                client.Dispose();
                throw;
            }
        }

        public async ValueTask DisposeAsync()
        {
            await _serverCts.CancelAsync();
            await Broker.DisposeAsync();
            try
            {
                await _serverTask.WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch
            {
            }

            await Launcher.DisposeAsync();
            _serverCts.Dispose();

            if (Directory.Exists(_sharedDir))
            {
                try
                {
                    Directory.Delete(_sharedDir, recursive: true);
                }
                catch
                {
                }
            }
        }
    }

    private sealed class FakeMultiSessionEnvironmentProbe(string desktopName, bool hasInteractiveUser) : IDesktopEnvironmentProbe
    {
        public int GetActiveConsoleSessionId() => 1;

        public IReadOnlyList<DesktopSessionSummary> EnumerateSessions() =>
        [
            new DesktopSessionSummary(1, "active", "Console", IsConsole: true),
            new DesktopSessionSummary(2, "disconnected", "RDP-Tcp#1", IsConsole: false),
        ];

        public DesktopEnvironmentSample ProbeInputDesktop(int sessionId, bool bindCallingThread) =>
            sessionId is 1 or 2
                ? new DesktopEnvironmentSample(true, desktopName, hasInteractiveUser, IsUacPromptActive: false)
                : new DesktopEnvironmentSample(false, null, false, ErrorCode: DesktopErrorCodes.SessionNotFound);
    }

    internal sealed class SimulatedSessionHostInstance : IAsyncDisposable
    {
        public required RecordingInputBackend InputBackend { get; init; }

        public required SyntheticCapturer Capturer { get; init; }

        public required MediaFoundationH264Encoder H264Encoder { get; init; }

        public required DesktopSessionOrchestrator Orchestrator { get; init; }

        public required Task WorkerTask { get; init; }

        public required NamedPipeClientStream ClientPipe { get; init; }

        public required CancellationTokenSource Cts { get; init; }

        public async ValueTask DisposeAsync()
        {
            await Cts.CancelAsync();
            ClientPipe.Dispose();
            try
            {
                await WorkerTask.WaitAsync(TimeSpan.FromSeconds(3));
            }
            catch
            {
            }

            await Orchestrator.DisposeAsync();
            H264Encoder.Dispose();
            Capturer.Dispose();
            Cts.Dispose();
        }
    }

    private sealed class InProcessPipeChildLauncher(
        IDesktopEnvironmentProbe probe,
        bool userSessionAvailable,
        TimeSpan userAgentDrainDelay) : IDesktopChildProcessLauncher, IAsyncDisposable
    {
        private readonly ConcurrentDictionary<int, SimulatedSessionHostInstance> _hosts = new();
        private readonly ConcurrentBag<IAsyncDisposable> _disposables = [];
        private int _sessionHostLaunches;
        private int _userAgentLaunches;
        private int _activeUserAgents;
        private long _lastUserAgentTerminatedTicks;

        public int SessionHostLaunchCount => Volatile.Read(ref _sessionHostLaunches);

        public int UserAgentLaunchCount => Volatile.Read(ref _userAgentLaunches);

        public int ActiveUserAgentCount => Volatile.Read(ref _activeUserAgents);

        public long LastUserAgentTerminatedTimestamp => Volatile.Read(ref _lastUserAgentTerminatedTicks);

        public string? NextSessionHostFailureCode { get; set; }

        public SimulatedSessionHostInstance GetHostInstance(int sessionId) => _hosts[sessionId];

        public async Task<IDesktopChildConnection> LaunchSessionHostAsync(int sessionId, CancellationToken cancellationToken)
        {
            if (NextSessionHostFailureCode is { } failureCode)
            {
                NextSessionHostFailureCode = null;
                throw new DesktopOperationException(failureCode, "Simulated session host launch failure.");
            }

            Interlocked.Increment(ref _sessionHostLaunches);
            var pipeName = $"JTSDesktopHost-Sim-{Guid.NewGuid():N}";
            var sddl = DesktopNamedPipeSecurity.BuildPrivateSystemPipeSddl(CurrentUserSid);
            var serverPipe = DesktopNamedPipeSecurity.CreateProtectedPipeServer(pipeName, sddl, maxInstances: 1, firstInstance: true);
            var waitTask = serverPipe.WaitForConnectionAsync(cancellationToken);
            var clientPipe = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
                pipeName,
                TimeSpan.FromSeconds(5),
                expectedServerProcessId: (uint)Environment.ProcessId,
                cancellationToken);
            await waitTask;

            var inputBackend = new RecordingInputBackend();
            var capturer = new SyntheticCapturer();
            var jpegEncoder = new WicJpegSnapshotEncoder();
            var h264Encoder = new MediaFoundationH264Encoder();
            var orchestrator = new DesktopSessionOrchestrator(
                capturer,
                jpegEncoder,
                h264Encoder,
                environmentProbe: probe,
                inputBackend: inputBackend,
                initialSessionId: sessionId);

            var worker = new SessionHostWorker(orchestrator, capturer);
            var cts = new CancellationTokenSource();
            var workerTask = Task.Run(() => worker.RunAsync(clientPipe, cts.Token));

            var instance = new SimulatedSessionHostInstance
            {
                InputBackend = inputBackend,
                Capturer = capturer,
                H264Encoder = h264Encoder,
                Orchestrator = orchestrator,
                WorkerTask = workerTask,
                ClientPipe = clientPipe,
                Cts = cts,
            };
            _hosts[sessionId] = instance;
            _disposables.Add(instance);

            return new PipeChildConnection(
                sessionId,
                serverPipe,
                onTerminateAsync: async () => await instance.DisposeAsync());
        }

        public async Task<UserAgentLaunchAttempt> TryLaunchUserAgentAsync(
            int sessionId,
            string sharedRootPath,
            CancellationToken cancellationToken)
        {
            if (!userSessionAvailable)
            {
                return UserAgentLaunchAttempt.UserSessionUnavailable();
            }

            Interlocked.Increment(ref _userAgentLaunches);
            Interlocked.Increment(ref _activeUserAgents);

            const string SimulatedInteractiveSid = "S-1-5-21-999999999-888888888-777777777-1001";
            var pipeName = $"JTSDesktopUser-Sim-{Guid.NewGuid():N}";
            var sddl = DesktopNamedPipeSecurity.BuildPrivateSystemPipeSddl(CurrentUserSid);
            var serverPipe = DesktopNamedPipeSecurity.CreateProtectedPipeServer(pipeName, sddl, maxInstances: 1, firstInstance: true);
            var waitTask = serverPipe.WaitForConnectionAsync(cancellationToken);
            var clientPipe = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
                pipeName,
                TimeSpan.FromSeconds(5),
                expectedServerProcessId: (uint)Environment.ProcessId,
                cancellationToken);
            await waitTask;

            var sandbox = new FileSandbox([new FileRoot(InteractiveUserOperationsHost.DefaultSharedRootId, sharedRootPath)]);
            var fileService = new SandboxedFileService(sandbox);
            var psExecutor = new CurrentUserPowerShellExecutor(new CurrentUserShellPolicy(sandbox));
            var host = new InteractiveUserOperationsHost(
                new FakeUiaService(),
                psExecutor,
                sandbox,
                fileService,
                new StaticIdentityProvider(SimulatedInteractiveSid, sessionId));

            var worker = new UserAgentWorker(host);
            var cts = new CancellationTokenSource();
            var workerTask = Task.Run(() => worker.RunAsync(clientPipe, cts.Token));
            var decremented = 0;

            var conn = new PipeChildConnection(
                sessionId,
                serverPipe,
                onTerminateAsync: async () =>
                {
                    if (userAgentDrainDelay > TimeSpan.Zero)
                    {
                        await Task.Delay(userAgentDrainDelay);
                    }

                    await cts.CancelAsync();
                    clientPipe.Dispose();
                    try
                    {
                        await workerTask.WaitAsync(TimeSpan.FromSeconds(3));
                    }
                    catch
                    {
                    }

                    fileService.Dispose();
                    cts.Dispose();

                    if (Interlocked.Exchange(ref decremented, 1) == 0)
                    {
                        Interlocked.Decrement(ref _activeUserAgents);
                        Volatile.Write(ref _lastUserAgentTerminatedTicks, Stopwatch.GetTimestamp());
                    }
                });

            _disposables.Add(conn);
            return UserAgentLaunchAttempt.Launched(conn, SimulatedInteractiveSid);
        }

        public async ValueTask DisposeAsync()
        {
            foreach (var d in _disposables)
            {
                try
                {
                    await d.DisposeAsync();
                }
                catch
                {
                }
            }
        }
    }

    private sealed class PipeChildConnection(
        int sessionId,
        NamedPipeServerStream serverPipe,
        Func<ValueTask> onTerminateAsync) : IDesktopChildConnection
    {
        private int _terminated;

        public int SessionId => sessionId;

        public Stream Transport => serverPipe;

        public bool IsAlive => Volatile.Read(ref _terminated) == 0 && serverPipe.IsConnected;

        public async ValueTask TerminateAsync()
        {
            if (Interlocked.Exchange(ref _terminated, 1) != 0)
            {
                return;
            }

            serverPipe.Dispose();
            await onTerminateAsync();
        }

        public ValueTask DisposeAsync() => TerminateAsync();
    }

    internal sealed class RecordingInputBackend : IInputSynthesisBackend
    {
        private readonly ConcurrentQueue<string> _events = new();

        public IReadOnlyCollection<string> Events => _events.ToArray();

        public DesktopMonitorBounds GetVirtualScreenBounds() => new(0, 0, 320, 240);

        public void BindToInputDesktop()
        {
        }

        public void SendMouseMoveNormalized(int normalizedX, int normalizedY) =>
            _events.Enqueue($"move:{normalizedX},{normalizedY}");

        public void SendMouseButton(DesktopMouseButton button, bool pressed) =>
            _events.Enqueue($"mouse:{button}:{(pressed ? "down" : "up")}");

        public void SendMouseWheel(int delta) =>
            _events.Enqueue($"wheel:{delta}");

        public void SendVirtualKey(ushort virtualKey, bool pressed) =>
            _events.Enqueue($"{(pressed ? "keyDown" : "keyUp")}:{virtualKey}");

        public void SendUnicodeCharacters(ReadOnlySpan<char> utf16Units) =>
            _events.Enqueue($"text:{utf16Units.Length}");

        public void SendSecureAttentionSequence() =>
            _events.Enqueue("sas");
    }

    internal sealed class SyntheticCapturer : IScreenCapturer
    {
        private readonly DesktopMonitorDescriptor _monitor = new("DISPLAY1", 320, 240, 0, 0, 96, 96, IsPrimary: true);
        private int _frameIndex;

        public DesktopMonitorDescriptor? SelectedMonitor => _monitor;

        public IReadOnlyList<DesktopMonitorDescriptor> EnumerateMonitors() => [_monitor];

        public DesktopMonitorDescriptor SelectMonitor(string monitorId) =>
            monitorId == _monitor.Id
                ? _monitor
                : throw new DesktopOperationException(DesktopErrorCodes.MonitorNotFound);

        public DesktopRawFrame CaptureFrame()
        {
            var idx = Interlocked.Increment(ref _frameIndex);
            var pixels = new byte[320 * 240 * 4];
            for (var i = 0; i < pixels.Length; i += 4)
            {
                pixels[i] = (byte)((i + idx * 17) & 0xFF);
                pixels[i + 1] = (byte)((i / 4 + idx * 9) & 0xFF);
                pixels[i + 2] = 0x40;
                pixels[i + 3] = 0xFF;
            }

            return new DesktopRawFrame(320, 240, 320 * 4, pixels, 0, 0, 96, 96, DateTimeOffset.UtcNow);
        }

        public void Dispose()
        {
        }
    }

    private sealed class StaticIdentityProvider(string sid, int sessionId) : IUserIdentityProvider
    {
        public InteractiveUserIdentity GetCurrentIdentity() => new(sid, sessionId);
    }

    private sealed class FakeUiaService : IUiAutomationService
    {
        private static readonly UiaElement Sample = new(
            RuntimeId: "1.1",
            AutomationId: "ApproveBtn",
            Name: "Approve",
            ControlType: "Button",
            ProcessId: 1010,
            IsEnabled: true,
            IsOffscreen: false,
            Bounds: new UiaBounds(5, 5, 80, 28),
            Children: []);

        public ValueTask<UiaSnapshot> SnapshotAsync(int maximumDepth, int maximumNodes, CancellationToken cancellationToken) =>
            ValueTask.FromResult(new UiaSnapshot(Sample, Truncated: false, NodeCount: 1));

        public ValueTask<IReadOnlyList<UiaElement>> FindAsync(UiaSelector selector, int maximumResults, CancellationToken cancellationToken) =>
            ValueTask.FromResult<IReadOnlyList<UiaElement>>([Sample]);

        public ValueTask InvokeAsync(UiaSelector selector, CancellationToken cancellationToken)
        {
            selector.ValidateForMutation();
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
            ValueTask.FromResult(Sample);

        public async IAsyncEnumerable<UiaEvent> WatchAsync(
            UiaSelector? scope,
            IReadOnlyCollection<string> eventTypes,
            [EnumeratorCancellation] CancellationToken cancellationToken)
        {
            await Task.CompletedTask;
            yield break;
        }
    }
}
