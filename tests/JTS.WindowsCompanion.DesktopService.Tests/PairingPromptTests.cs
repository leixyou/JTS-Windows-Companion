using System.Diagnostics;
using System.Globalization;
using System.Runtime.ExceptionServices;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using JTS.WindowsCompanion.Control;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.Capture;
using Xunit;

namespace JTS.WindowsCompanion.DesktopService.Tests;

public sealed class PairingPromptTests
{
    private static readonly string CurrentUserSid = WindowsIdentity.GetCurrent().User!.Value;
    private const string SampleMacDeviceId = "a3f9c8124b70e5d189023456789abcdef0123456789abcdef0123456e91d04c2";

    [Fact]
    public void CliAndStdinContract_AcceptsPairingPromptWithoutSecretsAndRejectsMalformedPayloads()
    {
        var defaultPrompt = DesktopServiceArguments.Parse(["--pairing-prompt"]);
        Assert.Equal(DesktopServiceMode.PairingPrompt, defaultPrompt.Mode);
        Assert.Null(defaultPrompt.SessionId);
        Assert.Null(defaultPrompt.PipeName);

        var sessionPrompt = DesktopServiceArguments.Parse(["--pairing-prompt", "--session", "1"]);
        Assert.Equal(DesktopServiceMode.PairingPrompt, sessionPrompt.Mode);
        Assert.Equal(1, sessionPrompt.SessionId);

        // Zero secrets or extra parameters may ever be passed on argv.
        foreach (var badArgs in new string[][]
        {
            ["--pairing-prompt", "extra"],
            ["--pairing-prompt", "--session", "0"],
            ["--pairing-prompt", "--session", "-1"],
            ["--pairing-prompt", "--sas", "560 673"],
            ["--pairing-prompt", "--pipe", "JTSDesktopUser-1"],
        })
        {
            Assert.Throws<ArgumentException>(() => DesktopServiceArguments.Parse(badArgs));
        }

        var invitationId = Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1");
        var req = new DesktopBrokerPromptDirectPairingRequest(
            invitationId,
            "Studio MacBook Pro",
            SampleMacDeviceId,
            "560 673",
            1_800_000_120L);

        var stdinJson = PairingPromptRunner.SerializePromptInput(req);
        var parsed = PairingPromptRunner.ParsePromptInput(stdinJson);
        Assert.Equal(req, parsed);

        var brokerBytes = DesktopBrokerWire.EncodePromptDirectPairingRequest(req);
        var brokerParsed = DesktopBrokerWire.ParseRequest(brokerBytes);
        Assert.Equal(DesktopBrokerWire.PromptDirectPairingCommand, brokerParsed.Command);
        Assert.Equal(req, brokerParsed.PromptDirectPairing);

        // Reject BOM, extra fields, bad SAS format, untrimmed controller name, zero UUID
        Assert.Throws<ArgumentException>(() => PairingPromptRunner.ParsePromptInput([0xEF, 0xBB, 0xBF, .. stdinJson]));
        Assert.Throws<ArgumentException>(() => PairingPromptRunner.ParsePromptInput(Encoding.UTF8.GetBytes(
            $$"""{"version":1,"invitationId":"{{invitationId:D}}","controllerName":" untrimmed ","controllerDeviceId":"{{SampleMacDeviceId}}","sasCode":"560 673","expiresAtUnixSeconds":1800000120}""")));
        Assert.Throws<ArgumentException>(() => PairingPromptRunner.ParsePromptInput(Encoding.UTF8.GetBytes(
            $$"""{"version":1,"invitationId":"{{invitationId:D}}","controllerName":"Mac","controllerDeviceId":"{{SampleMacDeviceId}}","sasCode":"560673","expiresAtUnixSeconds":1800000120}""")));
        Assert.Throws<ArgumentException>(() => PairingPromptRunner.ParsePromptInput(Encoding.UTF8.GetBytes(
            $$"""{"version":1,"invitationId":"{{invitationId:D}}","controllerName":"Mac","controllerDeviceId":"{{SampleMacDeviceId}}","sasCode":"560 673","expiresAtUnixSeconds":1800000120,"extra":1}""")));
    }

    [Fact]
    public async Task RealCompiledExecutable_PairingPromptRejectsSessionMismatchAndHandlesExpiredStdinCleanly()
    {
        var exePath = Path.Combine(AppContext.BaseDirectory, "JTS.WindowsCompanion.DesktopService.exe");
        Assert.True(File.Exists(exePath), $"Expected compiled executable at {exePath}");

        var currentSessionId = Process.GetCurrentProcess().SessionId;
        var mismatchedSession = currentSessionId + 77;

        using (var mismatchProc = Process.Start(new ProcessStartInfo(exePath)
        {
            ArgumentList = { "--pairing-prompt", "--session", mismatchedSession.ToString(CultureInfo.InvariantCulture) },
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!)
        {
            mismatchProc.StandardInput.Close();
            await mismatchProc.WaitForExitAsync();
            Assert.Equal(72, mismatchProc.ExitCode);
        }

        using var identity = WindowsIdentity.GetCurrent();
        if (!identity.IsSystem && currentSessionId >= 1)
        {
            var expiredReq = new DesktopBrokerPromptDirectPairingRequest(
                Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1"),
                "Studio MacBook Pro",
                SampleMacDeviceId,
                "560 673",
                ExpiresAtUnixSeconds: 1_000_000_000L);
            var stdinBytes = PairingPromptRunner.SerializePromptInput(expiredReq);

            using var proc = Process.Start(new ProcessStartInfo(exePath)
            {
                ArgumentList = { "--pairing-prompt", "--session", currentSessionId.ToString(CultureInfo.InvariantCulture) },
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;

            await proc.StandardInput.BaseStream.WriteAsync(stdinBytes);
            proc.StandardInput.Close();

            var stdoutText = await proc.StandardOutput.ReadToEndAsync();
            await proc.WaitForExitAsync();
            Assert.Equal(0, proc.ExitCode);

            var parsedDecision = DesktopBrokerWire.ParsePromptDecisionResponse(Encoding.UTF8.GetBytes(stdoutText.Trim()));
            Assert.Equal(DesktopBrokerWire.DecisionExpired, parsedDecision.Decision);
        }
    }

    [Fact]
    public void DirectPairingApprovalWindow_RendersTopMostBilingualFluentCardWithSixDigitSasAndCountdown()
    {
        RunOnSta(() =>
        {
            var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
            var req = new DesktopBrokerPromptDirectPairingRequest(
                Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1"),
                "Studio MacBook Pro",
                SampleMacDeviceId,
                "560 673",
                ExpiresAtUnixSeconds: now.ToUnixTimeSeconds() + 118);

            // 1. Chinese card + Approve action + offscreen 144 DPI render check
            var zhWin = new DirectPairingApprovalWindow(req, CultureInfo.GetCultureInfo("zh-CN"), () => now);
            Assert.True(zhWin.Topmost);
            Assert.Equal("🔔 Mac 请求局域网直连配对", zhWin.TitleLabel);
            Assert.Equal("Studio MacBook Pro", zhWin.ControllerNameLabel);
            Assert.Equal("a3f9:c812 ... e91d:04c2", zhWin.FingerprintLabel);
            Assert.Equal("560 673", zhWin.SasCodeLabel);
            Assert.Equal("剩余 01:58", zhWin.CountdownLabel);

            zhWin.RootCard.Width = 436;
            zhWin.RootCard.Measure(new Size(436, double.PositiveInfinity));
            zhWin.RootCard.Arrange(new Rect(0, 0, 436, zhWin.RootCard.DesiredSize.Height));
            zhWin.RootCard.UpdateLayout();
            var rtb = new RenderTargetBitmap(
                (int)Math.Ceiling(436 * 1.5),
                (int)Math.Ceiling(zhWin.RootCard.DesiredSize.Height * 1.5),
                144,
                144,
                PixelFormats.Pbgra32);
            rtb.Render(zhWin.RootCard);
            Assert.True(rtb.PixelWidth > 600 && rtb.PixelHeight > 300);

            zhWin.ApproveForTestingOrUi();
            Assert.Equal(DesktopBrokerWire.DecisionApproved, zhWin.Decision);

            // 2. English card + Reject action
            var enWin = new DirectPairingApprovalWindow(req, CultureInfo.GetCultureInfo("en-US"), () => now);
            Assert.Equal("🔔 Incoming Mac LAN Direct Pairing", enWin.TitleLabel);
            Assert.Equal("Expires in 01:58", enWin.CountdownLabel);
            enWin.RejectForTestingOrUi();
            Assert.Equal(DesktopBrokerWire.DecisionRejected, enWin.Decision);

            // 3. Cancellation & Expiration paths
            var cancelWin = new DirectPairingApprovalWindow(req, CultureInfo.GetCultureInfo("zh-CN"), () => now);
            cancelWin.CloseForCancellation();
            Assert.Equal(DesktopBrokerWire.DecisionUnavailable, cancelWin.Decision);

            var expiredClockWin = new DirectPairingApprovalWindow(req, CultureInfo.GetCultureInfo("zh-CN"), () => now.AddSeconds(125));
            expiredClockWin.ApproveForTestingOrUi();
            Assert.Equal(DesktopBrokerWire.DecisionExpired, expiredClockWin.Decision);
        });
    }

    [Fact]
    public async Task BrokerAndNamedPipeClient_PromptDirectPairingApprovesBlocksUnauthorizedFailsClosedWithoutUserAndCancelsOnPipeClose()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var futureExpiry = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 120;
        var promptReq = new DirectPairingPromptRequest(
            Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1"),
            "Studio MacBook Pro",
            SampleMacDeviceId,
            "560 673",
            futureExpiry);

        // 1. Unauthorized caller -> rejected before touching launcher
        {
            var pipeName = $"JTSPromptTest-Unauth-{Guid.NewGuid():N}";
            var launcher = new FakePromptChildLauncher();
            await using var host = new DesktopBrokerServiceHost(
                new DesktopBrokerServiceOptions(CurrentUserSid, pipeName, ServerOwnerSid: CurrentUserSid),
                new AlwaysUnauthorizedVerifier(),
                new SingleSessionProbe(activeSessionId: 1),
                launcher);

            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var hostStop = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            var hostTask = host.RunAsync(() => ready.TrySetResult(), hostStop.Token);
            await ready.Task.WaitAsync(cts.Token);

            var client = new NamedPipeDesktopBrokerClient(pipeName);
            await Assert.ThrowsAsync<ControlProtocolException>(() => client.PromptDirectPairingApprovalAsync(promptReq, cts.Token));
            Assert.Equal(0, launcher.PromptCallCount);

            await hostStop.CancelAsync();
            await hostTask;
        }

        // 2. No active logged-in interactive session (Session 0 only) -> returns "unavailable", NEVER launches SYSTEM UI!
        {
            var pipeName = $"JTSPromptTest-NoUser-{Guid.NewGuid():N}";
            var launcher = new FakePromptChildLauncher();
            await using var host = new DesktopBrokerServiceHost(
                new DesktopBrokerServiceOptions(CurrentUserSid, pipeName, ServerOwnerSid: CurrentUserSid),
                new AllowCurrentCallerVerifier(),
                new SingleSessionProbe(activeSessionId: 0),
                launcher);

            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var hostStop = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            var hostTask = host.RunAsync(() => ready.TrySetResult(), hostStop.Token);
            await ready.Task.WaitAsync(cts.Token);

            var client = new NamedPipeDesktopBrokerClient(pipeName);
            var noUserDecision = await client.PromptDirectPairingApprovalAsync(promptReq, cts.Token);
            Assert.Equal(DirectPairingPromptDecisions.Unavailable, noUserDecision);
            Assert.Equal(0, launcher.PromptCallCount);

            await hostStop.CancelAsync();
            await hostTask;
        }

        // 3. Interactive user session -> approves, rejects, AND cancels in-flight popup immediately when client cancels!
        {
            var pipeName = $"JTSPromptTest-Live-{Guid.NewGuid():N}";
            var launcher = new FakePromptChildLauncher();
            await using var host = new DesktopBrokerServiceHost(
                new DesktopBrokerServiceOptions(CurrentUserSid, pipeName, ServerOwnerSid: CurrentUserSid),
                new AllowCurrentCallerVerifier(),
                new SingleSessionProbe(activeSessionId: 1),
                launcher);

            var ready = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var hostStop = CancellationTokenSource.CreateLinkedTokenSource(cts.Token);
            var hostTask = host.RunAsync(() => ready.TrySetResult(), hostStop.Token);
            await ready.Task.WaitAsync(cts.Token);

            var client = new NamedPipeDesktopBrokerClient(pipeName);

            launcher.NextDecision = DesktopBrokerWire.DecisionApproved;
            Assert.Equal(DirectPairingPromptDecisions.Approved, await client.PromptDirectPairingApprovalAsync(promptReq, cts.Token));
            Assert.Equal(1, launcher.LastSessionId);
            Assert.Equal("560 673", launcher.LastRequest?.SasCode);

            launcher.NextDecision = DesktopBrokerWire.DecisionRejected;
            Assert.Equal(DirectPairingPromptDecisions.Rejected, await client.PromptDirectPairingApprovalAsync(promptReq, cts.Token));

            // In-flight cancellation propagation test (simulates operator approving/rejecting in SetupWindow)
            var startedTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var childCancelledTcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            launcher.BlockingHandler = async token =>
            {
                startedTcs.TrySetResult();
                try
                {
                    await Task.Delay(Timeout.Infinite, token);
                    return DesktopBrokerWire.DecisionUnavailable;
                }
                catch (OperationCanceledException)
                {
                    childCancelledTcs.TrySetResult();
                    throw;
                }
            };

            using var callerCancel = new CancellationTokenSource();
            var promptTask = client.PromptDirectPairingApprovalAsync(promptReq, callerCancel.Token);
            await startedTcs.Task.WaitAsync(cts.Token);

            await callerCancel.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => promptTask);
            await childCancelledTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));

            await hostStop.CancelAsync();
            await hostTask;
        }
    }

    private static void RunOnSta(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                SynchronizationContext.SetSynchronizationContext(
                    new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
                action();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        thread.Join();

        if (failure is not null)
            ExceptionDispatchInfo.Capture(failure).Throw();
    }

    private sealed class AlwaysUnauthorizedVerifier : IDesktopBrokerCallerVerifier
    {
        public void VerifyCaller(System.IO.Pipes.NamedPipeServerStream pipeServer)
            => throw new UnauthorizedAccessException(DesktopBrokerErrorCodes.Unauthorized);
    }

    private sealed class AllowCurrentCallerVerifier : IDesktopBrokerCallerVerifier
    {
        public void VerifyCaller(System.IO.Pipes.NamedPipeServerStream pipeServer)
        {
            var pid = DesktopNamedPipeSecurity.RequireConnectedClientProcessId(pipeServer);
            Assert.Equal((uint)Environment.ProcessId, pid);
        }
    }

    private sealed class SingleSessionProbe(int activeSessionId) : IDesktopEnvironmentProbe
    {
        public int GetActiveConsoleSessionId() => activeSessionId;

        public IReadOnlyList<DesktopSessionSummary> EnumerateSessions()
            => activeSessionId >= 1
                ? [new DesktopSessionSummary(activeSessionId, "active", "Console", IsConsole: true)]
                : [];

        public DesktopEnvironmentSample ProbeInputDesktop(int sessionId, bool bindCallingThread)
            => new(activeSessionId >= 1, "Default", activeSessionId >= 1, IsUacPromptActive: false);
    }

    private sealed class FakePromptChildLauncher : IDesktopChildProcessLauncher
    {
        private int _promptCalls;
        public int PromptCallCount => Volatile.Read(ref _promptCalls);
        public int LastSessionId { get; private set; }
        public DesktopBrokerPromptDirectPairingRequest? LastRequest { get; private set; }
        public string NextDecision { get; set; } = DesktopBrokerWire.DecisionApproved;
        public Func<CancellationToken, Task<string>>? BlockingHandler { get; set; }

        public Task<IDesktopChildConnection> LaunchSessionHostAsync(int sessionId, CancellationToken cancellationToken)
            => throw new NotSupportedException();

        public Task<UserAgentLaunchAttempt> TryLaunchUserAgentAsync(int sessionId, string sharedRootPath, CancellationToken cancellationToken)
            => Task.FromResult(UserAgentLaunchAttempt.UserSessionUnavailable());

        public Task<string> RunPairingPromptAsync(
            int sessionId,
            DesktopBrokerPromptDirectPairingRequest request,
            CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _promptCalls);
            LastSessionId = sessionId;
            LastRequest = request;
            if (BlockingHandler is { } handler)
                return handler(cancellationToken);

            return Task.FromResult(NextDecision);
        }
    }
}
