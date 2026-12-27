using System.Runtime.InteropServices;
using JTS.WindowsCompanion.Desktop.Capture;
using JTS.WindowsCompanion.Security;
using JTS.WindowsCompanion.WorkerService;

namespace JTS.WindowsCompanion.DesktopService;

internal sealed class WindowsDesktopServiceHost : IDisposable
{
    private const uint ServiceWin32OwnProcess = 0x10u;
    private const uint ServiceStopped = 1u;
    private const uint ServiceStartPending = 2u;
    private const uint ServiceStopPending = 3u;
    private const uint ServiceRunning = 4u;
    private const uint ServiceAcceptStopAndShutdown = 5u;

    private readonly object _gate = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly ServiceMainDelegate _main;
    private readonly ControlHandlerDelegate _handler;

    private IntPtr _statusHandle;
    private bool _used;
    private bool _running;
    private bool _stopping;
    private bool _finished;
    private uint _checkpoint;
    private int _exitCode;

    private WindowsDesktopServiceHost()
    {
        _main = ServiceMain;
        _handler = ControlHandler;
    }

    public static int Run()
    {
        using var host = new WindowsDesktopServiceHost();
        var dispatchTable = new[]
        {
            new ServiceTableEntry { ServiceName = DesktopServiceArguments.ServiceName, ServiceProc = host._main },
            new ServiceTableEntry(),
        };

        if (!StartServiceCtrlDispatcherW(dispatchTable))
        {
            throw new IOException("DESKTOP_SCM_DISPATCH_FAILED");
        }

        GC.KeepAlive(host._main);
        GC.KeepAlive(host._handler);
        return host._exitCode;
    }

    public void Dispose() => _stop.Dispose();

    private void ServiceMain(uint argCount, IntPtr argVector)
    {
        try
        {
            _statusHandle = RegisterServiceCtrlHandlerExW(DesktopServiceArguments.ServiceName, _handler, IntPtr.Zero);
            if (_statusHandle == IntPtr.Zero)
            {
                _exitCode = 70;
                return;
            }

            lock (_gate)
            {
                if (_used)
                {
                    throw new IOException("DESKTOP_SCM_RESTART_REJECTED");
                }

                _used = true;
                ReportStatusLocked(ServiceStartPending, 0);
            }

            if (argCount != 1
                || argVector == IntPtr.Zero
                || !string.Equals(
                    ReadServiceName(Marshal.ReadIntPtr(argVector)),
                    DesktopServiceArguments.ServiceName,
                    StringComparison.Ordinal))
            {
                throw new IOException("DESKTOP_SCM_ARGUMENTS_REJECTED");
            }

            StartWatchdog(TimeSpan.FromSeconds(30), startup: true);

            // 1. Verify current process runs as LocalSystem (S-1-5-18) in Session 0.
            Win32TokenHelpers.RequireLocalSystemServiceIdentity(requireSessionZero: true);

            // 2. Lock own executable via embedded Release Manifest trust for the entire service lifetime.
            var selfPath = Environment.ProcessPath ?? throw new UnauthorizedAccessException("DESKTOP_PROCESS_PATH_MISSING");
            using var selfExecutableLock = WindowsServiceProgramTrust.Open(selfPath, CompanionServiceProgram.Desktop);
            var runningRelease = ReleaseManifestTrust.LoadForExecutable(selfPath);
            var programDir = Path.GetDirectoryName(Path.GetFullPath(selfPath))
                ?? throw new UnauthorizedAccessException("DESKTOP_PROCESS_PATH_MISSING");
            var updateRoot = Path.Combine(DesktopAuthorityConfig.GetDefaultCompanionRoot(), ".update");
            SelfUpdateRunner.CleanupStaleUpdateArtifacts(updateRoot);

            // 3. Load AuthoritySid and pipe configuration from %ProgramData%\JTS Terminal\Companion25\authority\authority.json.
            var authorityConfig = DesktopAuthorityConfig.LoadFromFile(DesktopAuthorityConfig.GetDefaultAuthorityConfigPath());
            var sharedRoot = DesktopAuthorityConfig.GetDefaultSharedRootPath();

            var brokerOptions = new DesktopBrokerServiceOptions(
                AuthoritySid: authorityConfig.AuthoritySid,
                PipeName: authorityConfig.DesktopServicePipeName,
                SharedRootPath: sharedRoot,
                ServerOwnerSid: DesktopNamedPipeSecurity.LocalSystemSid);

            var callerVerifier = new ScmAuthorityCallerVerifier(authorityConfig.AuthoritySid);
            var childLauncher = new Win32DesktopChildProcessLauncher(selfExecutableLock);
            using var selfUpdateManager = new SelfUpdateManager(
                programDirectory: programDir,
                updateRootDirectory: updateRoot,
                runningReleaseId: runningRelease.ReleaseId,
                runningVersion: ReleaseManifestTrust.EmbeddedReleaseVersion,
                embeddedSequence: ReleaseManifestTrust.EmbeddedReleaseSequence);

            var broker = new DesktopBrokerServiceHost(
                brokerOptions,
                callerVerifier,
                Win32DesktopEnvironmentProbe.Instance,
                childLauncher,
                selfUpdateManager);

            try
            {
                broker.RunAsync(
                    onListeningReady: () =>
                    {
                        lock (_gate)
                        {
                            if (_stopping)
                            {
                                throw new OperationCanceledException();
                            }

                            _running = true;
                            ReportStatusLocked(ServiceRunning, 0);
                        }
                    },
                    _stop.Token).GetAwaiter().GetResult();

                _exitCode = 0;
            }
            finally
            {
                broker.DisposeAsync().AsTask().GetAwaiter().GetResult();
            }
        }
        catch (OperationCanceledException) when (_stop.IsCancellationRequested)
        {
            _exitCode = 0;
        }
        catch
        {
            _exitCode = 70;
        }
        finally
        {
            lock (_gate)
            {
                if (!_finished && _statusHandle != IntPtr.Zero)
                {
                    try
                    {
                        ReportStatusLocked(ServiceStopped, _exitCode);
                    }
                    catch
                    {
                        _exitCode = 70;
                    }
                }

                _finished = true;
            }
        }
    }

    private uint ControlHandler(uint control, uint eventType, IntPtr eventData, IntPtr context)
    {
        try
        {
            lock (_gate)
            {
                if (_finished || control == 4u)
                {
                    return 0u;
                }

                if (control is not (1u or 5u))
                {
                    return 120u; // ERROR_CALL_NOT_IMPLEMENTED
                }

                if (_stopping)
                {
                    return 0u;
                }

                _stopping = true;
                ReportStatusLocked(ServiceStopPending, 0);
                StartWatchdog(TimeSpan.FromSeconds(20), startup: false);
            }

            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    _stop.Cancel();
                }
                catch
                {
                }
            });
            return 0u;
        }
        catch
        {
            return 1064u;
        }
    }

    private void ReportStatusLocked(uint state, int exitCode)
    {
        var pending = state is ServiceStartPending or ServiceStopPending;
        var status = new ServiceStatus
        {
            ServiceType = ServiceWin32OwnProcess,
            CurrentState = state,
            ControlsAccepted = state == ServiceRunning ? ServiceAcceptStopAndShutdown : 0u,
            Win32ExitCode = state == ServiceStopped && exitCode != 0 ? 1066u : 0u,
            ServiceSpecificExitCode = state == ServiceStopped ? (uint)exitCode : 0u,
            CheckPoint = pending ? ++_checkpoint : 0u,
            WaitHint = state == ServiceStartPending ? 30000u : pending ? 20000u : 0u,
        };

        if (!SetServiceStatus(_statusHandle, ref status))
        {
            throw new IOException("DESKTOP_SCM_STATUS_FAILED");
        }

        if (state == ServiceStopped)
        {
            _finished = true;
        }
    }

    private void StartWatchdog(TimeSpan deadline, bool startup)
    {
        _ = Task.Run(async () =>
        {
            await Task.Delay(deadline).ConfigureAwait(false);
            lock (_gate)
            {
                if (!_finished && (!startup || !_running))
                {
                    Environment.Exit(71);
                }
            }
        });
    }

    private static string ReadServiceName(IntPtr pointer)
    {
        if (pointer == IntPtr.Zero)
        {
            throw new IOException("DESKTOP_SCM_ARGUMENTS_REJECTED");
        }

        var chars = new List<char>();
        for (var i = 0; i <= 64; i++)
        {
            var ch = (char)Marshal.ReadInt16(pointer, i * 2);
            if (ch == '\0')
            {
                return new string(chars.ToArray());
            }

            chars.Add(ch);
        }

        throw new IOException("DESKTOP_SCM_ARGUMENTS_REJECTED");
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ServiceTableEntry
    {
        [MarshalAs(UnmanagedType.LPWStr)]
        public string? ServiceName;

        public ServiceMainDelegate? ServiceProc;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate void ServiceMainDelegate(uint argCount, IntPtr argVector);

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate uint ControlHandlerDelegate(uint control, uint eventType, IntPtr eventData, IntPtr context);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceCtrlDispatcherW([In] ServiceTableEntry[] lpServiceStartTable);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr RegisterServiceCtrlHandlerExW(
        string lpServiceName,
        ControlHandlerDelegate lpHandlerProc,
        IntPtr lpContext);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetServiceStatus(IntPtr hServiceStatus, ref ServiceStatus lpServiceStatus);
}
