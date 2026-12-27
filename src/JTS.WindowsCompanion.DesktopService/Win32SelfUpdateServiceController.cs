using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using JTS.WindowsCompanion.Updates;

namespace JTS.WindowsCompanion.DesktopService;

[SupportedOSPlatform("windows")]
internal sealed class Win32SelfUpdateServiceController : ISelfUpdateServiceController
{
    internal const string AuthorityServiceName = "JTSCompanionAuthority25";
    internal const string DesktopServiceName = "JTSCompanionDesktop25";
    internal const string WorkerServiceName = "JTSCompanionWorker25";
    internal const string ProgramFileSddl = "O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;AU)";
    internal const string UpdateProtectedSddl = "O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)";

    private const uint ScManagerConnect = 0x0001u;
    private const uint ServiceQueryStatus = 0x0004u;
    private const uint ServiceStart = 0x0010u;
    private const uint ServiceStop = 0x0020u;
    private const uint ServiceControlStop = 0x00000001u;
    private const uint ServiceStopped = 1u;
    private const uint ServiceStartPending = 2u;
    private const uint ServiceStopPending = 3u;
    private const uint ServiceRunning = 4u;
    private const int ErrorServiceNotActive = 1062;
    private const int ErrorServiceAlreadyRunning = 1056;
    private const int ErrorServiceDoesNotExist = 1060;
    private const int ScStatusProcessInfo = 0;

    private readonly string _brokerPipeName;

    public Win32SelfUpdateServiceController(string brokerPipeName = DesktopServiceArguments.DefaultBrokerPipeName)
    {
        _brokerPipeName = string.IsNullOrWhiteSpace(brokerPipeName)
            ? DesktopServiceArguments.DefaultBrokerPipeName
            : brokerPipeName;
    }

    public async Task StopServiceAsync(CompanionManagedService service, CancellationToken cancellationToken)
    {
        var serviceName = MapServiceName(service);
        using var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm.IsInvalid)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, "Failed to open SCM for stop.");

        using var handle = OpenServiceW(scm, serviceName, ServiceQueryStatus | ServiceStop);
        if (handle.IsInvalid)
        {
            if (Marshal.GetLastWin32Error() == ErrorServiceDoesNotExist && service == CompanionManagedService.Worker)
                return;
            throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"Failed to open service '{serviceName}' for stop.");
        }

        var initial = QueryState(handle);
        if (initial.State == ServiceStopped && initial.Pid == 0)
            return;

        if (initial.State != ServiceStopPending)
        {
            var stopped = await Task.Run(() => ControlService(handle, ServiceControlStop, out _), cancellationToken).ConfigureAwait(false);
            if (!stopped)
            {
                var err = Marshal.GetLastWin32Error();
                if (err != ErrorServiceNotActive)
                    throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"ControlService(STOP) failed for '{serviceName}' (Win32={err}).");
            }
        }

        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < TimeSpan.FromSeconds(35))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var current = QueryState(handle);
            if (current.State == ServiceStopped && current.Pid == 0)
                return;
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }

        throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"Timed out stopping service '{serviceName}'.");
    }

    public async Task StartServiceAsync(CompanionManagedService service, CancellationToken cancellationToken)
    {
        var serviceName = MapServiceName(service);
        using var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm.IsInvalid)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, "Failed to open SCM for start.");

        using var handle = OpenServiceW(scm, serviceName, ServiceQueryStatus | ServiceStart);
        if (handle.IsInvalid)
            throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"Failed to open service '{serviceName}' for start.");

        var initial = QueryState(handle);
        if (initial.State == ServiceRunning && initial.Pid != 0)
            return;

        var started = await Task.Run(() => StartServiceW(handle, 0, IntPtr.Zero), cancellationToken).ConfigureAwait(false);
        if (!started)
        {
            var err = Marshal.GetLastWin32Error();
            if (err != ErrorServiceAlreadyRunning)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"StartService failed for '{serviceName}' (Win32={err}).");
        }

        var timer = Stopwatch.StartNew();
        while (timer.Elapsed < TimeSpan.FromSeconds(35))
        {
            cancellationToken.ThrowIfCancellationRequested();
            var current = QueryState(handle);
            if (current.State == ServiceRunning && current.Pid != 0)
                return;
            if (current.State != ServiceStartPending)
                throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"Service '{serviceName}' exited during startup (state={current.State}).");
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }

        throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"Timed out starting service '{serviceName}'.");
    }

    public async Task<bool> VerifyHealthyAsync(TimeSpan stabilityWindow, CancellationToken cancellationToken)
    {
        var duration = stabilityWindow < TimeSpan.FromSeconds(1) ? TimeSpan.FromSeconds(1) : stabilityWindow;
        var timer = Stopwatch.StartNew();

        using var scm = OpenSCManagerW(null, null, ScManagerConnect);
        if (scm.IsInvalid)
            return false;

        using var desktop = OpenServiceW(scm, DesktopServiceName, ServiceQueryStatus);
        using var authority = OpenServiceW(scm, AuthorityServiceName, ServiceQueryStatus);
        if (desktop.IsInvalid || authority.IsInvalid)
            return false;

        var sawBrokerPipe = false;
        var pipePath = $@"\\.\pipe\{_brokerPipeName}";

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var desktopState = QueryState(desktop);
            var authorityState = QueryState(authority);
            if (desktopState.State != ServiceRunning || desktopState.Pid == 0
                || authorityState.State != ServiceRunning || authorityState.Pid == 0)
            {
                return false;
            }

            if (!sawBrokerPipe && WaitNamedPipeW(pipePath, 100u))
            {
                sawBrokerPipe = true;
            }
            else if (!sawBrokerPipe)
            {
                // ERROR_SEM_TIMEOUT (121) or ERROR_ACCESS_DENIED (5) also proves the named pipe exists.
                var pipeErr = Marshal.GetLastWin32Error();
                if (pipeErr is 5 or 121)
                    sawBrokerPipe = true;
            }

            if (timer.Elapsed >= duration)
                return sawBrokerPipe;

            await Task.Delay(500, cancellationToken).ConfigureAwait(false);
        }
    }

    public void ApplyProgramFileAcl(string filePath)
    {
        var acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm(ProgramFileSddl);
        new FileInfo(filePath).SetAccessControl(acl);
    }

    public static void ApplyProtectedFileAcl(string filePath)
    {
        var acl = new FileSecurity();
        acl.SetSecurityDescriptorSddlForm(UpdateProtectedSddl);
        new FileInfo(filePath).SetAccessControl(acl);
    }

    public static void EnsureProtectedDirectory(string directoryPath)
    {
        var full = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(full))
            Directory.CreateDirectory(full);
        var acl = new DirectorySecurity();
        acl.SetSecurityDescriptorSddlForm(UpdateProtectedSddl);
        new DirectoryInfo(full).SetAccessControl(acl);
    }

    private static string MapServiceName(CompanionManagedService service) => service switch
    {
        CompanionManagedService.Authority => AuthorityServiceName,
        CompanionManagedService.Desktop => DesktopServiceName,
        CompanionManagedService.Worker => WorkerServiceName,
        _ => throw new ArgumentOutOfRangeException(nameof(service)),
    };

    private static (uint State, uint Pid) QueryState(ScmSafeHandle handle)
    {
        var size = Marshal.SizeOf<ServiceStatusProcess>();
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            if (!QueryServiceStatusEx(handle, ScStatusProcessInfo, buffer, (uint)size, out _))
                throw new SelfUpdateException(SelfUpdateErrorCodes.ApplyFailed, $"QueryServiceStatusEx failed (Win32={Marshal.GetLastWin32Error()}).");
            var info = Marshal.PtrToStructure<ServiceStatusProcess>(buffer);
            return (info.CurrentState, info.ProcessId);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private sealed class ScmSafeHandle : SafeHandle
    {
        private ScmSafeHandle() : base(IntPtr.Zero, ownsHandle: true) { }
        public override bool IsInvalid => handle == IntPtr.Zero;
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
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

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScmSafeHandle OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScmSafeHandle OpenServiceW(ScmSafeHandle scManager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr scObject);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ControlService(ScmSafeHandle service, uint control, out ServiceStatus serviceStatus);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool StartServiceW(ScmSafeHandle service, uint numServiceArgs, IntPtr serviceArgVectors);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        ScmSafeHandle service,
        int infoLevel,
        IntPtr buffer,
        uint bufSize,
        out uint bytesNeeded);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WaitNamedPipeW(string namedPipeName, uint timeout);
}
