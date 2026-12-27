using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.UserSession;
using Microsoft.Win32.SafeHandles;

namespace JTS.WindowsCompanion.DesktopService;

public interface IDesktopChildConnection : IAsyncDisposable
{
    int SessionId { get; }

    Stream Transport { get; }

    bool IsAlive { get; }

    ValueTask TerminateAsync();
}

public sealed record UserAgentLaunchAttempt(
    bool IsUserSessionUnavailable,
    IDesktopChildConnection? Connection,
    string? UserSid)
{
    public static UserAgentLaunchAttempt UserSessionUnavailable() =>
        new(IsUserSessionUnavailable: true, Connection: null, UserSid: null);

    public static UserAgentLaunchAttempt Launched(IDesktopChildConnection connection, string userSid) =>
        new(IsUserSessionUnavailable: false, Connection: connection, UserSid: userSid);
}

public interface IDesktopChildProcessLauncher
{
    Task<IDesktopChildConnection> LaunchSessionHostAsync(int sessionId, CancellationToken cancellationToken);

    Task<UserAgentLaunchAttempt> TryLaunchUserAgentAsync(
        int sessionId,
        string sharedRootPath,
        CancellationToken cancellationToken);

    Task<string> RunPairingPromptAsync(
        int sessionId,
        DesktopBrokerPromptDirectPairingRequest request,
        CancellationToken cancellationToken)
        => Task.FromResult(DesktopBrokerWire.DecisionUnavailable);
}

public interface IWtsUserTokenProvider
{
    bool TryQueryUserToken(int sessionId, out SafeAccessTokenHandle token, out int win32Error);
}

public sealed class Win32WtsUserTokenProvider : IWtsUserTokenProvider
{
    public static readonly Win32WtsUserTokenProvider Instance = new();

    public bool TryQueryUserToken(int sessionId, out SafeAccessTokenHandle token, out int win32Error)
    {
        if (sessionId < 1)
        {
            token = new SafeAccessTokenHandle(IntPtr.Zero);
            win32Error = Win32DesktopChildProcessLauncher.ErrorNoToken;
            return false;
        }

        if (WTSQueryUserToken((uint)sessionId, out token) && !token.IsInvalid)
        {
            win32Error = 0;
            return true;
        }

        win32Error = Marshal.GetLastWin32Error();
        token?.Dispose();
        token = new SafeAccessTokenHandle(IntPtr.Zero);
        return false;
    }

    [DllImport("wtsapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WTSQueryUserToken(uint sessionId, out SafeAccessTokenHandle phToken);
}

internal static class Win32TokenHelpers
{
    private const int TokenUserClass = 1;
    private const int TokenSessionIdClass = 12;
    private const uint TokenAdjustPrivileges = 0x0020u;
    private const uint TokenQuery = 0x0008u;
    private const uint SePrivilegeEnabled = 0x00000002u;

    public static readonly string[] CrossSessionLaunchPrivileges =
    [
        "SeTcbPrivilege",
        "SeAssignPrimaryTokenPrivilege",
        "SeIncreaseQuotaPrivilege",
    ];

    public static bool IsCurrentProcessLocalSystem()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.IsSystem
            && string.Equals(identity.User?.Value, DesktopNamedPipeSecurity.LocalSystemSid, StringComparison.OrdinalIgnoreCase);
    }

    public static void EnableCurrentProcessPrivilegesIfPresent(params string[] privilegeNames)
    {
        if (privilegeNames is null || privilegeNames.Length == 0)
        {
            return;
        }

        if (!OpenProcessToken(GetCurrentProcess(), TokenAdjustPrivileges | TokenQuery, out var token))
        {
            return;
        }

        using (token)
        {
            foreach (var name in privilegeNames)
            {
                if (string.IsNullOrWhiteSpace(name) || !LookupPrivilegeValueW(null, name, out var luid))
                {
                    continue;
                }

                var tp = new TokenPrivilegesSingle
                {
                    PrivilegeCount = 1u,
                    Luid = luid,
                    Attributes = SePrivilegeEnabled,
                };
                _ = AdjustTokenPrivileges(token, disableAllPrivileges: false, ref tp, 0u, IntPtr.Zero, IntPtr.Zero);
            }
        }
    }

    public static void RequireLocalSystemServiceIdentity(bool requireSessionZero = false)
    {
        using var identity = WindowsIdentity.GetCurrent();
        var sid = identity.User?.Value;
        if (!identity.IsSystem
            || !string.Equals(sid, DesktopNamedPipeSecurity.LocalSystemSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException("DESKTOP_SERVICE_SYSTEM_IDENTITY_REQUIRED");
        }

        if (requireSessionZero && GetCurrentProcessSessionId() != 0)
        {
            throw new UnauthorizedAccessException("DESKTOP_SERVICE_SESSION_ZERO_REQUIRED");
        }
    }

    public static int GetCurrentProcessSessionId()
    {
        var pid = GetCurrentProcessId();
        if (!ProcessIdToSessionId(pid, out var sessionId))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "ProcessIdToSessionId failed.");
        }

        return checked((int)sessionId);
    }

    public static string QueryTokenUserSid(SafeAccessTokenHandle token)
    {
        ArgumentNullException.ThrowIfNull(token);
        _ = GetTokenInformation(token, TokenUserClass, IntPtr.Zero, 0u, out var needed);
        if (needed is < 8u or > 4096u)
        {
            throw new UnauthorizedAccessException("DESKTOP_TOKEN_USER_QUERY_FAILED");
        }

        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!GetTokenInformation(token, TokenUserClass, buffer, needed, out _))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenUser) failed.");
            }

            var tokenUser = Marshal.PtrToStructure<TokenUser>(buffer);
            if (tokenUser.User.Sid == IntPtr.Zero)
            {
                throw new UnauthorizedAccessException("DESKTOP_TOKEN_USER_SID_NULL");
            }

            var sid = new SecurityIdentifier(tokenUser.User.Sid);
            return sid.Value;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public static int QueryTokenSessionId(SafeAccessTokenHandle token)
    {
        ArgumentNullException.ThrowIfNull(token);
        var buffer = Marshal.AllocHGlobal(sizeof(uint));
        try
        {
            if (!GetTokenInformation(token, TokenSessionIdClass, buffer, sizeof(uint), out _))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "GetTokenInformation(TokenSessionId) failed.");
            }

            var raw = unchecked((uint)Marshal.ReadInt32(buffer));
            return checked((int)raw);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SidAndAttributes
    {
        public IntPtr Sid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenUser
    {
        public SidAndAttributes User;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivilegesSingle
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern uint GetCurrentProcessId();

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        IntPtr processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LookupPrivilegeValueW(
        string? lpSystemName,
        string lpName,
        out Luid lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AdjustTokenPrivileges(
        SafeAccessTokenHandle tokenHandle,
        [MarshalAs(UnmanagedType.Bool)] bool disableAllPrivileges,
        ref TokenPrivilegesSingle newState,
        uint bufferLength,
        IntPtr previousState,
        IntPtr returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ProcessIdToSessionId(uint dwProcessId, out uint pSessionId);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        IntPtr tokenInformation,
        uint tokenInformationLength,
        out uint returnLength);
}

/// <summary>
/// Win32 Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so any supervised
/// --session-host or --user-agent child (and all grandchildren such as PowerShell) is kernel-terminated
/// immediately when the handle closes or JTSCompanionDesktop25 stops.
/// </summary>
public sealed class WindowsKillOnCloseJobObject : IDisposable
{
    private const uint JobObjectLimitKillOnJobClose = 0x00002000u;
    private const int JobObjectExtendedLimitInformationClass = 9;

    private SafeFileHandle? _jobHandle;

    private WindowsKillOnCloseJobObject(SafeFileHandle jobHandle)
    {
        _jobHandle = jobHandle;
    }

    public bool IsClosed => _jobHandle is null || _jobHandle.IsClosed || _jobHandle.IsInvalid;

    public static WindowsKillOnCloseJobObject Create()
    {
        var job = CreateJobObjectW(IntPtr.Zero, null);
        if (job.IsInvalid)
        {
            var err = Marshal.GetLastWin32Error();
            job.Dispose();
            throw new Win32Exception(err, "CreateJobObjectW failed.");
        }

        var limits = new JobObjectExtendedLimitInformation
        {
            BasicLimitInformation = new JobObjectBasicLimitInformation
            {
                LimitFlags = JobObjectLimitKillOnJobClose,
            },
        };

        if (!SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformationClass,
            ref limits,
            (uint)Marshal.SizeOf<JobObjectExtendedLimitInformation>()))
        {
            var err = Marshal.GetLastWin32Error();
            job.Dispose();
            throw new Win32Exception(err, "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed.");
        }

        return new WindowsKillOnCloseJobObject(job);
    }

    public void AssignProcess(SafeProcessHandle processHandle)
    {
        ArgumentNullException.ThrowIfNull(processHandle);
        var job = _jobHandle;
        if (job is null || job.IsClosed || job.IsInvalid || !AssignProcessToJobObject(job, processHandle))
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "Failed to assign child process to kill-on-close Job Object.");
        }
    }

    public void Dispose()
    {
        Interlocked.Exchange(ref _jobHandle, null)?.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IoCounters
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectExtendedLimitInformation
    {
        public JobObjectBasicLimitInformation BasicLimitInformation;
        public IoCounters IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetInformationJobObject(
        SafeFileHandle hJob,
        int jobObjectInformationClass,
        ref JobObjectExtendedLimitInformation lpJobObjectInformation,
        uint cbJobObjectInformationLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle hJob, SafeProcessHandle hProcess);
}

/// <summary>
/// Supervises cross-session child processes (--session-host as Session-N SYSTEM and --user-agent
/// via WTSQueryUserToken as the logged-in interactive user) inside kill-on-close Job Objects while
/// holding an open FileShare.Read lock on DesktopService.exe across CreateProcessAsUserW.
/// </summary>
public sealed class Win32DesktopChildProcessLauncher : IDesktopChildProcessLauncher
{
    public const int ErrorNoToken = 1008;
    private const int ErrorFileNotFound = 2;
    private const int ErrorInvalidParameter = 87;
    private const int ErrorNotLoggedOn = 1245;
    private const int ErrorCtxWinstationNotFound = 7022;

    private const uint TokenAssignPrimary = 0x0001u;
    private const uint TokenDuplicate = 0x0002u;
    private const uint TokenQuery = 0x0008u;
    private const uint MaximumAllowed = 0x02000000u;
    private const int SecurityImpersonationLevel = 2;
    private const int TokenPrimaryType = 1;
    private const int TokenSessionIdClass = 12;

    private const uint CreateSuspended = 0x00000004u;
    private const uint CreateUnicodeEnvironment = 0x00000400u;
    private const uint CreateNoWindow = 0x08000000u;
    private const uint ExtendedStartupInfoPresent = 0x00080000u;
    private const uint StartfUseStdHandles = 0x00000100u;
    private const uint HandleFlagInherit = 0x00000001u;
    private const nuint ProcThreadAttributeHandleList = 0x00020002u;
    private const uint WaitTimeoutResult = 258u;

    private static readonly TimeSpan ChildAttachTimeout = TimeSpan.FromSeconds(15);

    private readonly FileStream _lockedExecutable;
    private readonly string _executablePath;
    private readonly IWtsUserTokenProvider _wtsTokenProvider;
    private readonly Action? _onSystemProcessLaunchAttempted;

    public Win32DesktopChildProcessLauncher(
        FileStream lockedExecutable,
        IWtsUserTokenProvider? wtsTokenProvider = null,
        Action? onSystemProcessLaunchAttempted = null)
    {
        ArgumentNullException.ThrowIfNull(lockedExecutable);
        if (!lockedExecutable.CanRead || string.IsNullOrWhiteSpace(lockedExecutable.Name))
        {
            throw new ArgumentException("An active FileShare.Read lock on DesktopService.exe is required.", nameof(lockedExecutable));
        }

        _lockedExecutable = lockedExecutable;
        _executablePath = Path.GetFullPath(lockedExecutable.Name);
        _wtsTokenProvider = wtsTokenProvider ?? Win32WtsUserTokenProvider.Instance;
        _onSystemProcessLaunchAttempted = onSystemProcessLaunchAttempted;
    }

    public async Task<IDesktopChildConnection> LaunchSessionHostAsync(
        int sessionId,
        CancellationToken cancellationToken)
    {
        if (sessionId < 1)
        {
            throw new DesktopOperationException(DesktopErrorCodes.SessionNotFound, "Interactive sessionId must be >= 1.");
        }

        EnsureExecutableLockHeld();
        Win32TokenHelpers.RequireLocalSystemServiceIdentity();
        Win32TokenHelpers.EnableCurrentProcessPrivilegesIfPresent(Win32TokenHelpers.CrossSessionLaunchPrivileges);
        _onSystemProcessLaunchAttempted?.Invoke();

        if (!OpenProcessToken(
            GetCurrentProcess(),
            TokenAssignPrimary | TokenDuplicate | TokenQuery,
            out var currentProcessToken))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed.");
        }

        using (currentProcessToken)
        {
            if (!DuplicateTokenEx(
                currentProcessToken,
                MaximumAllowed,
                IntPtr.Zero,
                SecurityImpersonationLevel,
                TokenPrimaryType,
                out var sessionSystemToken))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DuplicateTokenEx(SYSTEM) failed.");
            }

            using (sessionSystemToken)
            {
                var targetSessionUint = (uint)sessionId;
                if (!SetTokenInformation(
                    sessionSystemToken,
                    TokenSessionIdClass,
                    ref targetSessionUint,
                    sizeof(uint)))
                {
                    throw new DesktopOperationException(
                        DesktopErrorCodes.SessionNotFound,
                        $"SetTokenInformation(TokenSessionId={sessionId}) failed (Win32={Marshal.GetLastWin32Error()}).");
                }

                var pipeName = $"JTSDesktopHost-{Guid.NewGuid():N}";
                var pipeSddl = DesktopNamedPipeSecurity.BuildPrivateSystemPipeSddl();
                var commandLine = $"\"{_executablePath}\" --session-host --pipe {pipeName} --session {sessionId}";

                return await SpawnContainedChildAndConnectPipeAsync(
                    sessionId,
                    sessionSystemToken,
                    pipeName,
                    pipeSddl,
                    commandLine,
                    desktopName: @"winsta0\default",
                    useTokenEnvironmentBlock: false,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    public async Task<UserAgentLaunchAttempt> TryLaunchUserAgentAsync(
        int sessionId,
        string sharedRootPath,
        CancellationToken cancellationToken)
    {
        if (sessionId < 1)
        {
            return UserAgentLaunchAttempt.UserSessionUnavailable();
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(sharedRootPath);
        EnsureExecutableLockHeld();
        if (Win32TokenHelpers.IsCurrentProcessLocalSystem())
        {
            Win32TokenHelpers.EnableCurrentProcessPrivilegesIfPresent(Win32TokenHelpers.CrossSessionLaunchPrivileges);
        }

        // Fail-closed rule: query the interactive user's real logon token via WTSQueryUserToken.
        // If no interactive user is logged in (ERROR_NO_TOKEN), return unavailable and NEVER fall back to SYSTEM!
        if (!_wtsTokenProvider.TryQueryUserToken(sessionId, out var rawUserToken, out var win32Error))
        {
            rawUserToken.Dispose();
            if (win32Error is ErrorNoToken or ErrorInvalidParameter or ErrorFileNotFound or ErrorNotLoggedOn or ErrorCtxWinstationNotFound)
            {
                return UserAgentLaunchAttempt.UserSessionUnavailable();
            }

            throw new DesktopOperationException(
                DesktopErrorCodes.UserSessionUnavailable,
                $"WTSQueryUserToken({sessionId}) failed with Win32 error {win32Error}.");
        }

        using (rawUserToken)
        {
            Win32TokenHelpers.RequireLocalSystemServiceIdentity();

            if (!DuplicateTokenEx(
                rawUserToken,
                MaximumAllowed,
                IntPtr.Zero,
                SecurityImpersonationLevel,
                TokenPrimaryType,
                out var primaryUserToken))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DuplicateTokenEx(UserToken) failed.");
            }

            using (primaryUserToken)
            {
                var userSid = Win32TokenHelpers.QueryTokenUserSid(primaryUserToken);
                var tokenSessionId = Win32TokenHelpers.QueryTokenSessionId(primaryUserToken);

                // Defense-in-depth BEFORE CreateProcessAsUserW: refuse LocalSystem/Service or mismatched session tokens!
                _ = InteractiveUserOperationsHost.ValidateInteractiveIdentity(new InteractiveUserIdentity(userSid, tokenSessionId));
                if (tokenSessionId != sessionId)
                {
                    throw new DesktopOperationException(
                        DesktopErrorCodes.SessionChanged,
                        "Queried user token sessionId does not match target Windows session.");
                }

                var fullSharedRoot = Path.GetFullPath(sharedRootPath);
                Directory.CreateDirectory(fullSharedRoot);

                var pipeName = $"JTSDesktopUser-{Guid.NewGuid():N}";
                var pipeSddl = DesktopNamedPipeSecurity.BuildPrivateUserAgentPipeSddl(userSid);
                var commandLine = $"\"{_executablePath}\" --user-agent --pipe {pipeName} --session {sessionId} --shared-root \"{fullSharedRoot}\"";

                var connection = await SpawnContainedChildAndConnectPipeAsync(
                    sessionId,
                    primaryUserToken,
                    pipeName,
                    pipeSddl,
                    commandLine,
                    desktopName: @"winsta0\Default",
                    useTokenEnvironmentBlock: true,
                    cancellationToken).ConfigureAwait(false);

                return UserAgentLaunchAttempt.Launched(connection, userSid);
            }
        }
    }

    public async Task<string> RunPairingPromptAsync(
        int sessionId,
        DesktopBrokerPromptDirectPairingRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (sessionId < 1)
        {
            return DesktopBrokerWire.DecisionUnavailable;
        }

        EnsureExecutableLockHeld();
        if (Win32TokenHelpers.IsCurrentProcessLocalSystem())
        {
            Win32TokenHelpers.EnableCurrentProcessPrivilegesIfPresent(Win32TokenHelpers.CrossSessionLaunchPrivileges);
        }

        // CRITICAL SECURITY INVARIANT: Query the interactive user's real logon token via WTSQueryUserToken.
        // If no interactive user is logged in, return "unavailable" and NEVER run UI as LocalSystem (S-1-5-18)!
        if (!_wtsTokenProvider.TryQueryUserToken(sessionId, out var rawUserToken, out var win32Error))
        {
            rawUserToken.Dispose();
            if (win32Error is ErrorNoToken or ErrorInvalidParameter or ErrorFileNotFound or ErrorNotLoggedOn or ErrorCtxWinstationNotFound)
            {
                return DesktopBrokerWire.DecisionUnavailable;
            }

            return DesktopBrokerWire.DecisionUnavailable;
        }

        using (rawUserToken)
        {
            Win32TokenHelpers.RequireLocalSystemServiceIdentity();

            if (!DuplicateTokenEx(
                rawUserToken,
                MaximumAllowed,
                IntPtr.Zero,
                SecurityImpersonationLevel,
                TokenPrimaryType,
                out var primaryUserToken))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "DuplicateTokenEx(PairingPromptUserToken) failed.");
            }

            using (primaryUserToken)
            {
                var userSid = Win32TokenHelpers.QueryTokenUserSid(primaryUserToken);
                var tokenSessionId = Win32TokenHelpers.QueryTokenSessionId(primaryUserToken);

                // Defense-in-depth BEFORE CreateProcessAsUserW: refuse LocalSystem/Service or mismatched session tokens!
                if (string.Equals(userSid, DesktopNamedPipeSecurity.LocalSystemSid, StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException("DESKTOP_PAIRING_PROMPT_SYSTEM_FORBIDDEN");
                }

                _ = InteractiveUserOperationsHost.ValidateInteractiveIdentity(new InteractiveUserIdentity(userSid, tokenSessionId));
                if (tokenSessionId != sessionId)
                {
                    return DesktopBrokerWire.DecisionUnavailable;
                }

                var stdinPayloadBytes = PairingPromptRunner.SerializePromptInput(request);
                var commandLine = $"\"{_executablePath}\" --pairing-prompt --session {sessionId}";

                return await SpawnPairingPromptWithStdPipesAsync(
                    primaryUserToken,
                    commandLine,
                    stdinPayloadBytes,
                    cancellationToken).ConfigureAwait(false);
            }
        }
    }

    private async Task<string> SpawnPairingPromptWithStdPipesAsync(
        SafeAccessTokenHandle primaryUserToken,
        string commandLine,
        byte[] stdinPayloadBytes,
        CancellationToken cancellationToken)
    {
        using var job = WindowsKillOnCloseJobObject.Create();
        SafeFileHandle? childStdinRead = null;
        SafeFileHandle? parentStdinWrite = null;
        SafeFileHandle? parentStdoutRead = null;
        SafeFileHandle? childStdoutWrite = null;
        SafeProcessHandle? processHandle = null;
        var environmentBlock = IntPtr.Zero;
        var attributeList = IntPtr.Zero;
        var attributeListInitialized = false;
        var handleListBuffer = IntPtr.Zero;

        try
        {
            var inheritableSa = new PipeSecurityAttributes
            {
                Length = Marshal.SizeOf<PipeSecurityAttributes>(),
                SecurityDescriptor = IntPtr.Zero,
                InheritHandle = 1,
            };

            if (!CreatePipe(out childStdinRead, out parentStdinWrite, ref inheritableSa, 8192u))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreatePipe(stdin) failed.");
            if (!SetHandleInformation(parentStdinWrite, HandleFlagInherit, 0u))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "SetHandleInformation(parentStdinWrite) failed.");

            if (!CreatePipe(out parentStdoutRead, out childStdoutWrite, ref inheritableSa, 8192u))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreatePipe(stdout) failed.");
            if (!SetHandleInformation(parentStdoutRead, HandleFlagInherit, 0u))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "SetHandleInformation(parentStdoutRead) failed.");

            nuint attrSize = 0;
            _ = InitializeProcThreadAttributeList(IntPtr.Zero, 1u, 0u, ref attrSize);
            if (attrSize is 0 or > 65536)
                throw new InvalidOperationException("InitializeProcThreadAttributeList returned invalid size.");

            attributeList = Marshal.AllocHGlobal(checked((int)attrSize));
            if (!InitializeProcThreadAttributeList(attributeList, 1u, 0u, ref attrSize))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "InitializeProcThreadAttributeList failed.");
            attributeListInitialized = true;

            var inheritedHandles = new[]
            {
                childStdinRead.DangerousGetHandle(),
                childStdoutWrite.DangerousGetHandle(),
            };
            handleListBuffer = Marshal.AllocHGlobal(IntPtr.Size * inheritedHandles.Length);
            Marshal.Copy(inheritedHandles, 0, handleListBuffer, inheritedHandles.Length);

            if (!UpdateProcThreadAttribute(
                attributeList,
                0u,
                ProcThreadAttributeHandleList,
                handleListBuffer,
                (nuint)(IntPtr.Size * inheritedHandles.Length),
                IntPtr.Zero,
                IntPtr.Zero))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "UpdateProcThreadAttribute(HANDLE_LIST) failed.");
            }

            if (!CreateEnvironmentBlock(out environmentBlock, primaryUserToken, bInherit: false))
                environmentBlock = IntPtr.Zero;

            EnsureExecutableLockHeld();

            var startupInfoEx = new StartupInfoExW
            {
                StartupInfo = new StartupInfoW
                {
                    Cb = Marshal.SizeOf<StartupInfoExW>(),
                    Desktop = @"winsta0\Default",
                    Flags = StartfUseStdHandles,
                    StdInput = childStdinRead.DangerousGetHandle(),
                    StdOutput = childStdoutWrite.DangerousGetHandle(),
                    StdError = IntPtr.Zero,
                },
                AttributeList = attributeList,
            };

            var creationFlags = CreateSuspended | CreateNoWindow | CreateUnicodeEnvironment | ExtendedStartupInfoPresent;
            var cmdBuffer = new System.Text.StringBuilder(commandLine);

            if (!CreateProcessAsUserExW(
                primaryUserToken,
                _executablePath,
                cmdBuffer,
                IntPtr.Zero,
                IntPtr.Zero,
                bInheritHandles: true,
                creationFlags,
                environmentBlock,
                Path.GetDirectoryName(_executablePath),
                ref startupInfoEx,
                out var procInfo))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessAsUserW(--pairing-prompt) failed.");
            }

            processHandle = new SafeProcessHandle(procInfo.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeFileHandle(procInfo.ThreadHandle, ownsHandle: true);

            EnsureExecutableLockHeld();
            job.AssignProcess(processHandle);

            // Close child-side pipe ends in parent immediately so EOF is observed cleanly by both sides.
            childStdinRead.Dispose();
            childStdinRead = null;
            childStdoutWrite.Dispose();
            childStdoutWrite = null;

            if (ResumeThread(threadHandle) == uint.MaxValue)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ResumeThread(--pairing-prompt) failed.");

            using var killChildOnCancel = cancellationToken.Register(() =>
            {
                // Disposing the KILL_ON_JOB_CLOSE Job Object immediately closes the popup window & child process!
                try { job.Dispose(); } catch { }
            });

            await using (var stdinStream = new FileStream(parentStdinWrite, FileAccess.Write, bufferSize: 4096, isAsync: false))
            {
                parentStdinWrite = null;
                await stdinStream.WriteAsync(stdinPayloadBytes, cancellationToken).ConfigureAwait(false);
                await stdinStream.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            await using var stdoutStream = new FileStream(parentStdoutRead, FileAccess.Read, bufferSize: 4096, isAsync: false);
            parentStdoutRead = null;

            var outputBuffer = new byte[4096];
            var totalRead = 0;
            while (totalRead < outputBuffer.Length)
            {
                var read = await stdoutStream.ReadAsync(outputBuffer.AsMemory(totalRead), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                    break;
                totalRead += read;
            }

            cancellationToken.ThrowIfCancellationRequested();

            if (totalRead == 0)
                return DesktopBrokerWire.DecisionUnavailable;

            var trimmedSpan = System.Text.Encoding.UTF8.GetString(outputBuffer, 0, totalRead).Trim();
            if (trimmedSpan.Length == 0)
                return DesktopBrokerWire.DecisionUnavailable;

            var parsed = DesktopBrokerWire.ParsePromptDecisionResponse(System.Text.Encoding.UTF8.GetBytes(trimmedSpan));
            return parsed.Decision;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            if (cancellationToken.IsCancellationRequested)
                throw new OperationCanceledException(cancellationToken);
            return DesktopBrokerWire.DecisionUnavailable;
        }
        finally
        {
            childStdinRead?.Dispose();
            parentStdinWrite?.Dispose();
            parentStdoutRead?.Dispose();
            childStdoutWrite?.Dispose();

            if (attributeListInitialized && attributeList != IntPtr.Zero)
                DeleteProcThreadAttributeList(attributeList);
            if (handleListBuffer != IntPtr.Zero)
                Marshal.FreeHGlobal(handleListBuffer);
            if (attributeList != IntPtr.Zero)
                Marshal.FreeHGlobal(attributeList);
            if (environmentBlock != IntPtr.Zero)
                _ = DestroyEnvironmentBlock(environmentBlock);

            job.Dispose();
            processHandle?.Dispose();
        }
    }

    private void EnsureExecutableLockHeld()
    {
        if (!_lockedExecutable.CanRead || _lockedExecutable.SafeFileHandle.IsClosed || _lockedExecutable.SafeFileHandle.IsInvalid)
        {
            throw new UnauthorizedAccessException("DESKTOP_EXECUTABLE_LOCK_RELEASED");
        }
    }

    private async Task<IDesktopChildConnection> SpawnContainedChildAndConnectPipeAsync(
        int sessionId,
        SafeAccessTokenHandle primaryToken,
        string pipeName,
        string pipeSddl,
        string commandLine,
        string desktopName,
        bool useTokenEnvironmentBlock,
        CancellationToken cancellationToken)
    {
        var job = WindowsKillOnCloseJobObject.Create();
        NamedPipeServerStream? pipeServer = null;
        SafeProcessHandle? processHandle = null;
        var environmentBlock = IntPtr.Zero;

        try
        {
            pipeServer = DesktopNamedPipeSecurity.CreateProtectedPipeServer(
                pipeName,
                pipeSddl,
                maxInstances: 1,
                firstInstance: true);

            if (useTokenEnvironmentBlock)
            {
                if (!CreateEnvironmentBlock(out environmentBlock, primaryToken, bInherit: false))
                {
                    environmentBlock = IntPtr.Zero;
                }
            }

            EnsureExecutableLockHeld();

            var startupInfo = new StartupInfoW
            {
                Cb = Marshal.SizeOf<StartupInfoW>(),
                Desktop = desktopName,
            };

            var creationFlags = CreateSuspended | CreateNoWindow | CreateUnicodeEnvironment;
            var cmdBuffer = new System.Text.StringBuilder(commandLine);

            if (!CreateProcessAsUserW(
                primaryToken,
                _executablePath,
                cmdBuffer,
                IntPtr.Zero,
                IntPtr.Zero,
                bInheritHandles: false,
                creationFlags,
                environmentBlock,
                Path.GetDirectoryName(_executablePath),
                ref startupInfo,
                out var procInfo))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessAsUserW failed.");
            }

            processHandle = new SafeProcessHandle(procInfo.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeFileHandle(procInfo.ThreadHandle, ownsHandle: true);
            var childPid = procInfo.ProcessId;

            // Keep FileShare.Read lock alive past CreateProcessAsUserW and assign to KILL_ON_JOB_CLOSE before ResumeThread!
            EnsureExecutableLockHeld();
            job.AssignProcess(processHandle);

            if (ResumeThread(threadHandle) == uint.MaxValue)
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ResumeThread failed.");
            }

            using var attachCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            attachCts.CancelAfter(ChildAttachTimeout);

            await pipeServer.WaitForConnectionAsync(attachCts.Token).ConfigureAwait(false);

            var connectedPid = DesktopNamedPipeSecurity.RequireConnectedClientProcessId(pipeServer);
            if (connectedPid != childPid || WaitForSingleObject(processHandle, 0u) != WaitTimeoutResult)
            {
                throw new UnauthorizedAccessException("DESKTOP_CHILD_PIPE_PID_MISMATCH");
            }

            var supervised = new Win32SupervisedChildConnection(sessionId, childPid, job, processHandle, pipeServer);
            job = null!;
            processHandle = null;
            pipeServer = null;
            return supervised;
        }
        catch
        {
            pipeServer?.Dispose();
            job?.Dispose(); // Closing KILL_ON_JOB_CLOSE job handle immediately terminates any spawned child process!
            processHandle?.Dispose();
            throw;
        }
        finally
        {
            if (environmentBlock != IntPtr.Zero)
            {
                _ = DestroyEnvironmentBlock(environmentBlock);
            }
        }
    }

    private sealed class Win32SupervisedChildConnection : IDesktopChildConnection
    {
        private readonly uint _processId;
        private WindowsKillOnCloseJobObject? _job;
        private SafeProcessHandle? _processHandle;
        private NamedPipeServerStream? _pipe;
        private int _disposed;

        public Win32SupervisedChildConnection(
            int sessionId,
            uint processId,
            WindowsKillOnCloseJobObject job,
            SafeProcessHandle processHandle,
            NamedPipeServerStream pipe)
        {
            SessionId = sessionId;
            _processId = processId;
            _job = job;
            _processHandle = processHandle;
            _pipe = pipe;
        }

        public int SessionId { get; }

        public uint ProcessId => _processId;

        public Stream Transport => _pipe ?? throw new ObjectDisposedException(nameof(Win32SupervisedChildConnection));

        public bool IsAlive
        {
            get
            {
                var proc = _processHandle;
                var pipe = _pipe;
                if (Volatile.Read(ref _disposed) != 0
                    || proc is null
                    || proc.IsClosed
                    || proc.IsInvalid
                    || pipe is null
                    || !pipe.IsConnected)
                {
                    return false;
                }

                return WaitForSingleObject(proc, 0u) == WaitTimeoutResult;
            }
        }

        public async ValueTask TerminateAsync()
        {
            var pipe = Interlocked.Exchange(ref _pipe, null);
            pipe?.Dispose();

            // Disposing the KILL_ON_JOB_CLOSE Job Object immediately terminates the child process tree in kernel.
            var job = Interlocked.Exchange(ref _job, null);
            job?.Dispose();

            var proc = _processHandle;
            if (proc is not null && !proc.IsClosed && !proc.IsInvalid)
            {
                var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);
                while (WaitForSingleObject(proc, 0u) == WaitTimeoutResult && DateTimeOffset.UtcNow < deadline)
                {
                    await Task.Delay(25).ConfigureAwait(false);
                }
            }
        }

        public async ValueTask DisposeAsync()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            try
            {
                await TerminateAsync().ConfigureAwait(false);
            }
            finally
            {
                Interlocked.Exchange(ref _processHandle, null)?.Dispose();
            }
        }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoW
    {
        public int Cb;
        public string? Reserved;
        public string? Desktop;
        public string? Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort Reserved2;
        public IntPtr Reserved2Ptr;
        public IntPtr StdInput;
        public IntPtr StdOutput;
        public IntPtr StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr ProcessHandle;
        public IntPtr ThreadHandle;
        public uint ProcessId;
        public uint ThreadId;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfoExW
    {
        public StartupInfoW StartupInfo;
        public IntPtr AttributeList;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PipeSecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        IntPtr processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateTokenEx(
        SafeAccessTokenHandle hExistingToken,
        uint dwDesiredAccess,
        IntPtr lpTokenAttributes,
        int impersonationLevel,
        int tokenType,
        out SafeAccessTokenHandle phNewToken);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetTokenInformation(
        SafeAccessTokenHandle tokenHandle,
        int tokenInformationClass,
        ref uint tokenInformation,
        uint tokenInformationLength);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUserW(
        SafeAccessTokenHandle hToken,
        string lpApplicationName,
        System.Text.StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateEnvironmentBlock(
        out IntPtr lpEnvironment,
        SafeAccessTokenHandle hToken,
        [MarshalAs(UnmanagedType.Bool)] bool bInherit);

    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyEnvironmentBlock(IntPtr lpEnvironment);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(SafeFileHandle hThread);

    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreatePipe(
        out SafeFileHandle hReadPipe,
        out SafeFileHandle hWritePipe,
        ref PipeSecurityAttributes lpPipeAttributes,
        uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetHandleInformation(
        SafeFileHandle hObject,
        uint dwMask,
        uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool InitializeProcThreadAttributeList(
        IntPtr lpAttributeList,
        uint dwAttributeCount,
        uint dwFlags,
        ref nuint lpSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UpdateProcThreadAttribute(
        IntPtr lpAttributeList,
        uint dwFlags,
        nuint attribute,
        IntPtr lpValue,
        nuint cbSize,
        IntPtr lpPreviousValue,
        IntPtr lpReturnSize);

    [DllImport("kernel32.dll")]
    private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

    [DllImport("advapi32.dll", EntryPoint = "CreateProcessAsUserW", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CreateProcessAsUserExW(
        SafeAccessTokenHandle hToken,
        string lpApplicationName,
        System.Text.StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoExW lpStartupInfo,
        out ProcessInformation lpProcessInformation);
}
