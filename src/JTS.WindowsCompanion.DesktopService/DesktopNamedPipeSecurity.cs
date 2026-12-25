using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using JTS.WindowsCompanion.WorkerService;
using Microsoft.Win32.SafeHandles;

namespace JTS.WindowsCompanion.DesktopService;

public interface IDesktopBrokerCallerVerifier
{
    void VerifyCaller(NamedPipeServerStream pipeServer);
}

public static class DesktopNamedPipeSecurity
{
    public const string LocalSystemSid = "S-1-5-18";
    public const string AuthorityServiceName = "JTSCompanionAuthority25";

    // Deliberately excludes FILE_CREATE_PIPE_INSTANCE (0x0004), WRITE_DAC, and WRITE_OWNER.
    public const uint PipeClientAccessMask = 0x0012019Bu;

    private const uint PipeAccessDuplex = 0x00000003u;
    private const uint FileFlagOverlapped = 0x40000000u;
    private const uint FileFlagFirstPipeInstance = 0x00080000u;
    private const uint PipeRejectRemoteClients = 0x00000008u; // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS

    private const uint OpenExisting = 3u;
    private const uint SecuritySqosPresentAndIdentification = 0x00110000u; // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
    private const int ErrorFileNotFound = 2;
    private const int ErrorPipeBusy = 231;

    private static readonly HashSet<string> ForbiddenBroadClientSids = new(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-1-0",        // Everyone
        "S-1-5-7",        // Anonymous
        "S-1-5-11",       // Authenticated Users
        "S-1-5-19",       // LocalService
        "S-1-5-20",       // NetworkService
        "S-1-5-32-545",   // Builtin Users
        "S-1-5-32-546",   // Guests
    };

    public static string RequireCanonicalSid(string sid, string paramName)
    {
        if (string.IsNullOrWhiteSpace(sid) || sid.Length > 184 || sid.Any(char.IsControl))
        {
            throw new ArgumentException("SID is missing or malformed.", paramName);
        }

        SecurityIdentifier parsed;
        try
        {
            parsed = new SecurityIdentifier(sid);
        }
        catch (Exception ex) when (ex is ArgumentException or SystemException)
        {
            throw new ArgumentException("SID is not a valid Windows SecurityIdentifier.", paramName, ex);
        }

        if (!string.Equals(parsed.Value, sid, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("SID must be in canonical S-1-... string format.", paramName);
        }

        return parsed.Value;
    }

    /// <summary>
    /// Builds a protected DACL granting access ONLY to LocalSystem (S-1-5-18) and the configured AuthoritySid.
    /// In non-elevated unit tests where serverOwnerSid is overridden to the current test user's SID and equals
    /// authoritySid, collapses to a single protected ACE for that test owner SID.
    /// </summary>
    public static string BuildBrokerPipeSddl(string authoritySid, string serverOwnerSid = LocalSystemSid)
    {
        var canonicalAuthority = RequireCanonicalSid(authoritySid, nameof(authoritySid));
        var canonicalServer = RequireCanonicalSid(serverOwnerSid, nameof(serverOwnerSid));

        if (ForbiddenBroadClientSids.Contains(canonicalAuthority))
        {
            throw new ArgumentException("Broad or service-builtin SIDs cannot be granted broker client access.", nameof(authoritySid));
        }

        if (string.Equals(canonicalServer, LocalSystemSid, StringComparison.OrdinalIgnoreCase)
            && string.Equals(canonicalAuthority, LocalSystemSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("AuthoritySid must be a dedicated non-LocalSystem account.", nameof(authoritySid));
        }

        if (string.Equals(canonicalAuthority, canonicalServer, StringComparison.OrdinalIgnoreCase))
        {
            return $"D:P(A;;GA;;;{canonicalServer})";
        }

        return $"D:P(A;;GA;;;{canonicalServer})(A;;0x0012019B;;;{canonicalAuthority})";
    }

    public static string BuildPrivateSystemPipeSddl(string serverOwnerSid = LocalSystemSid)
    {
        var canonicalServer = RequireCanonicalSid(serverOwnerSid, nameof(serverOwnerSid));
        return $"D:P(A;;GA;;;{canonicalServer})";
    }

    public static string BuildPrivateUserAgentPipeSddl(string interactiveUserSid, string serverOwnerSid = LocalSystemSid)
    {
        var canonicalUser = RequireCanonicalSid(interactiveUserSid, nameof(interactiveUserSid));
        var canonicalServer = RequireCanonicalSid(serverOwnerSid, nameof(serverOwnerSid));

        if (string.Equals(canonicalUser, LocalSystemSid, StringComparison.OrdinalIgnoreCase)
            || ForbiddenBroadClientSids.Contains(canonicalUser))
        {
            throw new ArgumentException("Interactive user-agent pipe cannot grant client access to LocalSystem or broad SIDs.", nameof(interactiveUserSid));
        }

        if (string.Equals(canonicalUser, canonicalServer, StringComparison.OrdinalIgnoreCase))
        {
            return $"D:P(A;;GA;;;{canonicalServer})";
        }

        return $"D:P(A;;GA;;;{canonicalServer})(A;;0x0012019B;;;{canonicalUser})";
    }

    public static NamedPipeServerStream CreateProtectedPipeServer(
        string pipeName,
        string sddl,
        int maxInstances,
        bool firstInstance,
        int bufferSize = 65536)
    {
        if (!DesktopServiceArguments.IsSafeLocalPipeName(pipeName))
        {
            throw new ArgumentException("Unsafe local pipe name.", nameof(pipeName));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(sddl);
        if (maxInstances is < 1 or > 254)
        {
            throw new ArgumentOutOfRangeException(nameof(maxInstances));
        }

        if (bufferSize is < 4096 or > (1024 * 1024))
        {
            throw new ArgumentOutOfRangeException(nameof(bufferSize));
        }

        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1u, out var descriptor, out _))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Failed to compile pipe security descriptor.");
        }

        try
        {
            var attrs = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = descriptor,
                InheritHandle = 0,
            };

            var openMode = PipeAccessDuplex | FileFlagOverlapped | (firstInstance ? FileFlagFirstPipeInstance : 0u);
            var fullPipePath = @"\\.\pipe\" + pipeName;
            var handle = CreateNamedPipeW(
                fullPipePath,
                openMode,
                PipeRejectRemoteClients,
                (uint)maxInstances,
                (uint)bufferSize,
                (uint)bufferSize,
                0u,
                ref attrs);

            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new UnauthorizedAccessException($"Failed to create protected named pipe '{pipeName}' (Win32={error}).");
            }

            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            if (descriptor != IntPtr.Zero)
            {
                _ = LocalFree(descriptor);
            }
        }
    }

    public static async Task<NamedPipeClientStream> ConnectLocalClientPipeAsync(
        string pipeName,
        TimeSpan timeout,
        uint? expectedServerProcessId,
        CancellationToken cancellationToken)
    {
        if (!DesktopServiceArguments.IsSafeLocalPipeName(pipeName))
        {
            throw new ArgumentException("Unsafe local pipe name.", nameof(pipeName));
        }

        var fullPipePath = @"\\.\pipe\" + pipeName;
        var deadline = DateTimeOffset.UtcNow + (timeout > TimeSpan.Zero ? timeout : TimeSpan.FromSeconds(5));

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var handle = CreateFileW(
                fullPipePath,
                PipeClientAccessMask,
                0u,
                IntPtr.Zero,
                OpenExisting,
                FileFlagOverlapped | SecuritySqosPresentAndIdentification,
                IntPtr.Zero);

            if (!handle.IsInvalid)
            {
                try
                {
                    if (expectedServerProcessId.HasValue)
                    {
                        if (!GetNamedPipeServerProcessId(handle, out var serverPid)
                            || serverPid != expectedServerProcessId.Value)
                        {
                            throw new UnauthorizedAccessException("DESKTOP_PIPE_SERVER_PID_MISMATCH");
                        }
                    }

                    return new NamedPipeClientStream(PipeDirection.InOut, isAsync: true, isConnected: true, handle);
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }

            var win32Error = Marshal.GetLastWin32Error();
            handle.Dispose();

            if (win32Error is not (ErrorFileNotFound or ErrorPipeBusy) || DateTimeOffset.UtcNow >= deadline)
            {
                throw new IOException($"Unable to connect to local named pipe '{pipeName}' (Win32={win32Error}).");
            }

            await Task.Delay(40, cancellationToken).ConfigureAwait(false);
        }
    }

    public static uint RequireConnectedClientProcessId(NamedPipeServerStream pipeServer)
    {
        ArgumentNullException.ThrowIfNull(pipeServer);
        if (!GetNamedPipeClientProcessId(pipeServer.SafePipeHandle, out var clientPid) || clientPid == 0)
        {
            throw new UnauthorizedAccessException(DesktopBrokerErrorCodes.Unauthorized);
        }

        return clientPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSdRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport("kernel32.dll")]
    internal static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateNamedPipeW(
        string lpName,
        uint dwOpenMode,
        uint dwPipeMode,
        uint nMaxInstances,
        uint nOutBufferSize,
        uint nInBufferSize,
        uint nDefaultTimeOut,
        ref SecurityAttributes lpSecurityAttributes);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafePipeHandle CreateFileW(
        string lpFileName,
        uint dwDesiredAccess,
        uint dwShareMode,
        IntPtr lpSecurityAttributes,
        uint dwCreationDisposition,
        uint dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint clientProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint serverProcessId);
}

/// <summary>
/// Production caller verifier enforced by JTSCompanionDesktop25 (--service):
/// Attests that the connecting pipe client's PID equals the live running SCM JTSCompanionAuthority25
/// service PID, holds a live process handle across verification to prevent PID-reuse TOCTOU races,
/// verifies the process token User SID matches AuthoritySid, and locks/verifies the executable via
/// WindowsServiceProgramTrust.Open(..., CompanionServiceProgram.Authority).
/// </summary>
public sealed class ScmAuthorityCallerVerifier : IDesktopBrokerCallerVerifier
{
    private const uint ScManagerConnect = 0x0001u;
    private const uint ServiceQueryStatus = 0x0004u;
    private const uint ServiceRunning = 4u;
    private const uint ProcessSynchronizeAndQueryLimited = 0x00101000u; // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION
    private const uint WaitTimeout = 258u;
    private const uint TokenQuery = 0x0008u;

    private readonly string? _expectedAuthoritySid;
    private readonly string _authorityServiceName;

    public ScmAuthorityCallerVerifier(
        string? expectedAuthoritySid = null,
        string authorityServiceName = DesktopNamedPipeSecurity.AuthorityServiceName)
    {
        if (expectedAuthoritySid is not null)
        {
            _expectedAuthoritySid = DesktopNamedPipeSecurity.RequireCanonicalSid(expectedAuthoritySid, nameof(expectedAuthoritySid));
        }

        ArgumentException.ThrowIfNullOrWhiteSpace(authorityServiceName);
        _authorityServiceName = authorityServiceName;
    }

    public void VerifyCaller(NamedPipeServerStream pipeServer)
    {
        var clientPid = DesktopNamedPipeSecurity.RequireConnectedClientProcessId(pipeServer);

        using var manager = OpenSCManagerW(null, null, ScManagerConnect);
        Require(!manager.IsInvalid);

        using var service = OpenServiceW(manager, _authorityServiceName, ServiceQueryStatus);
        Require(!service.IsInvalid);

        Require(QueryServiceStatusEx(
            service,
            0,
            out var beforeStatus,
            Marshal.SizeOf<ServiceStatusProcess>(),
            out _)
            && beforeStatus.CurrentState == ServiceRunning
            && beforeStatus.ProcessId == clientPid);

        using var process = OpenProcess(ProcessSynchronizeAndQueryLimited, bInheritHandle: false, clientPid);
        Require(!process.IsInvalid && WaitForSingleObject(process, 0u) == WaitTimeout);

        if (_expectedAuthoritySid is not null)
        {
            Require(OpenProcessToken(process, TokenQuery, out var processToken));
            using (processToken)
            {
                var actualSid = Win32TokenHelpers.QueryTokenUserSid(processToken);
                Require(string.Equals(actualSid, _expectedAuthoritySid, StringComparison.OrdinalIgnoreCase));
            }
        }

        var pathBuffer = new StringBuilder(32768);
        var pathLength = pathBuffer.Capacity;
        Require(QueryFullProcessImageNameW(process, 0u, pathBuffer, ref pathLength));

        using var verifiedImage = WindowsServiceProgramTrust.Open(pathBuffer.ToString(), CompanionServiceProgram.Authority);

        // Re-verify SCM PID and process liveness after executable verification to defeat PID-reuse TOCTOU.
        Require(QueryServiceStatusEx(
            service,
            0,
            out var afterStatus,
            Marshal.SizeOf<ServiceStatusProcess>(),
            out _)
            && afterStatus.CurrentState == ServiceRunning
            && afterStatus.ProcessId == clientPid
            && WaitForSingleObject(process, 0u) == WaitTimeout);
    }

    private static void Require(bool condition)
    {
        if (!condition)
        {
            throw new UnauthorizedAccessException(DesktopBrokerErrorCodes.Unauthorized);
        }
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
    private static extern ScmHandle OpenSCManagerW(string? lpMachineName, string? lpDatabaseName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ScmHandle OpenServiceW(ScmHandle hScManager, string lpServiceName, uint dwDesiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        ScmHandle hService,
        int infoLevel,
        out ServiceStatusProcess lpBuffer,
        int cbBufSize,
        out int pcbBytesNeeded);

    [DllImport("advapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr hScObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [DllImport("kernel32.dll")]
    private static extern uint WaitForSingleObject(SafeProcessHandle hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(
        SafeProcessHandle hProcess,
        uint dwFlags,
        StringBuilder lpExeName,
        ref int lpdwSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(
        SafeProcessHandle processHandle,
        uint desiredAccess,
        out SafeAccessTokenHandle tokenHandle);

    private sealed class ScmHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        private ScmHandle()
            : base(ownsHandle: true)
        {
        }

        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }
}
