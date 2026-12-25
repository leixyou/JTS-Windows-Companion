using System.Security.Principal;
using JTS.WindowsCompanion.Desktop;
using JTS.WindowsCompanion.Desktop.UserSession;
using JTS.WindowsCompanion.Desktop.Wire;
using JTS.WindowsCompanion.Files;
using JTS.WindowsCompanion.Shell;
using JTS.WindowsCompanion.Windows.Automation;

namespace JTS.WindowsCompanion.DesktopService;

public sealed class UserAgentWorker
{
    private readonly SemaphoreSlim _writeGate = new(1, 1);
    private readonly InteractiveUserOperationsHost _host;

    public UserAgentWorker(InteractiveUserOperationsHost host)
    {
        _host = host ?? throw new ArgumentNullException(nameof(host));
    }

    public InteractiveUserOperationsHost Host => _host;

    public async Task RunAsync(Stream transportStream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transportStream);

        while (!cancellationToken.IsCancellationRequested)
        {
            var incoming = await DesktopEnvelopeWire.ReadAsync(transportStream, cancellationToken).ConfigureAwait(false);
            if (incoming is null)
            {
                break;
            }

            var reply = await _host.DispatchAsync(incoming, cancellationToken).ConfigureAwait(false);
            await _writeGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await DesktopEnvelopeWire.WriteAsync(transportStream, reply, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _writeGate.Release();
            }
        }
    }
}

public static class UserAgentRunner
{
    /// <summary>
    /// Fail-closed startup guard for --user-agent: hard-asserts current Windows identity is NOT
    /// LocalSystem (S-1-5-18) / LocalService / NetworkService and ProcessIdToSessionId == expectedSessionId.
    /// </summary>
    public static InteractiveUserIdentity VerifyProcessIdentityOrThrow(
        int expectedSessionId,
        IUserIdentityProvider? overrideIdentityProvider = null)
    {
        if (expectedSessionId < 1)
        {
            throw new UnauthorizedAccessException("DESKTOP_USER_AGENT_INVALID_TARGET_SESSION");
        }

        InteractiveUserIdentity current;
        if (overrideIdentityProvider is not null)
        {
            current = overrideIdentityProvider.GetCurrentIdentity();
        }
        else
        {
            using var windowsIdentity = WindowsIdentity.GetCurrent();
            var userSid = windowsIdentity.User?.Value ?? string.Empty;
            if (windowsIdentity.IsSystem
                || string.Equals(userSid, DesktopNamedPipeSecurity.LocalSystemSid, StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException("DESKTOP_USER_AGENT_SYSTEM_FORBIDDEN");
            }

            var actualSessionId = Win32TokenHelpers.GetCurrentProcessSessionId();
            current = new InteractiveUserIdentity(userSid, actualSessionId);
        }

        if (string.Equals(current.UserSid, DesktopNamedPipeSecurity.LocalSystemSid, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException("DESKTOP_USER_AGENT_SYSTEM_FORBIDDEN");
        }

        try
        {
            _ = InteractiveUserOperationsHost.ValidateInteractiveIdentity(current);
        }
        catch (DesktopOperationException ex)
        {
            throw new UnauthorizedAccessException("DESKTOP_USER_AGENT_IDENTITY_NOT_VERIFIED", ex);
        }

        if (current.SessionId != expectedSessionId)
        {
            throw new UnauthorizedAccessException("DESKTOP_USER_AGENT_SESSION_MISMATCH");
        }

        return current;
    }

    public static async Task<int> RunAsync(DesktopServiceLaunchOptions options, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (options.Mode != DesktopServiceMode.UserAgent
            || string.IsNullOrEmpty(options.PipeName)
            || options.SessionId is not { } expectedSessionId
            || string.IsNullOrWhiteSpace(options.SharedRootPath))
        {
            throw new ArgumentException("Invalid --user-agent launch options.", nameof(options));
        }

        // Immediately verify interactive non-SYSTEM identity and exact Windows sessionId BEFORE touching pipes or disk.
        var verifiedIdentity = VerifyProcessIdentityOrThrow(expectedSessionId);

        using var pipe = await DesktopNamedPipeSecurity.ConnectLocalClientPipeAsync(
            options.PipeName,
            TimeSpan.FromSeconds(10),
            expectedServerProcessId: null,
            cancellationToken).ConfigureAwait(false);

        var sandbox = new FileSandbox([new FileRoot(InteractiveUserOperationsHost.DefaultSharedRootId, options.SharedRootPath)]);
        using var fileService = new SandboxedFileService(sandbox);
        var powerShell = new CurrentUserPowerShellExecutor(new CurrentUserShellPolicy(sandbox));
        var uiAutomation = new WindowsUiAutomationService();

        var host = new InteractiveUserOperationsHost(
            uiAutomation,
            powerShell,
            sandbox,
            fileService,
            new FixedVerifiedIdentityProvider(verifiedIdentity));

        var worker = new UserAgentWorker(host);
        await worker.RunAsync(pipe, cancellationToken).ConfigureAwait(false);
        return 0;
    }

    private sealed class FixedVerifiedIdentityProvider(InteractiveUserIdentity verified) : IUserIdentityProvider
    {
        public InteractiveUserIdentity GetCurrentIdentity()
        {
            // Re-check live WindowsIdentity & session on every request so impersonation/elevation cannot slip in.
            var live = VerifyProcessIdentityOrThrow(verified.SessionId);
            if (!string.Equals(live.UserSid, verified.UserSid, StringComparison.OrdinalIgnoreCase))
            {
                throw new DesktopOperationException(DesktopErrorCodes.UserIdentityNotVerified);
            }

            return live;
        }
    }
}
