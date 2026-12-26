using System.Runtime.Versioning;
using System.Security.Principal;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.Execution;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.Runtime;
using JTS.WindowsCompanion.WorkerIpc;
using JTS.WindowsCompanion.WorkerService;

namespace JTS.WindowsCompanion.AuthorityService;

[SupportedOSPlatform("windows")]
internal static class WindowsAuthorityRuntime
{
    internal static IAuthorityRuntime Open(CancellationToken stop)
    {
        stop.ThrowIfCancellationRequested();
        using var token = WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var account = token.User?.Value ?? throw new AuthorityException("AUTHORITY_ACCOUNT_REQUIRED");
        WindowsStandardAccount.RestrictServiceCurrent(account);
        var resources = new List<IDisposable>();
        try
        {
            var executable = Environment.ProcessPath ?? throw new AuthorityException("AUTHORITY_PROGRAM_REQUIRED");
            resources.Add(WindowsServiceProgramTrust.Open(executable, CompanionServiceProgram.Authority));
            var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "JTS Terminal", "Companion25", "authority");
            var configPath = WindowsProtectedDataPath.Require(Path.Combine(root, "authority.json"), account);
            var configLease = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read);
            resources.Add(configLease);
            if (configLease.Length is < 1 or > AuthorityConfiguration.MaximumBytes)
                throw new AuthorityException("AUTHORITY_CONFIGURATION_INVALID");
            var bytes = new byte[(int)configLease.Length];
            configLease.ReadExactly(bytes);
            var config = AuthorityConfiguration.Parse(bytes);
            if (config.AuthoritySid != account)
                throw new AuthorityException("AUTHORITY_ACCOUNT_MISMATCH");

            var identityPath = WindowsProtectedDataPath.Require(Path.Combine(root, "identity.sealed"), account);
            var identity = WindowsRelayIdentityStore.Open(identityPath, config.EnrollmentId, account, config.DeviceId);
            resources.Add(identity);
            if (identity.Description.CertificateExpiresAt <= DateTimeOffset.UtcNow + AuthorityTiming.Default.ExpiryLead)
                throw new AuthorityException("AUTHORITY_IDENTITY_RENEWAL_REQUIRED");

            var shared = Path.Combine(Path.GetDirectoryName(root)!, "shared");
            return AuthorityRuntime.OpenHosted(
                root: root,
                sharedRoot: shared,
                config: config,
                endpointIdentity: identity.Identity,
                identityDescription: identity.Description,
                protector: new CurrentUserDpapiTaskProtector(),
                checkPath: p => { WindowsProtectedDataPath.Require(p, account); },
                createExecutor: () =>
                {
                    using (WindowsServiceProgramTrust.Open(config.Worker.ExecutablePath, CompanionServiceProgram.Worker)) { }
                    return new WindowsWorkerJobExecutor(config.Worker.AccountSid, new WindowsScmWorkerLauncher(config.Worker));
                },
                ownedResources: resources,
                createDirectManagementLoop: (enrollment, onStatusQueried, onBeforeEnroll, onAfterRevoke, direct) =>
                {
                    // The pipe stays restricted to the authority account and elevated interactive administrators.
                    var management = new WindowsEnrollmentManagementServer(
                        account,
                        enrollment,
                        onStatusQueried,
                        onBeforeEnroll,
                        onAfterRevoke,
                        direct);
                    return management.RunAsync;
                },
                stop: stop);
        }
        catch
        {
            foreach (var resource in resources.AsEnumerable().Reverse())
            {
                try { resource.Dispose(); } catch { }
            }
            throw;
        }
    }
}
