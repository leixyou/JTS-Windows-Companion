using JTS.WindowsCompanion.WorkerService;

namespace JTS.WindowsCompanion.UnattendedInstallation;

internal sealed record InstalledServiceDefinition(string Name, string DisplayName, string Executable,
    string AccountName, string AccountSid, string Description, string? ControllerSid, int ControllerRights, uint ActiveStartType)
{
    internal const string AuthorityName = "JTSCompanionAuthority25",
        WorkerName = "JTSCompanionWorker25",
        DesktopName = "JTSCompanionDesktop25";
    internal const string LocalSystemAccountName = "LocalSystem",
        LocalSystemSid = "S-1-5-18";
    // Worker grants Authority READ_CONTROL | QUERY_CONFIG | QUERY_STATUS | START | STOP (0x00020035).
    internal const int WorkerControllerRights = 0x00020035;
    // Desktop (LocalSystem) grants Authority only SERVICE_QUERY_STATUS | SERVICE_START (0x00000014).
    internal const int DesktopControllerRights = 0x00000014;

    internal string Command => '"' + Executable + "\" --service";
    internal bool IsLocalSystem => string.Equals(AccountName, LocalSystemAccountName, StringComparison.Ordinal)
        && string.Equals(AccountSid, LocalSystemSid, StringComparison.Ordinal);

    internal static (InstalledServiceDefinition Authority, InstalledServiceDefinition Worker, InstalledServiceDefinition Desktop) Create(
        LocalAccountIdentity authority, LocalAccountIdentity worker, string directory, Guid enrollment)
    {
        authority.Validate(); worker.Validate();
        if (enrollment == Guid.Empty || authority.EnrollmentId != enrollment || worker.EnrollmentId != enrollment
            || authority.Role != "authority" || worker.Role != "worker" || authority.Sid == worker.Sid
            || string.Equals(authority.Name, worker.Name, StringComparison.OrdinalIgnoreCase))
            throw new UnattendedInstallationException("INSTALL_SERVICE_BINDING_REJECTED");
        var prefix = directory.TrimEnd('\\') + '\\';
        var authorityPath = prefix + "JTS.WindowsCompanion.AuthorityService.exe";
        var workerPath = prefix + "JTS.WindowsCompanion.WorkerRunner.exe";
        var desktopPath = prefix + "JTS.WindowsCompanion.DesktopService.exe";
        if (authorityPath.Length > 240 || desktopPath.Length > 240)
            throw new ArgumentException("SERVICE_EXECUTABLE_PATH_TOO_LONG");
        // Reuse the runtime's canonical local path/account/SID contract for both dedicated account identities.
        _ = new WorkerServiceInstallation(workerPath, @".\" + authority.Name, authority.Sid);
        _ = new WorkerServiceInstallation(workerPath, @".\" + worker.Name, worker.Sid);
        var marker = "JTS Companion 2.5 installation " + enrollment.ToString("D");
        return (
            new(AuthorityName, "JTS Companion 2.5 Authority", authorityPath,
                @".\" + authority.Name, authority.Sid, marker + " authority", null, 0, 2),
            new(WorkerName, "JTS Companion 2.5 Worker", workerPath,
                @".\" + worker.Name, worker.Sid, marker + " worker", authority.Sid, WorkerControllerRights, 3),
            new(DesktopName, "JTS Companion 2.5 Desktop Broker", desktopPath,
                LocalSystemAccountName, LocalSystemSid, marker + " desktop", authority.Sid, DesktopControllerRights, 2));
    }
}
