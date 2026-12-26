using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace JTS.WindowsCompanion.UnattendedInstallation;

public enum CompanionInstallationPresence { Absent, Installed, NeedsReview }

public static class WindowsInstallationPresence
{
    public static CompanionInstallationPresence Inspect()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("UNATTENDED_INSTALL_WINDOWS_REQUIRED");
        return InspectWindows();
    }
    [SupportedOSPlatform("windows")]
    private static CompanionInstallationPresence InspectWindows()
    {
        using var manager = InstallationScmNative.OpenManager(null, null, 1);
        InstallationScmNative.Require(!manager.IsInvalid, "INSTALL_SERVICE_INSPECTION_UNAVAILABLE");
        var authorityExists = ServiceExists(manager, InstalledServiceDefinition.AuthorityName);
        var orphanCompanionService = !authorityExists
            && (ServiceExists(manager, InstalledServiceDefinition.WorkerName)
                || ServiceExists(manager, InstalledServiceDefinition.DesktopName));
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "JTS Terminal", "Companion25");
        return EvaluateDataRoot(authorityExists, orphanCompanionService, root);
    }
    [SupportedOSPlatform("windows")]
    private static bool ServiceExists(InstallationServiceHandle manager, string name)
    {
        using var service = InstallationScmNative.OpenService(manager, name, 4);
        var exists = !service.IsInvalid;
        if (!exists && Marshal.GetLastWin32Error() != 1060)
            throw new UnattendedInstallationException("INSTALL_SERVICE_INSPECTION_UNAVAILABLE");
        return exists;
    }

    internal static CompanionInstallationPresence EvaluateDataRoot(
        bool authorityExists,
        bool orphanCompanionService,
        string companionDataRoot)
    {
        var stateExists = PathExistsFailClosed(Path.Combine(companionDataRoot, "authority"));
        var journalPath = Path.Combine(companionDataRoot, ".install", "transaction.json");
        var pendingExists = PathExistsFailClosed(journalPath + ".pending");
        var journalExists = PathExistsFailClosed(journalPath);
        var journalRolledBack = journalExists && !pendingExists && IsCleanRolledBackJournal(journalPath);
        return Evaluate(
            authorityExists,
            stateExists,
            journalExists,
            orphanCompanionService,
            journalRolledBack,
            pendingExists);
    }

    internal static bool IsCleanRolledBackJournal(string journalPath)
    {
        try
        {
            if (PathExistsFailClosed(journalPath + ".pending"))
                return false;
            return InstallJournal.Read(journalPath).Phase == InstallPhase.RolledBack;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool PathExistsFailClosed(string path)
    {
        try
        {
            _ = File.GetAttributes(path);
            return true;
        }
        catch (FileNotFoundException)
        {
            return false;
        }
        catch (DirectoryNotFoundException)
        {
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // An unreadable/locked path under .install or root is treated conservatively as existing so we fail closed to NeedsReview.
            return true;
        }
    }

    internal static CompanionInstallationPresence Evaluate(
        bool serviceExists,
        bool stateExists,
        bool journalExists,
        bool orphanServiceExists = false,
        bool journalRolledBack = false,
        bool pendingJournalExists = false)
    {
        if (serviceExists && stateExists)
            return CompanionInstallationPresence.Installed;
        if (serviceExists || orphanServiceExists || stateExists || pendingJournalExists)
            return CompanionInstallationPresence.NeedsReview;
        if (journalExists && !journalRolledBack)
            return CompanionInstallationPresence.NeedsReview;
        return CompanionInstallationPresence.Absent;
    }
}
