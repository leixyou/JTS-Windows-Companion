using System.Runtime.Versioning;

namespace JTS.WindowsCompanion.UnattendedInstallation;

/// <summary>Read-only view of an existing JTSCompanionAuthority25 installation (no secrets).</summary>
public sealed record InstalledCompanionConfiguration(
    Guid EnrollmentId,
    string DeviceId,
    string RelayOrigin,
    int SchemaVersion,
    LanDirectInstallationOptions? LanDirect,
    string ProgramDirectory,
    bool DesktopServiceInstalled)
{
    public bool IsLanDirectEnabled => LanDirect is { Enabled: true };
}

public static partial class WindowsUnattendedInstaller
{
    /// <summary>
    /// Reads <c>%ProgramData%\JTS Terminal\Companion25\authority\authority.json</c> of an installed authority.
    /// Returns false when nothing is installed or the configuration cannot be read by the current (elevated) user.
    /// </summary>
    public static bool TryReadInstalledConfiguration(out InstalledCompanionConfiguration? configuration)
    {
        configuration = null;
        if (!OperatingSystem.IsWindows())
            return false;
        return TryReadInstalledConfigurationWindows(out configuration);
    }

    /// <summary>
    /// In-place upgrade / reconfiguration of an already installed companion (for example the legacy <c>:8443</c> build):
    /// stops the services, refreshes the trusted binaries, (re)registers <c>JTSCompanionDesktop25</c> when missing,
    /// atomically rewrites <c>authority.json</c> as schema 2 (preserving enrollment, device, accounts, identity and stores)
    /// and restarts the services. Firewall changes are NOT made here; callers must obtain explicit default-No consent first.
    /// </summary>
    public static Task<InstalledUnattendedSupport> UpgradeInstalledAsync(
        string bundleDirectory,
        string relayOrigin,
        LanDirectInstallationOptions? lanDirect,
        CancellationToken stop = default)
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10) || System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture
            != System.Runtime.InteropServices.Architecture.X64)
            throw new PlatformNotSupportedException("UNATTENDED_INSTALL_WINDOWS_REQUIRED");
        lanDirect?.Validate();
        return UpgradeWindowsAsync(bundleDirectory, InstallSnapshot.Origin(relayOrigin), lanDirect, stop);
    }

    [SupportedOSPlatform("windows")]
    private static bool TryReadInstalledConfigurationWindows(out InstalledCompanionConfiguration? configuration)
        => WindowsInstalledUpgrade.TryReadInstalledConfiguration(out configuration);

    [SupportedOSPlatform("windows")]
    private static Task<InstalledUnattendedSupport> UpgradeWindowsAsync(string bundleDirectory, Uri relayOrigin,
        LanDirectInstallationOptions? lanDirect, CancellationToken stop)
        => WindowsInstalledUpgrade.RunAsync(bundleDirectory, relayOrigin, lanDirect, stop);
}
