using System.Runtime.Versioning;

namespace JTS.WindowsCompanion.UnattendedInstallation;

[SupportedOSPlatform("windows")]
internal static class WindowsInstalledUpgrade
{
    internal static bool TryReadInstalledConfiguration(out InstalledCompanionConfiguration? configuration)
    {
        configuration = null;
        return false;
    }

    internal static Task<InstalledUnattendedSupport> RunAsync(string bundleDirectory, Uri relayOrigin,
        LanDirectInstallationOptions? lanDirect, CancellationToken stop)
        => throw new UnattendedInstallationException("INSTALL_UPGRADE_NOT_IMPLEMENTED");
}
