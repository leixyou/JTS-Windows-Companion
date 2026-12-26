using System.IO;
using System.Text;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class DelegatedSetup
{
    internal static int Run(string[] args, string bundle)
    {
        SetupEntryPlan plan;
        try
        {
            plan = SetupEntryArguments.ParsePlan(args);
        }
        catch (ArgumentException)
        {
            return 2;
        }

        return Run(plan, bundle);
    }

    internal static int Run(SetupEntryPlan plan, string bundle)
    {
        if (plan.Mode != SetupEntryMode.DelegatedInstallation
            || string.IsNullOrEmpty(plan.DelegatedInputPath)
            || string.IsNullOrEmpty(plan.DelegatedSha256)
            || string.IsNullOrEmpty(plan.DelegatedExportPath))
        {
            return 2;
        }

        var input = plan.DelegatedInputPath;
        var sha = plan.DelegatedSha256;
        var output = plan.DelegatedExportPath;

        // Reserve an explicitly selected, new public output before any installation. Never overwrite an existing file.
        if (!Path.IsPathFullyQualified(input) || !Path.IsPathFullyQualified(output)) return 2;
        RejectLinks(input); RejectLinks(output);
        using var request = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (request.Length is < 1 or > RelayDelegatedEnrollment.MaximumBytes) return 2;
        var bytes = new byte[(int)request.Length]; request.ReadExactly(bytes);
        var delegation = RelayDelegatedEnrollment.Parse(bytes);

        string relay;
        LanDirectInstallationOptions? lanOptions = null;
        DateTimeOffset approvedAtUtc = default;
        if (plan.IsLanDirect)
        {
            if (!plan.FirewallAuthorized)
                throw new LanRelayException("LAN_FIREWALL_AUTHORIZATION_REQUIRED", 403);

            relay = LanDirectInput.ResolveCliLanOrigin(plan.RelayOrigin, plan.LanPort);
            var combinedSpkis = new List<string> { delegation.ControllerSPKIBase64 };
            if (plan.AdmittedControllerSpkis is not null)
                combinedSpkis.AddRange(plan.AdmittedControllerSpkis);
            lanOptions = LanDirectInput.BuildOptions(plan.LanPort, LanDirectInput.ParseAdmittedControllerSpkis(combinedSpkis));
            approvedAtUtc = DateTimeOffset.UtcNow;
        }
        else
        {
            if (string.IsNullOrEmpty(plan.RelayOrigin))
                return 2;
            relay = plan.RelayOrigin;
        }

        using var export = new FileStream(output, FileMode.CreateNew, FileAccess.Write, FileShare.Read, 4096, FileOptions.WriteThrough);
        var result = WindowsUnattendedInstaller.InstallDelegatedAsync(bundle, relay, bytes, sha, lanOptions).GetAwaiter().GetResult();
        if (plan.IsLanDirect)
        {
            var authorityExe = result.AuthorityExecutablePath
                ?? WindowsUnattendedInstaller.GetInstalledAuthorityExecutablePath(result.EnrollmentId);
            _ = LanDirectInput.AuthorizeAndOpenFirewallPort(
                authorityExe,
                plan.LanPort,
                approvedAtUtc,
                "Elevated CLI administrator (--lan-direct --authorize-firewall)");
        }

        export.Write(Encoding.UTF8.GetBytes(result.PublicEnrollmentJson ?? throw new InvalidOperationException("INSTALL_PUBLIC_ENROLLMENT_MISSING")));
        export.Flush(flushToDisk: true);
        return 0;
    }

    private static void RejectLinks(string path)
    {
        for (string? entry = Path.GetFullPath(path); entry is not null; entry = Path.GetDirectoryName(entry))
            if ((File.Exists(entry) || Directory.Exists(entry)) && (File.GetAttributes(entry) & FileAttributes.ReparsePoint) != 0)
                throw new InvalidOperationException("INSTALL_LINK_REJECTED");
    }
}
