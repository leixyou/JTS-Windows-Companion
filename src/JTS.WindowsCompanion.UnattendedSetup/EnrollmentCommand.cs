using System.Text.Json;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class EnrollmentCommand
{
    internal static Task<int> RunAsync(SetupEntryMode mode, string bundleDirectory)
        => RunAsync(new SetupEntryPlan(mode), bundleDirectory);

    internal static async Task<int> RunLanDirectInstallAsync(SetupEntryPlan plan, string bundleDirectory)
    {
        if (!plan.IsLanDirect || !plan.FirewallAuthorized)
            throw new LanRelayException("LAN_FIREWALL_AUTHORIZATION_REQUIRED", 403);

        var relayOrigin = LanDirectInput.ResolveCliLanOrigin(plan.RelayOrigin, plan.LanPort);
        var lanOptions = LanDirectInput.BuildOptions(plan.LanPort, plan.AdmittedControllerSpkis ?? []);
        var approvedAtUtc = DateTimeOffset.UtcNow;
        var presence = WindowsInstallationPresence.Inspect();

        var installed = presence == CompanionInstallationPresence.Installed
            ? await WindowsUnattendedInstaller.UpgradeInstalledAsync(
                bundleDirectory,
                relayOrigin,
                lanOptions).ConfigureAwait(false)
            : await WindowsUnattendedInstaller.InstallWithConsentAsync(
                bundleDirectory,
                relayOrigin,
                lanOptions).ConfigureAwait(false);

        var authorityExe = installed.AuthorityExecutablePath
            ?? WindowsUnattendedInstaller.GetInstalledAuthorityExecutablePath(installed.EnrollmentId);
        var rule = LanDirectInput.AuthorizeAndOpenFirewallPort(
            authorityExe,
            plan.LanPort,
            approvedAtUtc,
            "Elevated CLI administrator (--lan-direct --authorize-firewall)");

        Console.Out.WriteLine(JsonSerializer.Serialize(new
        {
            state = "installed",
            mode = "lanDirect",
            enrollmentId = installed.EnrollmentId,
            deviceId = installed.DeviceId,
            relayOrigin = installed.RelayOrigin,
            port = plan.LanPort,
            firewallRule = rule.RuleName,
            rdpStatus = "notRequired",
        }));
        return 0;
    }

    internal static async Task<int> RunAsync(SetupEntryPlan plan, string bundleDirectory)
    {
        EnrollmentManagementStatus status;
        if (plan.Mode == SetupEntryMode.EnrollStandardInput)
        {
            using var inputTimeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var code = await EnrollmentCodeInput.ReadAsync(Console.In, inputTimeout.Token);
            var presence = WindowsInstallationPresence.Inspect();
            if (plan.IsLanDirect)
            {
                if (!plan.FirewallAuthorized)
                    throw new LanRelayException("LAN_FIREWALL_AUTHORIZATION_REQUIRED", 403);

                var codeOrigin = EnrollmentCodeInspector.GetRelayOrigin(code);
                if (codeOrigin.Port != plan.LanPort)
                    throw new LanRelayException("LAN_FIREWALL_PORT_MISMATCH", 400);

                var lanOptions = LanDirectInput.BuildOptions(plan.LanPort, plan.AdmittedControllerSpkis ?? []);
                var approvedAtUtc = DateTimeOffset.UtcNow;
                status = await EnrollmentEntryWorkflow.EnrollAsync(
                    code,
                    presence,
                    async origin =>
                    {
                        var installed = await WindowsUnattendedInstaller.InstallWithConsentAsync(
                            bundleDirectory,
                            origin,
                            lanOptions).ConfigureAwait(false);
                        var authorityExe = installed.AuthorityExecutablePath
                            ?? WindowsUnattendedInstaller.GetInstalledAuthorityExecutablePath(installed.EnrollmentId);
                        _ = LanDirectInput.AuthorizeAndOpenFirewallPort(
                            authorityExe,
                            plan.LanPort,
                            approvedAtUtc,
                            "Elevated CLI administrator (--enroll-code --lan-direct --authorize-firewall)");
                    },
                    async (enrollCode, token) =>
                    {
                        if (presence == CompanionInstallationPresence.Installed
                            && WindowsUnattendedInstaller.TryReadInstalledAuthorityExecutablePath(out var existingExe))
                        {
                            var manager = new WindowsLanFirewallManager();
                            var currentStatus = manager.QueryPortStatus(existingExe, plan.LanPort);
                            if (!currentStatus.IsCompliant)
                            {
                                _ = LanDirectInput.AuthorizeAndOpenFirewallPort(
                                    existingExe,
                                    plan.LanPort,
                                    approvedAtUtc,
                                    "Elevated CLI administrator (--enroll-code --lan-direct --authorize-firewall)");
                            }
                        }
                        return await WindowsEnrollmentManagementClient.EnrollAsync(enrollCode, token).ConfigureAwait(false);
                    },
                    CancellationToken.None);
            }
            else
            {
                status = await EnrollmentEntryWorkflow.EnrollAsync(code, presence,
                    async origin => { await WindowsUnattendedInstaller.InstallWithConsentAsync(bundleDirectory, origin); },
                    WindowsEnrollmentManagementClient.EnrollAsync, CancellationToken.None);
            }
        }
        else
        {
            using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            status = await WindowsEnrollmentManagementClient.StatusAsync(deadline.Token);
        }
        // The authenticated service returns public identifiers only. Never include input code or exceptions.
        Console.Out.WriteLine(JsonSerializer.Serialize(new {
            state = status.State, deviceId = status.DeviceId, relayOrigin = status.RelayOrigin,
            invitationId = status.InvitationId, errorCode = SafeErrorCode(status.ErrorCode), rdpStatus = "notChecked"
        }));
        return status.State == "faulted" ? 1 : 0;
    }

    internal static string? SafeErrorCode(string? code) => code switch
    {
        null => null,
        "ENROLLMENT_ACCESS_DENIED" or "ENROLLMENT_SERVICE_UNAVAILABLE" or "ENROLLMENT_DIRECT_UNAVAILABLE"
            or "ENROLLMENT_REQUEST_INVALID" or "ENROLLMENT_CODE_INVALID" or "ENROLLMENT_ORIGIN_MISMATCH"
            or "ENROLLMENT_ATTEMPT_ACTIVE" or "ENROLLMENT_INVITATION_CLOSED" or "ENROLLMENT_RELAY_UNAVAILABLE"
            or "ENROLLMENT_VERIFICATION_FAILED" or "DIRECT_ENROLL_EXPIRED" or "DIRECT_ENROLL_NOT_FOUND"
            or "DIRECT_ENROLL_ALREADY_BOUND" or "DIRECT_ENROLL_PEER_ALREADY_PAIRED" or "DIRECT_ENROLL_REJECTED"
            or "DIRECT_ENROLL_TLS_DOWNGRADE_REJECTED" or "DIRECT_INVITATION_CAPACITY_EXCEEDED"
            or "DIRECT_ENDPOINT_INVALID" => code,
        _ => "ENROLLMENT_FAILED"
    };
}
