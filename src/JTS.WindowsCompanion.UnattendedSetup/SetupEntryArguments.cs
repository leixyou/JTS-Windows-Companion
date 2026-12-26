using JTS.WindowsCompanion.LanRelay;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal enum SetupEntryMode
{
    Interactive,
    Manage,
    Status,
    EnrollStandardInput,
    DelegatedInstallation,
    LanDirectInstallation,
}

internal sealed record SetupEntryPlan(
    SetupEntryMode Mode,
    bool IsLanDirect = false,
    bool FirewallAuthorized = false,
    int LanPort = LanDirectInput.DefaultPort,
    string? RelayOrigin = null,
    IReadOnlyList<string>? AdmittedControllerSpkis = null,
    string? DelegatedInputPath = null,
    string? DelegatedSha256 = null,
    string? DelegatedExportPath = null);

internal static class SetupEntryArguments
{
    internal static SetupEntryMode Parse(string[] arguments) => ParsePlan(arguments).Mode;

    internal static SetupEntryPlan ParsePlan(string[] arguments)
    {
        ArgumentNullException.ThrowIfNull(arguments);

        switch (arguments)
        {
            case []:
                return new SetupEntryPlan(SetupEntryMode.Interactive);
            case ["--manage"]:
                return new SetupEntryPlan(SetupEntryMode.Manage);
            case ["--status"]:
                return new SetupEntryPlan(SetupEntryMode.Status);
            case ["--enroll-code"]:
                return new SetupEntryPlan(SetupEntryMode.EnrollStandardInput);
            case ["--relay", var relay, "--delegated-enrollment", var input, "--sha256", var sha, "--export", var output]:
                return new SetupEntryPlan(
                    SetupEntryMode.DelegatedInstallation,
                    RelayOrigin: relay,
                    DelegatedInputPath: input,
                    DelegatedSha256: sha,
                    DelegatedExportPath: output);
        }

        if (!arguments.Contains("--lan-direct", StringComparer.Ordinal))
            throw Rejected();

        var lanDirect = false;
        var authorizeFirewall = false;
        var enrollCode = false;
        string? portText = null;
        string? relayText = null;
        string? delegatedInput = null;
        string? delegatedSha = null;
        string? delegatedExport = null;
        var rawSpkis = new List<string>();

        for (var i = 0; i < arguments.Length; i++)
        {
            switch (arguments[i])
            {
                case "--lan-direct":
                    if (lanDirect) throw Rejected();
                    lanDirect = true;
                    break;
                case "--authorize-firewall":
                    if (authorizeFirewall) throw Rejected();
                    authorizeFirewall = true;
                    break;
                case "--enroll-code":
                    if (enrollCode) throw Rejected();
                    enrollCode = true;
                    break;
                case "--port" or "--lan-port":
                    if (portText is not null || i + 1 >= arguments.Length) throw Rejected();
                    portText = arguments[++i];
                    break;
                case "--admit-controller-spki":
                    if (i + 1 >= arguments.Length) throw Rejected();
                    rawSpkis.Add(arguments[++i]);
                    break;
                case "--relay":
                    if (relayText is not null || i + 1 >= arguments.Length) throw Rejected();
                    relayText = arguments[++i];
                    break;
                case "--delegated-enrollment":
                    if (delegatedInput is not null || i + 1 >= arguments.Length) throw Rejected();
                    delegatedInput = arguments[++i];
                    break;
                case "--sha256":
                    if (delegatedSha is not null || i + 1 >= arguments.Length) throw Rejected();
                    delegatedSha = arguments[++i];
                    break;
                case "--export":
                    if (delegatedExport is not null || i + 1 >= arguments.Length) throw Rejected();
                    delegatedExport = arguments[++i];
                    break;
                default:
                    throw Rejected();
            }
        }

        var hasAnyDelegated = delegatedInput is not null || delegatedSha is not null || delegatedExport is not null;
        var hasAllDelegated = delegatedInput is not null && delegatedSha is not null && delegatedExport is not null;
        if (hasAnyDelegated != hasAllDelegated || (hasAllDelegated && enrollCode))
            throw Rejected();

        if (!authorizeFirewall)
            throw new LanRelayException("LAN_FIREWALL_AUTHORIZATION_REQUIRED", 403);

        var port = LanDirectInput.DefaultPort;
        if (portText is not null && !LanDirectInput.TryParsePort(portText, out port))
            throw new LanRelayException("LAN_FIREWALL_PORT_INVALID", 400);

        var admittedSpkis = LanDirectInput.ParseAdmittedControllerSpkis(rawSpkis);

        string? normalizedRelay = null;
        if (relayText is not null)
        {
            if (!RelayOriginInput.TryNormalize(relayText, out var parsedRelay))
                throw new LanRelayException("INSTALL_RELAY_ORIGIN_REJECTED", 400);

            var uri = new Uri(parsedRelay, UriKind.Absolute);
            LanDirectInput.ValidatePort(uri.Port);
            if (portText is not null && uri.Port != port)
                throw new LanRelayException("LAN_FIREWALL_PORT_MISMATCH", 400);

            port = uri.Port;
            normalizedRelay = parsedRelay;
        }

        var mode = hasAllDelegated
            ? SetupEntryMode.DelegatedInstallation
            : enrollCode
                ? SetupEntryMode.EnrollStandardInput
                : SetupEntryMode.LanDirectInstallation;

        return new SetupEntryPlan(
            Mode: mode,
            IsLanDirect: true,
            FirewallAuthorized: true,
            LanPort: port,
            RelayOrigin: normalizedRelay,
            AdmittedControllerSpkis: admittedSpkis,
            DelegatedInputPath: delegatedInput,
            DelegatedSha256: delegatedSha,
            DelegatedExportPath: delegatedExport);
    }

    private static ArgumentException Rejected() => new("SETUP_ARGUMENTS_REJECTED");
}
