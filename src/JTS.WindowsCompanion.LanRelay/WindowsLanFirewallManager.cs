using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;

namespace JTS.WindowsCompanion.LanRelay;

public sealed record LanFirewallRuleSpec(
    string RuleName,
    int Port,
    string Protocol,
    string Profile,
    string RemoteAddresses,
    string ProgramPath);

public sealed record LanFirewallPortStatus(
    bool IsRulePresent,
    bool IsEnabled,
    int? ConfiguredPort,
    string? Profile,
    string? RemoteAddresses,
    string? ProgramPath,
    bool IsCompliant);

/// <summary>
/// Explicit, time-bounded user consent proof required before Windows Firewall port 49872 can be opened.
/// </summary>
public sealed class LanFirewallAuthorization
{
    public static readonly TimeSpan MaximumConsentAge = TimeSpan.FromMinutes(15);

    public Guid ConsentId { get; }
    public int AuthorizedPort { get; }
    public string AuthorizedProgramPath { get; }
    public string ApproverDescription { get; }
    public DateTimeOffset ApprovedAtUtc { get; }
    public bool UserExplicitlyApproved { get; }

    public LanFirewallAuthorization(
        Guid consentId,
        int authorizedPort,
        string authorizedProgramPath,
        string approverDescription,
        DateTimeOffset approvedAtUtc,
        bool userExplicitlyApproved)
    {
        ConsentId = consentId;
        AuthorizedPort = authorizedPort;
        AuthorizedProgramPath = authorizedProgramPath ?? string.Empty;
        ApproverDescription = approverDescription ?? string.Empty;
        ApprovedAtUtc = approvedAtUtc;
        UserExplicitlyApproved = userExplicitlyApproved;
    }

    public static LanFirewallAuthorization GrantExplicitUserConsent(
        int port,
        string authorityProgramPath,
        string approverDescription,
        TimeProvider? clock = null)
    {
        var normalizedPath = WindowsLanFirewallManager.ValidateAuthorityProgramPath(authorityProgramPath);
        WindowsLanFirewallManager.ValidatePort(port);
        if (string.IsNullOrWhiteSpace(approverDescription))
            throw new LanRelayException("LAN_FIREWALL_APPROVER_REQUIRED", 403);

        var now = (clock ?? TimeProvider.System).GetUtcNow();
        return new LanFirewallAuthorization(
            Guid.NewGuid(),
            port,
            normalizedPath,
            approverDescription.Trim(),
            now,
            userExplicitlyApproved: true);
    }
}

public interface ILanFirewallBackend
{
    ValueTask ApplyInboundTcpRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default);

    ValueTask ApplyInboundRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default)
        => ApplyInboundTcpRuleAsync(rule, cancellationToken);

    ValueTask RemoveRuleAsync(string ruleName, CancellationToken cancellationToken = default);
    ValueTask<LanFirewallPortStatus> QueryRuleAsync(string ruleName, int expectedPort, string expectedProgramPath, CancellationToken cancellationToken = default);
}

public sealed class WindowsLanFirewallManager
{
    public const string DefaultRuleName = "JTS Companion 2.5 LAN Direct (TCP-In)";
    public const string DefaultMdnsRuleName = "JTS Companion 2.5 LAN Discovery (mDNS UDP-In)";
    public const int DefaultPort = DirectCompanionLimits.DefaultPort;
    public const int MdnsPort = DirectMdnsPacketCodec.MdnsPort;
    public const string ExpectedExecutableName = "JTS.WindowsCompanion.AuthorityService.exe";
    public const string ShortExecutableName = "AuthorityService.exe";

    private readonly ILanFirewallBackend _backend;
    private readonly Func<bool> _isAdministrator;
    private readonly TimeProvider _clock;
    private readonly string _ruleName;
    private readonly string _mdnsRuleName;

    public WindowsLanFirewallManager(
        ILanFirewallBackend? backend = null,
        Func<bool>? isAdministrator = null,
        TimeProvider? clock = null,
        string ruleName = DefaultRuleName,
        string mdnsRuleName = DefaultMdnsRuleName)
    {
        if (string.IsNullOrWhiteSpace(ruleName))
            throw new ArgumentException("A non-empty firewall rule name is required.", nameof(ruleName));
        if (string.IsNullOrWhiteSpace(mdnsRuleName))
            throw new ArgumentException("A non-empty mDNS firewall rule name is required.", nameof(mdnsRuleName));

        _backend = backend ?? new NetshLanFirewallBackend();
        _isAdministrator = isAdministrator ?? IsCurrentProcessElevatedWindowsAdmin;
        _clock = clock ?? TimeProvider.System;
        _ruleName = ruleName;
        _mdnsRuleName = mdnsRuleName;
    }

    public string RuleName => _ruleName;
    public string MdnsRuleName => _mdnsRuleName;

    public LanFirewallRuleSpec AuthorizeAndOpenPort(
        string authorityProgramPath,
        LanFirewallAuthorization? authorization,
        int port = DefaultPort)
        => AuthorizeAndOpenPortAsync(authorityProgramPath, authorization, port, CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public async ValueTask<LanFirewallRuleSpec> AuthorizeAndOpenPortAsync(
        string authorityProgramPath,
        LanFirewallAuthorization? authorization,
        int port = DefaultPort,
        CancellationToken cancellationToken = default)
    {
        ValidatePort(port);
        var normalizedProgram = ValidateAuthorityProgramPath(authorityProgramPath);
        VerifyConsentAndElevation(authorization, port, normalizedProgram);

        var tcpSpec = new LanFirewallRuleSpec(
            RuleName: _ruleName,
            Port: port,
            Protocol: "TCP",
            Profile: "Private",
            RemoteAddresses: "LocalSubnet",
            ProgramPath: normalizedProgram);

        var mdnsSpec = new LanFirewallRuleSpec(
            RuleName: _mdnsRuleName,
            Port: MdnsPort,
            Protocol: "UDP",
            Profile: "Private",
            RemoteAddresses: "LocalSubnet",
            ProgramPath: normalizedProgram);

        await _backend.ApplyInboundRuleAsync(tcpSpec, cancellationToken).ConfigureAwait(false);
        await _backend.ApplyInboundRuleAsync(mdnsSpec, cancellationToken).ConfigureAwait(false);
        return tcpSpec;
    }

    public void CloseAndRemovePort()
        => CloseAndRemovePortAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public async ValueTask CloseAndRemovePortAsync(CancellationToken cancellationToken = default)
    {
        if (!_isAdministrator())
            throw new LanRelayException("LAN_FIREWALL_ELEVATION_REQUIRED", 403);

        await _backend.RemoveRuleAsync(_ruleName, cancellationToken).ConfigureAwait(false);
        await _backend.RemoveRuleAsync(_mdnsRuleName, cancellationToken).ConfigureAwait(false);
    }

    public LanFirewallPortStatus QueryPortStatus(string authorityProgramPath, int port = DefaultPort)
        => QueryPortStatusAsync(authorityProgramPath, port, CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public ValueTask<LanFirewallPortStatus> QueryPortStatusAsync(
        string authorityProgramPath,
        int port = DefaultPort,
        CancellationToken cancellationToken = default)
    {
        ValidatePort(port);
        var normalizedProgram = ValidateAuthorityProgramPath(authorityProgramPath, requireExistingFile: false);
        return _backend.QueryRuleAsync(_ruleName, port, normalizedProgram, cancellationToken);
    }

    public LanFirewallPortStatus QueryMdnsPortStatus(string authorityProgramPath)
        => QueryMdnsPortStatusAsync(authorityProgramPath, CancellationToken.None).AsTask().GetAwaiter().GetResult();

    public ValueTask<LanFirewallPortStatus> QueryMdnsPortStatusAsync(
        string authorityProgramPath,
        CancellationToken cancellationToken = default)
    {
        var normalizedProgram = ValidateAuthorityProgramPath(authorityProgramPath, requireExistingFile: false);
        return _backend.QueryRuleAsync(_mdnsRuleName, MdnsPort, normalizedProgram, cancellationToken);
    }

    private void VerifyConsentAndElevation(LanFirewallAuthorization? authorization, int port, string normalizedProgram)
    {
        if (authorization is null
            || !authorization.UserExplicitlyApproved
            || authorization.ConsentId == Guid.Empty
            || string.IsNullOrWhiteSpace(authorization.ApproverDescription))
        {
            throw new LanRelayException("LAN_FIREWALL_AUTHORIZATION_REQUIRED", 403);
        }

        if (authorization.AuthorizedPort != port)
            throw new LanRelayException("LAN_FIREWALL_PORT_MISMATCH", 403);

        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var authorizedPath = ValidateAuthorityProgramPath(authorization.AuthorizedProgramPath, requireExistingFile: false);
        if (!string.Equals(authorizedPath, normalizedProgram, comparison))
            throw new LanRelayException("LAN_FIREWALL_PROGRAM_MISMATCH", 403);

        var now = _clock.GetUtcNow();
        if (authorization.ApprovedAtUtc == default
            || authorization.ApprovedAtUtc > now.AddSeconds(30)
            || now - authorization.ApprovedAtUtc > LanFirewallAuthorization.MaximumConsentAge)
        {
            throw new LanRelayException("LAN_FIREWALL_AUTHORIZATION_EXPIRED", 403);
        }

        if (!_isAdministrator())
            throw new LanRelayException("LAN_FIREWALL_ELEVATION_REQUIRED", 403);
    }

    internal static void ValidatePort(int port)
    {
        if (port is < 1024 or > 65535)
            throw new LanRelayException("LAN_FIREWALL_PORT_INVALID", 400);
    }

    internal static string ValidateAuthorityProgramPath(string? programPath, bool requireExistingFile = true)
    {
        if (string.IsNullOrWhiteSpace(programPath)
            || programPath.Contains('%', StringComparison.Ordinal)
            || programPath.Contains('*', StringComparison.Ordinal)
            || programPath.Contains('?', StringComparison.Ordinal)
            || programPath.Contains('"', StringComparison.Ordinal)
            || programPath.Any(char.IsControl)
            || !Path.IsPathFullyQualified(programPath))
        {
            throw new LanRelayException("LAN_FIREWALL_PROGRAM_INVALID", 400);
        }

        var fullPath = Path.GetFullPath(programPath);
        var fileName = Path.GetFileName(fullPath);
        var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        if (!string.Equals(fileName, ExpectedExecutableName, comparison)
            && !string.Equals(fileName, ShortExecutableName, comparison))
        {
            throw new LanRelayException("LAN_FIREWALL_PROGRAM_UNTRUSTED", 403);
        }

        if (requireExistingFile && !File.Exists(fullPath))
            throw new LanRelayException("LAN_FIREWALL_PROGRAM_NOT_FOUND", 400);

        return fullPath;
    }

    private static bool IsCurrentProcessElevatedWindowsAdmin()
    {
        if (!OperatingSystem.IsWindows())
            return false;

        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }
}

public sealed class NetshLanFirewallBackend : ILanFirewallBackend
{
    private const int NetFwIpProtocolTcp = 6;
    private const int NetFwIpProtocolUdp = 17;
    private const int NetFwRuleDirIn = 1;
    private const int NetFwActionAllow = 1;
    private const int NetFwProfile2Private = 2;

    public ValueTask ApplyInboundTcpRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (!string.Equals(rule.Protocol, "TCP", StringComparison.OrdinalIgnoreCase))
            throw new LanRelayException("LAN_FIREWALL_SPEC_UNSAFE", 403);
        return ApplyInboundRuleAsync(rule, cancellationToken);
    }

    public async ValueTask ApplyInboundRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rule);
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows Firewall rules can only be modified on Windows.");

        WindowsLanFirewallManager.ValidatePort(rule.Port);
        var programPath = WindowsLanFirewallManager.ValidateAuthorityProgramPath(rule.ProgramPath);
        string normalizedProtocol;
        if (string.Equals(rule.Protocol, "TCP", StringComparison.OrdinalIgnoreCase))
            normalizedProtocol = "TCP";
        else if (string.Equals(rule.Protocol, "UDP", StringComparison.OrdinalIgnoreCase))
            normalizedProtocol = "UDP";
        else
            throw new LanRelayException("LAN_FIREWALL_SPEC_UNSAFE", 403);

        if (!string.Equals(rule.Profile, "Private", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(rule.RemoteAddresses, "LocalSubnet", StringComparison.OrdinalIgnoreCase))
        {
            throw new LanRelayException("LAN_FIREWALL_SPEC_UNSAFE", 403);
        }

        // Delete any pre-existing rule of the same name first so duplicate rules never accumulate.
        _ = await RunNetshAsync(
            ["advfirewall", "firewall", "delete", "rule", $"name={rule.RuleName}"],
            cancellationToken).ConfigureAwait(false);

        var (exitCode, _) = await RunNetshAsync(
            [
                "advfirewall", "firewall", "add", "rule",
                $"name={rule.RuleName}",
                "dir=in",
                "action=allow",
                $"protocol={normalizedProtocol}",
                $"localport={rule.Port.ToString(CultureInfo.InvariantCulture)}",
                "profile=private",
                "remoteip=localsubnet",
                $"program={programPath}",
                "enable=yes"
            ],
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0)
            throw new LanRelayException("LAN_FIREWALL_APPLY_FAILED", 500);
    }

    public async ValueTask RemoveRuleAsync(string ruleName, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleName))
            throw new LanRelayException("LAN_FIREWALL_RULE_INVALID", 400);

        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Windows Firewall rules can only be modified on Windows.");

        // Check whether rule exists first via COM if available; netsh returns non-zero when no rules match.
        if (TryQueryViaCom(ruleName, WindowsLanFirewallManager.DefaultPort, string.Empty, out var existing) && !existing.IsRulePresent)
            return;

        var (exitCode, _) = await RunNetshAsync(
            ["advfirewall", "firewall", "delete", "rule", $"name={ruleName}"],
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0 && TryQueryViaCom(ruleName, WindowsLanFirewallManager.DefaultPort, string.Empty, out var after) && after.IsRulePresent)
            throw new LanRelayException("LAN_FIREWALL_REMOVE_FAILED", 500);
    }

    public async ValueTask<LanFirewallPortStatus> QueryRuleAsync(
        string ruleName,
        int expectedPort,
        string expectedProgramPath,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(ruleName))
            throw new LanRelayException("LAN_FIREWALL_RULE_INVALID", 400);

        if (!OperatingSystem.IsWindows())
            return new LanFirewallPortStatus(false, false, null, null, null, null, false);

        if (TryQueryViaCom(ruleName, expectedPort, expectedProgramPath, out var comStatus))
            return comStatus;

        var (exitCode, stdout) = await RunNetshAsync(
            ["advfirewall", "firewall", "show", "rule", $"name={ruleName}", "verbose"],
            cancellationToken).ConfigureAwait(false);

        if (exitCode != 0 || string.IsNullOrWhiteSpace(stdout))
            return new LanFirewallPortStatus(false, false, null, null, null, null, false);

        var hasPort = stdout.Contains(expectedPort.ToString(CultureInfo.InvariantCulture), StringComparison.OrdinalIgnoreCase);
        var hasPrivate = stdout.Contains("Private", StringComparison.OrdinalIgnoreCase);
        var hasPublic = stdout.Contains("Public", StringComparison.OrdinalIgnoreCase);
        var hasDomain = stdout.Contains("Domain", StringComparison.OrdinalIgnoreCase);
        var hasLocalSubnet = stdout.Contains("LocalSubnet", StringComparison.OrdinalIgnoreCase);
        var hasProgram = !string.IsNullOrEmpty(expectedProgramPath)
            && stdout.Contains(expectedProgramPath, StringComparison.OrdinalIgnoreCase);
        var isCompliant = hasPort && hasPrivate && !hasPublic && !hasDomain && hasLocalSubnet && hasProgram;

        return new LanFirewallPortStatus(
            IsRulePresent: true,
            IsEnabled: true,
            ConfiguredPort: hasPort ? expectedPort : null,
            Profile: hasPrivate && !hasPublic && !hasDomain ? "Private" : "Unknown",
            RemoteAddresses: hasLocalSubnet ? "LocalSubnet" : "Unknown",
            ProgramPath: hasProgram ? expectedProgramPath : null,
            IsCompliant: isCompliant);
    }

    private static bool TryQueryViaCom(string ruleName, int expectedPort, string expectedProgramPath, out LanFirewallPortStatus status)
    {
        status = new LanFirewallPortStatus(false, false, null, null, null, null, false);
        if (!OperatingSystem.IsWindows())
            return false;

        object? policy = null;
        object? rules = null;
        object? rule = null;
        try
        {
            var policyType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2", throwOnError: false);
            if (policyType is null)
                return false;

            policy = Activator.CreateInstance(policyType);
            if (policy is null)
                return false;

            rules = policyType.InvokeMember("Rules", BindingFlags.GetProperty, binder: null, target: policy, args: null, CultureInfo.InvariantCulture);
            if (rules is null)
                return false;

            try
            {
                rule = rules.GetType().InvokeMember("Item", BindingFlags.InvokeMethod, binder: null, target: rules, args: [ruleName], CultureInfo.InvariantCulture);
            }
            catch (TargetInvocationException ex) when (ex.InnerException is COMException com && (uint)com.HResult == 0x80070002u)
            {
                status = new LanFirewallPortStatus(false, false, null, null, null, null, false);
                return true;
            }

            if (rule is null)
                return true;

            var ruleType = rule.GetType();
            var enabled = Convert.ToBoolean(ruleType.InvokeMember("Enabled", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
            var direction = Convert.ToInt32(ruleType.InvokeMember("Direction", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
            var action = Convert.ToInt32(ruleType.InvokeMember("Action", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
            var protocol = Convert.ToInt32(ruleType.InvokeMember("Protocol", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
            var profiles = Convert.ToInt32(ruleType.InvokeMember("Profiles", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture), CultureInfo.InvariantCulture);
            var localPorts = ruleType.InvokeMember("LocalPorts", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture) as string;
            var remoteAddresses = ruleType.InvokeMember("RemoteAddresses", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture) as string;
            var appName = ruleType.InvokeMember("ApplicationName", BindingFlags.GetProperty, null, rule, null, CultureInfo.InvariantCulture) as string;

            int? parsedPort = int.TryParse(localPorts, NumberStyles.None, CultureInfo.InvariantCulture, out var p) ? p : null;
            var profileText = profiles == NetFwProfile2Private ? "Private" : profiles.ToString(CultureInfo.InvariantCulture);
            var isLocalSubnet = !string.IsNullOrWhiteSpace(remoteAddresses)
                && remoteAddresses.Contains("LocalSubnet", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(remoteAddresses, "*", StringComparison.Ordinal);

            var programMatches = !string.IsNullOrEmpty(expectedProgramPath)
                && string.Equals(appName, expectedProgramPath, StringComparison.OrdinalIgnoreCase);

            var expectedFwProtocol = expectedPort == WindowsLanFirewallManager.MdnsPort
                && ruleName.Contains("UDP", StringComparison.OrdinalIgnoreCase)
                ? NetFwIpProtocolUdp
                : NetFwIpProtocolTcp;

            var isCompliant = enabled
                && direction == NetFwRuleDirIn
                && action == NetFwActionAllow
                && protocol == expectedFwProtocol
                && profiles == NetFwProfile2Private
                && parsedPort == expectedPort
                && isLocalSubnet
                && programMatches;

            status = new LanFirewallPortStatus(
                IsRulePresent: true,
                IsEnabled: enabled,
                ConfiguredPort: parsedPort,
                Profile: profileText,
                RemoteAddresses: isLocalSubnet ? "LocalSubnet" : remoteAddresses,
                ProgramPath: appName,
                IsCompliant: isCompliant);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (OperatingSystem.IsWindows())
            {
                if (rule is not null && Marshal.IsComObject(rule)) _ = Marshal.ReleaseComObject(rule);
                if (rules is not null && Marshal.IsComObject(rules)) _ = Marshal.ReleaseComObject(rules);
                if (policy is not null && Marshal.IsComObject(policy)) _ = Marshal.ReleaseComObject(policy);
            }
        }
    }

    private static async Task<(int ExitCode, string Stdout)> RunNetshAsync(IReadOnlyList<string> arguments, CancellationToken cancellationToken)
    {
        var netshPath = Path.Combine(Environment.SystemDirectory, "netsh.exe");
        if (!File.Exists(netshPath))
            throw new LanRelayException("LAN_FIREWALL_NETSH_MISSING", 500);

        var startInfo = new ProcessStartInfo(netshPath)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (var arg in arguments)
            startInfo.ArgumentList.Add(arg);

        using var process = Process.Start(startInfo)
            ?? throw new LanRelayException("LAN_FIREWALL_NETSH_START_FAILED", 500);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));

        var stdoutTask = process.StandardOutput.ReadToEndAsync(deadline.Token);
        var stderrTask = process.StandardError.ReadToEndAsync(deadline.Token);
        await process.WaitForExitAsync(deadline.Token).ConfigureAwait(false);
        var stdout = await stdoutTask.ConfigureAwait(false);
        _ = await stderrTask.ConfigureAwait(false);
        return (process.ExitCode, stdout);
    }
}
