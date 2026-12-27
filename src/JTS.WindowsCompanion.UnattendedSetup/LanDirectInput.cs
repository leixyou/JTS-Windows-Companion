using System.Globalization;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal readonly record struct LanInterfaceCandidate(
    IPAddress Address,
    NetworkInterfaceType InterfaceType,
    bool IsUp,
    bool HasIpv4Gateway,
    string Name);

internal static class LanDirectInput
{
    internal const int DefaultPort = LanDirectInstallationOptions.DefaultPort;
    internal const int LegacyPort = LanDirectInstallationOptions.LegacyPort;
    internal const string DefaultBindAddress = "0.0.0.0";
    internal const int MaxAdmittedControllers = 32;

    internal static bool TryParsePort(string? input, out int port)
    {
        port = 0;
        var text = input?.Trim();
        if (text is not { Length: >= 4 and <= 5 } || !text.All(char.IsAsciiDigit) || text[0] == '0')
            return false;

        if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed)
            || parsed is < 1024 or > 65535)
        {
            return false;
        }

        port = parsed;
        return true;
    }

    internal static IReadOnlyList<string> DetectLocalPrivateLanIpv4Addresses()
    {
        try
        {
            var candidates = new List<LanInterfaceCandidate>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                var isUp = nic.OperationalStatus == OperationalStatus.Up;
                if (!isUp || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                    continue;

                IPInterfaceProperties properties;
                try
                {
                    properties = nic.GetIPProperties();
                }
                catch (NetworkInformationException)
                {
                    continue;
                }

                var hasGateway = properties.GatewayAddresses.Any(g =>
                    g.Address.AddressFamily == AddressFamily.InterNetwork
                    && !IPAddress.Any.Equals(g.Address));

                foreach (var unicast in properties.UnicastAddresses)
                {
                    if (unicast.Address.AddressFamily == AddressFamily.InterNetwork)
                    {
                        candidates.Add(new LanInterfaceCandidate(
                            unicast.Address,
                            nic.NetworkInterfaceType,
                            isUp,
                            hasGateway,
                            nic.Name ?? string.Empty));
                    }
                }
            }

            return SelectPreferredPrivateLanIpv4Addresses(candidates);
        }
        catch (NetworkInformationException)
        {
            return [];
        }
    }

    internal static IReadOnlyList<string> SelectPreferredPrivateLanIpv4Addresses(IEnumerable<LanInterfaceCandidate> candidates)
    {
        ArgumentNullException.ThrowIfNull(candidates);

        static int Score(LanInterfaceCandidate item)
        {
            var bytes = item.Address.GetAddressBytes();
            var isLinkLocal = bytes[0] == 169 && bytes[1] == 254;
            var isPreferredNic = item.InterfaceType is NetworkInterfaceType.Ethernet
                or NetworkInterfaceType.Wireless80211
                or NetworkInterfaceType.GigabitEthernet
                or NetworkInterfaceType.FastEthernetT
                or NetworkInterfaceType.Ethernet3Megabit;
            var isVirtualHint = item.Name.Contains("vEthernet", StringComparison.OrdinalIgnoreCase)
                || item.Name.Contains("WSL", StringComparison.OrdinalIgnoreCase)
                || item.Name.Contains("Docker", StringComparison.OrdinalIgnoreCase)
                || item.Name.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
                || item.Name.Contains("VMware", StringComparison.OrdinalIgnoreCase)
                || item.Name.Contains("VirtualBox", StringComparison.OrdinalIgnoreCase);

            var rank = 0;
            if (isLinkLocal) rank += 100;
            if (!item.HasIpv4Gateway) rank += 20;
            if (isVirtualHint) rank += 10;
            if (!isPreferredNic) rank += 5;
            return rank;
        }

        var ordered = candidates
            .Where(c => c.IsUp
                && c.Address.AddressFamily == AddressFamily.InterNetwork
                && !IPAddress.IsLoopback(c.Address)
                && LanSubnetPolicy.IsPrivateLanOrLoopback(c.Address))
            .OrderBy(Score)
            .Select(c => c.Address.ToString())
            .ToList();

        var hasRfc1918 = ordered.Any(ip => !ip.StartsWith("169.254.", StringComparison.Ordinal));
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var ip in ordered)
        {
            if (hasRfc1918 && ip.StartsWith("169.254.", StringComparison.Ordinal))
                continue;
            if (seen.Add(ip))
                result.Add(ip);
        }

        return result;
    }

    internal static bool TryParseValidatedLanHost(string? ipOrHostText, out string canonicalHost, out IPAddress normalizedAddress)
    {
        canonicalHost = string.Empty;
        normalizedAddress = IPAddress.None;

        var trimmedHost = ipOrHostText?.Trim();
        if (string.IsNullOrEmpty(trimmedHost))
            return false;

        if (trimmedHost.StartsWith('[') && trimmedHost.EndsWith(']') && trimmedHost.Length > 2)
            trimmedHost = trimmedHost[1..^1];

        if (!IPAddress.TryParse(trimmedHost, out var rawIp))
            return false;

        var ip = LanSubnetPolicy.Normalize(rawIp);
        if (IPAddress.Any.Equals(ip)
            || IPAddress.IPv6Any.Equals(ip)
            || IPAddress.Broadcast.Equals(ip)
            || !LanSubnetPolicy.IsPrivateLanOrLoopback(ip))
        {
            return false;
        }

        normalizedAddress = ip;
        canonicalHost = ip.ToString();
        return true;
    }

    /// <summary>
    /// Formats the user-visible <c>direct://&lt;ip&gt;:&lt;port&gt;</c> endpoint alongside the internal
    /// <c>https://&lt;ip&gt;:&lt;port&gt;/</c> placeholder origin stored in <c>authority.json</c>.
    /// </summary>
    internal static bool TryFormatLanDisplayUrl(
        string? ipOrHostText,
        string? portText,
        out string displayUrl,
        out string normalizedOrigin,
        out int port)
    {
        displayUrl = string.Empty;
        normalizedOrigin = string.Empty;
        if (!TryParsePort(portText, out port))
            return false;

        if (!TryParseValidatedLanHost(ipOrHostText, out var canonicalHost, out var ip))
            return false;

        var hostLiteral = ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{canonicalHost}]" : canonicalHost;
        displayUrl = DirectEndpoint.FormatDirectUrl(canonicalHost, (ushort)port);
        normalizedOrigin = $"https://{hostLiteral}:{port.ToString(CultureInfo.InvariantCulture)}/";
        return true;
    }

    internal static string FormatDirectEndpoint(string host, int port)
    {
        if (port is >= 1 and <= 65535 && TryParseValidatedLanHost(host, out var canonicalHost, out _))
            return DirectEndpoint.FormatDirectUrl(canonicalHost, (ushort)port);

        var trimmed = string.IsNullOrWhiteSpace(host) ? "127.0.0.1" : host.Trim();
        var formattedHost = trimmed.Contains(':', StringComparison.Ordinal) && !trimmed.StartsWith('[')
            ? $"[{trimmed}]"
            : trimmed;
        return string.Create(CultureInfo.InvariantCulture, $"direct://{formattedHost}:{port}");
    }

    internal static string FormatCompactHexFingerprint(string? deviceId)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
            return "—";

        var trimmed = deviceId.Trim();
        if (trimmed.Length <= 20)
            return GroupHexBlocks(trimmed);

        var prefix = GroupHexBlocks(trimmed[..12]);
        var suffix = GroupHexBlocks(trimmed[^8..]);
        return $"{prefix} … {suffix}";
    }

    private static string GroupHexBlocks(string raw)
    {
        var sb = new StringBuilder(raw.Length + raw.Length / 4);
        for (var i = 0; i < raw.Length; i++)
        {
            if (i > 0 && i % 4 == 0)
                sb.Append(':');
            sb.Append(char.ToLowerInvariant(raw[i]));
        }
        return sb.ToString();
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
        if (!string.Equals(fileName, WindowsLanFirewallManager.ExpectedExecutableName, comparison)
            && !string.Equals(fileName, WindowsLanFirewallManager.ShortExecutableName, comparison))
        {
            throw new LanRelayException("LAN_FIREWALL_PROGRAM_UNTRUSTED", 403);
        }

        if (requireExistingFile && !File.Exists(fullPath))
            throw new LanRelayException("LAN_FIREWALL_PROGRAM_NOT_FOUND", 400);

        return fullPath;
    }

    internal static string ResolveCliLanOrigin(string? explicitRelayOrigin, int port, IReadOnlyList<string>? detectedLanIps = null)
    {
        ValidatePort(port);

        if (!string.IsNullOrWhiteSpace(explicitRelayOrigin))
        {
            if (!RelayOriginInput.TryNormalize(explicitRelayOrigin, out var normalized))
                throw new LanRelayException("INSTALL_RELAY_ORIGIN_REJECTED", 400);

            var uri = new Uri(normalized, UriKind.Absolute);
            if (uri.Port != port)
                throw new LanRelayException("LAN_FIREWALL_PORT_MISMATCH", 400);

            return normalized;
        }

        var ips = detectedLanIps ?? DetectLocalPrivateLanIpv4Addresses();
        var host = ips.Count > 0 ? ips[0] : "127.0.0.1";
        return $"https://{host}:{port.ToString(CultureInfo.InvariantCulture)}/";
    }

    internal static IReadOnlyList<string> ParseAdmittedControllerSpkis(string? rawInput)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
            return [];

        var tokens = rawInput
            .Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return ParseAdmittedControllerSpkis(tokens);
    }

    internal static IReadOnlyList<string> ParseAdmittedControllerSpkis(IEnumerable<string>? rawInputs)
    {
        if (rawInputs is null)
            return [];

        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var entry in rawInputs)
        {
            var trimmed = entry?.Trim();
            if (string.IsNullOrEmpty(trimmed))
                continue;

            if (!LanDirectInstallationOptions.IsCanonicalP256SpkiBase64(trimmed))
                throw new LanRelayException("LAN_CONTROLLER_SPKI_INVALID", 400);

            if (seen.Add(trimmed))
            {
                if (result.Count >= MaxAdmittedControllers)
                    throw new LanRelayException("LAN_CONTROLLER_CAPACITY_EXCEEDED", 400);
                result.Add(trimmed);
            }
        }

        return result;
    }

    internal static LanDirectInstallationOptions BuildOptions(int port, IReadOnlyList<string> admittedControllerSpkis)
    {
        ValidatePort(port);
        var validatedSpkis = ParseAdmittedControllerSpkis(admittedControllerSpkis);
        return new LanDirectInstallationOptions(
            Enabled: true,
            BindAddress: DefaultBindAddress,
            Port: port,
            AllowPublicInterfaces: false,
            AdmittedControllerSpkis: validatedSpkis);
    }

    internal static string BuildFirewallAuthorizationPrompt(int port, string authorityExecutablePath)
        => BuildFirewallAuthorizationPrompt(port, authorityExecutablePath, SetupLanguage.English);

    internal static string BuildFirewallAuthorizationPrompt(int port, string authorityExecutablePath, SetupLanguage language)
    {
        ValidatePort(port);
        var fullProgramPath = ValidateAuthorityProgramPath(
            authorityExecutablePath,
            requireExistingFile: false);
        var portText = port.ToString(CultureInfo.InvariantCulture);

        if (language == SetupLanguage.Chinese)
        {
            return "局域网无 RDP 直连模式需要在 Windows Defender 防火墙中创建入站放行规则（TCP 直连 + mDNS 局域网自动发现），以便同一局域网内的 Mac 无需启用 RDP 或粘贴配对码即可自动发现并安全连接此电脑。\r\n\r\n"
                + $"规则名称 (Rule Names): {WindowsLanFirewallManager.DefaultRuleName} / {WindowsLanFirewallManager.DefaultMdnsRuleName}\r\n"
                + "方向与操作 (Direction & Action): 入站允许 (Inbound Allow)\r\n"
                + $"协议与本地端口 (Protocol & Port): TCP {portText} + mDNS UDP 5353 (专用网络本地子网)\r\n"
                + "网络配置文件 (Profile): 仅限专用网络 (Private only — 公用与域网络保持阻断)\r\n"
                + "远端地址范围 (Remote Addresses): 仅限本地子网 (LocalSubnet only)\r\n"
                + $"绑定程序路径 (Program Path): {fullProgramPath}\r\n\r\n"
                + $"是否显式确认授权创建入站防火墙规则并放行 TCP {portText} + mDNS UDP 5353 (专用网络本地子网)？（默认选择：否）";
        }

        return "LAN Direct Mode requires opening inbound Windows Defender Firewall rules (TCP direct transport + mDNS LAN auto-discovery) so your Mac on the local network can discover and reach this computer without RDP.\r\n\r\n"
            + $"Rule Names: {WindowsLanFirewallManager.DefaultRuleName} / {WindowsLanFirewallManager.DefaultMdnsRuleName}\r\n"
            + "Direction & Action: Inbound Allow\r\n"
            + $"Protocol & Local Port: TCP {portText} + mDNS UDP 5353 (Private LocalSubnet)\r\n"
            + "Network Profile: Private only (Public and Domain networks stay blocked)\r\n"
            + "Remote Addresses: LocalSubnet only\r\n"
            + $"Program Path: {fullProgramPath}\r\n\r\n"
            + $"Do you explicitly authorize creating these inbound firewall rules for TCP {portText} + mDNS UDP 5353 (Private LocalSubnet)?";
    }

    internal static LanFirewallRuleSpec AuthorizeAndOpenFirewallPort(
        string authorityExecutablePath,
        int port,
        DateTimeOffset approvedAtUtc,
        string approverDescription,
        bool userExplicitlyApproved = true,
        ILanFirewallBackend? backend = null,
        Func<bool>? isAdministrator = null,
        TimeProvider? clock = null)
    {
        if (!userExplicitlyApproved)
            throw new LanRelayException("LAN_FIREWALL_AUTHORIZATION_REQUIRED", 403);

        var normalizedProgram = ValidateAuthorityProgramPath(authorityExecutablePath);
        ValidatePort(port);

        var authorization = new LanFirewallAuthorization(
            Guid.NewGuid(),
            port,
            normalizedProgram,
            approverDescription,
            approvedAtUtc,
            userExplicitlyApproved: true);

        var manager = new WindowsLanFirewallManager(backend, isAdministrator, clock);
        return manager.AuthorizeAndOpenPort(normalizedProgram, authorization, port);
    }

    internal static string SafeErrorCode(string? code) => code switch
    {
        "LAN_FIREWALL_AUTHORIZATION_REQUIRED"
            or "LAN_FIREWALL_PORT_INVALID"
            or "LAN_FIREWALL_PORT_MISMATCH"
            or "LAN_FIREWALL_PROGRAM_INVALID"
            or "LAN_FIREWALL_PROGRAM_UNTRUSTED"
            or "LAN_FIREWALL_PROGRAM_NOT_FOUND"
            or "LAN_FIREWALL_PROGRAM_MISMATCH"
            or "LAN_FIREWALL_AUTHORIZATION_EXPIRED"
            or "LAN_FIREWALL_ELEVATION_REQUIRED"
            or "LAN_FIREWALL_APPLY_FAILED"
            or "LAN_CONTROLLER_SPKI_INVALID"
            or "LAN_CONTROLLER_CAPACITY_EXCEEDED"
            or "LAN_ORIGIN_MISMATCH"
            or "DIRECT_ENDPOINT_INVALID"
            or "INSTALL_RELAY_ORIGIN_REJECTED" => code,
        _ => "SETUP_OPERATION_FAILED",
    };
}
