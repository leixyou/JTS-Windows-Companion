using Xunit;

namespace JTS.WindowsCompanion.LanRelay.Tests;

public sealed class WindowsLanFirewallManagerTests : IDisposable
{
    private sealed class RecordingFirewallBackend : ILanFirewallBackend
    {
        public int ApplyCalls { get; private set; }
        public int RemoveCalls { get; private set; }
        public Dictionary<string, LanFirewallRuleSpec> Rules { get; } = new(StringComparer.Ordinal);

        public ValueTask ApplyInboundTcpRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default)
            => ApplyInboundRuleAsync(rule, cancellationToken);

        public ValueTask ApplyInboundRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default)
        {
            ApplyCalls++;
            Rules[rule.RuleName] = rule;
            return ValueTask.CompletedTask;
        }

        public ValueTask RemoveRuleAsync(string ruleName, CancellationToken cancellationToken = default)
        {
            RemoveCalls++;
            _ = Rules.Remove(ruleName);
            return ValueTask.CompletedTask;
        }

        public ValueTask<LanFirewallPortStatus> QueryRuleAsync(
            string ruleName,
            int expectedPort,
            string expectedProgramPath,
            CancellationToken cancellationToken = default)
        {
            if (!Rules.TryGetValue(ruleName, out var rule))
                return ValueTask.FromResult(new LanFirewallPortStatus(false, false, null, null, null, null, false));

            var expectedProtocol = expectedPort == WindowsLanFirewallManager.MdnsPort
                && ruleName.Contains("UDP", StringComparison.OrdinalIgnoreCase)
                ? "UDP"
                : "TCP";
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var compliant = rule.Port == expectedPort
                && string.Equals(rule.Protocol, expectedProtocol, StringComparison.OrdinalIgnoreCase)
                && string.Equals(rule.Profile, "Private", StringComparison.OrdinalIgnoreCase)
                && string.Equals(rule.RemoteAddresses, "LocalSubnet", StringComparison.OrdinalIgnoreCase)
                && string.Equals(rule.ProgramPath, expectedProgramPath, comparison);

            return ValueTask.FromResult(new LanFirewallPortStatus(
                IsRulePresent: true,
                IsEnabled: true,
                ConfiguredPort: rule.Port,
                Profile: rule.Profile,
                RemoteAddresses: rule.RemoteAddresses,
                ProgramPath: rule.ProgramPath,
                IsCompliant: compliant));
        }
    }

    private readonly DirectoryInfo _tempDir;
    private readonly string _authorityExePath;

    public WindowsLanFirewallManagerTests()
    {
        _tempDir = Directory.CreateTempSubdirectory("jts-lan-fw-tests-");
        _authorityExePath = Path.Combine(_tempDir.FullName, WindowsLanFirewallManager.ExpectedExecutableName);
        File.WriteAllBytes(_authorityExePath, [0x4D, 0x5A]);
    }

    [Fact]
    public void FailsClosedWithoutExplicitUserConsentOrWhenNotElevated()
    {
        var clock = new FakeTimeProvider();
        var backend = new RecordingFirewallBackend();
        var manager = new WindowsLanFirewallManager(backend, isAdministrator: static () => true, clock: clock);

        Assert.Equal(49872, WindowsLanFirewallManager.DefaultPort);

        // 1. Null consent -> rejected
        var nullConsentEx = Assert.Throws<LanRelayException>(() => manager.AuthorizeAndOpenPort(_authorityExePath, authorization: null));
        Assert.Equal("LAN_FIREWALL_AUTHORIZATION_REQUIRED", nullConsentEx.Code);

        // 2. UserExplicitlyApproved == false -> rejected
        var unapproved = new LanFirewallAuthorization(
            Guid.NewGuid(),
            WindowsLanFirewallManager.DefaultPort,
            _authorityExePath,
            "Setup UI",
            clock.GetUtcNow(),
            userExplicitlyApproved: false);
        var unapprovedEx = Assert.Throws<LanRelayException>(() => manager.AuthorizeAndOpenPort(_authorityExePath, unapproved));
        Assert.Equal("LAN_FIREWALL_AUTHORIZATION_REQUIRED", unapprovedEx.Code);

        // 3. Port mismatch -> rejected
        var consentDefault = LanFirewallAuthorization.GrantExplicitUserConsent(WindowsLanFirewallManager.DefaultPort, _authorityExePath, "Local Admin", clock);
        var portMismatchEx = Assert.Throws<LanRelayException>(() => manager.AuthorizeAndOpenPort(_authorityExePath, consentDefault, port: 9443));
        Assert.Equal("LAN_FIREWALL_PORT_MISMATCH", portMismatchEx.Code);

        // 4. Untrusted executable (e.g., cmd.exe instead of AuthorityService.exe) -> rejected
        var untrustedExe = Path.Combine(_tempDir.FullName, "cmd.exe");
        File.WriteAllBytes(untrustedExe, [0x4D, 0x5A]);
        var untrustedEx = Assert.Throws<LanRelayException>(() =>
            LanFirewallAuthorization.GrantExplicitUserConsent(WindowsLanFirewallManager.DefaultPort, untrustedExe, "Local Admin", clock));
        Assert.Equal("LAN_FIREWALL_PROGRAM_UNTRUSTED", untrustedEx.Code);

        // 5. Expired consent (> 15 min) -> rejected
        clock.Advance(TimeSpan.FromMinutes(16));
        var expiredEx = Assert.Throws<LanRelayException>(() => manager.AuthorizeAndOpenPort(_authorityExePath, consentDefault));
        Assert.Equal("LAN_FIREWALL_AUTHORIZATION_EXPIRED", expiredEx.Code);

        // 6. Non-elevated process -> rejected
        var nonElevatedManager = new WindowsLanFirewallManager(backend, isAdministrator: static () => false, clock: clock);
        var freshConsent = LanFirewallAuthorization.GrantExplicitUserConsent(WindowsLanFirewallManager.DefaultPort, _authorityExePath, "Local Admin", clock);
        var nonElevatedEx = Assert.Throws<LanRelayException>(() => nonElevatedManager.AuthorizeAndOpenPort(_authorityExePath, freshConsent));
        Assert.Equal("LAN_FIREWALL_ELEVATION_REQUIRED", nonElevatedEx.Code);
        Assert.Throws<LanRelayException>(() => nonElevatedManager.CloseAndRemovePort());

        // Zero firewall mutations occurred across all rejected attempts!
        Assert.Equal(0, backend.ApplyCalls);
        Assert.Equal(0, backend.RemoveCalls);
    }

    [Fact]
    public void AuthorizedAndElevatedRequestOpensExactPrivateLocalSubnetAuthorityRuleAndClosesCleanly()
    {
        var clock = new FakeTimeProvider();
        var backend = new RecordingFirewallBackend();
        var manager = new WindowsLanFirewallManager(backend, isAdministrator: static () => true, clock: clock);

        var initialStatus = manager.QueryPortStatus(_authorityExePath);
        Assert.False(initialStatus.IsRulePresent);
        Assert.False(initialStatus.IsCompliant);

        var consent = LanFirewallAuthorization.GrantExplicitUserConsent(WindowsLanFirewallManager.DefaultPort, _authorityExePath, "Setup UI Checkbox", clock);
        var applied = manager.AuthorizeAndOpenPort(_authorityExePath, consent);

        Assert.Equal(2, backend.ApplyCalls);
        Assert.Equal("JTS Companion 2.5 LAN Direct (TCP-In)", applied.RuleName);
        Assert.Equal(49872, applied.Port);
        Assert.Equal("TCP", applied.Protocol);
        Assert.Equal("Private", applied.Profile);
        Assert.Equal("LocalSubnet", applied.RemoteAddresses);
        Assert.Equal(Path.GetFullPath(_authorityExePath), applied.ProgramPath);

        Assert.True(backend.Rules.TryGetValue(WindowsLanFirewallManager.DefaultMdnsRuleName, out var mdnsRule));
        Assert.Equal("JTS Companion 2.5 LAN Discovery (mDNS UDP-In)", mdnsRule!.RuleName);
        Assert.Equal(5353, mdnsRule.Port);
        Assert.Equal("UDP", mdnsRule.Protocol);
        Assert.Equal("Private", mdnsRule.Profile);
        Assert.Equal("LocalSubnet", mdnsRule.RemoteAddresses);
        Assert.Equal(Path.GetFullPath(_authorityExePath), mdnsRule.ProgramPath);

        var openStatus = manager.QueryPortStatus(_authorityExePath);
        Assert.True(openStatus.IsRulePresent);
        Assert.True(openStatus.IsEnabled);
        Assert.True(openStatus.IsCompliant);

        var mdnsStatus = manager.QueryMdnsPortStatus(_authorityExePath);
        Assert.True(mdnsStatus.IsRulePresent);
        Assert.True(mdnsStatus.IsEnabled);
        Assert.True(mdnsStatus.IsCompliant);

        manager.CloseAndRemovePort();
        Assert.Equal(2, backend.RemoveCalls);
        Assert.False(manager.QueryPortStatus(_authorityExePath).IsRulePresent);
        Assert.False(manager.QueryMdnsPortStatus(_authorityExePath).IsRulePresent);
    }

    public void Dispose()
    {
        try { _tempDir.Delete(recursive: true); } catch { }
    }
}
