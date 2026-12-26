using Xunit;

namespace JTS.WindowsCompanion.LanRelay.Tests;

public sealed class WindowsLanFirewallManagerTests : IDisposable
{
    private sealed class RecordingFirewallBackend : ILanFirewallBackend
    {
        public int ApplyCalls { get; private set; }
        public int RemoveCalls { get; private set; }
        public LanFirewallRuleSpec? CurrentRule { get; private set; }

        public ValueTask ApplyInboundTcpRuleAsync(LanFirewallRuleSpec rule, CancellationToken cancellationToken = default)
        {
            ApplyCalls++;
            CurrentRule = rule;
            return ValueTask.CompletedTask;
        }

        public ValueTask RemoveRuleAsync(string ruleName, CancellationToken cancellationToken = default)
        {
            RemoveCalls++;
            if (CurrentRule is not null && string.Equals(CurrentRule.RuleName, ruleName, StringComparison.Ordinal))
                CurrentRule = null;
            return ValueTask.CompletedTask;
        }

        public ValueTask<LanFirewallPortStatus> QueryRuleAsync(
            string ruleName,
            int expectedPort,
            string expectedProgramPath,
            CancellationToken cancellationToken = default)
        {
            if (CurrentRule is null || !string.Equals(CurrentRule.RuleName, ruleName, StringComparison.Ordinal))
                return ValueTask.FromResult(new LanFirewallPortStatus(false, false, null, null, null, null, false));

            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var compliant = CurrentRule.Port == expectedPort
                && string.Equals(CurrentRule.Protocol, "TCP", StringComparison.OrdinalIgnoreCase)
                && string.Equals(CurrentRule.Profile, "Private", StringComparison.OrdinalIgnoreCase)
                && string.Equals(CurrentRule.RemoteAddresses, "LocalSubnet", StringComparison.OrdinalIgnoreCase)
                && string.Equals(CurrentRule.ProgramPath, expectedProgramPath, comparison);

            return ValueTask.FromResult(new LanFirewallPortStatus(
                IsRulePresent: true,
                IsEnabled: true,
                ConfiguredPort: CurrentRule.Port,
                Profile: CurrentRule.Profile,
                RemoteAddresses: CurrentRule.RemoteAddresses,
                ProgramPath: CurrentRule.ProgramPath,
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

        Assert.Equal(1, backend.ApplyCalls);
        Assert.Equal("JTS Companion 2.5 LAN Direct (TCP-In)", applied.RuleName);
        Assert.Equal(49872, applied.Port);
        Assert.Equal("TCP", applied.Protocol);
        Assert.Equal("Private", applied.Profile);
        Assert.Equal("LocalSubnet", applied.RemoteAddresses);
        Assert.Equal(Path.GetFullPath(_authorityExePath), applied.ProgramPath);

        var openStatus = manager.QueryPortStatus(_authorityExePath);
        Assert.True(openStatus.IsRulePresent);
        Assert.True(openStatus.IsEnabled);
        Assert.True(openStatus.IsCompliant);

        manager.CloseAndRemovePort();
        Assert.Equal(1, backend.RemoveCalls);
        Assert.False(manager.QueryPortStatus(_authorityExePath).IsRulePresent);
    }

    public void Dispose()
    {
        try { _tempDir.Delete(recursive: true); } catch { }
    }
}
