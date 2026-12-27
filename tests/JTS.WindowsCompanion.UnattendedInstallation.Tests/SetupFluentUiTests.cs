using System.Globalization;
using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedSetup;
using Xunit;

namespace JTS.WindowsCompanion.UnattendedInstallation.Tests;

public sealed class SetupFluentUiTests
{
    private const string SampleCompanionDeviceId = "9f4c82a1e7b03d56c41289ab01ef7723456789abcdef0123456789abcdef0123";
    private const string SampleMacDeviceId = "a3f9c8124b70e5d189023456789abcdef0123456789abcdef0123456e91d04c2";
    private const string SampleDirectInvitationCode =
        "jtswin://pair/eyJhbGxvd1dpbmRvd3MxMFRMUzEyIjpmYWxzZSwiZGV2aWNlSWQiOiI5ZjRjODJhMWU3YjAzZDU2YzQxMjg5YWIwMWVmNzcyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzIiwiaG9zdCI6IjE5Mi4xNjguOC4xOTgiLCJpbnZpdGF0aW9uSWQiOiI3YzhmNGEyMS05YjNlLTRkMTItOGYxMC0yYTVjN2U5YjAzZDEiLCJuYW1lIjoiV0lOMTEtU1RVRElPIiwicG9ydCI6NDk4NzIsInNlY3JldCI6IlNFQ1JFVFNFRURUT0tFTjEyMzQ1In0";

    [Theory]
    [InlineData("zh-CN", true)]
    [InlineData("zh-TW", true)]
    [InlineData("zh-Hans", true)]
    [InlineData("en-US", false)]
    [InlineData("en-GB", false)]
    [InlineData("ja-JP", false)]
    public void CultureDetectionSelectsChineseForZhAndEnglishOtherwise(string cultureName, bool expectChinese)
    {
        var culture = CultureInfo.GetCultureInfo(cultureName);
        var expected = expectChinese ? SetupLanguage.Chinese : SetupLanguage.English;
        Assert.Equal(expected, SetupLocalization.DetectDefaultLanguage(culture));
    }

    [Fact]
    public void ChineseAndEnglishLocalizationsUsePort49872AndExactDirectPairingStrings()
    {
        var zh = SetupLocalization.Chinese;
        var en = SetupLocalization.English;

        Assert.Equal("JTS Windows Companion", zh.WindowTitle);
        Assert.Equal("连接此 Windows 电脑", zh.Heading);
        Assert.Equal("局域网无 RDP 直连 (端口 49872)", zh.LanDirectTab);
        Assert.Equal("LAN Direct (No RDP, Port 49872)", en.LanDirectTab);
        Assert.Equal("外部中继服务器 (JTS Relay)", zh.ExternalRelayTab);
        Assert.Contains("中继", zh.ExternalRelayTab);
        Assert.DoesNotContain("中维", zh.ExternalRelayTab);

        Assert.Equal("本机局域网直连服务 · 端口 49872", zh.LanCardTitle);
        Assert.Equal("Local LAN Direct Service · Port 49872", en.LanCardTitle);
        Assert.Equal("复制此 Windows 配对码到 Mac，并在此批准连接", zh.LanStep2CardTitle);
        Assert.Equal("粘贴来自 Mac 的一次性中继配对码", zh.RelayStep2CardTitle);

        Assert.Equal("有效期 04:58", zh.GetDirectExpiryPill(DirectExpiryPillKind.ActiveHealthy, 298).Label);
        Assert.Equal("Expires in 04:58", en.GetDirectExpiryPill(DirectExpiryPillKind.ActiveHealthy, 298).Label);
        Assert.Equal("已过期", zh.GetDirectExpiryPill(DirectExpiryPillKind.Expired).Label);
        Assert.Equal("Expired", en.GetDirectExpiryPill(DirectExpiryPillKind.Expired).Label);
        Assert.Equal("安装后自动生成", zh.GetDirectExpiryPill(DirectExpiryPillKind.BeforeInstall).Label);

        Assert.Equal("未安装 · 待启用", zh.GetStatusBadge(SetupStatusBadgeKind.AbsentReady).Label);
        Assert.Equal("服务已就绪 · 待配对", zh.GetStatusBadge(SetupStatusBadgeKind.InstalledUnpaired).Label);
        Assert.Equal("待批准 Mac 连接", zh.GetStatusBadge(SetupStatusBadgeKind.InstalledPendingApproval).Label);
        Assert.Equal("已绑定 Mac 设备", zh.GetStatusBadge(SetupStatusBadgeKind.InstalledBound).Label);
        Assert.Equal("需本地检查", zh.GetStatusBadge(SetupStatusBadgeKind.NeedsReview).Label);
    }

    [Fact]
    public void LocalizedFailuresAndPresentationsPreserveSecurityAndNeverEchoDirectCodeSecrets()
    {
        Assert.DoesNotContain("jtswin://pair/", EnrollmentFailure.FromCode(SampleDirectInvitationCode, SetupLanguage.Chinese));
        Assert.DoesNotContain("jtswin://pair/", EnrollmentFailure.FromCode(SampleDirectInvitationCode, SetupLanguage.English));
        Assert.DoesNotContain("SECRETSEEDTOKEN", EnrollmentFailure.FromCode(SampleDirectInvitationCode, SetupLanguage.Chinese));

        var unknownZh = SetupFailure.From(new IOException(SampleDirectInvitationCode, new Exception("nested-secret")), SetupLanguage.Chinese);
        Assert.DoesNotContain("SECRETSEEDTOKEN", unknownZh.Text);
        Assert.DoesNotContain("jtswin://pair/", unknownZh.Text);
        Assert.False(unknownZh.MayRetry);

        var declinedZh = SetupFailure.From(new OperationCanceledException("INSTALL_LOCAL_CONSENT_DECLINED"), SetupLanguage.Chinese);
        Assert.True(declinedZh.MayRetry);

        foreach (var state in new[] { "idle", "pending", "claimed", "committing", "bound", "revoking", "revoked", "expired", "cancelled", "unknown" })
        {
            var en = EnrollmentPresentation.From(state, hasInvitation: true, SetupLanguage.English);
            var zh = EnrollmentPresentation.From(state, hasInvitation: true, SetupLanguage.Chinese);
            Assert.Equal(en.MaySubmit, zh.MaySubmit);
            Assert.Equal(en.MayRevoke, zh.MayRevoke);
            Assert.False(string.IsNullOrWhiteSpace(zh.Pairing));
            Assert.False(string.IsNullOrWhiteSpace(zh.Detail));
        }
    }

    [Fact]
    public void FirewallConsentDefaultsToExplicitNoAndCarriesPort49872RuleContractInBothLanguages()
    {
        Assert.Equal(MessageBoxResult.No, SetupWindow.DefaultFirewallConsentButton);

        const string authorityPath = @"C:\Program Files\JTS Terminal\Companion25\fixture\JTS.WindowsCompanion.AuthorityService.exe";
        foreach (var language in new[] { SetupLanguage.Chinese, SetupLanguage.English })
        {
            var prompt = LanDirectInput.BuildFirewallAuthorizationPrompt(49872, authorityPath, language);
            Assert.Contains(WindowsLanFirewallManager.DefaultRuleName, prompt);
            Assert.Contains(WindowsLanFirewallManager.DefaultMdnsRuleName, prompt);
            Assert.Contains("TCP 49872 + mDNS UDP 5353", prompt);
            Assert.Contains("Private", prompt);
            Assert.Contains("LocalSubnet", prompt);
            Assert.Contains(authorityPath, prompt);
        }
    }

    [Fact]
    public void SetupWindowSupportsBilingualLanDirectAndExternalRelayModesWhenAbsent()
    {
        RunOnSta(() =>
        {
            var declinedWindow = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Absent,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198"],
                firewallConsentPromptOverride: static (_, _, _) => false);

            Assert.False(declinedWindow.TryPromptFirewallConsent(
                49872,
                @"C:\Program Files\JTS Terminal\Companion25\fixture\JTS.WindowsCompanion.AuthorityService.exe",
                out var declinedTimestamp));
            Assert.Equal(default, declinedTimestamp);

            var window = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Absent,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198"],
                firewallConsentPromptOverride: static (_, _, _) => true);

            Assert.Equal(SetupLanguage.Chinese, window.CurrentLanguage);
            Assert.True(window.IsLanDirectMode);
            Assert.True(window.IsModeSwitchEnabled);
            Assert.Equal("49872", window.LanPortText);
            Assert.Equal("direct://192.168.8.198:49872", window.LanUrlPreviewText);
            Assert.Equal("本机局域网直连服务 · 端口 49872", window.Card1TitleLabel);
            Assert.Equal("复制此 Windows 配对码到 Mac，并在此批准连接", window.Card2TitleLabel);
            Assert.Contains("在同一局域网的 Mac 上打开 JTS Terminal 2 即可自动发现本机", window.AutoDiscoveryBannerLabel);
            Assert.Contains("下方配对码仅作跨网段备用", window.AutoDiscoveryBannerLabel);
            Assert.Equal("安装直连服务并授权放行 49872 端口", window.InstallLanDirectLabel);
            Assert.Equal("安装后自动生成", window.DirectExpiryPillLabel);
            Assert.True(window.IsDirectCodeReadOnly);
            Assert.True(window.IsLanCard2Visible);
            Assert.False(window.IsExternalCard2Visible);
            Assert.False(window.IsConnectButtonVisible); // Relay-only button hidden in LAN mode
            Assert.False(window.IsRevokeButtonVisible);
            Assert.True(window.IsInstallLanDirectEnabled);
            Assert.False(window.IsCopyDirectCodeEnabled);
            Assert.False(window.IsRegenerateDirectCodeEnabled);

            // Dynamic port update
            window.SetLanPortForTesting("49890");
            Assert.Equal("direct://192.168.8.198:49890", window.LanUrlPreviewText);
            Assert.Equal("本机局域网直连服务 · 端口 49890", window.Card1TitleLabel);
            Assert.Equal("安装直连服务并授权放行 49890 端口", window.InstallLanDirectLabel);

            // Switch to English
            window.SetLanguage(SetupLanguage.English);
            Assert.Equal(SetupLanguage.English, window.CurrentLanguage);
            Assert.Equal("Connect this Windows computer", window.HeadingLabel);
            Assert.Equal("Not installed · Ready", window.StatusPillLabel);
            Assert.Equal("Install Direct Service & Authorize Port 49890", window.InstallLanDirectLabel);
            Assert.Equal("Auto-generated after install", window.DirectExpiryPillLabel);

            // Switch to External Relay tab
            window.SelectMode(lanDirect: false);
            Assert.False(window.IsLanDirectMode);
            Assert.False(window.IsLanCard2Visible);
            Assert.True(window.IsExternalCard2Visible);
            Assert.True(window.IsConnectButtonVisible);
            Assert.Equal('•', window.CodeMaskCharacter);
            Assert.False(window.IsInstallExternalEnabled);

            window.SetExternalRelayForTesting("http://insecure.example");
            Assert.False(window.IsInstallExternalEnabled);
            window.SetExternalRelayForTesting("https://relay.example.com");
            Assert.True(window.IsInstallExternalEnabled);

            const string relayCode = "jts-pair://enroll?relay=https%3A%2F%2Frelay.example.com&id=00000000-0000-4000-8000-000000000001&key=SECRETKEYDATA";
            window.SetCodeInputForTesting(relayCode);
            Assert.False(window.IsCodeWatermarkVisible);
            Assert.True(window.IsConnectEnabled);
            Assert.DoesNotContain("SECRETKEYDATA", window.FooterStatusFullText);
        });
    }

    [Fact]
    public void LanDirectInstallPromptsDefaultNoFirewallRetriesPipeAndAutoMintsCodeWithoutLeakingSecret()
    {
        RunOnStaAsync(async () =>
        {
            var t0 = DateTimeOffset.FromUnixTimeSeconds(1_766_750_000);
            var invitationId = Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1");
            var allowFirewall = false;
            var installCallCount = 0;
            var firewallOpenedPort = 0;
            var createInvitationAttempts = 0;
            string? installedOrigin = null;

            var hooks = new SetupServiceHooks(
                InstallAsync: (origin, lanOpts, enrollmentId, _) =>
                {
                    installCallCount++;
                    installedOrigin = origin;
                    Assert.NotNull(lanOpts);
                    Assert.Equal(49872, lanOpts!.Port);
                    return Task.FromResult(new InstalledUnattendedSupport(
                        enrollmentId ?? Guid.NewGuid(),
                        SampleCompanionDeviceId,
                        origin,
                        AuthorityExecutablePath: @"C:\Program Files\JTS Terminal\Companion25\test\JTS.WindowsCompanion.AuthorityService.exe"));
                },
                AuthorizeFirewallPort: (_, port, _, _) => firewallOpenedPort = port,
                CreateDirectInvitationAsync: (host, port, allowTls12, _, _) =>
                {
                    createInvitationAttempts++;
                    if (createInvitationAttempts == 1)
                        throw new EnrollmentException("ENROLLMENT_SERVICE_UNAVAILABLE");

                    return Task.FromResult(new DirectInvitationResult(
                        SampleDirectInvitationCode,
                        invitationId,
                        host,
                        port ?? 49872,
                        t0.ToUnixTimeSeconds() + 298,
                        allowTls12));
                },
                StatusAsync: _ => Task.FromResult(new EnrollmentManagementStatus(
                    "idle",
                    SampleCompanionDeviceId,
                    "https://192.168.8.198:49872/",
                    null,
                    null)),
                DirectStatusAsync: _ => Task.FromResult(new DirectManagementStatus(
                    DirectManagementStatus.Waiting,
                    SampleCompanionDeviceId,
                    Active: true,
                    LanPort: 49872,
                    InvitationId: invitationId,
                    InvitationHost: "192.168.8.198",
                    InvitationPort: 49872,
                    InvitationExpiresAtUnixSeconds: t0.ToUnixTimeSeconds() + 298,
                    AllowWindows10Tls12: false,
                    PendingInvitationId: null,
                    PendingControllerName: null,
                    PendingControllerDeviceId: null,
                    PairedControllerName: null,
                    PairedControllerDeviceId: null)));

            var window = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Absent,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198"],
                firewallConsentPromptOverride: (_, _, _) => allowFirewall,
                utcNowOverride: () => t0,
                serviceHooks: hooks);

            // Declining default-No firewall prompt performs zero service or firewall mutations.
            await window.TriggerInstallOrUpgradeLanDirectAsync();
            Assert.Equal(0, installCallCount);
            Assert.Equal(0, firewallOpenedPort);
            Assert.Equal(CompanionInstallationPresence.Absent, window.CurrentPresence);

            // Approving firewall prompt installs, opens TCP 49872, retries pipe startup, and shows code + countdown.
            allowFirewall = true;
            await window.TriggerInstallOrUpgradeLanDirectAsync();

            Assert.Equal(1, installCallCount);
            Assert.Equal("https://192.168.8.198:49872/", installedOrigin);
            Assert.Equal(49872, firewallOpenedPort);
            Assert.Equal(2, createInvitationAttempts);
            Assert.Equal(CompanionInstallationPresence.Installed, window.CurrentPresence);
            Assert.True(window.IsInstalledBannerVisible);
            Assert.Contains("Direct Endpoint: direct://192.168.8.198:49872", window.InstalledBannerText);
            Assert.Equal(SampleDirectInvitationCode, window.DirectInvitationCodeText);
            Assert.Equal("有效期 04:58", window.DirectExpiryPillLabel);
            Assert.True(window.IsCopyDirectCodeEnabled);
            Assert.True(window.IsRegenerateDirectCodeEnabled);
            Assert.False(window.IsInstallLanDirectVisible);
            Assert.True(window.IsActiveDirectPortPillVisible);
            Assert.DoesNotContain("SECRETSEEDTOKEN", window.FooterStatusFullText);
            Assert.DoesNotContain("jtswin://pair/", window.FooterStatusFullText);
        });
    }

    [Fact]
    public void Legacy8443AuthorityShowsAmberNoticeAndUpgradesOneClickToPort49872()
    {
        RunOnStaAsync(async () =>
        {
            var t0 = DateTimeOffset.FromUnixTimeSeconds(1_766_750_000);
            var upgraded = false;
            var upgradedPort = 0;
            var firewallPort = 0;
            var invitationId = Guid.Parse("22222222-3333-4444-8555-666666666666");

            var hooks = new SetupServiceHooks(
                StatusAsync: _ => Task.FromResult(new EnrollmentManagementStatus(
                    "idle",
                    SampleCompanionDeviceId,
                    upgraded ? "https://192.168.8.198:49872/" : "https://192.168.8.198:8443/",
                    null,
                    null)),
                DirectStatusAsync: _ =>
                {
                    if (!upgraded)
                        throw new EnrollmentException("ENROLLMENT_REQUEST_INVALID");

                    return Task.FromResult(new DirectManagementStatus(
                        DirectManagementStatus.Waiting,
                        SampleCompanionDeviceId,
                        Active: true,
                        LanPort: upgradedPort,
                        InvitationId: invitationId,
                        InvitationHost: "192.168.8.198",
                        InvitationPort: upgradedPort,
                        InvitationExpiresAtUnixSeconds: t0.ToUnixTimeSeconds() + 300,
                        AllowWindows10Tls12: false,
                        PendingInvitationId: null,
                        PendingControllerName: null,
                        PendingControllerDeviceId: null,
                        PairedControllerName: null,
                        PairedControllerDeviceId: null));
                },
                UpgradeAsync: (origin, lanOpts, _) =>
                {
                    upgraded = true;
                    upgradedPort = lanOpts!.Port;
                    return Task.FromResult(new InstalledUnattendedSupport(
                        Guid.Parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),
                        SampleCompanionDeviceId,
                        origin,
                        AuthorityExecutablePath: @"C:\Program Files\JTS Terminal\Companion25\legacy\JTS.WindowsCompanion.AuthorityService.exe"));
                },
                AuthorizeFirewallPort: (_, port, _, _) => firewallPort = port,
                CreateDirectInvitationAsync: (host, port, allowTls12, _, _) =>
                    Task.FromResult(new DirectInvitationResult(
                        SampleDirectInvitationCode,
                        invitationId,
                        host,
                        port ?? 49872,
                        t0.ToUnixTimeSeconds() + 300,
                        allowTls12)));

            var window = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Installed,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198"],
                firewallConsentPromptOverride: static (_, _, _) => true,
                utcNowOverride: () => t0,
                serviceHooks: hooks);

            await window.TriggerRefreshStatusAsync();

            Assert.True(window.IsAmberUpgradeNoticeVisible);
            Assert.Equal("旧版服务 · 待升级", window.StatusPillLabel);
            Assert.Equal("49872", window.LanPortText);
            Assert.True(window.IsInstallLanDirectVisible);
            Assert.Equal("升级/应用直连配置并授权放行 49872 端口", window.InstallLanDirectLabel);
            Assert.Equal("升级后自动生成", window.DirectExpiryPillLabel);

            // Mode switcher remains usable when Installed!
            Assert.True(window.IsModeSwitchEnabled);
            window.SelectMode(lanDirect: false);
            Assert.False(window.IsLanDirectMode);
            window.SelectMode(lanDirect: true);
            Assert.True(window.IsLanDirectMode);

            // One-click upgrade to :49872
            await window.TriggerInstallOrUpgradeLanDirectAsync();

            Assert.True(upgraded);
            Assert.Equal(49872, upgradedPort);
            Assert.Equal(49872, firewallPort);
            Assert.False(window.IsAmberUpgradeNoticeVisible);
            Assert.Equal(SampleDirectInvitationCode, window.DirectInvitationCodeText);
            Assert.Equal("有效期 05:00", window.DirectExpiryPillLabel);
        });
    }

    [Fact]
    public void CountdownRegenerationIncomingApprovalRejectApproveAndRevokeAllWorkEndToEnd()
    {
        RunOnStaAsync(async () =>
        {
            var now = DateTimeOffset.FromUnixTimeSeconds(1_766_750_000);
            var invId = Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1");
            string? lastMintedHost = null;
            var lastMintedTls12 = false;
            Guid? approvedId = null;
            Guid? rejectedId = null;
            var revokeAllCalled = false;

            DirectManagementStatus currentDirect = new(
                DirectManagementStatus.Waiting,
                SampleCompanionDeviceId,
                Active: true,
                LanPort: 49872,
                InvitationId: invId,
                InvitationHost: "192.168.8.198",
                InvitationPort: 49872,
                InvitationExpiresAtUnixSeconds: now.ToUnixTimeSeconds() + 298,
                AllowWindows10Tls12: false,
                PendingInvitationId: null,
                PendingControllerName: null,
                PendingControllerDeviceId: null,
                PairedControllerName: null,
                PairedControllerDeviceId: null);

            var hooks = new SetupServiceHooks(
                StatusAsync: _ => Task.FromResult(new EnrollmentManagementStatus(
                    currentDirect.IsBound ? "bound" : "idle",
                    SampleCompanionDeviceId,
                    "https://192.168.8.198:49872/",
                    null,
                    null)),
                DirectStatusAsync: _ => Task.FromResult(currentDirect),
                CreateDirectInvitationAsync: (host, port, allowTls12, _, _) =>
                {
                    lastMintedHost = host;
                    lastMintedTls12 = allowTls12;
                    invId = Guid.NewGuid();
                    var exp = now.ToUnixTimeSeconds() + 300;
                    currentDirect = currentDirect with
                    {
                        State = DirectManagementStatus.Waiting,
                        InvitationId = invId,
                        InvitationHost = host,
                        InvitationPort = port ?? 49872,
                        InvitationExpiresAtUnixSeconds = exp,
                        AllowWindows10Tls12 = allowTls12,
                    };
                    return Task.FromResult(new DirectInvitationResult(
                        SampleDirectInvitationCode,
                        invId,
                        host,
                        port ?? 49872,
                        exp,
                        allowTls12));
                },
                ApproveDirectPairingAsync: (id, _) =>
                {
                    approvedId = id;
                    currentDirect = currentDirect with
                    {
                        State = DirectManagementStatus.Bound,
                        InvitationId = null,
                        InvitationExpiresAtUnixSeconds = null,
                        PendingInvitationId = null,
                        PendingControllerName = null,
                        PendingControllerDeviceId = null,
                        PairedControllerName = "MacBook Pro",
                        PairedControllerDeviceId = SampleMacDeviceId,
                    };
                    return Task.FromResult(currentDirect);
                },
                RejectDirectPairingAsync: (id, _) =>
                {
                    rejectedId = id;
                    currentDirect = currentDirect with
                    {
                        State = DirectManagementStatus.Idle,
                        InvitationId = null,
                        InvitationExpiresAtUnixSeconds = null,
                        PendingInvitationId = null,
                        PendingControllerName = null,
                        PendingControllerDeviceId = null,
                    };
                    return Task.FromResult(currentDirect);
                },
                RevokeAllAsync: _ =>
                {
                    revokeAllCalled = true;
                    currentDirect = currentDirect with
                    {
                        State = DirectManagementStatus.Idle,
                        PairedControllerName = null,
                        PairedControllerDeviceId = null,
                    };
                    return Task.FromResult(new EnrollmentManagementStatus(
                        "idle",
                        SampleCompanionDeviceId,
                        "https://192.168.8.198:49872/",
                        null,
                        null));
                });

            var window = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Installed,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198", "10.0.0.42"],
                utcNowOverride: () => now,
                serviceHooks: hooks);

            window.ApplyDirectStatusForPresentation(currentDirect);
            window.ApplyDirectInvitationForPresentation(new DirectInvitationResult(
                SampleDirectInvitationCode,
                invId,
                "192.168.8.198",
                49872,
                now.ToUnixTimeSeconds() + 298,
                AllowWindows10Tls12: false));

            Assert.Equal("有效期 04:58", window.DirectExpiryPillLabel);
            Assert.True(window.IsCopyDirectCodeEnabled);

            // Advance clock past expiration -> pill becomes 已过期 and Copy disables
            now = now.AddSeconds(305);
            window.SetClockForPresentation(() => now);
            Assert.Equal("已过期", window.DirectExpiryPillLabel);
            Assert.False(window.IsCopyDirectCodeEnabled);

            // Toggling Windows 10 TLS 1.2 checkbox or changing LAN IP regenerates with new host/flag
            window.SetAllowWindows10Tls12ForTesting(true);
            Assert.True(lastMintedTls12);
            Assert.Equal("192.168.8.198", lastMintedHost);
            Assert.Equal("有效期 05:00", window.DirectExpiryPillLabel);

            window.SetLanIpForTesting("10.0.0.42");
            Assert.Equal("10.0.0.42", lastMintedHost);

            // Incoming MacBook Pro pairing request displays approval card with 6-digit SAS code + compact hex fingerprint + tooltip
            currentDirect = currentDirect with
            {
                State = DirectManagementStatus.Pending,
                PendingInvitationId = invId,
                PendingControllerName = "MacBook Pro",
                PendingControllerDeviceId = SampleMacDeviceId,
                PendingSasCode = "560 673",
            };
            await window.TriggerRefreshStatusAsync();

            Assert.True(window.IsApprovalCardVisible);
            Assert.Equal("待批准 Mac 连接", window.StatusPillLabel);
            Assert.Equal("收到 Mac 直连配对请求：MacBook Pro", window.ApprovalHeaderLabel);
            Assert.True(window.IsApprovalSasVisible);
            Assert.Equal("560 673", window.ApprovalSasCodeText);
            Assert.Equal("核对码：560 673", window.ApprovalSasLabel);
            Assert.Equal("a3f9:c812:4b70 … e91d:04c2", window.ApprovalFingerprintLabel);
            Assert.Equal(SampleMacDeviceId, window.ApprovalFingerprintToolTip);
            Assert.True(window.IsApproveButtonEnabled);
            Assert.True(window.IsRejectButtonEnabled);

            // Reject incoming request
            await window.TriggerRejectDirectPairingAsync();
            Assert.Equal(invId, rejectedId);
            Assert.False(window.IsApprovalCardVisible);

            // New incoming request -> Approve -> Bound -> RevokeAllAsync
            await window.TriggerRegenerateDirectInvitationAsync();
            currentDirect = currentDirect with
            {
                State = DirectManagementStatus.Pending,
                PendingInvitationId = invId,
                PendingControllerName = "MacBook Pro",
                PendingControllerDeviceId = SampleMacDeviceId,
            };
            await window.TriggerRefreshStatusAsync();
            Assert.True(window.IsApprovalCardVisible);

            await window.TriggerApproveDirectPairingAsync();
            Assert.Equal(invId, approvedId);
            Assert.False(window.IsApprovalCardVisible);
            Assert.Equal("已绑定 Mac 设备", window.StatusPillLabel);
            Assert.Empty(window.DirectInvitationCodeText);
            Assert.True(window.IsRevokeButtonVisible);
            Assert.True(window.IsRevokeEnabled);
            Assert.Equal("撤销配对", window.RevokeButtonLabel);

            window.SetLanguage(SetupLanguage.English);
            Assert.Equal("Mac device paired", window.StatusPillLabel);
            Assert.Equal("Revoke Pairing", window.RevokeButtonLabel);

            await window.TriggerRevokeAsync();
            Assert.True(revokeAllCalled);
            Assert.False(window.IsRevokeEnabled);
            Assert.Equal("Service ready · Unpaired", window.StatusPillLabel);
        });
    }

    [Fact]
    public void SnapshotRendererProducesCrisp144DpiFullWindowPngsForDirectPairingStates()
    {
        var tempDir = Directory.CreateDirectory(
            Path.Combine(Path.GetTempPath(), "jts-direct-ui-snapshots-" + Guid.NewGuid().ToString("N"))).FullName;
        var artifactDir = Environment.GetEnvironmentVariable("JTS_ARTIFACT_SCREENSHOT_DIR");

        try
        {
            RunOnSta(() =>
            {
                var t0 = DateTimeOffset.FromUnixTimeSeconds(1_766_750_000);
                var invId = Guid.Parse("7c8f4a21-9b3e-4d12-8f10-2a5c7e9b03d1");
                var installedCfg = new InstalledCompanionConfiguration(
                    EnrollmentId: Guid.Parse("11111111-2222-4333-8444-555555555555"),
                    DeviceId: SampleCompanionDeviceId,
                    RelayOrigin: "https://192.168.8.198:49872/",
                    SchemaVersion: 2,
                    LanDirect: new LanDirectInstallationOptions(true, "0.0.0.0", 49872, false, []),
                    ProgramDirectory: @"C:\Program Files\JTS Terminal\Companion25\11111111222243338444555555555555",
                    DesktopServiceInstalled: true);

                var invitation = new DirectInvitationResult(
                    InvitationCode: SampleDirectInvitationCode,
                    InvitationId: invId,
                    Host: "192.168.8.198",
                    Port: 49872,
                    ExpiresAtUnixSeconds: t0.ToUnixTimeSeconds() + 298,
                    AllowWindows10Tls12: false);

                var waitingStatus = new DirectManagementStatus(
                    State: DirectManagementStatus.Waiting,
                    DeviceId: SampleCompanionDeviceId,
                    Active: true,
                    LanPort: 49872,
                    InvitationId: invId,
                    InvitationHost: "192.168.8.198",
                    InvitationPort: 49872,
                    InvitationExpiresAtUnixSeconds: t0.ToUnixTimeSeconds() + 298,
                    AllowWindows10Tls12: false,
                    PendingInvitationId: null,
                    PendingControllerName: null,
                    PendingControllerDeviceId: null,
                    PairedControllerName: null,
                    PairedControllerDeviceId: null);

                // 1. setup_direct_zh_code.png (ZH, installed :49872, code + countdown visible)
                var codeWindow = new SetupWindow(
                    bundleDirectory: @"C:\JTS\Bundle",
                    presence: CompanionInstallationPresence.Installed,
                    initialLanguage: SetupLanguage.Chinese,
                    lanIpsOverride: ["192.168.8.198"],
                    utcNowOverride: () => t0);
                codeWindow.ApplyDirectStatusForPresentation(waitingStatus, installedCfg);
                codeWindow.ApplyDirectInvitationForPresentation(invitation);

                var zhCodePath = Path.Combine(tempDir, "setup_direct_zh_code.png");
                SetupWindowSnapshotRenderer.RenderToPng(codeWindow, zhCodePath, width: 920, height: 680, dpi: 144);
                VerifyRenderedPng(zhCodePath, expectedPixelWidth: 1380, expectedPixelHeight: 1020);

                // 2. setup_direct_zh_approve.png (ZH, incoming "MacBook Pro" approval card with 6-digit SAS + both buttons)
                var pendingStatus = waitingStatus with
                {
                    State = DirectManagementStatus.Pending,
                    InvitationExpiresAtUnixSeconds = t0.ToUnixTimeSeconds() + 264,
                    PendingInvitationId = invId,
                    PendingControllerName = "MacBook Pro",
                    PendingControllerDeviceId = SampleMacDeviceId,
                    PendingSasCode = "560 673",
                };
                var pendingInvitation = invitation with
                {
                    ExpiresAtUnixSeconds = t0.ToUnixTimeSeconds() + 264,
                };

                codeWindow.ApplyDirectStatusForPresentation(pendingStatus, installedCfg);
                codeWindow.ApplyDirectInvitationForPresentation(pendingInvitation);

                var zhApprovePath = Path.Combine(tempDir, "setup_direct_zh_approve.png");
                SetupWindowSnapshotRenderer.RenderToPng(codeWindow, zhApprovePath, width: 920, height: 680, dpi: 144);
                VerifyRenderedPng(zhApprovePath, expectedPixelWidth: 1380, expectedPixelHeight: 1020);

                // 3. setup_direct_en_code.png (EN, code + approval card)
                codeWindow.SetLanguage(SetupLanguage.English);
                var enCodePath = Path.Combine(tempDir, "setup_direct_en_code.png");
                SetupWindowSnapshotRenderer.RenderToPng(codeWindow, enCodePath, width: 920, height: 680, dpi: 144);
                VerifyRenderedPng(enCodePath, expectedPixelWidth: 1380, expectedPixelHeight: 1020);

                // Additional layout sanity renders (legacy :8443 amber upgrade notice & absent install state)
                var legacyWindow = new SetupWindow(
                    bundleDirectory: @"C:\JTS\Bundle",
                    presence: CompanionInstallationPresence.Installed,
                    initialLanguage: SetupLanguage.Chinese,
                    lanIpsOverride: ["192.168.8.198"],
                    utcNowOverride: () => t0);
                legacyWindow.ApplyLegacyAuthorityForPresentation(new EnrollmentManagementStatus(
                    State: "idle",
                    DeviceId: SampleCompanionDeviceId,
                    RelayOrigin: "https://192.168.8.198:8443/",
                    InvitationId: null,
                    ErrorCode: null));
                var legacyPath = Path.Combine(tempDir, "setup_direct_zh_legacy.png");
                SetupWindowSnapshotRenderer.RenderToPng(legacyWindow, legacyPath, width: 920, height: 680, dpi: 144);
                VerifyRenderedPng(legacyPath, expectedPixelWidth: 1380, expectedPixelHeight: 1020);

                var scratchDir = Environment.GetEnvironmentVariable("JTS_SCRATCH_SCREENSHOT_DIR");
                if (!string.IsNullOrWhiteSpace(scratchDir))
                {
                    Directory.CreateDirectory(scratchDir);
                    File.Copy(legacyPath, Path.Combine(scratchDir, "setup_direct_zh_legacy.png"), overwrite: true);
                }

                if (!string.IsNullOrWhiteSpace(artifactDir))
                {
                    Directory.CreateDirectory(artifactDir);
                    File.Copy(zhCodePath, Path.Combine(artifactDir, "setup_direct_zh_code.png"), overwrite: true);
                    File.Copy(zhApprovePath, Path.Combine(artifactDir, "setup_direct_zh_approve.png"), overwrite: true);
                    File.Copy(enCodePath, Path.Combine(artifactDir, "setup_direct_en_code.png"), overwrite: true);
                }
            });
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }

    private static void VerifyRenderedPng(string path, int expectedPixelWidth, int expectedPixelHeight)
    {
        Assert.True(File.Exists(path));
        var bytes = File.ReadAllBytes(path);
        Assert.True(bytes.Length > 10_000, $"Expected rich rendered PNG (>10KB), got {bytes.Length} bytes.");
        Assert.Equal(new byte[] { 0x89, 0x50, 0x4E, 0x47 }, bytes[..4]);

        using var stream = new MemoryStream(bytes);
        var decoder = new PngBitmapDecoder(stream, BitmapCreateOptions.PreservePixelFormat, BitmapCacheOption.OnLoad);
        var frame = Assert.Single(decoder.Frames);
        Assert.Equal(expectedPixelWidth, frame.PixelWidth);
        Assert.Equal(expectedPixelHeight, frame.PixelHeight);
    }

    private static void RunOnSta(Action action)
    {
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            try
            {
                SynchronizationContext.SetSynchronizationContext(
                    new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
                action();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
            finally
            {
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        thread.Join();

        if (failure is not null)
            ExceptionDispatchInfo.Capture(failure).Throw();
    }

    private static void RunOnStaAsync(Func<Task> action)
    {
        RunOnSta(() =>
        {
            var frame = new DispatcherFrame();
            Exception? asyncFailure = null;
            _ = ExecuteAsync();
            Dispatcher.PushFrame(frame);
            if (asyncFailure is not null)
                ExceptionDispatchInfo.Capture(asyncFailure).Throw();

            async Task ExecuteAsync()
            {
                try
                {
                    await action();
                }
                catch (Exception ex)
                {
                    asyncFailure = ex;
                }
                finally
                {
                    frame.Continue = false;
                }
            }
        });
    }
}
