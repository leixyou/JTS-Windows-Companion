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
    public void ChineseLocalizationUsesAccurateZhongJiRelaySpellingAndExactBadges()
    {
        var zh = SetupLocalization.Chinese;
        Assert.Equal("JTS Windows Companion", zh.WindowTitle);
        Assert.Equal("连接此 Windows 电脑", zh.Heading);
        Assert.Equal("局域网无 RDP 直连 (端口 8443)", zh.LanDirectTab);
        Assert.Equal("外部中继服务器 (JTS Relay)", zh.ExternalRelayTab);
        Assert.Contains("中继", zh.ExternalRelayTab);
        Assert.DoesNotContain("中维", zh.ExternalRelayTab);

        Assert.Equal("未安装 · 待启用", zh.GetStatusBadge(SetupStatusBadgeKind.AbsentReady).Label);
        Assert.Equal("服务已就绪 · 待配对", zh.GetStatusBadge(SetupStatusBadgeKind.InstalledUnpaired).Label);
        Assert.Equal("已绑定 Mac 设备", zh.GetStatusBadge(SetupStatusBadgeKind.InstalledBound).Label);
        Assert.Equal("需本地检查", zh.GetStatusBadge(SetupStatusBadgeKind.NeedsReview).Label);
    }

    [Fact]
    public void LocalizedFailuresAndPresentationsPreserveSecurityAndStateContracts()
    {
        Assert.DoesNotContain("secret-token", EnrollmentFailure.FromCode("secret-token", SetupLanguage.Chinese));
        Assert.DoesNotContain("secret-token", EnrollmentFailure.FromCode("secret-token", SetupLanguage.English));

        var unknownZh = SetupFailure.From(new IOException("secret-user-path", new Exception("nested-secret")), SetupLanguage.Chinese);
        Assert.DoesNotContain("secret", unknownZh.Text);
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
    public void FirewallConsentDefaultsToExplicitNoAndCarriesFullRuleContractInBothLanguages()
    {
        Assert.Equal(MessageBoxResult.No, SetupWindow.DefaultFirewallConsentButton);

        const string authorityPath = @"C:\Program Files\JTS Terminal\Companion25\fixture\JTS.WindowsCompanion.AuthorityService.exe";
        foreach (var language in new[] { SetupLanguage.Chinese, SetupLanguage.English })
        {
            var prompt = LanDirectInput.BuildFirewallAuthorizationPrompt(8443, authorityPath, language);
            Assert.Contains(WindowsLanFirewallManager.DefaultRuleName, prompt);
            Assert.Contains("TCP 8443", prompt);
            Assert.Contains("Private", prompt);
            Assert.Contains("LocalSubnet", prompt);
            Assert.Contains(authorityPath, prompt);
        }
    }

    [Fact]
    public void SetupWindowReactsLiveToLanguageModePortAdvancedAndMaskedCodeInputs()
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
                8443,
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
            Assert.False(window.IsAdvancedExpanded);
            Assert.Equal("连接此 Windows 电脑", window.HeadingLabel);
            Assert.Equal("未安装 · 待启用", window.StatusPillLabel);
            Assert.Equal("外部中继服务器 (JTS Relay)", window.ExternalTabLabel);
            Assert.Equal("https://192.168.8.198:8443", window.LanUrlPreviewText);
            Assert.Equal("安装服务并授权放行 8443 端口", window.InstallLanDirectLabel);
            Assert.Equal("连接并绑定 Mac", window.ConnectButtonLabel);
            Assert.Equal('•', window.CodeMaskCharacter);
            Assert.True(window.IsCodeWatermarkVisible);
            Assert.False(window.IsConnectEnabled);
            Assert.False(window.IsRevokeEnabled);
            Assert.True(window.IsInstallLanDirectEnabled);

            // Dynamic port update
            window.SetLanPortForTesting("9443");
            Assert.Equal("https://192.168.8.198:9443", window.LanUrlPreviewText);
            Assert.Equal("安装服务并授权放行 9443 端口", window.InstallLanDirectLabel);

            // Live switch to English
            window.SetLanguage(SetupLanguage.English);
            Assert.Equal(SetupLanguage.English, window.CurrentLanguage);
            Assert.Equal("Connect this Windows computer", window.HeadingLabel);
            Assert.Equal("Not installed · Ready", window.StatusPillLabel);
            Assert.Equal("External Relay Server (JTS Relay)", window.ExternalTabLabel);
            Assert.Equal("Install & Authorize Port 9443", window.InstallLanDirectLabel);
            Assert.Equal("Connect & Pair Mac", window.ConnectButtonLabel);
            Assert.Equal("Revoke access", window.RevokeButtonLabel);

            // Collapsible Advanced SPKI section
            window.ToggleAdvancedOptions();
            Assert.True(window.IsAdvancedExpanded);
            window.ToggleAdvancedOptions();
            Assert.False(window.IsAdvancedExpanded);

            // Switch to External Relay tab
            window.SelectMode(lanDirect: false);
            Assert.False(window.IsLanDirectMode);
            Assert.False(window.IsInstallExternalEnabled);
            window.SetExternalRelayForTesting("http://insecure.example");
            Assert.False(window.IsInstallExternalEnabled);
            window.SetExternalRelayForTesting("https://relay.example.com:8443");
            Assert.True(window.IsInstallExternalEnabled);

            // Masked code entry enables primary CTA and hides watermark without echoing secret
            const string secretCode = "jts-pair://enroll?relay=https%3A%2F%2F192.168.8.198%3A9443&id=00000000-0000-4000-8000-000000000001&key=SECRETKEYDATA";
            window.SetCodeInputForTesting(secretCode);
            Assert.False(window.IsCodeWatermarkVisible);
            Assert.True(window.IsConnectEnabled);
            Assert.DoesNotContain("SECRETKEYDATA", window.FooterStatusFullText);

            window.SetCodeInputForTesting(string.Empty);
            Assert.True(window.IsCodeWatermarkVisible);
            Assert.False(window.IsConnectEnabled);
        });
    }

    [Fact]
    public void InstalledBoundStateDisplaysEmeraldBadgeAndPreservesLanCopyEndpoint()
    {
        RunOnSta(() =>
        {
            var window = new SetupWindow(
                bundleDirectory: @"C:\JTS\Bundle",
                presence: CompanionInstallationPresence.Installed,
                initialLanguage: SetupLanguage.Chinese,
                lanIpsOverride: ["192.168.8.198"]);

            window.SelectMode(lanDirect: false);
            var boundStatus = new EnrollmentManagementStatus(
                State: "bound",
                DeviceId: "9f4c82a1e7b03d56c41289ab01ef7723456789abcdef0123456789abcdef0123",
                RelayOrigin: "https://192.168.8.198:8443/",
                InvitationId: Guid.Parse("11111111-2222-4333-8444-555555555555"),
                ErrorCode: null);

            window.ApplyStatusForPresentation(boundStatus);

            Assert.True(window.IsLanDirectMode);
            Assert.Equal("已绑定 Mac 设备", window.StatusPillLabel);
            Assert.Equal("https://192.168.8.198:8443", window.LanUrlPreviewText);
            Assert.True(window.IsRevokeEnabled);
            Assert.False(window.IsConnectEnabled);
            Assert.Equal("吊销授权", window.RevokeButtonLabel);

            window.SetLanguage(SetupLanguage.English);
            Assert.Equal("Mac device paired", window.StatusPillLabel);
            Assert.Equal("Revoke access", window.RevokeButtonLabel);
        });
    }

    [Fact]
    public void SnapshotRendererProducesCrisp144DpiFullWindowPngsForAllKeyStates()
    {
        var tempDir = Directory.CreateDirectory(
            Path.Combine(Path.GetTempPath(), "jts-fluent-ui-snapshots-" + Guid.NewGuid().ToString("N"))).FullName;
        var artifactDir = Environment.GetEnvironmentVariable("JTS_ARTIFACT_SCREENSHOT_DIR");

        try
        {
            RunOnSta(() =>
            {
                var lanWindow = new SetupWindow(
                    bundleDirectory: @"C:\JTS\Bundle",
                    presence: CompanionInstallationPresence.Absent,
                    initialLanguage: SetupLanguage.Chinese,
                    lanIpsOverride: ["192.168.8.198"]);

                var zhLanPath = Path.Combine(tempDir, "setup_fluent_zh_lan.png");
                SetupWindowSnapshotRenderer.RenderToPng(lanWindow, zhLanPath, width: 920, height: 680, dpi: 144);
                VerifyRenderedPng(zhLanPath, expectedPixelWidth: 1380, expectedPixelHeight: 1020);

                lanWindow.SetLanguage(SetupLanguage.English);
                var enLanPath = Path.Combine(tempDir, "setup_fluent_en_lan.png");
                SetupWindowSnapshotRenderer.RenderToPng(lanWindow, enLanPath, width: 920, height: 680, dpi: 144);
                VerifyRenderedPng(enLanPath, expectedPixelWidth: 1380, expectedPixelHeight: 1020);

                var pairedWindow = new SetupWindow(
                    bundleDirectory: @"C:\JTS\Bundle",
                    presence: CompanionInstallationPresence.Installed,
                    initialLanguage: SetupLanguage.Chinese,
                    lanIpsOverride: ["192.168.8.198"]);
                pairedWindow.ApplyStatusForPresentation(new EnrollmentManagementStatus(
                    State: "bound",
                    DeviceId: "9f4c82a1e7b03d56c41289ab01ef7723456789abcdef0123456789abcdef0123",
                    RelayOrigin: "https://192.168.8.198:8443/",
                    InvitationId: Guid.Parse("11111111-2222-4333-8444-555555555555"),
                    ErrorCode: null));

                var zhPairedPath = Path.Combine(tempDir, "setup_fluent_zh_paired.png");
                SetupWindowSnapshotRenderer.RenderToPng(pairedWindow, zhPairedPath, width: 920, height: 680, dpi: 144);
                VerifyRenderedPng(zhPairedPath, expectedPixelWidth: 1380, expectedPixelHeight: 1020);

                if (!string.IsNullOrWhiteSpace(artifactDir))
                {
                    Directory.CreateDirectory(artifactDir);
                    File.Copy(zhLanPath, Path.Combine(artifactDir, "setup_fluent_zh_lan.png"), overwrite: true);
                    File.Copy(enLanPath, Path.Combine(artifactDir, "setup_fluent_en_lan.png"), overwrite: true);
                    File.Copy(zhPairedPath, Path.Combine(artifactDir, "setup_fluent_zh_paired.png"), overwrite: true);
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
}
