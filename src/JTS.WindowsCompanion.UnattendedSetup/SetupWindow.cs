using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed partial class SetupWindow : Window
{
    internal const MessageBoxResult DefaultFirewallConsentButton = MessageBoxResult.No;

    private enum FooterEventKind
    {
        DefaultPresenceOrStatus,
        CopiedLanUrl,
        CopiedDeviceInfo,
        LanInstalledSuccess,
        EnrollmentError,
        SetupError,
        ServiceTimeout,
    }

    private readonly string _bundleDirectory;
    private readonly IReadOnlyList<string>? _lanIpsOverride;
    private readonly Func<int, string, SetupLanguage, bool>? _firewallConsentPromptOverride;
    private readonly CancellationTokenSource _closed = new();
    private readonly DispatcherTimer _poll;
    private readonly DispatcherTimer _copyUrlResetTimer;
    private readonly DispatcherTimer _copyInfoResetTimer;

    private CompanionInstallationPresence _presence;
    private SetupLanguage _language;
    private bool _isLanDirectMode = true;
    private bool _advancedExpanded;
    private EnrollmentManagementStatus? _lastStatus;
    private InstalledUnattendedSupport? _lastInstalled;
    private FooterEventKind _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
    private string? _lastCopiedUrl;
    private string? _lastInstalledLanUrl;
    private int _lastInstalledLanPort = LanDirectInput.DefaultPort;
    private string? _lastEnrollmentErrorCode;
    private Exception? _lastSetupError;
    private bool _copyUrlFeedbackActive;
    private bool _copyInfoFeedbackActive;
    private bool _busy;
    private bool _backgroundPoll;
    private bool _installing;
    private bool _cleanedUp;

    internal int ExitCode { get; private set; }
    internal SetupLanguage CurrentLanguage => _language;
    internal bool IsLanDirectMode => _isLanDirectMode;
    internal bool IsAdvancedExpanded => _advancedExpanded;
    internal string StatusPillLabel => _statusPillText.Text;
    internal string HeadingLabel => _headingText.Text;
    internal string LanTabLabel => _lanModeTabText.Text;
    internal string ExternalTabLabel => _externalModeTabText.Text;
    internal string LanUrlPreviewText => _lanUrlPreviewBox.Text;
    internal string InstallLanDirectLabel => _installLanDirectButtonText.Text;
    internal string ConnectButtonLabel => _connectButtonText.Text;
    internal string RevokeButtonLabel => _revokeButtonText.Text;
    internal string FooterStatusFullText => _footerStatusPrefixRun.Text + _footerStatusDetailRun.Text;
    internal bool IsConnectEnabled => _connectButton.IsEnabled;
    internal bool IsRevokeEnabled => _revokeButton.IsEnabled;
    internal bool IsInstallLanDirectEnabled => _installLanDirectButton.IsEnabled;
    internal bool IsInstallExternalEnabled => _installExternalButton.IsEnabled;
    internal char CodeMaskCharacter => _codeBox.PasswordChar;
    internal bool IsCodeWatermarkVisible => _codeWatermarkText.Visibility == Visibility.Visible;

    internal SetupWindow(
        string bundleDirectory,
        CompanionInstallationPresence presence,
        SetupLanguage? initialLanguage = null,
        IReadOnlyList<string>? lanIpsOverride = null,
        Func<int, string, SetupLanguage, bool>? firewallConsentPromptOverride = null)
    {
        _bundleDirectory = bundleDirectory;
        _presence = presence;
        _language = initialLanguage ?? SetupLocalization.DetectDefaultLanguage();
        _lanIpsOverride = lanIpsOverride;
        _firewallConsentPromptOverride = firewallConsentPromptOverride;

        _poll = new DispatcherTimer(TimeSpan.FromSeconds(2), DispatcherPriority.Background, OnPollTick, Dispatcher);
        _poll.Stop();

        _copyUrlResetTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(1500), DispatcherPriority.Normal, (sender, _) =>
        {
            ((DispatcherTimer?)sender)?.Stop();
            _copyUrlFeedbackActive = false;
            RefreshLocalizedText();
        }, Dispatcher);
        _copyUrlResetTimer.Stop();

        _copyInfoResetTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(1500), DispatcherPriority.Normal, (sender, _) =>
        {
            ((DispatcherTimer?)sender)?.Stop();
            _copyInfoFeedbackActive = false;
            RefreshLocalizedText();
        }, Dispatcher);
        _copyInfoResetTimer.Stop();

        InitializeLayout();
        PopulateLanIpAddresses();

        _lanIpCombo.SelectionChanged += (_, _) =>
        {
            if (_lanIpCombo.SelectedItem is string selectedIp)
                _lanIpCombo.Text = selectedIp;
            UpdateLanUrlPreview();
            RefreshLocalizedText();
            UpdateAvailability();
        };
        _lanIpCombo.AddHandler(System.Windows.Controls.Primitives.TextBoxBase.TextChangedEvent, new TextChangedEventHandler((_, _) =>
        {
            UpdateLanUrlPreview();
            RefreshLocalizedText();
            UpdateAvailability();
        }));
        _lanPortBox.TextChanged += (_, _) =>
        {
            UpdateLanUrlPreview();
            RefreshLocalizedText();
            UpdateAvailability();
        };
        _lanControllerSpkiBox.TextChanged += (_, _) =>
        {
            _lanControllerSpkiWatermark.Visibility = string.IsNullOrEmpty(_lanControllerSpkiBox.Text)
                ? Visibility.Visible
                : Visibility.Collapsed;
            UpdateAvailability();
        };
        _relayBox.TextChanged += (_, _) =>
        {
            _relayWatermark.Visibility = string.IsNullOrEmpty(_relayBox.Text)
                ? Visibility.Visible
                : Visibility.Collapsed;
            UpdateAvailability();
        };
        _codeBox.PasswordChanged += (_, _) =>
        {
            _codeWatermarkText.Visibility = _codeBox.Password.Length == 0
                ? Visibility.Visible
                : Visibility.Collapsed;
            UpdateAvailability();
        };

        _refreshLanIpsButton.Click += (_, _) =>
        {
            PopulateLanIpAddresses();
            RefreshLocalizedText();
            UpdateAvailability();
        };
        _copyLanUrlButton.Click += (_, _) => CopyLanUrlToClipboard();
        _pasteCodeButton.Click += (_, _) => PasteCodeFromClipboard();
        _installLanDirectButton.Click += async (_, _) => await InstallLanDirectOnlyAsync();
        _installExternalButton.Click += async (_, _) => await InstallOnlyAsync();
        _connectButton.Click += async (_, _) => await ConnectAsync();
        _revokeButton.Click += async (_, _) => await RevokeAsync();
        _closeButton.Click += (_, _) => Close();

        Closing += (_, args) =>
        {
            if (_installing)
            {
                args.Cancel = true;
                return;
            }
            CleanupResources();
        };
        Closed += (_, _) => CleanupResources();
        ContentRendered += async (_, _) =>
        {
            _codeBox.Focus();
            _poll.Start();
            await RefreshStatusAsync();
        };

        UpdateLanUrlPreview();
        RefreshLocalizedText();
        UpdateAvailability();
    }

    internal void SetLanguage(SetupLanguage language)
    {
        if (_language == language)
        {
            RefreshLocalizedText();
            return;
        }
        _language = language;
        RefreshLocalizedText();
        UpdateAvailability();
    }

    internal void SelectMode(bool lanDirect) => SetMode(lanDirect);

    internal void ToggleAdvancedOptions() => SetAdvancedExpanded(!_advancedExpanded);

    internal void SetCodeInputForTesting(string code) => _codeBox.Password = code;

    internal void SetLanPortForTesting(string portText) => _lanPortBox.Text = portText;

    internal void SetExternalRelayForTesting(string relayText) => _relayBox.Text = relayText;

    internal void ApplyStatusForPresentation(EnrollmentManagementStatus status) => ApplyStatus(status);

    private void SetMode(bool lanDirect)
    {
        _isLanDirectMode = lanDirect;
        if (_footerEvent is FooterEventKind.CopiedLanUrl or FooterEventKind.CopiedDeviceInfo)
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
        RefreshLocalizedText();
        UpdateAvailability();
    }

    private void SetAdvancedExpanded(bool expanded)
    {
        _advancedExpanded = expanded;
        _advancedSpkiContainer.Visibility = expanded ? Visibility.Visible : Visibility.Collapsed;
        _advancedChevronHost.Content = CreateChevronIcon(BrushHex("#475569"), expanded);
    }

    private void PopulateLanIpAddresses()
    {
        var current = _lanIpCombo.Text;
        var detected = _lanIpsOverride ?? LanDirectInput.DetectLocalPrivateLanIpv4Addresses();
        _lanIpCombo.Items.Clear();
        foreach (var ip in detected)
            _lanIpCombo.Items.Add(ip);
        if (_lanIpCombo.Items.Count == 0)
            _lanIpCombo.Items.Add("127.0.0.1");

        if (!string.IsNullOrWhiteSpace(current) && _lanIpCombo.Items.Contains(current))
        {
            _lanIpCombo.SelectedItem = current;
            _lanIpCombo.Text = current;
        }
        else
        {
            _lanIpCombo.SelectedIndex = 0;
            _lanIpCombo.Text = (string)_lanIpCombo.Items[0]!;
        }

        UpdateLanUrlPreview();
    }

    private void UpdateLanUrlPreview()
    {
        if (_presence == CompanionInstallationPresence.Installed
            && _lastStatus is not null
            && Uri.TryCreate(_lastStatus.RelayOrigin, UriKind.Absolute, out var activeUri)
            && IPAddress.TryParse(activeUri.Host, out var activeIp)
            && LanSubnetPolicy.IsPrivateLanOrLoopback(activeIp)
            && activeUri.Port is >= 1024 and <= 65535)
        {
            _lanUrlPreviewBox.Text = activeUri.GetLeftPart(UriPartial.Authority);
            return;
        }

        if (LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPortBox.Text, out var displayUrl, out _, out _))
            _lanUrlPreviewBox.Text = displayUrl;
        else
            _lanUrlPreviewBox.Text = string.Empty;
    }

    private int GetEffectiveDisplayPort()
        => LanDirectInput.TryParsePort(_lanPortBox.Text, out var port) ? port : LanDirectInput.DefaultPort;

    private void CopyLanUrlToClipboard()
    {
        var url = _lanUrlPreviewBox.Text;
        if (string.IsNullOrWhiteSpace(url))
            return;

        try
        {
            Clipboard.SetText(url);
        }
        catch
        {
            // Clipboard contention in terminal services should not crash elevated UI.
        }

        _lastCopiedUrl = url;
        _footerEvent = FooterEventKind.CopiedLanUrl;
        _copyUrlFeedbackActive = true;
        _copyUrlResetTimer.Stop();
        _copyUrlResetTimer.Start();
        RefreshLocalizedText();
    }

    private void CopyInstalledInfoToClipboard()
    {
        var deviceId = _lastStatus?.DeviceId ?? _lastInstalled?.DeviceId;
        var relayOrigin = _lastStatus?.RelayOrigin ?? _lastInstalled?.RelayOrigin;
        if (string.IsNullOrWhiteSpace(deviceId) && string.IsNullOrWhiteSpace(relayOrigin))
            return;

        var payload = $"Device ID: {deviceId}\r\nRelay: {relayOrigin}";
        try
        {
            Clipboard.SetText(payload);
        }
        catch
        {
            // Ignore clipboard lock contention.
        }

        _footerEvent = FooterEventKind.CopiedDeviceInfo;
        _copyInfoFeedbackActive = true;
        _copyInfoResetTimer.Stop();
        _copyInfoResetTimer.Start();
        RefreshLocalizedText();
    }

    private void PasteCodeFromClipboard()
    {
        if (!_codeBox.IsEnabled)
            return;

        string? raw;
        try
        {
            raw = Clipboard.ContainsText() ? Clipboard.GetText() : null;
        }
        catch
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(raw))
            return;

        var cleaned = raw.Replace("\0", string.Empty, StringComparison.Ordinal).Trim();
        if (cleaned.Length > EnrollmentCodeInput.MaximumCharacters)
            cleaned = cleaned[..EnrollmentCodeInput.MaximumCharacters];

        _codeBox.Password = cleaned;
        _codeBox.Focus();
    }

    internal bool TryPromptFirewallConsent(int port, string authorityExecutablePath, out DateTimeOffset approvedAtUtc)
    {
        approvedAtUtc = default;
        bool approved;
        if (_firewallConsentPromptOverride is not null)
        {
            approved = _firewallConsentPromptOverride(port, authorityExecutablePath, _language);
        }
        else
        {
            var prompt = LanDirectInput.BuildFirewallAuthorizationPrompt(port, authorityExecutablePath, _language);
            var caption = SetupLocalization.Get(_language).FormatFirewallDialogTitle(port);
            var result = MessageBox.Show(
                this,
                prompt,
                caption,
                MessageBoxButton.YesNo,
                MessageBoxImage.Warning,
                DefaultFirewallConsentButton); // Explicit default-No!
            approved = result == MessageBoxResult.Yes;
        }

        if (!approved)
            return false;

        approvedAtUtc = DateTimeOffset.UtcNow;
        return true;
    }

    private async Task ConnectAsync()
    {
        if (!_connectButton.IsEnabled)
            return;

        SetBusy(true);
        try
        {
            var code = _codeBox.Password.Trim();
            if (_isLanDirectMode)
            {
                await ConnectLanDirectAsync(code);
            }
            else
            {
                ApplyStatus(await EnrollmentEntryWorkflow.EnrollAsync(
                    code,
                    _presence,
                    InstallAsync,
                    WindowsEnrollmentManagementClient.EnrollAsync,
                    _closed.Token));
            }

            if (!_cleanedUp)
                _codeBox.Clear();
        }
        catch (Exception error)
        {
            ShowFailure(error);
        }
        finally
        {
            if (!_cleanedUp)
                SetBusy(false);
        }
    }

    private async Task ConnectLanDirectAsync(string code)
    {
        var codeOrigin = EnrollmentCodeInspector.GetRelayOrigin(code);
        if (_presence == CompanionInstallationPresence.Absent)
        {
            if (!LanDirectInput.TryParsePort(_lanPortBox.Text, out var configuredPort))
                throw new LanRelayException("LAN_FIREWALL_PORT_INVALID", 400);
            if (codeOrigin.Port != configuredPort)
                throw new LanRelayException("LAN_FIREWALL_PORT_MISMATCH", 400);
            if (!IPAddress.TryParse(codeOrigin.Host, out var codeIp) || !LanSubnetPolicy.IsPrivateLanOrLoopback(codeIp))
                throw new LanRelayException("LAN_ORIGIN_MISMATCH", 400);

            var admittedSpkis = LanDirectInput.ParseAdmittedControllerSpkis(_lanControllerSpkiBox.Text);
            var lanOptions = LanDirectInput.BuildOptions(configuredPort, admittedSpkis);
            var plannedEnrollmentId = Guid.NewGuid();
            var plannedAuthorityPath = WindowsUnattendedInstaller.GetInstalledAuthorityExecutablePath(plannedEnrollmentId);

            if (!TryPromptFirewallConsent(configuredPort, plannedAuthorityPath, out var approvedAtUtc))
                throw new OperationCanceledException("INSTALL_LOCAL_CONSENT_DECLINED");

            ApplyStatus(await EnrollmentEntryWorkflow.EnrollAsync(
                code,
                _presence,
                async origin =>
                {
                    var installed = await InstallCoreAsync(origin, lanOptions, plannedEnrollmentId);
                    var authorityExe = installed.AuthorityExecutablePath ?? plannedAuthorityPath;
                    _ = LanDirectInput.AuthorizeAndOpenFirewallPort(
                        authorityExe,
                        configuredPort,
                        approvedAtUtc,
                        "Interactive Windows administrator approved LAN Direct firewall rule in Setup UI");
                },
                WindowsEnrollmentManagementClient.EnrollAsync,
                _closed.Token));
            return;
        }

        if (_presence == CompanionInstallationPresence.Installed)
        {
            LanDirectInput.ValidatePort(codeOrigin.Port);
            if (WindowsUnattendedInstaller.TryReadInstalledAuthorityExecutablePath(out var installedAuthorityExe))
            {
                var firewallManager = new WindowsLanFirewallManager();
                var currentRule = firewallManager.QueryPortStatus(installedAuthorityExe, codeOrigin.Port);
                if (!currentRule.IsCompliant)
                {
                    if (!TryPromptFirewallConsent(codeOrigin.Port, installedAuthorityExe, out var approvedAtUtc))
                        throw new OperationCanceledException("INSTALL_LOCAL_CONSENT_DECLINED");

                    _ = LanDirectInput.AuthorizeAndOpenFirewallPort(
                        installedAuthorityExe,
                        codeOrigin.Port,
                        approvedAtUtc,
                        "Interactive Windows administrator approved LAN Direct firewall rule in Setup UI");
                }
            }
        }

        ApplyStatus(await EnrollmentEntryWorkflow.EnrollAsync(
            code,
            _presence,
            InstallAsync,
            WindowsEnrollmentManagementClient.EnrollAsync,
            _closed.Token));
    }

    private async Task InstallOnlyAsync()
    {
        if (!_installExternalButton.IsEnabled || !RelayOriginInput.TryNormalize(_relayBox.Text, out var origin))
            return;

        SetBusy(true);
        try
        {
            await InstallAsync(origin);
            await ReadStatusAsync();
        }
        catch (Exception error)
        {
            ShowFailure(error);
        }
        finally
        {
            if (!_cleanedUp)
                SetBusy(false);
        }
    }

    private async Task InstallLanDirectOnlyAsync()
    {
        if (!_installLanDirectButton.IsEnabled)
            return;

        SetBusy(true);
        try
        {
            if (!LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPortBox.Text, out var displayUrl, out var origin, out var port))
                throw new LanRelayException("LAN_FIREWALL_PORT_INVALID", 400);

            var admittedSpkis = LanDirectInput.ParseAdmittedControllerSpkis(_lanControllerSpkiBox.Text);
            var lanOptions = LanDirectInput.BuildOptions(port, admittedSpkis);
            var plannedEnrollmentId = Guid.NewGuid();
            var plannedAuthorityPath = WindowsUnattendedInstaller.GetInstalledAuthorityExecutablePath(plannedEnrollmentId);

            if (!TryPromptFirewallConsent(port, plannedAuthorityPath, out var approvedAtUtc))
                throw new OperationCanceledException("INSTALL_LOCAL_CONSENT_DECLINED");

            var installed = await InstallCoreAsync(origin, lanOptions, plannedEnrollmentId);
            var authorityExe = installed.AuthorityExecutablePath ?? plannedAuthorityPath;
            _ = LanDirectInput.AuthorizeAndOpenFirewallPort(
                authorityExe,
                port,
                approvedAtUtc,
                "Interactive Windows administrator approved LAN Direct firewall rule in Setup UI");

            await ReadStatusAsync();
            _lastInstalledLanUrl = displayUrl;
            _lastInstalledLanPort = port;
            _footerEvent = FooterEventKind.LanInstalledSuccess;
            RefreshLocalizedText();
        }
        catch (Exception error)
        {
            ShowFailure(error);
        }
        finally
        {
            if (!_cleanedUp)
                SetBusy(false);
        }
    }

    private async Task InstallAsync(string origin)
        => _ = await InstallCoreAsync(origin, lanOptions: null, plannedEnrollmentId: null);

    private async Task<InstalledUnattendedSupport> InstallCoreAsync(
        string origin,
        LanDirectInstallationOptions? lanOptions,
        Guid? plannedEnrollmentId)
    {
        _installing = true;
        _closeButton.IsEnabled = false;
        _closeCaptionButton.IsEnabled = false;
        RefreshLocalizedText();
        try
        {
            // Keep the native pre-await launch on the UI thread. Closing must not interrupt an installation transaction.
            var installed = await WindowsUnattendedInstaller.InstallWithConsentAsync(
                _bundleDirectory,
                origin,
                lanOptions,
                plannedEnrollmentId);
            _presence = CompanionInstallationPresence.Installed;
            _lastInstalled = installed;
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
            RefreshLocalizedText();
            return installed;
        }
        catch
        {
            _presence = CompanionInstallationPresence.NeedsReview;
            ExitCode = 1;
            throw;
        }
        finally
        {
            _installing = false;
            _closeButton.IsEnabled = true;
            _closeCaptionButton.IsEnabled = true;
            RefreshLocalizedText();
        }
    }

    private async Task RevokeAsync()
    {
        if (!_revokeButton.IsEnabled || _lastStatus?.InvitationId is not Guid invitation)
            return;

        SetBusy(true);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            ApplyStatus(await WindowsEnrollmentManagementClient.RevokeAsync(invitation, deadline.Token));
        }
        catch (Exception error)
        {
            ShowFailure(error);
        }
        finally
        {
            if (!_cleanedUp)
                SetBusy(false);
        }
    }

    private async void OnPollTick(object? sender, EventArgs args)
        => await RefreshStatusAsync();

    private async Task RefreshStatusAsync()
    {
        if (_busy || _presence != CompanionInstallationPresence.Installed || _closed.IsCancellationRequested)
            return;

        SetBusy(true, backgroundPoll: true);
        try
        {
            await ReadStatusAsync();
        }
        catch (Exception error)
        {
            ShowFailure(error);
        }
        finally
        {
            if (!_cleanedUp)
                SetBusy(false);
        }
    }

    private async Task ReadStatusAsync()
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        ApplyStatus(await WindowsEnrollmentManagementClient.StatusAsync(deadline.Token));
    }

    private void ApplyStatus(EnrollmentManagementStatus status)
    {
        if (_closed.IsCancellationRequested)
            return;

        _lastStatus = status;
        _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
        _lastEnrollmentErrorCode = null;
        _lastSetupError = null;

        if (Uri.TryCreate(status.RelayOrigin, UriKind.Absolute, out var activeUri))
        {
            if (IPAddress.TryParse(activeUri.Host, out var activeIp)
                && LanSubnetPolicy.IsPrivateLanOrLoopback(activeIp)
                && activeUri.Port is >= 1024 and <= 65535)
            {
                _isLanDirectMode = true;
                var hostIp = activeIp.ToString();
                if (!_lanIpCombo.Items.Contains(hostIp))
                    _lanIpCombo.Items.Insert(0, hostIp);
                _lanIpCombo.SelectedItem = hostIp;
                _lanIpCombo.Text = hostIp;
                _lanPortBox.Text = activeUri.Port.ToString(System.Globalization.CultureInfo.InvariantCulture);
                _lanUrlPreviewBox.Text = activeUri.GetLeftPart(UriPartial.Authority);
            }
            else
            {
                _isLanDirectMode = false;
                _relayBox.Text = activeUri.AbsoluteUri;
            }
        }

        RefreshLocalizedText();
        UpdateAvailability();
    }

    private void ShowFailure(Exception error)
    {
        if (_closed.IsCancellationRequested)
            return;

        if (error is EnrollmentException enrollment)
        {
            _lastEnrollmentErrorCode = enrollment.Code;
            _footerEvent = FooterEventKind.EnrollmentError;
        }
        else if (error is LanRelayException lan)
        {
            _lastSetupError = new InvalidOperationException(LanDirectInput.SafeErrorCode(lan.Code));
            _footerEvent = FooterEventKind.SetupError;
        }
        else if (error is OperationCanceledException && error.Message != "INSTALL_LOCAL_CONSENT_DECLINED")
        {
            _footerEvent = FooterEventKind.ServiceTimeout;
        }
        else
        {
            _lastSetupError = error;
            _footerEvent = FooterEventKind.SetupError;
        }

        RefreshLocalizedText();
        UpdateAvailability();
    }

    private void SetBusy(bool busy, bool backgroundPoll = false)
    {
        _busy = busy;
        _backgroundPoll = busy && backgroundPoll;
        _busyProgressBar.Visibility = busy && !backgroundPoll ? Visibility.Visible : Visibility.Collapsed;
        UpdateAvailability();
    }

    private SetupStatusBadgeKind ResolveBadgeKind()
    {
        if (_installing)
            return SetupStatusBadgeKind.InstalledInstalling;
        if (_presence == CompanionInstallationPresence.NeedsReview)
            return SetupStatusBadgeKind.NeedsReview;
        if (_presence == CompanionInstallationPresence.Absent)
            return SetupStatusBadgeKind.AbsentReady;

        return _lastStatus?.State switch
        {
            "bound" => SetupStatusBadgeKind.InstalledBound,
            "pending" or "claimed" or "committing" or "revoking" => SetupStatusBadgeKind.InstalledInProgress,
            "idle" or "cancelled" or "revoked" or "expired" => SetupStatusBadgeKind.InstalledUnpaired,
            "faulted" => SetupStatusBadgeKind.NeedsReview,
            null => SetupStatusBadgeKind.InstalledInProgress,
            _ => SetupStatusBadgeKind.NeedsReview,
        };
    }

    private void RefreshLocalizedText()
    {
        var loc = SetupLocalization.Get(_language);
        Title = loc.WindowTitle;
        _windowTitleText.Text = loc.WindowTitle;
        _headingText.Text = loc.Heading;
        _subtitleText.Text = loc.Subtitle;

        // Status Pill Badge
        var badge = loc.GetStatusBadge(ResolveBadgeKind());
        _statusPillBorder.Background = BrushHex(badge.BackgroundHex);
        _statusPillBorder.BorderBrush = BrushHex(badge.BorderHex);
        _statusPillDot.Fill = BrushHex(badge.DotHex);
        _statusPillText.Foreground = BrushHex(badge.TextHex);
        _statusPillText.Text = badge.Label;

        // Language Segmented Pill
        ApplyLanguageSegmentVisuals();

        // 2-Tab Mode Switcher
        _lanModeTabText.Text = loc.LanDirectTab;
        _externalModeTabText.Text = loc.ExternalRelayTab;
        ApplyModeTabVisuals();

        // Card 1
        _card1TitleText.Text = _isLanDirectMode ? loc.LanCardTitle : loc.ExternalCardTitle;
        _lanCardContent.Visibility = _isLanDirectMode ? Visibility.Visible : Visibility.Collapsed;
        _externalCardContent.Visibility = _isLanDirectMode ? Visibility.Collapsed : Visibility.Visible;

        // Installed Info Banner inside Card 1
        var isInstalled = _presence == CompanionInstallationPresence.Installed;
        _installedBannerBorder.Visibility = isInstalled ? Visibility.Visible : Visibility.Collapsed;
        if (isInstalled)
        {
            var isBound = _lastStatus?.State == "bound";
            _installedBannerBorder.Background = BrushHex(isBound ? "#ECFDF5" : "#EFF6FF");
            _installedBannerBorder.BorderBrush = BrushHex(isBound ? "#A7F3D0" : "#BFDBFE");

            var deviceId = _lastStatus?.DeviceId ?? _lastInstalled?.DeviceId ?? "—";
            var relayOrigin = _lastStatus?.RelayOrigin ?? _lastInstalled?.RelayOrigin ?? "—";
            var compactId = deviceId.Length > 24 ? deviceId[..12] + "…" + deviceId[^8..] : deviceId;
            _installedDeviceText.Inlines.Clear();
            _installedDeviceText.Inlines.Add(new System.Windows.Documents.Run("Device ID: ")
            {
                FontWeight = FontWeights.SemiBold,
                Foreground = BrushHex("#334155"),
            });
            _installedDeviceText.Inlines.Add(new System.Windows.Documents.Run(compactId)
            {
                FontFamily = MonoFontFamily,
                Foreground = BrushHex("#0F172A"),
            });
            _installedDeviceText.Inlines.Add(new System.Windows.Documents.Run("   ·   Relay Origin: ")
            {
                FontWeight = FontWeights.SemiBold,
                Foreground = BrushHex("#334155"),
            });
            _installedDeviceText.Inlines.Add(new System.Windows.Documents.Run(relayOrigin)
            {
                FontFamily = MonoFontFamily,
                Foreground = BrushHex("#0F172A"),
            });
            _installedDeviceText.ToolTip = $"Device ID: {deviceId}\nRelay Origin: {relayOrigin}";
            _copyInfoButtonText.Text = _copyInfoFeedbackActive ? loc.CopiedFeedback : loc.CopyInfoButton;
            _copyInfoButton.Foreground = BrushHex(_copyInfoFeedbackActive ? "#047857" : "#0F172A");
        }

        // LAN Direct fields
        _lanIpLabelText.Text = loc.LanIpLabel;
        _refreshButtonText.Text = loc.RefreshButton;
        _lanPortLabelText.Text = loc.LanPortLabel;
        _lanUrlLabelText.Text = loc.LanUrlLabel;
        _copyUrlButtonText.Text = _copyUrlFeedbackActive ? loc.CopiedFeedback : loc.CopyUrlButton;
        _copyLanUrlButton.Foreground = BrushHex(_copyUrlFeedbackActive ? "#047857" : "#0F172A");
        _copyUrlIconHost.Visibility = _copyUrlFeedbackActive ? Visibility.Collapsed : Visibility.Visible;
        _advancedToggleText.Text = loc.AdvancedToggleLabel;
        _lanControllerSpkiWatermark.Text = loc.AdvancedSpkiPlaceholder;
        _lanControllerSpkiWatermark.Visibility = string.IsNullOrEmpty(_lanControllerSpkiBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
        _installLanDirectButtonText.Text = loc.FormatInstallLanDirectButton(GetEffectiveDisplayPort());
        _lanFirewallCaptionText.Text = loc.LanFirewallCaption;

        // External Relay fields
        _externalUrlLabelText.Text = loc.ExternalUrlLabel;
        _relayWatermark.Text = loc.ExternalUrlPlaceholder;
        _relayWatermark.Visibility = string.IsNullOrEmpty(_relayBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
        _installExternalButtonText.Text = loc.InstallExternalOnlyButton;
        _externalSkipHintText.Text = loc.ExternalSkipHint;

        // Card 2
        _card2TitleText.Text = loc.Step2CardTitle;
        _card2CodeLabelText.Text = loc.Step2CodeLabel;
        var previewForPlaceholder = _isLanDirectMode && !string.IsNullOrWhiteSpace(_lanUrlPreviewBox.Text)
            ? _lanUrlPreviewBox.Text
            : null;
        _codeWatermarkText.Text = loc.FormatCodePlaceholder(previewForPlaceholder);
        _codeWatermarkText.Visibility = _codeBox.Password.Length == 0
            ? Visibility.Visible
            : Visibility.Collapsed;
        _pasteButtonText.Text = loc.PasteButton;

        // Footer Buttons
        var isPendingState = _lastStatus?.State is "pending" or "claimed" or "committing";
        _revokeButtonText.Text = isPendingState ? loc.CancelPairingButton : loc.RevokeButton;
        _connectButtonText.Text = loc.ConnectPrimaryButton;
        _closeButtonText.Text = loc.CloseButton;

        // Footer Status & Detail Message
        ApplyFooterStatusMessage(loc);
    }

    private void ApplyLanguageSegmentVisuals()
    {
        var zhSelected = _language == SetupLanguage.Chinese;
        _langZhSegment.Background = zhSelected ? BrushHex("#FFFFFF") : Brushes.Transparent;
        _langZhSegment.Effect = zhSelected ? CreatePillElevationShadow() : null;
        _langZhText.Foreground = BrushHex(zhSelected ? "#0F172A" : "#475569");
        _langZhText.FontWeight = zhSelected ? FontWeights.SemiBold : FontWeights.Medium;

        _langEnSegment.Background = !zhSelected ? BrushHex("#FFFFFF") : Brushes.Transparent;
        _langEnSegment.Effect = !zhSelected ? CreatePillElevationShadow() : null;
        _langEnText.Foreground = BrushHex(!zhSelected ? "#0F172A" : "#475569");
        _langEnText.FontWeight = !zhSelected ? FontWeights.SemiBold : FontWeights.Medium;
    }

    private void ApplyModeTabVisuals()
    {
        var lanActive = _isLanDirectMode;

        _lanModeTabBorder.Background = lanActive ? BrushHex("#FFFFFF") : Brushes.Transparent;
        _lanModeTabBorder.Effect = lanActive ? CreatePillElevationShadow() : null;
        _lanModeTabText.Foreground = BrushHex(lanActive ? "#0F172A" : "#475569");
        _lanModeTabText.FontWeight = lanActive ? FontWeights.SemiBold : FontWeights.Medium;
        _lanModeIconHost.Content = CreateLightningIcon(BrushHex(lanActive ? "#2563EB" : "#64748B"));

        _externalModeTabBorder.Background = !lanActive ? BrushHex("#FFFFFF") : Brushes.Transparent;
        _externalModeTabBorder.Effect = !lanActive ? CreatePillElevationShadow() : null;
        _externalModeTabText.Foreground = BrushHex(!lanActive ? "#0F172A" : "#475569");
        _externalModeTabText.FontWeight = !lanActive ? FontWeights.SemiBold : FontWeights.Medium;
        _externalModeIconHost.Content = CreateCloudIcon(BrushHex(!lanActive ? "#2563EB" : "#64748B"));
    }

    private void ApplyFooterStatusMessage(SetupLocalization loc)
    {
        var isError = false;
        string prefix;
        string detail;

        if (_installing)
        {
            prefix = loc.InstallingPrefix;
            detail = loc.InstallingBusyDetail;
        }
        else if (_footerEvent == FooterEventKind.EnrollmentError && _lastEnrollmentErrorCode is not null)
        {
            isError = true;
            prefix = loc.IsChinese ? "配对提示：" : "Pairing notice: ";
            detail = EnrollmentFailure.FromCode(_lastEnrollmentErrorCode, _language);
        }
        else if (_footerEvent == FooterEventKind.SetupError && _lastSetupError is not null)
        {
            isError = true;
            prefix = loc.IsChinese ? "操作提示：" : "Setup notice: ";
            detail = SetupFailure.From(_lastSetupError, _language).Text;
        }
        else if (_footerEvent == FooterEventKind.ServiceTimeout)
        {
            prefix = loc.ReadingStatusPrefix;
            detail = loc.ServiceTimeoutDetail;
        }
        else if (_footerEvent == FooterEventKind.CopiedLanUrl && _lastCopiedUrl is not null)
        {
            prefix = loc.ReadyPrefix;
            detail = loc.FormatCopiedUrlDetail(_lastCopiedUrl);
        }
        else if (_footerEvent == FooterEventKind.CopiedDeviceInfo)
        {
            prefix = loc.IsChinese ? "已复制：" : "Copied: ";
            detail = loc.FormatCopiedDeviceInfoDetail();
        }
        else if (_footerEvent == FooterEventKind.LanInstalledSuccess && _lastInstalledLanUrl is not null)
        {
            prefix = loc.ReadyPrefix;
            detail = loc.FormatLanInstalledSuccessDetail(_lastInstalledLanUrl, _lastInstalledLanPort);
        }
        else if (_presence == CompanionInstallationPresence.NeedsReview)
        {
            isError = true;
            prefix = loc.NeedsReviewPrefix;
            detail = loc.NeedsReviewDetail;
        }
        else if (_presence == CompanionInstallationPresence.Absent)
        {
            prefix = loc.ReadyPrefix;
            detail = _isLanDirectMode
                ? loc.FormatAbsentLanReadyDetail(GetEffectiveDisplayPort())
                : loc.AbsentExternalReadyDetail;
        }
        else if (_lastStatus is not null)
        {
            var presentation = EnrollmentPresentation.From(_lastStatus.State, _lastStatus.InvitationId.HasValue, _language);
            prefix = presentation.Pairing + (loc.IsChinese ? "：" : ": ");
            detail = presentation.Detail;
            if (_lastStatus.ErrorCode is not null)
            {
                isError = true;
                detail += " " + EnrollmentFailure.FromCode(_lastStatus.ErrorCode, _language);
            }
        }
        else
        {
            prefix = loc.ReadingStatusPrefix;
            detail = loc.ReadingStatusDetail;
        }

        _footerStatusText.Foreground = BrushHex(isError ? "#B91C1C" : "#334155");
        _footerStatusPrefixRun.Text = prefix;
        _footerStatusDetailRun.Text = detail;
        _footerStatusText.ToolTip = prefix + detail;
    }

    private void UpdateCodeBoxVisualState()
    {
        if (!_codeBox.IsEnabled)
        {
            _codeInputBorder.Background = BrushHex("#F8FAFC");
            _codeInputBorder.BorderBrush = BrushHex("#E2E8F0");
            return;
        }

        _codeInputBorder.Background = BrushHex("#FFFFFF");
        if (_codeBox.IsKeyboardFocusWithin)
            _codeInputBorder.BorderBrush = BrushHex("#2563EB");
        else if (_codeInputBorder.IsMouseOver || _codeBox.IsMouseOver)
            _codeInputBorder.BorderBrush = BrushHex("#94A3B8");
        else
            _codeInputBorder.BorderBrush = BrushHex("#CBD5E1");
    }

    private void UpdateAvailability()
    {
        var absent = _presence == CompanionInstallationPresence.Absent;
        var presentation = EnrollmentPresentation.From(_lastStatus?.State ?? "unavailable", _lastStatus?.InvitationId is not null);
        var maySubmit = absent || (_presence == CompanionInstallationPresence.Installed && presentation.MaySubmit);

        var canSwitchMode = !_busy && absent;
        _lanModeTabBorder.IsEnabled = canSwitchMode;
        _externalModeTabBorder.IsEnabled = canSwitchMode;
        _lanModeTabBorder.Opacity = canSwitchMode || _isLanDirectMode ? 1.0 : 0.65;
        _externalModeTabBorder.Opacity = canSwitchMode || !_isLanDirectMode ? 1.0 : 0.65;

        var codeEnabled = (!_busy || _backgroundPoll) && maySubmit;
        _codeBox.IsEnabled = codeEnabled;
        _pasteCodeButton.IsEnabled = codeEnabled;
        UpdateCodeBoxVisualState();

        _connectButton.IsEnabled = !_busy && maySubmit && !string.IsNullOrWhiteSpace(_codeBox.Password);

        // LAN Direct card controls
        _lanInstallSection.Visibility = absent && _isLanDirectMode ? Visibility.Visible : Visibility.Collapsed;
        _lanIpCombo.IsEnabled = !_busy && absent;
        _refreshLanIpsButton.IsEnabled = !_busy && absent;
        _lanPortBox.IsEnabled = !_busy && absent;
        _lanControllerSpkiBox.IsEnabled = !_busy && absent;
        _advancedToggleButton.IsEnabled = !_busy && absent;
        _copyLanUrlButton.IsEnabled = !string.IsNullOrWhiteSpace(_lanUrlPreviewBox.Text);

        var canInstallLan = !_busy
            && absent
            && _isLanDirectMode
            && LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPortBox.Text, out _, out _, out _);
        _installLanDirectButton.IsEnabled = canInstallLan;
        _installShieldIconHost.Content = CreateShieldCheckIcon(BrushHex(canInstallLan ? "#1D4ED8" : "#94A3B8"));
        _refreshIconHost.Content = CreateRefreshIcon(BrushHex(!_busy && absent ? "#1E293B" : "#94A3B8"));

        // External Relay card controls
        _relayBox.IsEnabled = !_busy && absent;
        _installExternalButton.IsEnabled = !_busy
            && absent
            && !_isLanDirectMode
            && RelayOriginInput.TryNormalize(_relayBox.Text, out _);

        _revokeButton.IsEnabled = !_busy
            && _presence == CompanionInstallationPresence.Installed
            && presentation.MayRevoke;
    }

    private void CleanupResources()
    {
        if (_cleanedUp)
            return;
        _cleanedUp = true;
        _poll.Stop();
        _copyUrlResetTimer.Stop();
        _copyInfoResetTimer.Stop();
        _closed.Cancel();
        _closed.Dispose();
    }
}
