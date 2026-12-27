using System.Globalization;
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed record SetupServiceHooks(
    Func<CancellationToken, Task<EnrollmentManagementStatus>>? StatusAsync = null,
    Func<CancellationToken, Task<DirectManagementStatus>>? DirectStatusAsync = null,
    Func<string, int?, bool, string?, CancellationToken, Task<DirectInvitationResult>>? CreateDirectInvitationAsync = null,
    Func<Guid, CancellationToken, Task<DirectManagementStatus>>? ApproveDirectPairingAsync = null,
    Func<Guid, CancellationToken, Task<DirectManagementStatus>>? RejectDirectPairingAsync = null,
    Func<CancellationToken, Task<EnrollmentManagementStatus>>? RevokeAllAsync = null,
    Func<Guid, CancellationToken, Task<EnrollmentManagementStatus>>? RevokeAsync = null,
    Func<string, CancellationToken, Task<EnrollmentManagementStatus>>? EnrollAsync = null,
    Func<string, LanDirectInstallationOptions?, Guid?, CancellationToken, Task<InstalledUnattendedSupport>>? InstallAsync = null,
    Func<string, LanDirectInstallationOptions?, CancellationToken, Task<InstalledUnattendedSupport>>? UpgradeAsync = null,
    Func<(bool Found, InstalledCompanionConfiguration? Config)>? ReadInstalledConfig = null,
    Func<(bool Found, string ExecutablePath)>? ReadInstalledAuthorityPath = null,
    Action<string, int, DateTimeOffset, string>? AuthorizeFirewallPort = null);

internal sealed partial class SetupWindow : Window
{
    internal const MessageBoxResult DefaultFirewallConsentButton = MessageBoxResult.No;

    private enum FooterEventKind
    {
        DefaultPresenceOrStatus,
        CopiedDirectCode,
        CopiedDeviceInfo,
        LanInstalledSuccess,
        EnrollmentError,
        SetupError,
        ServiceTimeout,
    }

    private enum LanUpgradeReason
    {
        None,
        LegacyAuthority,
        DirectInactive,
        PortChanged,
    }

    private readonly string _bundleDirectory;
    private readonly IReadOnlyList<string>? _lanIpsOverride;
    private readonly Func<int, string, SetupLanguage, bool>? _firewallConsentPromptOverride;
    private readonly SetupServiceHooks? _serviceHooks;
    private readonly CancellationTokenSource _closed = new();
    private readonly DispatcherTimer _poll;
    private readonly DispatcherTimer _countdownTimer;
    private readonly DispatcherTimer _copyDirectCodeResetTimer;
    private readonly DispatcherTimer _copyInfoResetTimer;

    private Func<DateTimeOffset> _utcNow;
    private CompanionInstallationPresence _presence;
    private SetupLanguage _language;
    private bool _isLanDirectMode = true;
    private bool _hasExplicitUserModeSelection;
    private bool _hasSyncedInitialInstalledState;
    private bool _autoMintedInitialIdle;
    private bool _isLiveRendered;
    private bool _suppressAutoRegenerate;

    private InstalledCompanionConfiguration? _installedConfig;
    private bool _hasInjectedInstalledConfig;
    private EnrollmentManagementStatus? _lastStatus;
    private DirectManagementStatus? _lastDirectStatus;
    private DirectInvitationResult? _currentDirectInvitation;
    private InstalledUnattendedSupport? _lastInstalled;
    private bool _isLegacyAuthority;

    private FooterEventKind _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
    private string? _lastInstalledLanUrl;
    private int _lastInstalledLanPort = LanDirectInput.DefaultPort;
    private string? _lastEnrollmentErrorCode;
    private Exception? _lastSetupError;
    private bool _copyDirectCodeFeedbackActive;
    private bool _copyInfoFeedbackActive;
    private bool _busy;
    private bool _backgroundPoll;
    private bool _installing;
    private bool _cleanedUp;

    internal int ExitCode { get; private set; }
    internal CompanionInstallationPresence CurrentPresence => _presence;
    internal SetupLanguage CurrentLanguage => _language;
    internal bool IsLanDirectMode => _isLanDirectMode;
    internal bool IsModeSwitchEnabled => _lanModeTabBorder.IsEnabled && _externalModeTabBorder.IsEnabled;
    internal string StatusPillLabel => _statusPillText.Text;
    internal string HeadingLabel => _headingText.Text;
    internal string LanTabLabel => _lanModeTabText.Text;
    internal string ExternalTabLabel => _externalModeTabText.Text;
    internal string Card1TitleLabel => _card1TitleText.Text;
    internal string Card2TitleLabel => _card2TitleText.Text;
    internal string AutoDiscoveryBannerLabel => _lanAutoDiscoveryBannerText.Text;
    internal string Card2SubtitleLabel => _lanCard2SubtitleText.Text;
    internal bool IsInstalledBannerVisible => _installedBannerBorder.Visibility == Visibility.Visible;
    internal string InstalledBannerText => string.Concat(_installedDeviceText.Inlines.OfType<System.Windows.Documents.Run>().Select(r => r.Text));
    internal string? InstalledBannerToolTip => _installedDeviceText.ToolTip as string;
    internal bool IsAmberUpgradeNoticeVisible => _lanAmberNoticeBorder.Visibility == Visibility.Visible;
    internal string AmberUpgradeNoticeLabel => _lanAmberNoticeText.Text;
    internal string SelectedLanIpText => _lanIpCombo.Text;
    internal string LanPortText => _lanPortBox.Text;
    internal string LanUrlPreviewText => ResolveDisplayedDirectEndpoint();
    internal bool IsAllowWindows10Tls12Checked => _allowWin10Tls12CheckBox.IsChecked == true;
    internal string InstallLanDirectLabel => _installLanDirectButtonText.Text;
    internal bool IsInstallLanDirectVisible => _installLanDirectButton.Visibility == Visibility.Visible;
    internal bool IsInstallLanDirectEnabled => _installLanDirectButton.IsEnabled && IsInstallLanDirectVisible;
    internal bool IsActiveDirectPortPillVisible => _activeDirectPortPillBorder.Visibility == Visibility.Visible;
    internal string ActiveDirectPortPillLabel => _activeDirectPortPillText.Text;
    internal bool IsInstallExternalEnabled => _installExternalButton.IsEnabled;
    internal string InstallExternalLabel => _installExternalButtonText.Text;
    internal string DirectInvitationCodeText => _directCodeBox.Text;
    internal bool IsDirectCodeReadOnly => _directCodeBox.IsReadOnly;
    internal bool IsDirectCodeWatermarkVisible => _directCodeWatermarkText.Visibility == Visibility.Visible;
    internal string DirectExpiryPillLabel => _directExpiryPillText.Text;
    internal string CopyDirectCodeButtonLabel => _copyDirectCodeButtonText.Text;
    internal bool IsCopyDirectCodeEnabled => _copyDirectCodeButton.IsEnabled;
    internal string RegenerateDirectCodeButtonLabel => _regenerateDirectCodeButtonText.Text;
    internal bool IsRegenerateDirectCodeEnabled => _regenerateDirectCodeButton.IsEnabled;
    internal bool IsApprovalCardVisible => _approvalCardBorder.Visibility == Visibility.Visible;
    internal string ApprovalHeaderLabel => _approvalHeaderText.Text;
    internal bool IsApprovalSasVisible => _approvalSasRow.Visibility == Visibility.Visible;
    internal string ApprovalSasLabel => _approvalSasPrefixText.Text + _approvalSasValueText.Text;
    internal string ApprovalSasCodeText => _approvalSasValueText.Text;
    internal string ApprovalFingerprintLabel => _approvalFingerprintValueText.Text;
    internal string? ApprovalFingerprintToolTip => _approvalFingerprintPillBorder.ToolTip as string;
    internal string ApproveButtonLabel => _approveDirectButtonText.Text;
    internal string RejectButtonLabel => _rejectDirectButtonText.Text;
    internal bool IsApproveButtonEnabled => _approveDirectButton.IsEnabled && IsApprovalCardVisible;
    internal bool IsRejectButtonEnabled => _rejectDirectButton.IsEnabled && IsApprovalCardVisible;
    internal bool IsConnectButtonVisible => _connectButton.Visibility == Visibility.Visible;
    internal string ConnectButtonLabel => _connectButtonText.Text;
    internal bool IsConnectEnabled => _connectButton.IsEnabled && IsConnectButtonVisible;
    internal bool IsRevokeButtonVisible => _revokeButton.Visibility == Visibility.Visible;
    internal string RevokeButtonLabel => _revokeButtonText.Text;
    internal bool IsRevokeEnabled => _revokeButton.IsEnabled && IsRevokeButtonVisible;
    internal string FooterStatusFullText => _footerStatusPrefixRun.Text + _footerStatusDetailRun.Text;
    internal char CodeMaskCharacter => _codeBox.PasswordChar;
    internal bool IsCodeWatermarkVisible => _codeWatermarkText.Visibility == Visibility.Visible;
    internal bool IsLanCard2Visible => _lanCard2Content.Visibility == Visibility.Visible;
    internal bool IsExternalCard2Visible => _externalCard2Content.Visibility == Visibility.Visible;

    internal SetupWindow(
        string bundleDirectory,
        CompanionInstallationPresence presence,
        SetupLanguage? initialLanguage = null,
        IReadOnlyList<string>? lanIpsOverride = null,
        Func<int, string, SetupLanguage, bool>? firewallConsentPromptOverride = null,
        Func<DateTimeOffset>? utcNowOverride = null,
        SetupServiceHooks? serviceHooks = null)
    {
        _bundleDirectory = bundleDirectory;
        _presence = presence;
        _language = initialLanguage ?? SetupLocalization.DetectDefaultLanguage();
        _lanIpsOverride = lanIpsOverride;
        _firewallConsentPromptOverride = firewallConsentPromptOverride;
        _utcNow = utcNowOverride ?? (static () => DateTimeOffset.UtcNow);
        _serviceHooks = serviceHooks;

        _poll = new DispatcherTimer(TimeSpan.FromSeconds(2), DispatcherPriority.Background, OnPollTick, Dispatcher);
        _poll.Stop();

        _countdownTimer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Background, (_, _) =>
        {
            if (!_cleanedUp && _isLanDirectMode)
            {
                RefreshExpiryPillAndDirectButtons();
            }
        }, Dispatcher);
        _countdownTimer.Stop();

        _copyDirectCodeResetTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(1500), DispatcherPriority.Normal, (sender, _) =>
        {
            ((DispatcherTimer?)sender)?.Stop();
            _copyDirectCodeFeedbackActive = false;
            RefreshLocalizedText();
        }, Dispatcher);
        _copyDirectCodeResetTimer.Stop();

        _copyInfoResetTimer = new DispatcherTimer(TimeSpan.FromMilliseconds(1500), DispatcherPriority.Normal, (sender, _) =>
        {
            ((DispatcherTimer?)sender)?.Stop();
            _copyInfoFeedbackActive = false;
            RefreshLocalizedText();
        }, Dispatcher);
        _copyInfoResetTimer.Stop();

        InitializeLayout();

        _suppressAutoRegenerate = true;
        PopulateLanIpAddresses();
        _suppressAutoRegenerate = false;

        _lanIpCombo.SelectionChanged += (_, _) =>
        {
            if (_lanIpCombo.SelectedItem is string selectedIp)
                _lanIpCombo.Text = selectedIp;
            OnLanIpOrTlsOptionChanged();
        };
        _lanIpCombo.AddHandler(System.Windows.Controls.Primitives.TextBoxBase.TextChangedEvent, new TextChangedEventHandler((_, _) =>
        {
            RefreshLocalizedText();
            UpdateAvailability();
        }));
        _lanPortBox.TextChanged += (_, _) =>
        {
            RefreshLocalizedText();
            UpdateAvailability();
        };
        _allowWin10Tls12CheckBox.Checked += (_, _) => OnLanIpOrTlsOptionChanged();
        _allowWin10Tls12CheckBox.Unchecked += (_, _) => OnLanIpOrTlsOptionChanged();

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
        _installLanDirectButton.Click += async (_, _) => await InstallOrUpgradeLanDirectAsync();
        _installExternalButton.Click += async (_, _) => await InstallOrUpgradeExternalAsync();
        _copyDirectCodeButton.Click += (_, _) => CopyDirectCodeToClipboard();
        _regenerateDirectCodeButton.Click += async (_, _) => await RegenerateDirectInvitationAsync();
        _approveDirectButton.Click += async (_, _) => await ApproveDirectPairingAsync();
        _rejectDirectButton.Click += async (_, _) => await RejectDirectPairingAsync();
        _pasteCodeButton.Click += (_, _) => PasteCodeFromClipboard();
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
            _isLiveRendered = true;
            if (!_isLanDirectMode)
                _codeBox.Focus();
            _poll.Start();
            _countdownTimer.Start();
            await RefreshStatusAsync();
        };

        RefreshLocalizedText();
        UpdateAvailability();
    }

    // Internal presentation & testing hooks (no running Windows services needed)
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

    internal void SelectMode(bool lanDirect) => SetMode(lanDirect, explicitUserSelection: true);

    internal void SetClockForPresentation(Func<DateTimeOffset> utcNow)
    {
        ArgumentNullException.ThrowIfNull(utcNow);
        _utcNow = utcNow;
        RefreshLocalizedText();
        UpdateAvailability();
    }

    internal void SetCodeInputForTesting(string code) => _codeBox.Password = code;

    internal void SetLanIpForTesting(string ipText)
    {
        if (!_lanIpCombo.Items.Contains(ipText))
            _lanIpCombo.Items.Insert(0, ipText);
        _lanIpCombo.SelectedItem = ipText;
        _lanIpCombo.Text = ipText;
    }

    internal void SetLanPortForTesting(string portText) => _lanPortBox.Text = portText;

    internal void SetAllowWindows10Tls12ForTesting(bool allow) => _allowWin10Tls12CheckBox.IsChecked = allow;

    internal void SetExternalRelayForTesting(string relayText) => _relayBox.Text = relayText;

    internal void ApplyInstalledConfigurationForPresentation(InstalledCompanionConfiguration? configuration)
    {
        _installedConfig = configuration;
        _hasInjectedInstalledConfig = true;
        if (configuration is not null)
        {
            _presence = CompanionInstallationPresence.Installed;
            if (configuration.IsLanDirectEnabled && configuration.LanDirect is { } lan)
            {
                _suppressAutoRegenerate = true;
                _isLanDirectMode = true;
                if (!_isLegacyAuthority && lan.Port != LanDirectInput.LegacyPort)
                    _lanPortBox.Text = lan.Port.ToString(CultureInfo.InvariantCulture);
                _suppressAutoRegenerate = false;
            }
        }
        RefreshLocalizedText();
        UpdateAvailability();
    }

    internal void ApplyDirectStatusForPresentation(
        DirectManagementStatus directStatus,
        InstalledCompanionConfiguration? configuration = null)
    {
        ArgumentNullException.ThrowIfNull(directStatus);
        _presence = CompanionInstallationPresence.Installed;
        if (configuration is not null)
        {
            _installedConfig = configuration;
            _hasInjectedInstalledConfig = true;
        }
        _isLegacyAuthority = false;
        _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
        _lastEnrollmentErrorCode = null;
        _lastSetupError = null;
        ApplyDirectStatusCore(directStatus, syncControls: true);
        RefreshLocalizedText();
        UpdateAvailability();
    }

    internal void ApplyDirectInvitationForPresentation(DirectInvitationResult? invitation)
    {
        _currentDirectInvitation = invitation;
        _suppressAutoRegenerate = true;
        if (invitation is not null)
        {
            _directCodeBox.Text = invitation.InvitationCode;
            if (!_lanIpCombo.Items.Contains(invitation.Host))
                _lanIpCombo.Items.Insert(0, invitation.Host);
            _lanIpCombo.SelectedItem = invitation.Host;
            _lanIpCombo.Text = invitation.Host;
            _lanPortBox.Text = invitation.Port.ToString(CultureInfo.InvariantCulture);
            _allowWin10Tls12CheckBox.IsChecked = invitation.AllowWindows10Tls12;
        }
        else
        {
            _directCodeBox.Text = string.Empty;
        }
        _suppressAutoRegenerate = false;
        RefreshLocalizedText();
        UpdateAvailability();
    }

    internal void ApplyLegacyAuthorityForPresentation(
        EnrollmentManagementStatus legacyStatus,
        InstalledCompanionConfiguration? configuration = null)
    {
        ArgumentNullException.ThrowIfNull(legacyStatus);
        _presence = CompanionInstallationPresence.Installed;
        if (configuration is not null)
        {
            _installedConfig = configuration;
            _hasInjectedInstalledConfig = true;
        }
        _isLegacyAuthority = true;
        _lastDirectStatus = null;
        _currentDirectInvitation = null;
        _directCodeBox.Text = string.Empty;
        _lastStatus = legacyStatus;
        _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
        _lastEnrollmentErrorCode = null;
        _lastSetupError = null;

        _suppressAutoRegenerate = true;
        _isLanDirectMode = true;
        if (Uri.TryCreate(legacyStatus.RelayOrigin, UriKind.Absolute, out var activeUri)
            && IPAddress.TryParse(activeUri.Host, out var activeIp)
            && LanSubnetPolicy.IsPrivateLanOrLoopback(activeIp))
        {
            var hostIp = activeIp.ToString();
            if (!_lanIpCombo.Items.Contains(hostIp))
                _lanIpCombo.Items.Insert(0, hostIp);
            _lanIpCombo.SelectedItem = hostIp;
            _lanIpCombo.Text = hostIp;
        }
        _lanPortBox.Text = LanDirectInput.DefaultPort.ToString(CultureInfo.InvariantCulture);
        _suppressAutoRegenerate = false;

        RefreshLocalizedText();
        UpdateAvailability();
    }

    internal void ApplyStatusForPresentation(EnrollmentManagementStatus status)
    {
        _hasExplicitUserModeSelection = false;
        ApplyRelayOrLegacyStatus(status, forceModeSync: true);
    }

    internal Task TriggerInstallOrUpgradeLanDirectAsync() => InstallOrUpgradeLanDirectAsync();
    internal Task TriggerInstallOrUpgradeExternalAsync() => InstallOrUpgradeExternalAsync();
    internal Task TriggerRegenerateDirectInvitationAsync() => RegenerateDirectInvitationAsync();
    internal Task TriggerApproveDirectPairingAsync() => ApproveDirectPairingAsync();
    internal Task TriggerRejectDirectPairingAsync() => RejectDirectPairingAsync();
    internal Task TriggerConnectRelayAsync() => ConnectAsync();
    internal Task TriggerRevokeAsync() => RevokeAsync();
    internal Task TriggerRefreshStatusAsync() => RefreshStatusAsync();

    private void SetMode(bool lanDirect, bool explicitUserSelection)
    {
        if (explicitUserSelection)
            _hasExplicitUserModeSelection = true;

        _isLanDirectMode = lanDirect;
        if (_footerEvent is FooterEventKind.CopiedDirectCode or FooterEventKind.CopiedDeviceInfo)
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;

        RefreshLocalizedText();
        UpdateAvailability();
    }

    private void OnLanIpOrTlsOptionChanged()
    {
        RefreshLocalizedText();
        UpdateAvailability();

        if (_suppressAutoRegenerate)
            return;

        if (!_isLiveRendered && _serviceHooks?.CreateDirectInvitationAsync is null)
            return;

        if (_busy
            || !_isLanDirectMode
            || _presence != CompanionInstallationPresence.Installed
            || !IsDirectServiceReadyForInvitation()
            || _lastDirectStatus?.HasPendingRequest == true
            || !LanDirectInput.TryParseValidatedLanHost(_lanIpCombo.Text, out var selectedHost, out _))
        {
            return;
        }

        var allowTls12 = IsAllowWindows10Tls12Checked;
        if (_currentDirectInvitation is not null
            && string.Equals(_currentDirectInvitation.Host, selectedHost, StringComparison.OrdinalIgnoreCase)
            && _currentDirectInvitation.AllowWindows10Tls12 == allowTls12)
        {
            return;
        }

        _ = RegenerateDirectInvitationAsync();
    }

    private void PopulateLanIpAddresses()
    {
        var previousSuppress = _suppressAutoRegenerate;
        _suppressAutoRegenerate = true;
        try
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
        }
        finally
        {
            _suppressAutoRegenerate = previousSuppress;
        }
    }

    private int GetEffectiveDisplayPort()
        => LanDirectInput.TryParsePort(_lanPortBox.Text, out var port) ? port : LanDirectInput.DefaultPort;

    private bool TryGetActiveDirectPort(out int activePort)
    {
        activePort = 0;
        if (_isLegacyAuthority)
            return false;

        if (_lastDirectStatus is { Active: true, LanPort: int livePort and >= 1 and <= 65535 })
        {
            activePort = livePort;
            return true;
        }

        if (_lastDirectStatus is null
            && _installedConfig is { IsLanDirectEnabled: true, SchemaVersion: >= 2, LanDirect.Port: int cfgPort and >= 1 and <= 65535 })
        {
            activePort = cfgPort;
            return true;
        }

        return false;
    }

    private LanUpgradeReason ResolveLanUpgradeReason(out int activePort, out int targetPort)
    {
        activePort = 0;
        targetPort = GetEffectiveDisplayPort();
        if (_presence != CompanionInstallationPresence.Installed)
            return LanUpgradeReason.None;

        if (_isLegacyAuthority || (_installedConfig is not null && _installedConfig.SchemaVersion < 2))
            return LanUpgradeReason.LegacyAuthority;

        if (_lastDirectStatus is { Active: false })
            return LanUpgradeReason.DirectInactive;

        if (_lastDirectStatus is null && _installedConfig is { IsLanDirectEnabled: false })
            return LanUpgradeReason.DirectInactive;

        if (TryGetActiveDirectPort(out activePort)
            && LanDirectInput.TryParsePort(_lanPortBox.Text, out var parsedTarget)
            && parsedTarget != activePort)
        {
            targetPort = parsedTarget;
            return LanUpgradeReason.PortChanged;
        }

        return LanUpgradeReason.None;
    }

    private bool IsDirectServiceReadyForInvitation()
        => _presence == CompanionInstallationPresence.Installed
            && !_isLegacyAuthority
            && _lastDirectStatus is { Active: true }
            && ResolveLanUpgradeReason(out _, out _) == LanUpgradeReason.None;

    private bool IsAnyPairingBound()
        => _lastDirectStatus?.IsBound == true
            || string.Equals(_lastStatus?.State, "bound", StringComparison.Ordinal);

    private string ResolveDisplayedDirectEndpoint()
    {
        var port = TryGetActiveDirectPort(out var activePort) ? activePort : GetEffectiveDisplayPort();

        if (LanDirectInput.TryParseValidatedLanHost(_lanIpCombo.Text, out var comboHost, out _))
            return LanDirectInput.FormatDirectEndpoint(comboHost, port);

        if (_currentDirectInvitation is not null)
            return LanDirectInput.FormatDirectEndpoint(_currentDirectInvitation.Host, _currentDirectInvitation.Port);

        if (!string.IsNullOrWhiteSpace(_lastDirectStatus?.InvitationHost))
            return LanDirectInput.FormatDirectEndpoint(_lastDirectStatus.InvitationHost!, port);

        if (Uri.TryCreate(_lastStatus?.RelayOrigin ?? _installedConfig?.RelayOrigin, UriKind.Absolute, out var activeUri)
            && LanDirectInput.TryParseValidatedLanHost(activeUri.Host, out var originHost, out _))
        {
            return LanDirectInput.FormatDirectEndpoint(originHost, port);
        }

        return LanDirectInput.FormatDirectEndpoint("127.0.0.1", port);
    }

    private long? ResolveInvitationExpiresAtUnixSeconds()
    {
        if (_currentDirectInvitation is not null)
            return _currentDirectInvitation.ExpiresAtUnixSeconds;

        return _lastDirectStatus?.InvitationExpiresAtUnixSeconds;
    }

    private bool IsCurrentInvitationExpired()
    {
        if (_currentDirectInvitation is null)
            return true;

        var nowUnix = _utcNow().ToUnixTimeSeconds();
        return _currentDirectInvitation.ExpiresAtUnixSeconds <= nowUnix;
    }

    private void CopyDirectCodeToClipboard()
    {
        var secretCode = _directCodeBox.Text;
        if (string.IsNullOrWhiteSpace(secretCode))
            return;

        try
        {
            Clipboard.SetText(secretCode);
        }
        catch
        {
            // Clipboard contention in terminal services should not crash elevated UI.
        }

        // Never store or echo the secret pairing code in footer status text.
        _footerEvent = FooterEventKind.CopiedDirectCode;
        _copyDirectCodeFeedbackActive = true;
        _copyDirectCodeResetTimer.Stop();
        _copyDirectCodeResetTimer.Start();
        RefreshLocalizedText();
    }

    private void CopyInstalledInfoToClipboard()
    {
        var deviceId = _lastDirectStatus?.DeviceId
            ?? _lastStatus?.DeviceId
            ?? _installedConfig?.DeviceId
            ?? _lastInstalled?.DeviceId;
        var isDirectInstalled = _lastDirectStatus is { Active: true }
            || (_lastDirectStatus is null && !_isLegacyAuthority && _installedConfig is { IsLanDirectEnabled: true });

        var endpointLabel = isDirectInstalled ? "Direct Endpoint" : "Relay Origin";
        var endpointValue = isDirectInstalled
            ? ResolveDisplayedDirectEndpoint()
            : (_lastStatus?.RelayOrigin ?? _installedConfig?.RelayOrigin ?? _lastInstalled?.RelayOrigin);

        if (string.IsNullOrWhiteSpace(deviceId) && string.IsNullOrWhiteSpace(endpointValue))
            return;

        var payload = $"Device ID: {deviceId}\r\n{endpointLabel}: {endpointValue}";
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

        approvedAtUtc = _utcNow();
        return true;
    }

    private async Task InstallOrUpgradeLanDirectAsync()
    {
        if (!IsInstallLanDirectEnabled)
            return;

        SetBusy(true);
        try
        {
            if (!LanDirectInput.TryParsePort(_lanPortBox.Text, out _))
                throw new LanRelayException("LAN_FIREWALL_PORT_INVALID", 400);

            if (!LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPortBox.Text, out var directDisplayUrl, out var internalRelayOrigin, out var port)
                || !LanDirectInput.TryParseValidatedLanHost(_lanIpCombo.Text, out var host, out _))
            {
                throw new LanRelayException("DIRECT_ENDPOINT_INVALID", 400);
            }

            var lanOptions = LanDirectInput.BuildOptions(port, admittedControllerSpkis: []);
            var wasAbsent = _presence == CompanionInstallationPresence.Absent;
            var plannedEnrollmentId = wasAbsent ? Guid.NewGuid() : (_installedConfig?.EnrollmentId ?? Guid.Empty);
            var plannedAuthorityPath = ResolvePlannedAuthorityExecutablePath(plannedEnrollmentId);

            if (!TryPromptFirewallConsent(port, plannedAuthorityPath, out var approvedAtUtc))
                throw new OperationCanceledException("INSTALL_LOCAL_CONSENT_DECLINED");

            var installed = wasAbsent
                ? await InstallCoreAsync(internalRelayOrigin, lanOptions, plannedEnrollmentId)
                : await UpgradeCoreAsync(internalRelayOrigin, lanOptions);

            var authorityExe = installed.AuthorityExecutablePath ?? plannedAuthorityPath;
            InvokeAuthorizeFirewallPort(
                authorityExe,
                port,
                approvedAtUtc,
                "Interactive Windows administrator approved LAN Direct firewall rule in Setup UI");

            _isLegacyAuthority = false;
            RefreshInstalledConfigSnapshot();

            var allowWin10Tls12 = IsAllowWindows10Tls12Checked;
            var minted = await MintDirectInvitationWithStartupRetryAsync(host, port, allowWin10Tls12, _closed.Token);
            if (minted is not null)
            {
                _currentDirectInvitation = minted;
                _directCodeBox.Text = minted.InvitationCode;
            }

            await ReadStatusAsync();
            _lastInstalledLanUrl = directDisplayUrl;
            _lastInstalledLanPort = port;
            _footerEvent = FooterEventKind.LanInstalledSuccess;
            RefreshLocalizedText();
            UpdateAvailability();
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

    private async Task<DirectInvitationResult?> MintDirectInvitationWithStartupRetryAsync(
        string host,
        int port,
        bool allowWindows10Tls12,
        CancellationToken cancellationToken)
    {
        int[] retryDelaysMs = [200, 350, 500, 750, 1000, 1250];
        for (var attempt = 0; ; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var attemptDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                attemptDeadline.CancelAfter(TimeSpan.FromSeconds(5));
                return await InvokeCreateDirectInvitationAsync(host, port, allowWindows10Tls12, attemptDeadline.Token);
            }
            catch (Exception ex) when (attempt < retryDelaysMs.Length && IsTransientStartupPipeFailure(ex) && !cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(retryDelaysMs[attempt], cancellationToken);
            }
        }
    }

    private static bool IsTransientStartupPipeFailure(Exception error) => error switch
    {
        EnrollmentException e => e.Code is "ENROLLMENT_SERVICE_UNAVAILABLE" or "ENROLLMENT_DIRECT_UNAVAILABLE",
        TimeoutException => true,
        IOException => true,
        _ => false,
    };

    private async Task RegenerateDirectInvitationAsync()
    {
        if (_busy || !IsDirectServiceReadyForInvitation())
            return;

        if (!LanDirectInput.TryParseValidatedLanHost(_lanIpCombo.Text, out var host, out _))
        {
            ShowFailure(new LanRelayException("DIRECT_ENDPOINT_INVALID", 400));
            return;
        }

        SetBusy(true);
        try
        {
            var port = TryGetActiveDirectPort(out var activePort) ? activePort : GetEffectiveDisplayPort();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(15));
            var invitation = await InvokeCreateDirectInvitationAsync(host, port, IsAllowWindows10Tls12Checked, deadline.Token);
            _currentDirectInvitation = invitation;
            _directCodeBox.Text = invitation.InvitationCode;
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
            _lastEnrollmentErrorCode = null;
            _lastSetupError = null;

            await TryRefreshDirectStatusOnlyAsync(deadline.Token);
            RefreshLocalizedText();
            UpdateAvailability();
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

    private async Task ApproveDirectPairingAsync()
    {
        if (_busy || _lastDirectStatus?.PendingInvitationId is not Guid pendingId)
            return;

        SetBusy(true);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(20));
            var updated = await InvokeApproveDirectPairingAsync(pendingId, deadline.Token);
            _isLegacyAuthority = false;
            ApplyDirectStatusCore(updated, syncControls: false);

            if (updated.IsBound)
            {
                _currentDirectInvitation = null;
                _directCodeBox.Text = string.Empty;
            }

            await TryRefreshRelayStatusQuietlyAsync(deadline.Token);
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
            _lastEnrollmentErrorCode = null;
            _lastSetupError = null;
            RefreshLocalizedText();
            UpdateAvailability();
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

    private async Task RejectDirectPairingAsync()
    {
        if (_busy || _lastDirectStatus?.PendingInvitationId is not Guid pendingId)
            return;

        SetBusy(true);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(20));
            var updated = await InvokeRejectDirectPairingAsync(pendingId, deadline.Token);
            _isLegacyAuthority = false;
            ApplyDirectStatusCore(updated, syncControls: false);

            if (updated.InvitationId is null && updated.PendingInvitationId is null)
            {
                _currentDirectInvitation = null;
                _directCodeBox.Text = string.Empty;
            }

            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
            _lastEnrollmentErrorCode = null;
            _lastSetupError = null;
            RefreshLocalizedText();
            UpdateAvailability();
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

    private async Task InstallOrUpgradeExternalAsync()
    {
        if (!_installExternalButton.IsEnabled || !RelayOriginInput.TryNormalize(_relayBox.Text, out var origin))
            return;

        SetBusy(true);
        try
        {
            if (_presence == CompanionInstallationPresence.Absent)
            {
                await InstallCoreAsync(origin, lanOptions: null, plannedEnrollmentId: null);
            }
            else if (_presence == CompanionInstallationPresence.Installed)
            {
                await UpgradeCoreAsync(origin, lanOptions: null);
                _currentDirectInvitation = null;
                _directCodeBox.Text = string.Empty;
            }

            RefreshInstalledConfigSnapshot();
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

    private async Task ConnectAsync()
    {
        if (!IsConnectEnabled || _isLanDirectMode)
            return;

        SetBusy(true);
        try
        {
            var code = _codeBox.Password.Trim();
            if (_presence == CompanionInstallationPresence.Installed && ShouldReconfigureBeforeExternalEnroll(code, out var targetRelayOrigin))
            {
                await UpgradeCoreAsync(targetRelayOrigin, lanOptions: null);
                _currentDirectInvitation = null;
                _directCodeBox.Text = string.Empty;
                RefreshInstalledConfigSnapshot();
            }

            var enrolledStatus = await EnrollmentEntryWorkflow.EnrollAsync(
                code,
                _presence,
                origin => InstallCoreAsync(origin, lanOptions: null, plannedEnrollmentId: null),
                InvokeEnrollAsync,
                _closed.Token);

            ApplyRelayOrLegacyStatus(enrolledStatus, forceModeSync: false);
            await TryRefreshDirectStatusOnlyAsync(_closed.Token);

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

    private bool ShouldReconfigureBeforeExternalEnroll(string code, out string targetRelayOrigin)
    {
        targetRelayOrigin = string.Empty;
        Uri codeOrigin;
        try
        {
            codeOrigin = EnrollmentCodeInspector.GetRelayOrigin(code);
        }
        catch
        {
            return false;
        }

        targetRelayOrigin = codeOrigin.AbsoluteUri;
        if (_lastDirectStatus is { Active: true } || _installedConfig is { IsLanDirectEnabled: true })
            return true;

        var currentOrigin = _lastStatus?.RelayOrigin ?? _installedConfig?.RelayOrigin;
        return !string.IsNullOrWhiteSpace(currentOrigin)
            && !string.Equals(currentOrigin.TrimEnd('/'), targetRelayOrigin.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
    }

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
            var installed = _serviceHooks?.InstallAsync is not null
                ? await _serviceHooks.InstallAsync(origin, lanOptions, plannedEnrollmentId, _closed.Token)
                : await WindowsUnattendedInstaller.InstallWithConsentAsync(
                    _bundleDirectory,
                    origin,
                    lanOptions,
                    plannedEnrollmentId,
                    _closed.Token);
            _presence = CompanionInstallationPresence.Installed;
            _lastInstalled = installed;
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
            RefreshLocalizedText();
            return installed;
        }
        catch (Exception error)
        {
            if (_serviceHooks?.InstallAsync is null && OperatingSystem.IsWindows())
            {
                try { _presence = WindowsInstallationPresence.Inspect(); }
                catch { _presence = CompanionInstallationPresence.NeedsReview; }
            }
            else
            {
                _presence = error is UnattendedInstallationException { Code: "INSTALL_FAILED_ROLLED_BACK" }
                    ? CompanionInstallationPresence.Absent
                    : CompanionInstallationPresence.NeedsReview;
            }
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

    private async Task<InstalledUnattendedSupport> UpgradeCoreAsync(
        string origin,
        LanDirectInstallationOptions? lanOptions)
    {
        _installing = true;
        _closeButton.IsEnabled = false;
        _closeCaptionButton.IsEnabled = false;
        RefreshLocalizedText();
        try
        {
            var upgraded = _serviceHooks?.UpgradeAsync is not null
                ? await _serviceHooks.UpgradeAsync(origin, lanOptions, _closed.Token)
                : await WindowsUnattendedInstaller.UpgradeInstalledAsync(
                    _bundleDirectory,
                    origin,
                    lanOptions,
                    _closed.Token);
            _presence = CompanionInstallationPresence.Installed;
            _lastInstalled = upgraded;
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
            RefreshLocalizedText();
            return upgraded;
        }
        catch
        {
            if (_serviceHooks?.UpgradeAsync is null && OperatingSystem.IsWindows())
                _presence = WindowsInstallationPresence.Inspect();
            if (_presence == CompanionInstallationPresence.NeedsReview)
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
        if (!IsRevokeEnabled)
            return;

        SetBusy(true);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));

            EnrollmentManagementStatus status;
            var isRelayPendingOnly = !_isLanDirectMode
                && _lastDirectStatus?.IsBound != true
                && _lastStatus?.State is "pending" or "claimed" or "committing"
                && _lastStatus.InvitationId is not null;

            if (isRelayPendingOnly && _lastStatus!.InvitationId is Guid pendingRelayId)
            {
                status = await InvokeRevokeAsync(pendingRelayId, deadline.Token);
            }
            else
            {
                try
                {
                    status = await InvokeRevokeAllAsync(deadline.Token);
                }
                catch (EnrollmentException ex) when (ex.Code == "ENROLLMENT_REQUEST_INVALID" && _lastStatus?.InvitationId is Guid legacyId)
                {
                    status = await InvokeRevokeAsync(legacyId, deadline.Token);
                }
            }

            _currentDirectInvitation = null;
            _directCodeBox.Text = string.Empty;

            ApplyRelayOrLegacyStatus(status, forceModeSync: false);
            await TryRefreshDirectStatusOnlyAsync(deadline.Token);

            RefreshLocalizedText();
            UpdateAvailability();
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
        RefreshInstalledConfigSnapshot();

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));

        var relayStatus = await InvokeStatusAsync(deadline.Token);

        DirectManagementStatus? directStatus = null;
        var legacyDetected = false;
        try
        {
            directStatus = await InvokeDirectStatusAsync(deadline.Token);
        }
        catch (EnrollmentException ex) when (ex.Code == "ENROLLMENT_REQUEST_INVALID")
        {
            legacyDetected = true;
        }

        if (_closed.IsCancellationRequested)
            return;

        _isLegacyAuthority = legacyDetected;
        if (legacyDetected)
        {
            _lastDirectStatus = null;
            _currentDirectInvitation = null;
            _directCodeBox.Text = string.Empty;
        }
        else if (directStatus is not null)
        {
            var syncControls = !_hasSyncedInitialInstalledState;
            ApplyDirectStatusCore(directStatus, syncControls);
        }

        var shouldSyncMode = !_hasExplicitUserModeSelection && !_hasSyncedInitialInstalledState;
        ApplyRelayOrLegacyStatus(relayStatus, forceModeSync: shouldSyncMode);
        _hasSyncedInitialInstalledState = true;

        // When opening on an already-installed active v1 LAN Direct machine that has no active code or binding,
        // auto-mint one fresh invitation once so the pairing code is immediately ready to copy.
        if (_isLanDirectMode
            && !_isLegacyAuthority
            && directStatus is { Active: true, State: DirectManagementStatus.Idle }
            && _currentDirectInvitation is null
            && !_autoMintedInitialIdle
            && LanDirectInput.TryParseValidatedLanHost(_lanIpCombo.Text, out var autoHost, out _))
        {
            _autoMintedInitialIdle = true;
            try
            {
                var minted = await InvokeCreateDirectInvitationAsync(
                    autoHost,
                    directStatus.LanPort ?? GetEffectiveDisplayPort(),
                    IsAllowWindows10Tls12Checked,
                    deadline.Token);
                _currentDirectInvitation = minted;
                _directCodeBox.Text = minted.InvitationCode;
                await TryRefreshDirectStatusOnlyAsync(deadline.Token);
            }
            catch
            {
                // Non-fatal: user can click Regenerate manually.
            }
        }

        RefreshLocalizedText();
        UpdateAvailability();
    }

    private async Task TryRefreshDirectStatusOnlyAsync(CancellationToken cancellationToken)
    {
        if (_isLegacyAuthority)
            return;

        try
        {
            var direct = await InvokeDirectStatusAsync(cancellationToken);
            _isLegacyAuthority = false;
            ApplyDirectStatusCore(direct, syncControls: false);
        }
        catch (EnrollmentException ex) when (ex.Code == "ENROLLMENT_REQUEST_INVALID")
        {
            _isLegacyAuthority = true;
            _lastDirectStatus = null;
        }
    }

    private async Task TryRefreshRelayStatusQuietlyAsync(CancellationToken cancellationToken)
    {
        try
        {
            _lastStatus = await InvokeStatusAsync(cancellationToken);
        }
        catch
        {
            // Preserve direct status snapshot even if relay status query times out.
        }
    }

    private void RefreshInstalledConfigSnapshot()
    {
        if (_serviceHooks?.ReadInstalledConfig is not null)
        {
            var (found, cfg) = _serviceHooks.ReadInstalledConfig();
            _installedConfig = found ? cfg : null;
            return;
        }

        if (_hasInjectedInstalledConfig)
            return;

        if (WindowsUnattendedInstaller.TryReadInstalledConfiguration(out var config))
            _installedConfig = config;
    }

    private string ResolvePlannedAuthorityExecutablePath(Guid plannedEnrollmentId)
    {
        if (_presence == CompanionInstallationPresence.Installed)
        {
            if (_installedConfig is not null && !string.IsNullOrWhiteSpace(_installedConfig.ProgramDirectory))
            {
                return Path.Combine(_installedConfig.ProgramDirectory, WindowsLanFirewallManager.ExpectedExecutableName);
            }

            if (_serviceHooks?.ReadInstalledAuthorityPath is not null)
            {
                var (found, path) = _serviceHooks.ReadInstalledAuthorityPath();
                if (found && !string.IsNullOrWhiteSpace(path))
                    return path;
            }
            else if (WindowsUnattendedInstaller.TryReadInstalledAuthorityExecutablePath(out var existingExe))
            {
                return existingExe;
            }
        }

        var id = plannedEnrollmentId != Guid.Empty ? plannedEnrollmentId : Guid.NewGuid();
        return WindowsUnattendedInstaller.GetInstalledAuthorityExecutablePath(id);
    }

    private void ApplyDirectStatusCore(DirectManagementStatus directStatus, bool syncControls)
    {
        _lastDirectStatus = directStatus;

        if (_currentDirectInvitation is not null)
        {
            var matchesWaiting = directStatus.InvitationId == _currentDirectInvitation.InvitationId;
            var matchesPending = directStatus.PendingInvitationId == _currentDirectInvitation.InvitationId;
            var supersededByOther = directStatus.InvitationId is Guid otherId && otherId != _currentDirectInvitation.InvitationId;
            var consumedIntoBound = directStatus.IsBound && !matchesWaiting && !matchesPending;

            if (!directStatus.Active || supersededByOther || consumedIntoBound)
            {
                _currentDirectInvitation = null;
                _directCodeBox.Text = string.Empty;
            }
        }

        if (syncControls && directStatus.Active)
        {
            var prevSuppress = _suppressAutoRegenerate;
            _suppressAutoRegenerate = true;
            try
            {
                if (!_hasExplicitUserModeSelection)
                    _isLanDirectMode = true;

                if (directStatus.LanPort is int livePort and >= 1024 and <= 65535)
                    _lanPortBox.Text = livePort.ToString(CultureInfo.InvariantCulture);

                if (!string.IsNullOrWhiteSpace(directStatus.InvitationHost)
                    && LanDirectInput.TryParseValidatedLanHost(directStatus.InvitationHost, out var invHost, out _))
                {
                    if (!_lanIpCombo.Items.Contains(invHost))
                        _lanIpCombo.Items.Insert(0, invHost);
                    _lanIpCombo.SelectedItem = invHost;
                    _lanIpCombo.Text = invHost;
                }

                if (_currentDirectInvitation is null && directStatus.InvitationId is not null)
                    _allowWin10Tls12CheckBox.IsChecked = directStatus.AllowWindows10Tls12;
            }
            finally
            {
                _suppressAutoRegenerate = prevSuppress;
            }
        }
    }

    private void ApplyRelayOrLegacyStatus(EnrollmentManagementStatus status, bool forceModeSync)
    {
        if (_closed.IsCancellationRequested)
            return;

        _lastStatus = status;
        if (_footerEvent is not (FooterEventKind.LanInstalledSuccess or FooterEventKind.CopiedDirectCode or FooterEventKind.CopiedDeviceInfo))
            _footerEvent = FooterEventKind.DefaultPresenceOrStatus;
        _lastEnrollmentErrorCode = null;
        _lastSetupError = null;

        if (Uri.TryCreate(status.RelayOrigin, UriKind.Absolute, out var activeUri))
        {
            var isPrivateOrigin = IPAddress.TryParse(activeUri.Host, out var activeIp)
                && LanSubnetPolicy.IsPrivateLanOrLoopback(activeIp)
                && activeUri.Port is >= 1024 and <= 65535;

            var prevSuppress = _suppressAutoRegenerate;
            _suppressAutoRegenerate = true;
            try
            {
                if (isPrivateOrigin)
                {
                    if (forceModeSync)
                        _isLanDirectMode = true;

                    var hostIp = activeIp!.ToString();
                    if (string.IsNullOrWhiteSpace(_lastDirectStatus?.InvitationHost) && _currentDirectInvitation is null)
                    {
                        if (!_lanIpCombo.Items.Contains(hostIp))
                            _lanIpCombo.Items.Insert(0, hostIp);
                        _lanIpCombo.SelectedItem = hostIp;
                        _lanIpCombo.Text = hostIp;
                    }

                    // Only copy port from status.RelayOrigin when DirectStatus is active or explicitly synced,
                    // never overwrite default 49872 with legacy 8443 when _isLegacyAuthority is true.
                    if (forceModeSync && !_isLegacyAuthority && _lastDirectStatus is null && activeUri.Port != LanDirectInput.LegacyPort)
                        _lanPortBox.Text = activeUri.Port.ToString(CultureInfo.InvariantCulture);
                }
                else
                {
                    if (forceModeSync && _lastDirectStatus is not { Active: true })
                        _isLanDirectMode = false;

                    if (string.IsNullOrWhiteSpace(_relayBox.Text) || forceModeSync)
                        _relayBox.Text = activeUri.AbsoluteUri;
                }
            }
            finally
            {
                _suppressAutoRegenerate = prevSuppress;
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

        if (IsAnyPairingBound())
            return SetupStatusBadgeKind.InstalledBound;

        if (_isLanDirectMode)
        {
            if (_lastDirectStatus?.HasPendingRequest == true)
                return SetupStatusBadgeKind.InstalledPendingApproval;
            if (_isLegacyAuthority)
                return SetupStatusBadgeKind.InstalledLegacyUpgrade;
            if (_lastDirectStatus is { Active: true })
                return SetupStatusBadgeKind.InstalledUnpaired;
        }

        return _lastStatus?.State switch
        {
            "bound" => SetupStatusBadgeKind.InstalledBound,
            "pending" or "claimed" or "committing" or "revoking" => SetupStatusBadgeKind.InstalledInProgress,
            "idle" or "cancelled" or "revoked" or "expired" => SetupStatusBadgeKind.InstalledUnpaired,
            "faulted" => SetupStatusBadgeKind.NeedsReview,
            null => _lastDirectStatus is not null ? SetupStatusBadgeKind.InstalledUnpaired : SetupStatusBadgeKind.InstalledInProgress,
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
        var displayPort = TryGetActiveDirectPort(out var activePort) && ResolveLanUpgradeReason(out _, out _) == LanUpgradeReason.None
            ? activePort
            : GetEffectiveDisplayPort();
        _card1TitleText.Text = _isLanDirectMode ? loc.FormatLanCardTitle(displayPort) : loc.ExternalCardTitle;
        _lanCardContent.Visibility = _isLanDirectMode ? Visibility.Visible : Visibility.Collapsed;
        _externalCardContent.Visibility = _isLanDirectMode ? Visibility.Collapsed : Visibility.Visible;

        // Installed Info Banner inside Card 1
        var isInstalled = _presence == CompanionInstallationPresence.Installed;
        _installedBannerBorder.Visibility = isInstalled ? Visibility.Visible : Visibility.Collapsed;
        if (isInstalled)
        {
            var isBound = IsAnyPairingBound();
            _installedBannerBorder.Background = BrushHex(isBound ? "#ECFDF5" : "#EFF6FF");
            _installedBannerBorder.BorderBrush = BrushHex(isBound ? "#A7F3D0" : "#BFDBFE");

            var deviceId = _lastDirectStatus?.DeviceId
                ?? _lastStatus?.DeviceId
                ?? _installedConfig?.DeviceId
                ?? _lastInstalled?.DeviceId
                ?? "—";
            var compactId = deviceId.Length > 24 ? deviceId[..12] + "…" + deviceId[^8..] : deviceId;

            var showDirectEndpoint = _isLanDirectMode
                && (_lastDirectStatus is { Active: true }
                    || (_lastDirectStatus is null && !_isLegacyAuthority && (_installedConfig is null || _installedConfig.IsLanDirectEnabled)));
            var endpointTitle = showDirectEndpoint ? "Direct Endpoint: " : "Relay Origin: ";
            var endpointDisplay = showDirectEndpoint
                ? ResolveDisplayedDirectEndpoint()
                : (_lastStatus?.RelayOrigin ?? _installedConfig?.RelayOrigin ?? _lastInstalled?.RelayOrigin ?? "—");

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
            _installedDeviceText.Inlines.Add(new System.Windows.Documents.Run("   ·   " + endpointTitle)
            {
                FontWeight = FontWeights.SemiBold,
                Foreground = BrushHex("#334155"),
            });
            _installedDeviceText.Inlines.Add(new System.Windows.Documents.Run(endpointDisplay)
            {
                FontFamily = MonoFontFamily,
                Foreground = BrushHex("#0F172A"),
            });
            _installedDeviceText.ToolTip = $"Device ID: {deviceId}\n{endpointTitle}{endpointDisplay}";
            _copyInfoButtonText.Text = _copyInfoFeedbackActive ? loc.CopiedFeedback : loc.CopyInfoButton;
            _copyInfoButton.Foreground = BrushHex(_copyInfoFeedbackActive ? "#047857" : "#0F172A");
        }

        // LAN Direct Card 1 Amber Notice & Controls
        var upgradeReason = ResolveLanUpgradeReason(out var runningPort, out var targetPort);
        var showAmberNotice = isInstalled && _isLanDirectMode && upgradeReason != LanUpgradeReason.None;
        _lanAmberNoticeBorder.Visibility = showAmberNotice ? Visibility.Visible : Visibility.Collapsed;
        if (showAmberNotice)
        {
            _lanAmberNoticeText.Text = upgradeReason switch
            {
                LanUpgradeReason.LegacyAuthority => loc.FormatLegacyUpgradeAmberNotice(targetPort),
                LanUpgradeReason.DirectInactive => loc.FormatDirectInactiveAmberNotice(targetPort),
                LanUpgradeReason.PortChanged => loc.FormatPortChangedAmberNotice(runningPort, targetPort),
                _ => string.Empty,
            };
        }

        _lanIpLabelText.Text = loc.LanIpLabel;
        _refreshButtonText.Text = loc.RefreshButton;
        _lanPortLabelText.Text = loc.LanPortLabel;
        _allowWin10Tls12LabelText.Text = loc.AllowWindows10Tls12Label;

        var effectivePort = GetEffectiveDisplayPort();
        _installLanDirectButtonText.Text = _presence == CompanionInstallationPresence.Absent
            ? loc.FormatInstallLanDirectButton(effectivePort)
            : loc.FormatUpgradeLanDirectButton(effectivePort);
        _activeDirectPortPillText.Text = loc.FormatActiveDirectPortBadge(TryGetActiveDirectPort(out var activeListeningPort) ? activeListeningPort : effectivePort);
        _lanFirewallCaptionText.Text = loc.LanFirewallCaption;

        // External Relay Card 1 fields
        _externalUrlLabelText.Text = loc.ExternalUrlLabel;
        _relayWatermark.Text = loc.ExternalUrlPlaceholder;
        _relayWatermark.Visibility = string.IsNullOrEmpty(_relayBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;
        _installExternalButtonText.Text = _presence == CompanionInstallationPresence.Absent
            ? loc.InstallExternalOnlyButton
            : loc.ReconfigureExternalButton;
        _externalSkipHintText.Text = loc.ExternalSkipHint;

        // Card 2 (LAN Direct vs External Relay)
        _card2TitleText.Text = _isLanDirectMode ? loc.LanStep2CardTitle : loc.RelayStep2CardTitle;
        _directExpiryPillBorder.Visibility = _isLanDirectMode ? Visibility.Visible : Visibility.Collapsed;
        _lanCard2Content.Visibility = _isLanDirectMode ? Visibility.Visible : Visibility.Collapsed;
        _externalCard2Content.Visibility = _isLanDirectMode ? Visibility.Collapsed : Visibility.Visible;

        _lanAutoDiscoveryBannerText.Text = loc.LanAutoDiscoveryBannerText;
        _lanCard2SubtitleText.Text = loc.LanStep2Subtitle;
        _directCodeWatermarkText.Text = ResolveDirectCodePlaceholder(loc, upgradeReason);
        _directCodeWatermarkText.Visibility = string.IsNullOrEmpty(_directCodeBox.Text)
            ? Visibility.Visible
            : Visibility.Collapsed;

        _copyDirectCodeButtonText.Text = _copyDirectCodeFeedbackActive
            ? loc.CopiedDirectCodeFeedback
            : loc.CopyDirectCodeButton;
        _copyDirectCodeIconHost.Visibility = _copyDirectCodeFeedbackActive ? Visibility.Collapsed : Visibility.Visible;
        _regenerateDirectCodeButtonText.Text = loc.RegenerateDirectCodeButton;

        // Highlighted Incoming Mac Pairing Approval Card
        var hasPendingDirect = _isLanDirectMode && _lastDirectStatus?.PendingInvitationId is not null;
        _approvalCardBorder.Visibility = hasPendingDirect ? Visibility.Visible : Visibility.Collapsed;
        if (hasPendingDirect && _lastDirectStatus is not null)
        {
            _approvalHeaderText.Text = loc.FormatIncomingApprovalHeader(_lastDirectStatus.PendingControllerName);
            var pendingSas = _lastDirectStatus.PendingSasCode;
            var hasSas = !string.IsNullOrWhiteSpace(pendingSas);
            _approvalSasRow.Visibility = hasSas ? Visibility.Visible : Visibility.Collapsed;
            if (hasSas)
            {
                _approvalSasPrefixText.Text = loc.ApprovalSasPrefix;
                _approvalSasValueText.Text = pendingSas!.Trim();
            }
            else
            {
                _approvalSasValueText.Text = string.Empty;
            }

            _approvalFingerprintPrefixText.Text = loc.ApprovalFingerprintPrefix;
            var fullControllerId = _lastDirectStatus.PendingControllerDeviceId ?? string.Empty;
            _approvalFingerprintValueText.Text = LanDirectInput.FormatCompactHexFingerprint(fullControllerId);
            var tooltipValue = string.IsNullOrWhiteSpace(fullControllerId) ? null : fullControllerId;
            _approvalFingerprintPillBorder.ToolTip = tooltipValue;
            _approvalFingerprintValueText.ToolTip = tooltipValue;
            _approveDirectButtonText.Text = loc.ApproveDirectButton;
            _rejectDirectButtonText.Text = loc.RejectDirectButton;
        }

        // External Relay Card 2
        _card2CodeLabelText.Text = loc.Step2CodeLabel;
        _codeWatermarkText.Text = loc.FormatRelayCodePlaceholder();
        _codeWatermarkText.Visibility = _codeBox.Password.Length == 0
            ? Visibility.Visible
            : Visibility.Collapsed;
        _pasteButtonText.Text = loc.PasteButton;

        // Footer Buttons
        var isRelayPendingState = !_isLanDirectMode
            && _lastDirectStatus?.IsBound != true
            && _lastStatus?.State is "pending" or "claimed" or "committing";
        _revokeButtonText.Text = isRelayPendingState ? loc.CancelPairingButton : loc.RevokePairingButton;
        _connectButtonText.Text = loc.ConnectPrimaryButton;
        _closeButtonText.Text = loc.CloseButton;

        RefreshExpiryPillAndDirectButtons();
        ApplyFooterStatusMessage(loc, upgradeReason);
    }

    private string ResolveDirectCodePlaceholder(SetupLocalization loc, LanUpgradeReason upgradeReason)
    {
        if (_presence == CompanionInstallationPresence.Absent)
            return loc.DirectCodePlaceholderBeforeInstall;
        if (upgradeReason != LanUpgradeReason.None)
            return loc.DirectCodePlaceholderBeforeUpgrade;
        if (IsAnyPairingBound())
            return loc.DirectCodePlaceholderBound;
        return loc.DirectCodePlaceholderIdle;
    }

    private void RefreshExpiryPillAndDirectButtons()
    {
        var loc = SetupLocalization.Get(_language);
        var upgradeReason = ResolveLanUpgradeReason(out _, out _);

        DirectExpiryPillKind pillKind;
        var remainingSeconds = 0;

        if (_presence == CompanionInstallationPresence.Absent)
        {
            pillKind = DirectExpiryPillKind.BeforeInstall;
        }
        else if (upgradeReason != LanUpgradeReason.None)
        {
            pillKind = DirectExpiryPillKind.BeforeUpgrade;
        }
        else if (ResolveInvitationExpiresAtUnixSeconds() is long expiresAtUnix)
        {
            var delta = expiresAtUnix - _utcNow().ToUnixTimeSeconds();
            if (delta <= 0)
            {
                pillKind = DirectExpiryPillKind.Expired;
            }
            else
            {
                remainingSeconds = (int)Math.Min(int.MaxValue, delta);
                pillKind = remainingSeconds <= 60
                    ? DirectExpiryPillKind.ActiveExpiringSoon
                    : DirectExpiryPillKind.ActiveHealthy;
            }
        }
        else
        {
            pillKind = DirectExpiryPillKind.RegenerateOnDemand;
        }

        var pill = loc.GetDirectExpiryPill(pillKind, remainingSeconds);
        _directExpiryPillBorder.Background = BrushHex(pill.BackgroundHex);
        _directExpiryPillBorder.BorderBrush = BrushHex(pill.BorderHex);
        _directExpiryPillDot.Fill = BrushHex(pill.DotHex);
        _directExpiryPillText.Foreground = BrushHex(pill.TextHex);
        _directExpiryPillText.Text = pill.Label;

        var canCopyDirect = !string.IsNullOrWhiteSpace(_directCodeBox.Text)
            && (_currentDirectInvitation is null || !IsCurrentInvitationExpired());
        _copyDirectCodeButton.IsEnabled = canCopyDirect;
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

    private void ApplyFooterStatusMessage(SetupLocalization loc, LanUpgradeReason upgradeReason)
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
        else if (_footerEvent == FooterEventKind.CopiedDirectCode)
        {
            prefix = loc.IsChinese ? "已复制：" : "Copied: ";
            detail = loc.FormatCopiedDirectCodeDetail();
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
        else if (_isLanDirectMode)
        {
            if (_lastDirectStatus?.HasPendingRequest == true)
            {
                prefix = loc.PendingApprovalPrefix;
                detail = loc.FormatLanPendingApprovalDetail(_lastDirectStatus.PendingControllerName, _lastDirectStatus.PendingSasCode);
            }
            else if (IsAnyPairingBound())
            {
                prefix = loc.PairedPrefix;
                detail = loc.FormatLanBoundDetail(_lastDirectStatus?.PairedControllerName, ResolveDisplayedDirectEndpoint());
            }
            else if (upgradeReason != LanUpgradeReason.None)
            {
                prefix = loc.ReadyPrefix;
                detail = loc.FormatLanLegacyOrInactiveDetail(GetEffectiveDisplayPort());
            }
            else if (_lastDirectStatus is { Active: true })
            {
                prefix = loc.ReadyPrefix;
                detail = loc.FormatLanWaitingForMacDetail(ResolveDisplayedDirectEndpoint());
                if (_lastDirectStatus.ErrorCode is not null)
                {
                    isError = true;
                    detail = EnrollmentFailure.FromCode(_lastDirectStatus.ErrorCode, _language);
                }
            }
            else
            {
                prefix = loc.ReadingStatusPrefix;
                detail = loc.ReadingStatusDetail;
            }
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
        var installed = _presence == CompanionInstallationPresence.Installed;
        var needsReview = _presence == CompanionInstallationPresence.NeedsReview;
        var interactiveIdle = !_busy || _backgroundPoll;

        // Mode switcher usable when Absent AND Installed (disabled while _busy or NeedsReview)
        var canSwitchMode = !_busy && (absent || installed);
        _lanModeTabBorder.IsEnabled = canSwitchMode;
        _externalModeTabBorder.IsEnabled = canSwitchMode;
        _lanModeTabBorder.Opacity = canSwitchMode || _isLanDirectMode ? 1.0 : 0.65;
        _externalModeTabBorder.Opacity = canSwitchMode || !_isLanDirectMode ? 1.0 : 0.65;

        // LAN Direct Card 1 controls
        var upgradeReason = ResolveLanUpgradeReason(out _, out _);
        var showInstallOrUpgradeLanButton = _isLanDirectMode && (absent || (installed && upgradeReason != LanUpgradeReason.None));
        var showActiveDirectPortPill = _isLanDirectMode && installed && upgradeReason == LanUpgradeReason.None && _lastDirectStatus is { Active: true };

        _installLanDirectButton.Visibility = showInstallOrUpgradeLanButton ? Visibility.Visible : Visibility.Collapsed;
        _lanFirewallCaptionRow.Visibility = showInstallOrUpgradeLanButton ? Visibility.Visible : Visibility.Collapsed;
        _activeDirectPortPillBorder.Visibility = showActiveDirectPortPill ? Visibility.Visible : Visibility.Collapsed;

        var lanFieldsEditable = interactiveIdle && !needsReview;
        _lanIpCombo.IsEnabled = lanFieldsEditable;
        _refreshLanIpsButton.IsEnabled = lanFieldsEditable;
        _lanPortBox.IsEnabled = lanFieldsEditable;
        _allowWin10Tls12CheckBox.IsEnabled = lanFieldsEditable;
        _refreshIconHost.Content = CreateRefreshIcon(BrushHex(lanFieldsEditable ? "#1E293B" : "#94A3B8"));

        var canInstallOrUpgradeLan = !_busy
            && showInstallOrUpgradeLanButton
            && LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPortBox.Text, out _, out _, out _);
        _installLanDirectButton.IsEnabled = canInstallOrUpgradeLan;
        _installShieldIconHost.Content = CreateShieldCheckIcon(BrushHex(canInstallOrUpgradeLan ? "#1D4ED8" : "#94A3B8"));

        // LAN Direct Card 2 controls
        _directCodeBox.IsEnabled = !needsReview;
        var canRegenerate = !_busy
            && _isLanDirectMode
            && IsDirectServiceReadyForInvitation()
            && LanDirectInput.TryParseValidatedLanHost(_lanIpCombo.Text, out _, out _);
        _regenerateDirectCodeButton.IsEnabled = canRegenerate;
        _regenerateDirectCodeIconHost.Content = CreateRefreshIcon(BrushHex(canRegenerate ? "#1E293B" : "#94A3B8"));

        var canActOnPending = !_busy && _isLanDirectMode && _lastDirectStatus?.PendingInvitationId is not null;
        _approveDirectButton.IsEnabled = canActOnPending;
        _rejectDirectButton.IsEnabled = canActOnPending;
        _rejectDirectIconHost.Content = CreateCrossIcon(BrushHex(canActOnPending ? "#334155" : "#94A3B8"));

        RefreshExpiryPillAndDirectButtons();

        // External Relay Card 1 & Card 2 controls
        _relayBox.IsEnabled = interactiveIdle && !needsReview;
        var hasValidExternalOrigin = RelayOriginInput.TryNormalize(_relayBox.Text, out var normalizedExternal);
        var externalOriginChanged = absent
            || _lastDirectStatus is { Active: true }
            || _installedConfig is { IsLanDirectEnabled: true }
            || !string.Equals(
                normalizedExternal.TrimEnd('/'),
                (_lastStatus?.RelayOrigin ?? _installedConfig?.RelayOrigin ?? string.Empty).TrimEnd('/'),
                StringComparison.OrdinalIgnoreCase);

        _installExternalButton.IsEnabled = !_busy
            && !needsReview
            && !_isLanDirectMode
            && hasValidExternalOrigin
            && externalOriginChanged;

        var relayPresentation = EnrollmentPresentation.From(_lastStatus?.State ?? "idle", _lastStatus?.InvitationId is not null);
        var maySubmitRelay = absent
            || (installed && !IsAnyPairingBound() && (relayPresentation.MaySubmit || _lastStatus is null));
        var codeEnabled = !_isLanDirectMode && interactiveIdle && maySubmitRelay;
        _codeBox.IsEnabled = codeEnabled;
        _pasteCodeButton.IsEnabled = codeEnabled;
        UpdateCodeBoxVisualState();

        // Footer buttons: hide Relay-only [ 连接并绑定 Mac ] in LAN mode
        _connectButton.Visibility = _isLanDirectMode ? Visibility.Collapsed : Visibility.Visible;
        _connectButton.IsDefault = !_isLanDirectMode;
        _connectButton.IsEnabled = !_busy
            && !_isLanDirectMode
            && maySubmitRelay
            && !string.IsNullOrWhiteSpace(_codeBox.Password);

        var anyBound = IsAnyPairingBound();
        var relayMayRevoke = !_isLanDirectMode && installed && (anyBound || relayPresentation.MayRevoke);
        if (_isLanDirectMode)
        {
            _revokeButton.Visibility = installed && anyBound ? Visibility.Visible : Visibility.Collapsed;
            _revokeButton.IsEnabled = !_busy && installed && anyBound;
        }
        else
        {
            _revokeButton.Visibility = Visibility.Visible;
            _revokeButton.IsEnabled = !_busy && relayMayRevoke;
        }
    }

    // Service invocation wrappers (delegate to SetupServiceHooks when injected, otherwise production static clients)
    private Task<EnrollmentManagementStatus> InvokeStatusAsync(CancellationToken token)
        => _serviceHooks?.StatusAsync is not null
            ? _serviceHooks.StatusAsync(token)
            : WindowsEnrollmentManagementClient.StatusAsync(token);

    private Task<DirectManagementStatus> InvokeDirectStatusAsync(CancellationToken token)
        => _serviceHooks?.DirectStatusAsync is not null
            ? _serviceHooks.DirectStatusAsync(token)
            : WindowsEnrollmentManagementClient.DirectStatusAsync(token);

    private Task<DirectInvitationResult> InvokeCreateDirectInvitationAsync(
        string host,
        int? port,
        bool allowWindows10Tls12,
        CancellationToken token)
        => _serviceHooks?.CreateDirectInvitationAsync is not null
            ? _serviceHooks.CreateDirectInvitationAsync(host, port, allowWindows10Tls12, null, token)
            : WindowsEnrollmentManagementClient.CreateDirectInvitationAsync(host, port, allowWindows10Tls12, displayName: null, token);

    private Task<DirectManagementStatus> InvokeApproveDirectPairingAsync(Guid invitationId, CancellationToken token)
        => _serviceHooks?.ApproveDirectPairingAsync is not null
            ? _serviceHooks.ApproveDirectPairingAsync(invitationId, token)
            : WindowsEnrollmentManagementClient.ApproveDirectPairingAsync(invitationId, token);

    private Task<DirectManagementStatus> InvokeRejectDirectPairingAsync(Guid invitationId, CancellationToken token)
        => _serviceHooks?.RejectDirectPairingAsync is not null
            ? _serviceHooks.RejectDirectPairingAsync(invitationId, token)
            : WindowsEnrollmentManagementClient.RejectDirectPairingAsync(invitationId, token);

    private Task<EnrollmentManagementStatus> InvokeRevokeAllAsync(CancellationToken token)
        => _serviceHooks?.RevokeAllAsync is not null
            ? _serviceHooks.RevokeAllAsync(token)
            : WindowsEnrollmentManagementClient.RevokeAllAsync(token);

    private Task<EnrollmentManagementStatus> InvokeRevokeAsync(Guid invitationId, CancellationToken token)
        => _serviceHooks?.RevokeAsync is not null
            ? _serviceHooks.RevokeAsync(invitationId, token)
            : WindowsEnrollmentManagementClient.RevokeAsync(invitationId, token);

    private Task<EnrollmentManagementStatus> InvokeEnrollAsync(string code, CancellationToken token)
        => _serviceHooks?.EnrollAsync is not null
            ? _serviceHooks.EnrollAsync(code, token)
            : WindowsEnrollmentManagementClient.EnrollAsync(code, token);

    private void InvokeAuthorizeFirewallPort(
        string authorityExecutablePath,
        int port,
        DateTimeOffset approvedAtUtc,
        string approverDescription)
    {
        if (_serviceHooks?.AuthorizeFirewallPort is not null)
        {
            _serviceHooks.AuthorizeFirewallPort(authorityExecutablePath, port, approvedAtUtc, approverDescription);
            return;
        }

        _ = LanDirectInput.AuthorizeAndOpenFirewallPort(
            authorityExecutablePath,
            port,
            approvedAtUtc,
            approverDescription);
    }

    private void CleanupResources()
    {
        if (_cleanedUp)
            return;
        _cleanedUp = true;
        _poll.Stop();
        _countdownTimer.Stop();
        _copyDirectCodeResetTimer.Stop();
        _copyInfoResetTimer.Stop();
        _closed.Cancel();
        _closed.Dispose();
    }
}
