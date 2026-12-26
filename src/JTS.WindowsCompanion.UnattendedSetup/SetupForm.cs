using System.Globalization;
using System.Net;
using JTS.WindowsCompanion.Enrollment;
using JTS.WindowsCompanion.LanRelay;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed partial class SetupForm : Form
{
    private readonly string _bundleDirectory;
    private readonly CancellationTokenSource _closed = new();
    private readonly System.Windows.Forms.Timer _poll = new() { Interval = 2000 };
    private readonly RadioButton _externalModeRadio = new() { Text = "External Relay Server", AutoSize = true, Checked = true, AccessibleName = "External Relay Server mode" };
    private readonly RadioButton _lanDirectModeRadio = new() { Text = "LAN Direct Mode (No RDP, Port 8443)", AutoSize = true, AccessibleName = "LAN Direct Mode" };
    private readonly ComboBox _lanIpCombo = new() { DropDownStyle = ComboBoxStyle.DropDown, Dock = DockStyle.Fill, AccessibleName = "Local LAN IPv4 address" };
    private readonly Button _refreshLanIps = new() { Text = "Refresh IPs", AutoSize = true, MinimumSize = new Size(96, 30) };
    private readonly TextBox _lanPort = new() { Text = "8443", MaxLength = 5, Dock = DockStyle.Fill, AccessibleName = "LAN Direct HTTPS port" };
    private readonly TextBox _lanUrlPreview = new() { ReadOnly = true, Dock = DockStyle.Fill, AccessibleName = "LAN Direct Relay Station URL" };
    private readonly Button _copyLanUrl = new() { Text = "Copy URL", AutoSize = true, MinimumSize = new Size(104, 32) };
    private readonly TextBox _lanControllerSpki = new() { MaxLength = 2048, Dock = DockStyle.Fill, AccessibleName = "Optional Mac Controller Public Key SPKI Base64" };
    private readonly Button _installLanDirect = new() { Text = "Install & Authorize LAN Direct", AutoSize = true, MinimumSize = new Size(216, 36) };
    private readonly TextBox _code = new() { MaxLength = EnrollmentCodeInput.MaximumCharacters, UseSystemPasswordChar = true, Dock = DockStyle.Fill, AccessibleName = "One-use connection code" };
    private readonly TextBox _relay = new() { MaxLength = 2048, Dock = DockStyle.Fill, AccessibleName = "Relay HTTPS root address" };
    private readonly Button _connect = new() { Text = "Connect", AutoSize = true, MinimumSize = new Size(112, 36) };
    private readonly Button _install = new() { Text = "Install without pairing", AutoSize = true, MinimumSize = new Size(160, 36) };
    private readonly Button _revoke = new() { Text = "Revoke access", AutoSize = true, MinimumSize = new Size(112, 36) };
    private readonly Button _close = new() { Text = "Close", AutoSize = true, MinimumSize = new Size(112, 36) };
    private readonly Label _status = new() { AutoSize = true, Dock = DockStyle.Fill, AccessibleName = "Pairing status" };
    private readonly Label _detail = new() { AutoSize = true, Dock = DockStyle.Fill };
    private readonly TextBox _identifiers = new() { ReadOnly = true, Multiline = true, Dock = DockStyle.Fill, ScrollBars = ScrollBars.Vertical, AccessibleName = "Public device identifiers" };
    private readonly ProgressBar _progress = new() { Dock = DockStyle.Fill, Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 0, Visible = false };
    private System.Windows.Forms.Control _modeSelectorPanel = null!;
    private System.Windows.Forms.Control _optionalInstallation = null!;
    private System.Windows.Forms.Control _lanDirectPanel = null!;
    private System.Windows.Forms.Control _lanInstallSubpanel = null!;
    private CompanionInstallationPresence _presence;
    private EnrollmentManagementStatus? _lastStatus;
    private bool _busy, _backgroundPoll, _installing, _disposed;
    internal int ExitCode { get; private set; }

    internal SetupForm(string bundleDirectory, CompanionInstallationPresence presence)
    {
        _bundleDirectory = bundleDirectory; _presence = presence;
        InitializeLayout();
        PopulateLanIpAddresses();
        _status.Text = presence == CompanionInstallationPresence.Absent ? SetupText.Ready : "Reading pairing status…";
        if (presence == CompanionInstallationPresence.NeedsReview) _status.Text = SetupText.Review;
        _externalModeRadio.CheckedChanged += (_, _) => UpdateAvailability();
        _lanDirectModeRadio.CheckedChanged += (_, _) => UpdateAvailability();
        _lanIpCombo.SelectedIndexChanged += (_, _) => { UpdateLanUrlPreview(); UpdateAvailability(); };
        _lanIpCombo.TextChanged += (_, _) => { UpdateLanUrlPreview(); UpdateAvailability(); };
        _lanPort.TextChanged += (_, _) => { UpdateLanUrlPreview(); UpdateAvailability(); };
        _lanControllerSpki.TextChanged += (_, _) => UpdateAvailability();
        _refreshLanIps.Click += (_, _) => { PopulateLanIpAddresses(); UpdateAvailability(); };
        _copyLanUrl.Click += (_, _) => CopyLanUrlToClipboard();
        _installLanDirect.Click += async (_, _) => await InstallLanDirectOnlyAsync();
        _code.TextChanged += (_, _) => UpdateAvailability();
        _relay.TextChanged += (_, _) => UpdateAvailability();
        _connect.Click += async (_, _) => await ConnectAsync();
        _install.Click += async (_, _) => await InstallOnlyAsync();
        _revoke.Click += async (_, _) => await RevokeAsync();
        _close.Click += (_, _) => Close();
        _poll.Tick += async (_, _) => await RefreshStatusAsync();
        FormClosing += (_, args) => { if (_installing) args.Cancel = true; else _closed.Cancel(); };
        Shown += async (_, _) => { _code.Focus(); _poll.Start(); await RefreshStatusAsync(); };
        CancelButton = _close;
        UpdateLanUrlPreview();
        UpdateAvailability();
    }

    private void PopulateLanIpAddresses()
    {
        var current = _lanIpCombo.Text;
        var detected = LanDirectInput.DetectLocalPrivateLanIpv4Addresses();
        _lanIpCombo.BeginUpdate();
        try
        {
            _lanIpCombo.Items.Clear();
            foreach (var ip in detected)
                _lanIpCombo.Items.Add(ip);
            if (_lanIpCombo.Items.Count == 0)
                _lanIpCombo.Items.Add("127.0.0.1");

            if (!string.IsNullOrWhiteSpace(current) && _lanIpCombo.Items.Contains(current))
                _lanIpCombo.SelectedItem = current;
            else
                _lanIpCombo.SelectedIndex = 0;
        }
        finally
        {
            _lanIpCombo.EndUpdate();
        }
        UpdateLanUrlPreview();
    }

    private void UpdateLanUrlPreview()
    {
        if (LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPort.Text, out var displayUrl, out _, out _))
        {
            _lanUrlPreview.Text = displayUrl;
        }
        else
        {
            _lanUrlPreview.Text = string.Empty;
        }
    }

    private void CopyLanUrlToClipboard()
    {
        if (string.IsNullOrWhiteSpace(_lanUrlPreview.Text))
            return;

        Clipboard.SetText(_lanUrlPreview.Text);
        _detail.Text = $"Copied {_lanUrlPreview.Text} to clipboard. Add this address as a Relay Station in Mac JTS Terminal.";
    }

    private bool TryPromptFirewallConsent(int port, string authorityExecutablePath, out DateTimeOffset approvedAtUtc)
    {
        approvedAtUtc = default;
        var prompt = LanDirectInput.BuildFirewallAuthorizationPrompt(port, authorityExecutablePath);
        var result = MessageBox.Show(
            this,
            prompt,
            $"Authorize Windows Firewall Rule (TCP Port {port.ToString(CultureInfo.InvariantCulture)})",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2); // Explicit default-No!
        if (result != DialogResult.Yes)
            return false;

        approvedAtUtc = DateTimeOffset.UtcNow;
        return true;
    }

    private async Task ConnectAsync()
    {
        if (!_connect.Enabled) return;
        SetBusy(true);
        try
        {
            var code = _code.Text.Trim();
            if (_lanDirectModeRadio.Checked)
            {
                await ConnectLanDirectAsync(code);
            }
            else
            {
                ApplyStatus(await EnrollmentEntryWorkflow.EnrollAsync(code, _presence, InstallAsync,
                    WindowsEnrollmentManagementClient.EnrollAsync, _closed.Token));
            }
            if (!IsDisposed) _code.Clear();
        }
        catch (Exception error) { ShowFailure(error); }
        finally { if (!IsDisposed) SetBusy(false); }
    }

    private async Task ConnectLanDirectAsync(string code)
    {
        var codeOrigin = EnrollmentCodeInspector.GetRelayOrigin(code);
        if (_presence == CompanionInstallationPresence.Absent)
        {
            if (!LanDirectInput.TryParsePort(_lanPort.Text, out var configuredPort))
                throw new LanRelayException("LAN_FIREWALL_PORT_INVALID", 400);
            if (codeOrigin.Port != configuredPort)
                throw new LanRelayException("LAN_FIREWALL_PORT_MISMATCH", 400);
            if (!IPAddress.TryParse(codeOrigin.Host, out var codeIp) || !LanSubnetPolicy.IsPrivateLanOrLoopback(codeIp))
                throw new LanRelayException("LAN_ORIGIN_MISMATCH", 400);

            var admittedSpkis = LanDirectInput.ParseAdmittedControllerSpkis(_lanControllerSpki.Text);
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

        ApplyStatus(await EnrollmentEntryWorkflow.EnrollAsync(code, _presence, InstallAsync,
            WindowsEnrollmentManagementClient.EnrollAsync, _closed.Token));
    }

    private async Task InstallOnlyAsync()
    {
        if (!_install.Enabled || !RelayOriginInput.TryNormalize(_relay.Text, out var origin)) return;
        SetBusy(true);
        try { await InstallAsync(origin); await ReadStatusAsync(); }
        catch (Exception error) { ShowFailure(error); }
        finally { if (!IsDisposed) SetBusy(false); }
    }

    private async Task InstallLanDirectOnlyAsync()
    {
        if (!_installLanDirect.Enabled) return;
        SetBusy(true);
        try
        {
            if (!LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPort.Text, out var displayUrl, out var origin, out var port))
                throw new LanRelayException("LAN_FIREWALL_PORT_INVALID", 400);

            var admittedSpkis = LanDirectInput.ParseAdmittedControllerSpkis(_lanControllerSpki.Text);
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
            _detail.Text = $"LAN Direct is active at {displayUrl} and Windows Firewall TCP port {port.ToString(CultureInfo.InvariantCulture)} (Private LocalSubnet) is authorized. "
                + "Copy the URL above into Mac JTS Terminal, generate a one-use connection code, and paste it here.";
        }
        catch (Exception error) { ShowFailure(error); }
        finally { if (!IsDisposed) SetBusy(false); }
    }

    private async Task InstallAsync(string origin) => _ = await InstallCoreAsync(origin, lanOptions: null, plannedEnrollmentId: null);

    private async Task<InstalledUnattendedSupport> InstallCoreAsync(
        string origin,
        LanDirectInstallationOptions? lanOptions,
        Guid? plannedEnrollmentId)
    {
        _installing = true; _close.Enabled = false; ControlBox = false; _status.Text = SetupText.Busy;
        try
        {
            // Keep the native pre-await launch on the UI thread. Closing must not interrupt an installation transaction.
            var installed = await WindowsUnattendedInstaller.InstallWithConsentAsync(
                _bundleDirectory,
                origin,
                lanOptions,
                plannedEnrollmentId);
            _presence = CompanionInstallationPresence.Installed;
            _identifiers.Text = $"Device ID: {installed.DeviceId}\r\nRelay: {installed.RelayOrigin}";
            _status.Text = "Installed. Reading pairing status…";
            return installed;
        }
        catch { _presence = CompanionInstallationPresence.NeedsReview; ExitCode = 1; throw; }
        finally { _installing = false; _close.Enabled = true; ControlBox = true; }
    }

    private async Task RevokeAsync()
    {
        if (!_revoke.Enabled || _lastStatus?.InvitationId is not Guid invitation) return;
        SetBusy(true);
        try
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
            deadline.CancelAfter(TimeSpan.FromSeconds(30));
            ApplyStatus(await WindowsEnrollmentManagementClient.RevokeAsync(invitation, deadline.Token));
        }
        catch (Exception error) { ShowFailure(error); }
        finally { if (!IsDisposed) SetBusy(false); }
    }

    private async Task RefreshStatusAsync()
    {
        if (_busy || _presence != CompanionInstallationPresence.Installed || _closed.IsCancellationRequested) return;
        SetBusy(true, backgroundPoll: true);
        try { await ReadStatusAsync(); }
        catch (Exception error) { ShowFailure(error); }
        finally { if (!IsDisposed) SetBusy(false); }
    }

    private async Task ReadStatusAsync()
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(_closed.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        ApplyStatus(await WindowsEnrollmentManagementClient.StatusAsync(deadline.Token));
    }

    private void ApplyStatus(EnrollmentManagementStatus status)
    {
        if (_closed.IsCancellationRequested) return;
        _lastStatus = status;
        var text = EnrollmentPresentation.From(status.State, status.InvitationId.HasValue);
        _status.Text = text.Pairing; _detail.Text = text.Detail;
        _identifiers.Text = $"Device ID: {status.DeviceId}\r\nRelay: {status.RelayOrigin}";
        if (Uri.TryCreate(status.RelayOrigin, UriKind.Absolute, out var activeUri)
            && IPAddress.TryParse(activeUri.Host, out var activeIp)
            && LanSubnetPolicy.IsPrivateLanOrLoopback(activeIp)
            && activeUri.Port is >= 1024 and <= 65535)
        {
            _lanDirectModeRadio.Checked = true;
            _lanUrlPreview.Text = activeUri.GetLeftPart(UriPartial.Authority);
        }
        if (status.ErrorCode is not null) _detail.Text += "\r\n" + EnrollmentFailure.FromCode(status.ErrorCode);
        _revoke.Text = status.State == "bound" ? "Revoke access" : "Cancel pairing";
        UpdateAvailability();
    }

    private void ShowFailure(Exception error)
    {
        if (_closed.IsCancellationRequested) return;
        _detail.Text = error is EnrollmentException enrollment ? EnrollmentFailure.FromCode(enrollment.Code)
            : error is LanRelayException lan ? SetupFailure.From(new InvalidOperationException(LanDirectInput.SafeErrorCode(lan.Code))).Text
            : error is OperationCanceledException && error.Message != "INSTALL_LOCAL_CONSENT_DECLINED"
                ? "The service did not respond in time. Its saved pairing state is preserved; status will be checked again."
            : SetupFailure.From(error).Text;
    }

    private void SetBusy(bool busy, bool backgroundPoll = false)
    {
        _busy = busy; _backgroundPoll = busy && backgroundPoll;
        _progress.Visible = busy && !backgroundPoll; _progress.MarqueeAnimationSpeed = busy && !backgroundPoll ? 30 : 0;
        UpdateAvailability();
    }

    private void UpdateAvailability()
    {
        var absent = _presence == CompanionInstallationPresence.Absent;
        var isLanMode = _lanDirectModeRadio.Checked;
        var presentation = EnrollmentPresentation.From(_lastStatus?.State ?? "unavailable", _lastStatus?.InvitationId is not null);
        var maySubmit = absent || _presence == CompanionInstallationPresence.Installed && presentation.MaySubmit;

        _externalModeRadio.Enabled = !_busy && absent;
        _lanDirectModeRadio.Enabled = !_busy && absent;

        _code.Enabled = (!_busy || _backgroundPoll) && maySubmit;
        _connect.Enabled = !_busy && maySubmit && !string.IsNullOrWhiteSpace(_code.Text);

        _optionalInstallation.Visible = absent && !isLanMode;
        _relay.Enabled = !_busy;
        _install.Enabled = !_busy && absent && !isLanMode && RelayOriginInput.TryNormalize(_relay.Text, out _);

        _lanDirectPanel.Visible = isLanMode;
        _lanInstallSubpanel.Visible = absent && isLanMode;
        _lanIpCombo.Enabled = !_busy && absent;
        _refreshLanIps.Enabled = !_busy && absent;
        _lanPort.Enabled = !_busy && absent;
        _lanControllerSpki.Enabled = !_busy && absent;
        _copyLanUrl.Enabled = !string.IsNullOrWhiteSpace(_lanUrlPreview.Text);
        _installLanDirect.Enabled = !_busy
            && absent
            && isLanMode
            && LanDirectInput.TryFormatLanDisplayUrl(_lanIpCombo.Text, _lanPort.Text, out _, out _, out _);

        _revoke.Enabled = !_busy && _presence == CompanionInstallationPresence.Installed && presentation.MayRevoke;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_disposed)
        {
            _disposed = true; _poll.Stop(); _poll.Dispose(); _closed.Cancel(); _closed.Dispose();
        }
        base.Dispose(disposing);
    }
}
