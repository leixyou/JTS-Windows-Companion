namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed partial class SetupForm
{
    private void InitializeLayout()
    {
        Text = SetupText.Title;
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi; AutoScaleDimensions = new SizeF(96, 96);
        ClientSize = new Size(820, 860); MinimumSize = new Size(740, 760); MaximizeBox = false;
        var layout = new TableLayoutPanel
        { Dock = DockStyle.Fill, Padding = new Padding(24), ColumnCount = 1, RowCount = 14, AutoScroll = true };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (var i = 0; i < 11; i++) layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 72));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(layout);

        var heading = Label("Connect this Windows computer", 12);
        heading.Font = new Font(Font.FontFamily, 17, FontStyle.Bold);
        layout.Controls.Add(heading, 0, 0);
        layout.Controls.Add(Label(SetupText.Changes, 12), 0, 1);

        _modeSelectorPanel = BuildModeSelector();
        layout.Controls.Add(_modeSelectorPanel, 0, 2);

        layout.Controls.Add(Label("One-use connection code (jts-pair://enroll)", 6), 0, 3);
        _code.Margin = new Padding(0, 0, 0, 12);
        layout.Controls.Add(_code, 0, 4);

        _optionalInstallation = OptionalInstallation();
        layout.Controls.Add(_optionalInstallation, 0, 5);

        _lanDirectPanel = BuildLanDirectPanel();
        layout.Controls.Add(_lanDirectPanel, 0, 6);

        _progress.Margin = new Padding(0, 0, 0, 10); _progress.Height = 8;
        layout.Controls.Add(_progress, 0, 7);
        _status.Margin = new Padding(0, 0, 0, 6);
        _status.Font = new Font(Font, FontStyle.Bold);
        layout.Controls.Add(_status, 0, 8);
        _detail.Margin = new Padding(0, 0, 0, 12);
        layout.Controls.Add(_detail, 0, 9);
        layout.Controls.Add(Label(EnrollmentPresentation.RdpStatus, 10), 0, 10);
        _identifiers.Margin = new Padding(0, 0, 0, 12);
        layout.Controls.Add(_identifiers, 0, 12);

        var buttons = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 4, RowCount = 1, AutoSize = true, Margin = Padding.Empty };
        buttons.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        buttons.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        buttons.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        buttons.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _revoke.Margin = Padding.Empty; _connect.Margin = new Padding(0, 0, 10, 0); _close.Margin = Padding.Empty;
        buttons.Controls.Add(_revoke, 0, 0); buttons.Controls.Add(_connect, 2, 0); buttons.Controls.Add(_close, 3, 0);
        layout.Controls.Add(buttons, 0, 13);
    }

    private System.Windows.Forms.Control BuildModeSelector()
    {
        var panel = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true,
            Margin = new Padding(0, 0, 0, 12),
        };
        var modeLabel = new Label
        {
            Text = "Connection mode:",
            AutoSize = true,
            Font = new Font(Font, FontStyle.Bold),
            Margin = new Padding(0, 5, 12, 0),
        };
        _externalModeRadio.Margin = new Padding(0, 2, 18, 0);
        _lanDirectModeRadio.Margin = new Padding(0, 2, 0, 0);
        panel.Controls.Add(modeLabel);
        panel.Controls.Add(_externalModeRadio);
        panel.Controls.Add(_lanDirectModeRadio);
        return panel;
    }

    private System.Windows.Forms.Control OptionalInstallation()
    {
        var panel = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 2, AutoSize = true, Margin = new Padding(0, 0, 0, 14) };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var help = Label(SetupText.OriginHelp, 8);
        panel.Controls.Add(help, 0, 0); panel.SetColumnSpan(help, 2);
        _relay.Margin = new Padding(0, 6, 12, 0); _install.Margin = Padding.Empty;
        panel.Controls.Add(_relay, 0, 1); panel.Controls.Add(_install, 1, 1);
        return panel;
    }

    private System.Windows.Forms.Control BuildLanDirectPanel()
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 4,
            RowCount = 6,
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 14),
            Visible = false,
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var help = Label(SetupText.LanDirectHelp, 8);
        panel.Controls.Add(help, 0, 0);
        panel.SetColumnSpan(help, 4);

        var ipLabel = Label("Local LAN IPv4 address", 4);
        panel.Controls.Add(ipLabel, 0, 1);
        panel.SetColumnSpan(ipLabel, 2);
        var portLabel = Label("HTTPS / WSS TCP port", 4);
        panel.Controls.Add(portLabel, 2, 1);
        panel.SetColumnSpan(portLabel, 2);

        _lanIpCombo.Margin = new Padding(0, 0, 8, 8);
        _refreshLanIps.Margin = new Padding(0, 0, 16, 8);
        _lanPort.Margin = new Padding(0, 0, 8, 8);
        panel.Controls.Add(_lanIpCombo, 0, 2);
        panel.Controls.Add(_refreshLanIps, 1, 2);
        panel.Controls.Add(_lanPort, 2, 2);

        var urlLabel = Label("Relay Station URL to copy into Mac JTS Terminal:", 4);
        panel.Controls.Add(urlLabel, 0, 3);
        panel.SetColumnSpan(urlLabel, 4);

        _lanUrlPreview.Margin = new Padding(0, 0, 10, 10);
        _copyLanUrl.Margin = new Padding(0, 0, 0, 10);
        panel.Controls.Add(_lanUrlPreview, 0, 4);
        panel.SetColumnSpan(_lanUrlPreview, 3);
        panel.Controls.Add(_copyLanUrl, 3, 4);

        _lanInstallSubpanel = BuildLanInstallSubpanel();
        panel.Controls.Add(_lanInstallSubpanel, 0, 5);
        panel.SetColumnSpan(_lanInstallSubpanel, 4);

        return panel;
    }

    private System.Windows.Forms.Control BuildLanInstallSubpanel()
    {
        var sub = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 3,
            AutoSize = true,
            Margin = Padding.Empty,
        };
        sub.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        sub.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var spkiLabel = Label("Optional Mac Controller Public Key (P-256 SPKI Base64 — leave blank for one-code LAN pairing):", 4);
        sub.Controls.Add(spkiLabel, 0, 0);
        sub.SetColumnSpan(spkiLabel, 2);

        _lanControllerSpki.Margin = new Padding(0, 4, 12, 8);
        _installLanDirect.Margin = new Padding(0, 0, 0, 8);
        sub.Controls.Add(_lanControllerSpki, 0, 1);
        sub.Controls.Add(_installLanDirect, 1, 1);

        var fwNote = Label(SetupText.LanFirewallNote, 0);
        sub.Controls.Add(fwNote, 0, 2);
        sub.SetColumnSpan(fwNote, 2);
        return sub;
    }

    private static Label Label(string text, int bottom) => new()
    { Text = text, Dock = DockStyle.Fill, AutoSize = true, Margin = new Padding(0, 0, 0, bottom) };
}
