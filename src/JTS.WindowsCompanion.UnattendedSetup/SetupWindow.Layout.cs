using System.Globalization;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Shapes;
using System.Windows.Shell;
using Path = System.Windows.Shapes.Path;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed partial class SetupWindow
{
    internal Border RootVisual { get; private set; } = null!;

    private TextBlock _windowTitleText = null!;
    private Button _minimizeCaptionButton = null!;
    private Button _maximizeCaptionButton = null!;
    private Button _closeCaptionButton = null!;

    private TextBlock _headingText = null!;
    private TextBlock _subtitleText = null!;

    private Border _statusPillBorder = null!;
    private Ellipse _statusPillDot = null!;
    private TextBlock _statusPillText = null!;

    private Border _langZhSegment = null!;
    private TextBlock _langZhText = null!;
    private Border _langEnSegment = null!;
    private TextBlock _langEnText = null!;

    private Border _lanModeTabBorder = null!;
    private ContentControl _lanModeIconHost = null!;
    private TextBlock _lanModeTabText = null!;
    private Border _externalModeTabBorder = null!;
    private ContentControl _externalModeIconHost = null!;
    private TextBlock _externalModeTabText = null!;

    private TextBlock _card1TitleText = null!;
    private Border _installedBannerBorder = null!;
    private TextBlock _installedDeviceText = null!;
    private Button _copyInfoButton = null!;
    private TextBlock _copyInfoButtonText = null!;

    private StackPanel _lanCardContent = null!;
    private Border _lanAmberNoticeBorder = null!;
    private TextBlock _lanAmberNoticeText = null!;
    private TextBlock _lanIpLabelText = null!;
    private ComboBox _lanIpCombo = null!;
    private Button _refreshLanIpsButton = null!;
    private ContentControl _refreshIconHost = null!;
    private TextBlock _refreshButtonText = null!;
    private TextBlock _lanPortLabelText = null!;
    private TextBox _lanPortBox = null!;
    private CheckBox _allowWin10Tls12CheckBox = null!;
    private TextBlock _allowWin10Tls12LabelText = null!;
    private Border _activeDirectPortPillBorder = null!;
    private Ellipse _activeDirectPortPillDot = null!;
    private TextBlock _activeDirectPortPillText = null!;
    private Button _installLanDirectButton = null!;
    private ContentControl _installShieldIconHost = null!;
    private TextBlock _installLanDirectButtonText = null!;
    private StackPanel _lanFirewallCaptionRow = null!;
    private TextBlock _lanFirewallCaptionText = null!;

    private StackPanel _externalCardContent = null!;
    private TextBlock _externalUrlLabelText = null!;
    private TextBox _relayBox = null!;
    private TextBlock _relayWatermark = null!;
    private Button _installExternalButton = null!;
    private TextBlock _installExternalButtonText = null!;
    private TextBlock _externalSkipHintText = null!;

    private TextBlock _card2TitleText = null!;
    private Border _directExpiryPillBorder = null!;
    private Ellipse _directExpiryPillDot = null!;
    private TextBlock _directExpiryPillText = null!;

    private StackPanel _lanCard2Content = null!;
    private Border _lanAutoDiscoveryBannerBorder = null!;
    private TextBlock _lanAutoDiscoveryBannerText = null!;
    private TextBlock _lanCard2SubtitleText = null!;
    private TextBox _directCodeBox = null!;
    private TextBlock _directCodeWatermarkText = null!;
    private Button _copyDirectCodeButton = null!;
    private ContentControl _copyDirectCodeIconHost = null!;
    private TextBlock _copyDirectCodeButtonText = null!;
    private Button _regenerateDirectCodeButton = null!;
    private ContentControl _regenerateDirectCodeIconHost = null!;
    private TextBlock _regenerateDirectCodeButtonText = null!;

    private Border _approvalCardBorder = null!;
    private ContentControl _approvalBellIconHost = null!;
    private TextBlock _approvalHeaderText = null!;
    private StackPanel _approvalSasRow = null!;
    private TextBlock _approvalSasPrefixText = null!;
    private Border _approvalSasPillBorder = null!;
    private TextBlock _approvalSasValueText = null!;
    private TextBlock _approvalFingerprintPrefixText = null!;
    private Border _approvalFingerprintPillBorder = null!;
    private TextBlock _approvalFingerprintValueText = null!;
    private Button _approveDirectButton = null!;
    private ContentControl _approveDirectIconHost = null!;
    private TextBlock _approveDirectButtonText = null!;
    private Button _rejectDirectButton = null!;
    private ContentControl _rejectDirectIconHost = null!;
    private TextBlock _rejectDirectButtonText = null!;

    private StackPanel _externalCard2Content = null!;
    private TextBlock _card2CodeLabelText = null!;
    private Border _codeInputBorder = null!;
    private PasswordBox _codeBox = null!;
    private TextBlock _codeWatermarkText = null!;
    private Button _pasteCodeButton = null!;
    private TextBlock _pasteButtonText = null!;

    private ProgressBar _busyProgressBar = null!;
    private TextBlock _footerStatusText = null!;
    private Run _footerStatusPrefixRun = null!;
    private Run _footerStatusDetailRun = null!;
    private Button _revokeButton = null!;
    private TextBlock _revokeButtonText = null!;
    private Button _connectButton = null!;
    private TextBlock _connectButtonText = null!;
    private Button _closeButton = null!;
    private TextBlock _closeButtonText = null!;

    private void InitializeLayout()
    {
        Title = SetupText.Title;
        Width = 920;
        Height = 680;
        MinWidth = 840;
        MinHeight = 640;
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        ResizeMode = ResizeMode.CanResize;
        Background = BrushHex("#F4F6F9");
        FontFamily = UiFontFamily;
        UseLayoutRounding = true;
        SnapsToDevicePixels = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
        TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);
        Icon = CreateTerminalWindowIcon();

        WindowChrome.SetWindowChrome(this, new WindowChrome
        {
            CaptionHeight = 36,
            ResizeBorderThickness = new Thickness(6),
            GlassFrameThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            UseAeroCaptionButtons = false,
        });

        StateChanged += (_, _) =>
        {
            RootVisual.Padding = WindowState == WindowState.Maximized
                ? new Thickness(7)
                : new Thickness(0);
        };

        var shellGrid = new Grid();
        shellGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(36) });
        shellGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
        shellGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        var titleBar = BuildTitleBar();
        Grid.SetRow(titleBar, 0);
        shellGrid.Children.Add(titleBar);

        var mainScroll = new ScrollViewer
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
            Focusable = false,
            Padding = new Thickness(0),
        };
        mainScroll.Content = BuildMainBody();
        Grid.SetRow(mainScroll, 1);
        shellGrid.Children.Add(mainScroll);

        var footer = BuildFooterBar();
        Grid.SetRow(footer, 2);
        shellGrid.Children.Add(footer);

        RootVisual = new Border
        {
            Background = BrushHex("#F4F6F9"),
            BorderBrush = BrushHex("#DCE3EE"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            ClipToBounds = true,
            Child = shellGrid,
        };

        Content = RootVisual;
    }

    private FrameworkElement BuildTitleBar()
    {
        var bar = new Grid { Background = Brushes.Transparent };
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        bar.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var brandStack = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(18, 2, 0, 0),
        };
        brandStack.Children.Add(CreateTitleBarTerminalBadge());
        _windowTitleText = new TextBlock
        {
            Text = SetupText.Title,
            FontSize = 12.5,
            FontWeight = FontWeights.Medium,
            Foreground = BrushHex("#1E293B"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(8, 0, 0, 0),
        };
        brandStack.Children.Add(_windowTitleText);
        Grid.SetColumn(brandStack, 0);
        bar.Children.Add(brandStack);

        var captionStack = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Top,
            HorizontalAlignment = HorizontalAlignment.Right,
        };
        WindowChrome.SetIsHitTestVisibleInChrome(captionStack, true);

        _minimizeCaptionButton = new Button
        {
            Style = CreateCaptionButtonStyle(isCloseButton: false),
            Content = new Path
            {
                Data = Geometry.Parse("M 0,5 L 10,5"),
                Stroke = BrushHex("#334155"),
                StrokeThickness = 1.2,
                Width = 10,
                Height = 10,
            },
        };
        _minimizeCaptionButton.Click += (_, _) => WindowState = WindowState.Minimized;

        _maximizeCaptionButton = new Button
        {
            Style = CreateCaptionButtonStyle(isCloseButton: false),
            Content = new Rectangle
            {
                Width = 9.5,
                Height = 9.5,
                Stroke = BrushHex("#334155"),
                StrokeThickness = 1.2,
            },
        };
        _maximizeCaptionButton.Click += (_, _) =>
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

        var closeGlyph = new Path
        {
            Data = Geometry.Parse("M 0,0 L 9.5,9.5 M 9.5,0 L 0,9.5"),
            StrokeThickness = 1.2,
            Width = 9.5,
            Height = 9.5,
        };
        closeGlyph.SetBinding(Shape.StrokeProperty, new System.Windows.Data.Binding(nameof(Foreground))
        {
            RelativeSource = new System.Windows.Data.RelativeSource(
                System.Windows.Data.RelativeSourceMode.FindAncestor,
                typeof(Button),
                1),
        });

        _closeCaptionButton = new Button
        {
            Style = CreateCaptionButtonStyle(isCloseButton: true),
            Content = closeGlyph,
        };
        _closeCaptionButton.Click += (_, _) => Close();

        captionStack.Children.Add(_minimizeCaptionButton);
        captionStack.Children.Add(_maximizeCaptionButton);
        captionStack.Children.Add(_closeCaptionButton);
        Grid.SetColumn(captionStack, 1);
        bar.Children.Add(captionStack);

        return bar;
    }

    private FrameworkElement BuildMainBody()
    {
        var body = new StackPanel
        {
            Margin = new Thickness(28, 5, 28, 10),
        };

        body.Children.Add(BuildHeaderRow());
        body.Children.Add(BuildModeSwitcher());
        body.Children.Add(BuildStep1Card());
        body.Children.Add(BuildStep2Card());

        return body;
    }

    private FrameworkElement BuildHeaderRow()
    {
        var grid = new Grid { Margin = new Thickness(0, 0, 0, 11) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var leftStack = new StackPanel { VerticalAlignment = VerticalAlignment.Center };
        _headingText = new TextBlock
        {
            FontSize = 23,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0F172A"),
        };
        _subtitleText = new TextBlock
        {
            FontSize = 12.6,
            Foreground = BrushHex("#64748B"),
            Margin = new Thickness(0, 3, 0, 0),
            TextWrapping = TextWrapping.Wrap,
        };
        leftStack.Children.Add(_headingText);
        leftStack.Children.Add(_subtitleText);
        Grid.SetColumn(leftStack, 0);
        grid.Children.Add(leftStack);

        var rightStack = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 0, 0),
        };

        var pillInner = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _statusPillDot = new Ellipse
        {
            Width = 7.5,
            Height = 7.5,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0),
        };
        _statusPillText = new TextBlock
        {
            FontSize = 12.3,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
        };
        pillInner.Children.Add(_statusPillDot);
        pillInner.Children.Add(_statusPillText);

        _statusPillBorder = new Border
        {
            CornerRadius = new CornerRadius(14),
            Padding = new Thickness(12, 5, 12, 5),
            BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 10, 0),
            Child = pillInner,
        };
        AutomationProperties.SetName(_statusPillBorder, "Pairing status badge");
        rightStack.Children.Add(_statusPillBorder);

        rightStack.Children.Add(BuildLanguageToggle());

        Grid.SetColumn(rightStack, 1);
        grid.Children.Add(rightStack);
        return grid;
    }

    private FrameworkElement BuildLanguageToggle()
    {
        var track = new Border
        {
            Background = BrushHex("#E5EAF2"),
            BorderBrush = BrushHex("#DCE3EE"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(15),
            Padding = new Thickness(3),
            VerticalAlignment = VerticalAlignment.Center,
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _langZhText = new TextBlock
        {
            Text = "中文",
            FontSize = 12.3,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _langZhSegment = new Border
        {
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(11, 3.5, 11, 3.5),
            Cursor = Cursors.Hand,
            Child = _langZhText,
        };
        _langZhSegment.MouseLeftButtonUp += (_, _) => SetLanguage(SetupLanguage.Chinese);
        AutomationProperties.SetName(_langZhSegment, "Switch language to Chinese");

        _langEnText = new TextBlock
        {
            Text = "EN",
            FontSize = 12.3,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _langEnSegment = new Border
        {
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(11, 3.5, 11, 3.5),
            Cursor = Cursors.Hand,
            Child = _langEnText,
        };
        _langEnSegment.MouseLeftButtonUp += (_, _) => SetLanguage(SetupLanguage.English);
        AutomationProperties.SetName(_langEnSegment, "Switch language to English");

        Grid.SetColumn(_langZhSegment, 0);
        Grid.SetColumn(_langEnSegment, 1);
        grid.Children.Add(_langZhSegment);
        grid.Children.Add(_langEnSegment);
        track.Child = grid;
        return track;
    }

    private FrameworkElement BuildModeSwitcher()
    {
        var track = new Border
        {
            Background = BrushHex("#E5EAF2"),
            BorderBrush = BrushHex("#DCE3EE"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(9.5),
            Padding = new Thickness(4),
            Height = 40,
            Margin = new Thickness(0, 0, 0, 11),
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(4) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var lanInner = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _lanModeIconHost = new ContentControl
        {
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 7, 0),
            Focusable = false,
        };
        _lanModeTabText = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        lanInner.Children.Add(_lanModeIconHost);
        lanInner.Children.Add(_lanModeTabText);

        _lanModeTabBorder = new Border
        {
            CornerRadius = new CornerRadius(7),
            Cursor = Cursors.Hand,
            Child = lanInner,
        };
        _lanModeTabBorder.MouseLeftButtonUp += (_, _) =>
        {
            if (_lanModeTabBorder.IsEnabled)
                SetMode(lanDirect: true, explicitUserSelection: true);
        };
        AutomationProperties.SetName(_lanModeTabBorder, "LAN Direct Mode");

        var extInner = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _externalModeIconHost = new ContentControl
        {
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 7, 0),
            Focusable = false,
        };
        _externalModeTabText = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        extInner.Children.Add(_externalModeIconHost);
        extInner.Children.Add(_externalModeTabText);

        _externalModeTabBorder = new Border
        {
            CornerRadius = new CornerRadius(7),
            Cursor = Cursors.Hand,
            Child = extInner,
        };
        _externalModeTabBorder.MouseLeftButtonUp += (_, _) =>
        {
            if (_externalModeTabBorder.IsEnabled)
                SetMode(lanDirect: false, explicitUserSelection: true);
        };
        AutomationProperties.SetName(_externalModeTabBorder, "External Relay Server Mode");

        Grid.SetColumn(_lanModeTabBorder, 0);
        Grid.SetColumn(_externalModeTabBorder, 2);
        grid.Children.Add(_lanModeTabBorder);
        grid.Children.Add(_externalModeTabBorder);
        track.Child = grid;
        return track;
    }

    private FrameworkElement BuildStep1Card()
    {
        var card = new Border
        {
            Background = BrushHex("#FFFFFF"),
            BorderBrush = BrushHex("#E2E8F0"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(22, 14, 22, 13),
            Margin = new Thickness(0, 0, 0, 11),
            Effect = CreateCardShadow(),
        };

        var stack = new StackPanel();

        var headerRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 0, 0, 10),
        };
        headerRow.Children.Add(CreateStepBadge("1"));
        _card1TitleText = new TextBlock
        {
            FontSize = 15.2,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0F172A"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        headerRow.Children.Add(_card1TitleText);
        stack.Children.Add(headerRow);

        _installedBannerBorder = BuildInstalledInfoBanner();
        stack.Children.Add(_installedBannerBorder);

        _lanCardContent = BuildLanDirectCardBody();
        stack.Children.Add(_lanCardContent);

        _externalCardContent = BuildExternalRelayCardBody();
        stack.Children.Add(_externalCardContent);

        card.Child = stack;
        return card;
    }

    private Border BuildInstalledInfoBanner()
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _installedDeviceText = new TextBlock
        {
            FontFamily = UiFontFamily,
            FontSize = 12.2,
            Foreground = BrushHex("#0F172A"),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        Grid.SetColumn(_installedDeviceText, 0);
        grid.Children.Add(_installedDeviceText);

        _copyInfoButtonText = new TextBlock { FontSize = 12, VerticalAlignment = VerticalAlignment.Center };
        _copyInfoButton = new Button
        {
            Style = CreateSecondaryButtonStyle(),
            Height = 28,
            Padding = new Thickness(12, 0, 12, 0),
            Content = _copyInfoButtonText,
        };
        _copyInfoButton.Click += (_, _) => CopyInstalledInfoToClipboard();
        Grid.SetColumn(_copyInfoButton, 2);
        grid.Children.Add(_copyInfoButton);

        return new Border
        {
            Background = BrushHex("#EFF6FF"),
            BorderBrush = BrushHex("#BFDBFE"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(12, 5.5, 10, 5.5),
            Margin = new Thickness(0, 0, 0, 10),
            Visibility = Visibility.Collapsed,
            Child = grid,
        };
    }

    private StackPanel BuildLanDirectCardBody()
    {
        var container = new StackPanel();

        // Amber legacy / port / inactive upgrade notice
        var amberGrid = new Grid();
        amberGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        amberGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var amberIcon = new Border
        {
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 1.5, 8, 0),
            Child = CreateWarningTriangleIcon(BrushHex("#D97706")),
        };
        Grid.SetColumn(amberIcon, 0);
        amberGrid.Children.Add(amberIcon);

        _lanAmberNoticeText = new TextBlock
        {
            FontSize = 12.2,
            FontWeight = FontWeights.Medium,
            Foreground = BrushHex("#92400E"),
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
        };
        Grid.SetColumn(_lanAmberNoticeText, 1);
        amberGrid.Children.Add(_lanAmberNoticeText);

        _lanAmberNoticeBorder = new Border
        {
            Background = BrushHex("#FFFBEB"),
            BorderBrush = BrushHex("#FCD34D"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(12, 7.5, 12, 7.5),
            Margin = new Thickness(0, 0, 0, 10),
            Visibility = Visibility.Collapsed,
            Child = amberGrid,
        };
        AutomationProperties.SetName(_lanAmberNoticeBorder, "LAN Direct upgrade notice");
        container.Children.Add(_lanAmberNoticeBorder);

        // Two-column LAN IPv4 + Refresh and Port row
        var twoCol = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.3, GridUnitType.Star) });
        twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
        twoCol.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.85, GridUnitType.Star) });

        var leftCol = new StackPanel();
        _lanIpLabelText = new TextBlock
        {
            FontSize = 12.3,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#1E293B"),
            Margin = new Thickness(0, 0, 0, 4.5),
        };
        leftCol.Children.Add(_lanIpLabelText);

        var ipRow = new Grid();
        ipRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        ipRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        ipRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _lanIpCombo = new ComboBox
        {
            Style = CreateFluentEditableComboBoxStyle(),
            Height = 35,
        };
        AutomationProperties.SetName(_lanIpCombo, "Local LAN IPv4 address");
        Grid.SetColumn(_lanIpCombo, 0);
        ipRow.Children.Add(_lanIpCombo);

        var refreshContent = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _refreshIconHost = new ContentControl
        {
            Content = CreateRefreshIcon(BrushHex("#1E293B")),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0),
            Focusable = false,
        };
        _refreshButtonText = new TextBlock { FontSize = 12.6, VerticalAlignment = VerticalAlignment.Center };
        refreshContent.Children.Add(_refreshIconHost);
        refreshContent.Children.Add(_refreshButtonText);

        _refreshLanIpsButton = new Button
        {
            Style = CreateSecondaryButtonStyle(),
            Height = 35,
            Padding = new Thickness(12, 0, 13, 0),
            Content = refreshContent,
        };
        AutomationProperties.SetName(_refreshLanIpsButton, "Refresh local LAN IPv4 addresses");
        Grid.SetColumn(_refreshLanIpsButton, 2);
        ipRow.Children.Add(_refreshLanIpsButton);

        leftCol.Children.Add(ipRow);
        Grid.SetColumn(leftCol, 0);
        twoCol.Children.Add(leftCol);

        var rightCol = new StackPanel();
        _lanPortLabelText = new TextBlock
        {
            FontSize = 12.3,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#1E293B"),
            Margin = new Thickness(0, 0, 0, 4.5),
        };
        rightCol.Children.Add(_lanPortLabelText);

        _lanPortBox = new TextBox
        {
            Style = CreateFluentTextBoxStyle(readOnlyTinted: false),
            FontFamily = MonoFontFamily,
            Height = 35,
            Text = LanDirectInput.DefaultPort.ToString(CultureInfo.InvariantCulture),
            MaxLength = 5,
        };
        AutomationProperties.SetName(_lanPortBox, "LAN Direct TCP port");
        rightCol.Children.Add(_lanPortBox);
        Grid.SetColumn(rightCol, 2);
        twoCol.Children.Add(rightCol);

        container.Children.Add(twoCol);

        // Windows 10 TLS 1.2 compatibility checkbox + Install / Upgrade shield button (or active port badge)
        var actionRow = new Grid { Margin = new Thickness(0, 1, 0, 0) };
        actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        actionRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _allowWin10Tls12LabelText = new TextBlock
        {
            FontSize = 12.5,
            Foreground = BrushHex("#1E293B"),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        _allowWin10Tls12CheckBox = new CheckBox
        {
            Style = CreateFluentCheckBoxStyle(),
            VerticalAlignment = VerticalAlignment.Center,
            HorizontalAlignment = HorizontalAlignment.Left,
            Content = _allowWin10Tls12LabelText,
        };
        AutomationProperties.SetName(_allowWin10Tls12CheckBox, "Allow Windows 10 and Server 2019 TLS 1.2 compatibility");
        Grid.SetColumn(_allowWin10Tls12CheckBox, 0);
        actionRow.Children.Add(_allowWin10Tls12CheckBox);

        var rightActionHost = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var activePillInner = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _activeDirectPortPillDot = new Ellipse
        {
            Width = 6.5,
            Height = 6.5,
            Fill = BrushHex("#10B981"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0),
        };
        _activeDirectPortPillText = new TextBlock
        {
            FontSize = 12,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#047857"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        activePillInner.Children.Add(_activeDirectPortPillDot);
        activePillInner.Children.Add(_activeDirectPortPillText);
        _activeDirectPortPillBorder = new Border
        {
            Background = BrushHex("#ECFDF5"),
            BorderBrush = BrushHex("#A7F3D0"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(11, 4, 11, 4),
            VerticalAlignment = VerticalAlignment.Center,
            Visibility = Visibility.Collapsed,
            Child = activePillInner,
        };
        rightActionHost.Children.Add(_activeDirectPortPillBorder);

        var installContent = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        _installShieldIconHost = new ContentControl
        {
            Content = CreateShieldCheckIcon(BrushHex("#1D4ED8")),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 7, 0),
            Focusable = false,
        };
        _installLanDirectButtonText = new TextBlock { FontSize = 12.6, VerticalAlignment = VerticalAlignment.Center };
        installContent.Children.Add(_installShieldIconHost);
        installContent.Children.Add(_installLanDirectButtonText);

        _installLanDirectButton = new Button
        {
            Style = CreateCobaltOutlineButtonStyle(),
            Height = 35,
            Padding = new Thickness(14, 0, 15, 0),
            Content = installContent,
        };
        AutomationProperties.SetName(_installLanDirectButton, "Install or upgrade LAN Direct service and authorize firewall port");
        rightActionHost.Children.Add(_installLanDirectButton);

        Grid.SetColumn(rightActionHost, 2);
        actionRow.Children.Add(rightActionHost);
        container.Children.Add(actionRow);

        _lanFirewallCaptionRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 8, 0, 0),
        };
        _lanFirewallCaptionRow.Children.Add(new Border
        {
            Margin = new Thickness(2, 0, 6, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Child = CreateSmallShieldOutlineIcon(BrushHex("#64748B")),
        });
        _lanFirewallCaptionText = new TextBlock
        {
            FontSize = 11.5,
            Foreground = BrushHex("#64748B"),
            VerticalAlignment = VerticalAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
        };
        _lanFirewallCaptionRow.Children.Add(_lanFirewallCaptionText);
        container.Children.Add(_lanFirewallCaptionRow);

        return container;
    }

    private StackPanel BuildExternalRelayCardBody()
    {
        var container = new StackPanel { Visibility = Visibility.Collapsed };

        _externalUrlLabelText = new TextBlock
        {
            FontSize = 12.3,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#1E293B"),
            Margin = new Thickness(0, 0, 0, 5),
        };
        container.Children.Add(_externalUrlLabelText);

        var row = new Grid { Margin = new Thickness(0, 0, 0, 10) };
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var relayInputGrid = new Grid();
        _relayBox = new TextBox
        {
            Style = CreateFluentTextBoxStyle(readOnlyTinted: false),
            Height = 36,
            MaxLength = 2048,
            FontFamily = MonoFontFamily,
            FontSize = 13.2,
        };
        AutomationProperties.SetName(_relayBox, "External Relay HTTPS Root URL");
        _relayWatermark = new TextBlock
        {
            FontFamily = MonoFontFamily,
            FontSize = 13.2,
            Foreground = BrushHex("#94A3B8"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 12, 0),
            IsHitTestVisible = false,
        };
        relayInputGrid.Children.Add(_relayBox);
        relayInputGrid.Children.Add(_relayWatermark);
        Grid.SetColumn(relayInputGrid, 0);
        row.Children.Add(relayInputGrid);

        _installExternalButtonText = new TextBlock { FontSize = 12.6, VerticalAlignment = VerticalAlignment.Center };
        _installExternalButton = new Button
        {
            Style = CreateCobaltOutlineButtonStyle(),
            Height = 36,
            Padding = new Thickness(16, 0, 16, 0),
            Content = _installExternalButtonText,
        };
        AutomationProperties.SetName(_installExternalButton, "Install or reconfigure External Relay background service");
        Grid.SetColumn(_installExternalButton, 2);
        row.Children.Add(_installExternalButton);

        container.Children.Add(row);

        _externalSkipHintText = new TextBlock
        {
            FontSize = 12.1,
            Foreground = BrushHex("#64748B"),
            TextWrapping = TextWrapping.Wrap,
        };
        container.Children.Add(_externalSkipHintText);

        return container;
    }

    private FrameworkElement BuildStep2Card()
    {
        var card = new Border
        {
            Background = BrushHex("#FFFFFF"),
            BorderBrush = BrushHex("#E2E8F0"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(22, 14, 22, 14),
            Effect = CreateCardShadow(),
        };

        var stack = new StackPanel();

        var headerGrid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var headerLeft = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        headerLeft.Children.Add(CreateStepBadge("2"));
        _card2TitleText = new TextBlock
        {
            FontSize = 15.2,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0F172A"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        headerLeft.Children.Add(_card2TitleText);
        Grid.SetColumn(headerLeft, 0);
        headerGrid.Children.Add(headerLeft);

        var expiryInner = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _directExpiryPillDot = new Ellipse
        {
            Width = 6.5,
            Height = 6.5,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0),
        };
        _directExpiryPillText = new TextBlock
        {
            FontSize = 12,
            FontWeight = FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center,
        };
        expiryInner.Children.Add(_directExpiryPillDot);
        expiryInner.Children.Add(_directExpiryPillText);

        _directExpiryPillBorder = new Border
        {
            CornerRadius = new CornerRadius(12),
            Padding = new Thickness(11, 3.5, 11, 3.5),
            BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center,
            Child = expiryInner,
        };
        AutomationProperties.SetName(_directExpiryPillBorder, "Direct pairing code expiration status");
        Grid.SetColumn(_directExpiryPillBorder, 2);
        headerGrid.Children.Add(_directExpiryPillBorder);

        stack.Children.Add(headerGrid);

        _lanCard2Content = BuildLanCard2Body();
        stack.Children.Add(_lanCard2Content);

        _externalCard2Content = BuildExternalCard2Body();
        stack.Children.Add(_externalCard2Content);

        card.Child = stack;
        return card;
    }

    private StackPanel BuildLanCard2Body()
    {
        var stack = new StackPanel();

        var discoveryGrid = new Grid();
        discoveryGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        discoveryGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        var discoveryDot = new Ellipse
        {
            Width = 7.5,
            Height = 7.5,
            Fill = BrushHex("#10B981"),
            VerticalAlignment = VerticalAlignment.Top,
            Margin = new Thickness(0, 5, 8, 0),
        };
        Grid.SetColumn(discoveryDot, 0);
        discoveryGrid.Children.Add(discoveryDot);

        _lanAutoDiscoveryBannerText = new TextBlock
        {
            FontSize = 12.1,
            FontWeight = FontWeights.Medium,
            Foreground = BrushHex("#065F46"),
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center,
        };
        Grid.SetColumn(_lanAutoDiscoveryBannerText, 1);
        discoveryGrid.Children.Add(_lanAutoDiscoveryBannerText);

        _lanAutoDiscoveryBannerBorder = new Border
        {
            Background = BrushHex("#ECFDF5"),
            BorderBrush = BrushHex("#A7F3D0"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(8),
            Padding = new Thickness(11, 7, 11, 7),
            Margin = new Thickness(0, 0, 0, 8),
            Child = discoveryGrid,
        };
        AutomationProperties.SetName(_lanAutoDiscoveryBannerBorder, "LAN Auto-Discovery status");
        stack.Children.Add(_lanAutoDiscoveryBannerBorder);

        _lanCard2SubtitleText = new TextBlock
        {
            FontSize = 12.0,
            Foreground = BrushHex("#64748B"),
            Margin = new Thickness(0, 0, 0, 7),
            TextWrapping = TextWrapping.Wrap,
        };
        stack.Children.Add(_lanCard2SubtitleText);

        var codeRow = new Grid();
        codeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        codeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        codeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        codeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        codeRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var codeBoxGrid = new Grid();
        _directCodeBox = new TextBox
        {
            Style = CreateFluentDirectCodeTextBoxStyle(),
            Height = 36,
            IsReadOnly = true,
            IsReadOnlyCaretVisible = false,
        };
        AutomationProperties.SetName(_directCodeBox, "Windows LAN Direct pairing code");

        _directCodeWatermarkText = new TextBlock
        {
            FontSize = 12.4,
            Foreground = BrushHex("#94A3B8"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 12, 0),
            IsHitTestVisible = false,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        codeBoxGrid.Children.Add(_directCodeBox);
        codeBoxGrid.Children.Add(_directCodeWatermarkText);
        Grid.SetColumn(codeBoxGrid, 0);
        codeRow.Children.Add(codeBoxGrid);

        var copyCodeContent = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _copyDirectCodeIconHost = new ContentControl
        {
            Content = CreateCopyIcon(Brushes.White),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0),
            Focusable = false,
        };
        _copyDirectCodeButtonText = new TextBlock
        {
            FontSize = 12.8,
            VerticalAlignment = VerticalAlignment.Center,
        };
        copyCodeContent.Children.Add(_copyDirectCodeIconHost);
        copyCodeContent.Children.Add(_copyDirectCodeButtonText);

        _copyDirectCodeButton = new Button
        {
            Style = CreatePrimaryCtaButtonStyle(),
            Height = 36,
            Padding = new Thickness(15, 0, 16, 0),
            Content = copyCodeContent,
        };
        AutomationProperties.SetName(_copyDirectCodeButton, "Copy pairing code to Mac");
        Grid.SetColumn(_copyDirectCodeButton, 2);
        codeRow.Children.Add(_copyDirectCodeButton);

        var regenContent = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _regenerateDirectCodeIconHost = new ContentControl
        {
            Content = CreateRefreshIcon(BrushHex("#1E293B")),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0),
            Focusable = false,
        };
        _regenerateDirectCodeButtonText = new TextBlock
        {
            FontSize = 12.8,
            VerticalAlignment = VerticalAlignment.Center,
        };
        regenContent.Children.Add(_regenerateDirectCodeIconHost);
        regenContent.Children.Add(_regenerateDirectCodeButtonText);

        _regenerateDirectCodeButton = new Button
        {
            Style = CreateSecondaryButtonStyle(),
            Height = 36,
            Padding = new Thickness(13, 0, 14, 0),
            Content = regenContent,
        };
        AutomationProperties.SetName(_regenerateDirectCodeButton, "Regenerate Windows pairing code");
        Grid.SetColumn(_regenerateDirectCodeButton, 4);
        codeRow.Children.Add(_regenerateDirectCodeButton);

        stack.Children.Add(codeRow);

        _approvalCardBorder = BuildIncomingApprovalCard();
        stack.Children.Add(_approvalCardBorder);

        return stack;
    }

    private Border BuildIncomingApprovalCard()
    {
        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(12) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _approvalBellIconHost = new ContentControl
        {
            Content = CreateBellIcon(BrushHex("#D97706")),
            HorizontalAlignment = HorizontalAlignment.Center,
            VerticalAlignment = VerticalAlignment.Center,
            Focusable = false,
        };
        var bellBadge = new Border
        {
            Width = 34,
            Height = 34,
            CornerRadius = new CornerRadius(9),
            Background = BrushHex("#FEF3C7"),
            BorderBrush = BrushHex("#FDE68A"),
            BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 11, 0),
            Child = _approvalBellIconHost,
        };
        Grid.SetColumn(bellBadge, 0);
        grid.Children.Add(bellBadge);

        var infoStack = new StackPanel
        {
            VerticalAlignment = VerticalAlignment.Center,
        };
        _approvalHeaderText = new TextBlock
        {
            FontSize = 13.2,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0F172A"),
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        infoStack.Children.Add(_approvalHeaderText);

        _approvalSasRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 3.5, 0, 0),
            Visibility = Visibility.Collapsed,
        };
        _approvalSasPrefixText = new TextBlock
        {
            FontSize = 12.1,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#92400E"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        _approvalSasRow.Children.Add(_approvalSasPrefixText);

        _approvalSasValueText = new TextBlock
        {
            FontFamily = MonoFontFamily,
            FontSize = 13.8,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#1D4ED8"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        _approvalSasPillBorder = new Border
        {
            Background = BrushHex("#EFF6FF"),
            BorderBrush = BrushHex("#93C5FD"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5.5),
            Padding = new Thickness(8, 1.5, 8, 1.5),
            Margin = new Thickness(4, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Child = _approvalSasValueText,
        };
        _approvalSasRow.Children.Add(_approvalSasPillBorder);
        infoStack.Children.Add(_approvalSasRow);

        var fpRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 3.5, 0, 0),
        };
        _approvalFingerprintPrefixText = new TextBlock
        {
            FontSize = 11.9,
            Foreground = BrushHex("#475569"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        fpRow.Children.Add(_approvalFingerprintPrefixText);

        _approvalFingerprintValueText = new TextBlock
        {
            FontFamily = MonoFontFamily,
            FontSize = 11.7,
            FontWeight = FontWeights.Medium,
            Foreground = BrushHex("#0F172A"),
            VerticalAlignment = VerticalAlignment.Center,
        };
        _approvalFingerprintPillBorder = new Border
        {
            Background = BrushHex("#FFFFFF"),
            BorderBrush = BrushHex("#FCD34D"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(7, 1.5, 7, 1.5),
            Margin = new Thickness(4, 0, 0, 0),
            VerticalAlignment = VerticalAlignment.Center,
            Child = _approvalFingerprintValueText,
        };
        fpRow.Children.Add(_approvalFingerprintPillBorder);
        infoStack.Children.Add(fpRow);

        Grid.SetColumn(infoStack, 1);
        grid.Children.Add(infoStack);

        var buttonsStack = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };

        var approveContent = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _approveDirectIconHost = new ContentControl
        {
            Content = CreateCheckIcon(Brushes.White),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 6, 0),
            Focusable = false,
        };
        _approveDirectButtonText = new TextBlock
        {
            FontSize = 12.6,
            VerticalAlignment = VerticalAlignment.Center,
        };
        approveContent.Children.Add(_approveDirectIconHost);
        approveContent.Children.Add(_approveDirectButtonText);

        _approveDirectButton = new Button
        {
            Style = CreatePrimaryCtaButtonStyle(),
            Height = 34,
            Padding = new Thickness(14, 0, 15, 0),
            Margin = new Thickness(0, 0, 8, 0),
            Content = approveContent,
        };
        AutomationProperties.SetName(_approveDirectButton, "Approve and bind incoming Mac connection");

        var rejectContent = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        _rejectDirectIconHost = new ContentControl
        {
            Content = CreateCrossIcon(BrushHex("#334155")),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 5.5, 0),
            Focusable = false,
        };
        _rejectDirectButtonText = new TextBlock
        {
            FontSize = 12.6,
            VerticalAlignment = VerticalAlignment.Center,
        };
        rejectContent.Children.Add(_rejectDirectIconHost);
        rejectContent.Children.Add(_rejectDirectButtonText);

        _rejectDirectButton = new Button
        {
            Style = CreateSecondaryButtonStyle(),
            Height = 34,
            Padding = new Thickness(12, 0, 13, 0),
            Content = rejectContent,
        };
        AutomationProperties.SetName(_rejectDirectButton, "Reject incoming Mac connection");

        buttonsStack.Children.Add(_approveDirectButton);
        buttonsStack.Children.Add(_rejectDirectButton);
        Grid.SetColumn(buttonsStack, 3);
        grid.Children.Add(buttonsStack);

        return new Border
        {
            Background = BrushHex("#FFFBEB"),
            BorderBrush = BrushHex("#FDE68A"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(9.5),
            Padding = new Thickness(13, 10, 13, 10),
            Margin = new Thickness(0, 11, 0, 0),
            Visibility = Visibility.Collapsed,
            Child = grid,
        };
    }

    private StackPanel BuildExternalCard2Body()
    {
        var stack = new StackPanel { Visibility = Visibility.Collapsed };

        _card2CodeLabelText = new TextBlock
        {
            FontSize = 12.3,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#1E293B"),
            Margin = new Thickness(0, 2, 0, 6),
        };
        stack.Children.Add(_card2CodeLabelText);

        var inputRow = new Grid();
        inputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        inputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        inputRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var codeContainerGrid = new Grid();
        _codeBox = new PasswordBox
        {
            Style = CreateBarePasswordBoxStyle(),
            MaxLength = EnrollmentCodeInput.MaximumCharacters,
            PasswordChar = '•',
            VerticalAlignment = VerticalAlignment.Stretch,
        };
        AutomationProperties.SetName(_codeBox, "One-use relay connection code");

        _codeWatermarkText = new TextBlock
        {
            FontSize = 13,
            Foreground = BrushHex("#94A3B8"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(12, 0, 12, 0),
            IsHitTestVisible = false,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        codeContainerGrid.Children.Add(_codeBox);
        codeContainerGrid.Children.Add(_codeWatermarkText);

        _codeInputBorder = new Border
        {
            Height = 36,
            Background = BrushHex("#FFFFFF"),
            BorderBrush = BrushHex("#CBD5E1"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(7.5),
            Child = codeContainerGrid,
        };
        _codeBox.GotKeyboardFocus += (_, _) => UpdateCodeBoxVisualState();
        _codeBox.LostKeyboardFocus += (_, _) => UpdateCodeBoxVisualState();
        _codeBox.MouseEnter += (_, _) => UpdateCodeBoxVisualState();
        _codeBox.MouseLeave += (_, _) => UpdateCodeBoxVisualState();

        Grid.SetColumn(_codeInputBorder, 0);
        inputRow.Children.Add(_codeInputBorder);

        _pasteButtonText = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        _pasteCodeButton = new Button
        {
            Style = CreateSecondaryButtonStyle(),
            Height = 36,
            MinWidth = 72,
            Padding = new Thickness(16, 0, 16, 0),
            Content = _pasteButtonText,
        };
        AutomationProperties.SetName(_pasteCodeButton, "Paste relay connection code");
        Grid.SetColumn(_pasteCodeButton, 2);
        inputRow.Children.Add(_pasteCodeButton);

        stack.Children.Add(inputRow);
        return stack;
    }

    private FrameworkElement BuildFooterBar()
    {
        var outerStack = new StackPanel();

        _busyProgressBar = new ProgressBar
        {
            Height = 3,
            IsIndeterminate = true,
            Foreground = BrushHex("#2563EB"),
            Background = BrushHex("#DBEAFE"),
            BorderThickness = new Thickness(0),
            Visibility = Visibility.Collapsed,
        };
        outerStack.Children.Add(_busyProgressBar);

        var barBorder = new Border
        {
            Background = BrushHex("#EEF2F7"),
            BorderBrush = BrushHex("#DCE3EE"),
            BorderThickness = new Thickness(0, 1, 0, 0),
            Padding = new Thickness(28, 10, 28, 12),
        };

        var grid = new Grid();
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        _footerStatusPrefixRun = new Run { FontWeight = FontWeights.SemiBold };
        _footerStatusDetailRun = new Run();
        _footerStatusText = new TextBlock
        {
            FontSize = 12.5,
            Foreground = BrushHex("#334155"),
            VerticalAlignment = VerticalAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
            MaxHeight = 38,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        _footerStatusText.Inlines.Add(_footerStatusPrefixRun);
        _footerStatusText.Inlines.Add(_footerStatusDetailRun);
        AutomationProperties.SetName(_footerStatusText, "Pairing status and guidance");
        Grid.SetColumn(_footerStatusText, 0);
        grid.Children.Add(_footerStatusText);

        var buttonStack = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };

        _revokeButtonText = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        _revokeButton = new Button
        {
            Style = CreateSecondaryButtonStyle(),
            Height = 36,
            MinWidth = 92,
            Padding = new Thickness(15, 0, 15, 0),
            Margin = new Thickness(0, 0, 10, 0),
            Content = _revokeButtonText,
        };

        _connectButtonText = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        _connectButton = new Button
        {
            Style = CreatePrimaryCtaButtonStyle(),
            Height = 36,
            MinWidth = 134,
            Padding = new Thickness(18, 0, 18, 0),
            Margin = new Thickness(0, 0, 10, 0),
            Content = _connectButtonText,
        };

        _closeButtonText = new TextBlock { FontSize = 13, VerticalAlignment = VerticalAlignment.Center };
        _closeButton = new Button
        {
            Style = CreateSecondaryButtonStyle(),
            Height = 36,
            MinWidth = 72,
            Padding = new Thickness(16, 0, 16, 0),
            IsCancel = true,
            Content = _closeButtonText,
        };

        buttonStack.Children.Add(_revokeButton);
        buttonStack.Children.Add(_connectButton);
        buttonStack.Children.Add(_closeButton);

        Grid.SetColumn(buttonStack, 2);
        grid.Children.Add(buttonStack);

        barBorder.Child = grid;
        outerStack.Children.Add(barBorder);
        return outerStack;
    }
}
