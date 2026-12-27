using System.Globalization;
using System.Text;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Shapes;
using System.Windows.Shell;
using System.Windows.Threading;
using Path = System.Windows.Shapes.Path;

namespace JTS.WindowsCompanion.DesktopService;

/// <summary>
/// Sleek Windows 11 Fluent TopMost Notification Card displayed in the logged-in interactive user's desktop session
/// (strictly non-SYSTEM via <c>WTSQueryUserToken</c>) for incoming Mac LAN Direct pairing verification.
/// </summary>
public sealed class DirectPairingApprovalWindow : Window
{
    private static readonly FontFamily UiFont = new("Segoe UI Variable Text, Segoe UI, Microsoft YaHei UI, Microsoft YaHei");
    private static readonly FontFamily MonoFont = new("Cascadia Mono, Consolas, Microsoft YaHei UI, Microsoft YaHei");

    private readonly DesktopBrokerPromptDirectPairingRequest _request;
    private readonly Func<DateTimeOffset> _utcNow;
    private readonly bool _isChinese;
    private readonly DispatcherTimer _countdownTimer;
    private readonly TextBlock _countdownText;
    private bool _decisionRecorded;

    public string Decision { get; private set; } = DesktopBrokerWire.DecisionRejected;
    public Border RootCard { get; }
    public string TitleLabel { get; }
    public string ControllerNameLabel => _request.ControllerName;
    public string FingerprintLabel { get; }
    public string SasCodeLabel => _request.SasCode;
    public string CountdownLabel => _countdownText.Text;

    public DirectPairingApprovalWindow(
        DesktopBrokerPromptDirectPairingRequest request,
        CultureInfo? uiCultureOverride = null,
        Func<DateTimeOffset>? utcNowOverride = null)
    {
        ArgumentNullException.ThrowIfNull(request);
        _request = request;
        _utcNow = utcNowOverride ?? (static () => DateTimeOffset.UtcNow);
        var culture = uiCultureOverride ?? CultureInfo.CurrentUICulture;
        _isChinese = string.Equals(culture.TwoLetterISOLanguageName, "zh", StringComparison.OrdinalIgnoreCase);

        TitleLabel = _isChinese ? "🔔 Mac 请求局域网直连配对" : "🔔 Incoming Mac LAN Direct Pairing";
        FingerprintLabel = FormatCompactFingerprint(request.ControllerDeviceId);

        Title = _isChinese ? "JTS Windows Companion · 直连配对核对" : "JTS Windows Companion · Direct Pairing";
        Width = 436;
        SizeToContent = SizeToContent.Height;
        ResizeMode = ResizeMode.NoResize;
        Topmost = true;
        ShowActivated = true;
        ShowInTaskbar = true;
        WindowStartupLocation = WindowStartupLocation.Manual;
        Background = Brushes.Transparent;
        AllowsTransparency = false;
        FontFamily = UiFont;
        UseLayoutRounding = true;
        SnapsToDevicePixels = true;
        TextOptions.SetTextFormattingMode(this, TextFormattingMode.Ideal);
        TextOptions.SetTextRenderingMode(this, TextRenderingMode.ClearType);

        WindowChrome.SetWindowChrome(this, new WindowChrome
        {
            CaptionHeight = 36,
            ResizeBorderThickness = new Thickness(0),
            GlassFrameThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            UseAeroCaptionButtons = false,
        });

        _countdownText = new TextBlock
        {
            FontSize = 12,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#B45309"),
            VerticalAlignment = VerticalAlignment.Center,
        };

        RootCard = BuildCardVisual();
        Content = RootCard;

        _countdownTimer = new DispatcherTimer(TimeSpan.FromSeconds(1), DispatcherPriority.Normal, (_, _) => RefreshCountdownOrExpire(), Dispatcher);
        _countdownTimer.Stop();

        Loaded += (_, _) =>
        {
            PositionNearBottomRightWorkArea();
            RefreshCountdownOrExpire();
            _countdownTimer.Start();
            try
            {
                _ = Activate();
            }
            catch
            {
            }
        };

        Closed += (_, _) =>
        {
            _countdownTimer.Stop();
            if (!_decisionRecorded)
            {
                Decision = _utcNow().ToUnixTimeSeconds() >= _request.ExpiresAtUnixSeconds
                    ? DesktopBrokerWire.DecisionExpired
                    : DesktopBrokerWire.DecisionRejected;
                _decisionRecorded = true;
            }
        };

        RefreshCountdownTextOnly();
    }

    public void ApproveForTestingOrUi()
    {
        if (_decisionRecorded)
            return;

        if (_utcNow().ToUnixTimeSeconds() >= _request.ExpiresAtUnixSeconds)
        {
            Decision = DesktopBrokerWire.DecisionExpired;
        }
        else
        {
            Decision = DesktopBrokerWire.DecisionApproved;
        }

        _decisionRecorded = true;
        Close();
    }

    public void RejectForTestingOrUi()
    {
        if (_decisionRecorded)
            return;

        Decision = DesktopBrokerWire.DecisionRejected;
        _decisionRecorded = true;
        Close();
    }

    public void CloseForCancellation()
    {
        if (_decisionRecorded)
            return;

        Decision = DesktopBrokerWire.DecisionUnavailable;
        _decisionRecorded = true;
        Close();
    }

    public static string FormatCompactFingerprint(string? deviceId)
    {
        if (string.IsNullOrWhiteSpace(deviceId))
            return "—";

        var trimmed = deviceId.Trim();
        if (trimmed.Length <= 16)
            return GroupHex(trimmed);

        return $"{GroupHex(trimmed[..8])} ... {GroupHex(trimmed[^8..])}";
    }

    private static string GroupHex(string hex)
    {
        var sb = new StringBuilder(hex.Length + hex.Length / 4);
        for (var i = 0; i < hex.Length; i++)
        {
            if (i > 0 && i % 4 == 0)
                sb.Append(':');
            sb.Append(char.ToLowerInvariant(hex[i]));
        }

        return sb.ToString();
    }

    private void PositionNearBottomRightWorkArea()
    {
        var workArea = SystemParameters.WorkArea;
        var actualHeight = ActualHeight > 40 ? ActualHeight : 330;
        if (workArea.Width >= Width + 40 && workArea.Height >= actualHeight + 40)
        {
            Left = workArea.Right - Width - 20;
            Top = workArea.Bottom - actualHeight - 20;
        }
        else
        {
            Left = Math.Max(0, (SystemParameters.PrimaryScreenWidth - Width) / 2);
            Top = Math.Max(0, (SystemParameters.PrimaryScreenHeight - actualHeight) / 2);
        }
    }

    private void RefreshCountdownTextOnly()
    {
        var remaining = Math.Max(0L, _request.ExpiresAtUnixSeconds - _utcNow().ToUnixTimeSeconds());
        var mm = (remaining / 60).ToString("00", CultureInfo.InvariantCulture);
        var ss = (remaining % 60).ToString("00", CultureInfo.InvariantCulture);
        _countdownText.Text = _isChinese ? $"剩余 {mm}:{ss}" : $"Expires in {mm}:{ss}";
    }

    private void RefreshCountdownOrExpire()
    {
        var remaining = _request.ExpiresAtUnixSeconds - _utcNow().ToUnixTimeSeconds();
        if (remaining <= 0)
        {
            RefreshCountdownTextOnly();
            if (!_decisionRecorded)
            {
                Decision = DesktopBrokerWire.DecisionExpired;
                _decisionRecorded = true;
                Close();
            }

            return;
        }

        RefreshCountdownTextOnly();
    }

    private Border BuildCardVisual()
    {
        var stack = new StackPanel
        {
            Margin = new Thickness(20, 14, 20, 18),
        };

        // Header row: Title + Countdown pill
        var headerGrid = new Grid { Margin = new Thickness(0, 0, 0, 12) };
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(8) });
        headerGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var titleText = new TextBlock
        {
            Text = TitleLabel,
            FontSize = 15,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0F172A"),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
        };
        Grid.SetColumn(titleText, 0);
        headerGrid.Children.Add(titleText);

        var timerRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            VerticalAlignment = VerticalAlignment.Center,
        };
        timerRow.Children.Add(new Ellipse
        {
            Width = 6.5,
            Height = 6.5,
            Fill = BrushHex("#F59E0B"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 5.5, 0),
        });
        timerRow.Children.Add(_countdownText);

        var timerPill = new Border
        {
            Background = BrushHex("#FEF3C7"),
            BorderBrush = BrushHex("#FDE68A"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(11),
            Padding = new Thickness(10, 3, 10, 3),
            VerticalAlignment = VerticalAlignment.Center,
            Child = timerRow,
        };
        WindowChrome.SetIsHitTestVisibleInChrome(timerPill, false);
        Grid.SetColumn(timerPill, 2);
        headerGrid.Children.Add(timerPill);
        stack.Children.Add(headerGrid);

        // Mac Device Card (Name + Compact Fingerprint)
        var deviceStack = new StackPanel();
        var nameRow = new StackPanel { Orientation = Orientation.Horizontal };
        nameRow.Children.Add(new TextBlock
        {
            Text = _isChinese ? "请求设备：" : "Mac Device: ",
            FontSize = 12.4,
            Foreground = BrushHex("#64748B"),
            VerticalAlignment = VerticalAlignment.Center,
        });
        nameRow.Children.Add(new TextBlock
        {
            Text = _request.ControllerName,
            FontSize = 13.5,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0F172A"),
            VerticalAlignment = VerticalAlignment.Center,
            TextTrimming = TextTrimming.CharacterEllipsis,
            MaxWidth = 280,
        });
        deviceStack.Children.Add(nameRow);

        var fpRow = new StackPanel
        {
            Orientation = Orientation.Horizontal,
            Margin = new Thickness(0, 4, 0, 0),
        };
        fpRow.Children.Add(new TextBlock
        {
            Text = _isChinese ? "公钥指纹：" : "Fingerprint: ",
            FontSize = 11.8,
            Foreground = BrushHex("#64748B"),
            VerticalAlignment = VerticalAlignment.Center,
        });
        fpRow.Children.Add(new Border
        {
            Background = BrushHex("#FFFFFF"),
            BorderBrush = BrushHex("#E2E8F0"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(5),
            Padding = new Thickness(7, 1.5, 7, 1.5),
            ToolTip = _request.ControllerDeviceId,
            Child = new TextBlock
            {
                Text = FingerprintLabel,
                FontFamily = MonoFont,
                FontSize = 11.6,
                FontWeight = FontWeights.Medium,
                Foreground = BrushHex("#334155"),
            },
        });
        deviceStack.Children.Add(fpRow);

        stack.Children.Add(new Border
        {
            Background = BrushHex("#F8FAFC"),
            BorderBrush = BrushHex("#E2E8F0"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(9),
            Padding = new Thickness(12, 9, 12, 9),
            Margin = new Thickness(0, 0, 0, 12),
            Child = deviceStack,
        });

        // Big highlighted 6-Digit SAS Numeric Verification Code Badge
        var sasStack = new StackPanel
        {
            HorizontalAlignment = HorizontalAlignment.Center,
        };
        sasStack.Children.Add(new TextBlock
        {
            Text = _isChinese ? "6 位安全核对码 (SAS)" : "6-Digit Verification Code (SAS)",
            FontSize = 11.5,
            FontWeight = FontWeights.SemiBold,
            Foreground = BrushHex("#1D4ED8"),
            HorizontalAlignment = HorizontalAlignment.Center,
            Margin = new Thickness(0, 0, 0, 4),
        });
        sasStack.Children.Add(new TextBlock
        {
            Text = _request.SasCode,
            FontFamily = MonoFont,
            FontSize = 31,
            FontWeight = FontWeights.Bold,
            Foreground = BrushHex("#0F172A"),
            HorizontalAlignment = HorizontalAlignment.Center,
        });
        sasStack.Children.Add(new TextBlock
        {
            Text = _isChinese
                ? "请确认 Mac 屏幕显示的 6 位核对码与此一致"
                : "Confirm the 6-digit code shown on your Mac matches above",
            FontSize = 12,
            Foreground = BrushHex("#475569"),
            HorizontalAlignment = HorizontalAlignment.Center,
            TextAlignment = TextAlignment.Center,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 4, 0, 0),
        });

        var sasCard = new Border
        {
            Background = BrushHex("#EFF6FF"),
            BorderBrush = BrushHex("#93C5FD"),
            BorderThickness = new Thickness(1.5),
            CornerRadius = new CornerRadius(10),
            Padding = new Thickness(16, 12, 16, 12),
            Margin = new Thickness(0, 0, 0, 14),
            Child = sasStack,
        };
        AutomationProperties.SetName(sasCard, "Six-digit SAS verification code");
        stack.Children.Add(sasCard);

        // Action Buttons Row: Primary [ ✓ 批准并绑定此 Mac ] & Secondary [ ✕ 拒绝 ]
        var buttonGrid = new Grid();
        buttonGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1.45, GridUnitType.Star) });
        buttonGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(10) });
        buttonGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(0.85, GridUnitType.Star) });

        var approveButton = CreateActionButton(
            text: _isChinese ? "✓ 批准并绑定此 Mac" : "✓ Approve & Pair Mac",
            isPrimary: true);
        // Deliberately IsDefault = false so accidental Enter while typing never approves an unverified peer.
        approveButton.IsDefault = false;
        approveButton.Click += (_, _) => ApproveForTestingOrUi();
        AutomationProperties.SetName(approveButton, "Approve and bind Mac direct pairing");
        Grid.SetColumn(approveButton, 0);
        buttonGrid.Children.Add(approveButton);

        var rejectButton = CreateActionButton(
            text: _isChinese ? "✕ 拒绝" : "✕ Reject",
            isPrimary: false);
        rejectButton.IsCancel = true;
        rejectButton.Click += (_, _) => RejectForTestingOrUi();
        AutomationProperties.SetName(rejectButton, "Reject Mac direct pairing");
        Grid.SetColumn(rejectButton, 2);
        buttonGrid.Children.Add(rejectButton);

        stack.Children.Add(buttonGrid);

        return new Border
        {
            Background = BrushHex("#FFFFFF"),
            BorderBrush = BrushHex("#CBD5E1"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(12),
            ClipToBounds = true,
            Effect = new DropShadowEffect
            {
                Color = Color.FromRgb(15, 23, 42),
                BlurRadius = 18,
                ShadowDepth = 4,
                Opacity = 0.16,
            },
            Child = stack,
        };
    }

    private static Button CreateActionButton(string text, bool isPrimary)
    {
        var normalBg = BrushHex(isPrimary ? "#2563EB" : "#FFFFFF");
        var hoverBg = BrushHex(isPrimary ? "#1D4ED8" : "#F1F5F9");
        var pressedBg = BrushHex(isPrimary ? "#1E40AF" : "#E2E8F0");
        var borderBrush = BrushHex(isPrimary ? "#1D4ED8" : "#CBD5E1");
        var fg = BrushHex(isPrimary ? "#FFFFFF" : "#1E293B");

        var template = new ControlTemplate(typeof(Button));
        var borderFactory = new FrameworkElementFactory(typeof(Border))
        {
            Name = "BtnBorder",
        };
        borderFactory.SetValue(Border.BackgroundProperty, normalBg);
        borderFactory.SetValue(Border.BorderBrushProperty, borderBrush);
        borderFactory.SetValue(Border.BorderThicknessProperty, new Thickness(1));
        borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(8));
        borderFactory.SetValue(Border.PaddingProperty, new Thickness(12, 0, 12, 0));

        var contentFactory = new FrameworkElementFactory(typeof(ContentPresenter));
        contentFactory.SetValue(HorizontalAlignmentProperty, HorizontalAlignment.Center);
        contentFactory.SetValue(VerticalAlignmentProperty, VerticalAlignment.Center);
        borderFactory.AppendChild(contentFactory);
        template.VisualTree = borderFactory;

        var hoverTrigger = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hoverTrigger.Setters.Add(new Setter(Border.BackgroundProperty, hoverBg, "BtnBorder"));
        template.Triggers.Add(hoverTrigger);

        var pressedTrigger = new Trigger { Property = System.Windows.Controls.Primitives.ButtonBase.IsPressedProperty, Value = true };
        pressedTrigger.Setters.Add(new Setter(Border.BackgroundProperty, pressedBg, "BtnBorder"));
        template.Triggers.Add(pressedTrigger);

        var button = new Button
        {
            Height = 38,
            Cursor = Cursors.Hand,
            Foreground = fg,
            FontWeight = FontWeights.SemiBold,
            FontSize = 13,
            Template = template,
            Content = new TextBlock
            {
                Text = text,
                Foreground = fg,
                FontWeight = FontWeights.SemiBold,
                FontSize = 13,
                VerticalAlignment = VerticalAlignment.Center,
            },
        };
        WindowChrome.SetIsHitTestVisibleInChrome(button, true);
        return button;
    }

    private static SolidColorBrush BrushHex(string hex)
    {
        var color = (Color)ColorConverter.ConvertFromString(hex);
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }
}
