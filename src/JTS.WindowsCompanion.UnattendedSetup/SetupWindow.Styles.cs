using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Effects;
using System.Windows.Media.Imaging;
using System.Windows.Shapes;
using Path = System.Windows.Shapes.Path;

namespace JTS.WindowsCompanion.UnattendedSetup;

using Control = System.Windows.Controls.Control;

internal sealed partial class SetupWindow
{
    internal static readonly FontFamily UiFontFamily = new("Segoe UI Variable Text, Segoe UI, Microsoft YaHei UI, Microsoft YaHei");
    internal static readonly FontFamily MonoFontFamily = new("Cascadia Mono, Consolas, Microsoft YaHei UI, Microsoft YaHei");

    internal static SolidColorBrush BrushHex(string hex)
    {
        var color = (Color)ColorConverter.ConvertFromString(hex);
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    internal static ImageSource CreateTerminalWindowIcon()
    {
        const int size = 64;
        var root = new Grid { Width = size, Height = size, Background = Brushes.Transparent };

        var gradient = new LinearGradientBrush(
            (Color)ColorConverter.ConvertFromString("#1E3A8A"),
            (Color)ColorConverter.ConvertFromString("#0F172A"),
            new Point(0, 0),
            new Point(1, 1));
        gradient.Freeze();

        var badge = new Border
        {
            Margin = new Thickness(4),
            CornerRadius = new CornerRadius(14),
            Background = gradient,
            BorderBrush = BrushHex("#3B82F6"),
            BorderThickness = new Thickness(2),
        };

        var canvas = new Canvas { Width = 56, Height = 56 };
        var chevron = new Path
        {
            Data = Geometry.Parse("M 15,17 L 27,27.5 L 15,38"),
            Stroke = BrushHex("#60A5FA"),
            StrokeThickness = 5.2,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            StrokeLineJoin = PenLineJoin.Round,
        };
        var underscore = new Path
        {
            Data = Geometry.Parse("M 29,38 L 42,38"),
            Stroke = BrushHex("#F8FAFC"),
            StrokeThickness = 5.0,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
        };
        canvas.Children.Add(chevron);
        canvas.Children.Add(underscore);
        badge.Child = canvas;
        root.Children.Add(badge);

        root.Measure(new Size(size, size));
        root.Arrange(new Rect(0, 0, size, size));
        root.UpdateLayout();

        var rtb = new RenderTargetBitmap(size, size, 96, 96, PixelFormats.Pbgra32);
        rtb.Render(root);
        rtb.Freeze();
        var frame = BitmapFrame.Create(rtb);
        frame.Freeze();
        return frame;
    }

    internal static FrameworkElement CreateTitleBarTerminalBadge()
    {
        var gradient = new LinearGradientBrush(
            (Color)ColorConverter.ConvertFromString("#1E293B"),
            (Color)ColorConverter.ConvertFromString("#0F172A"),
            new Point(0, 0),
            new Point(1, 1));
        gradient.Freeze();

        var badge = new Border
        {
            Width = 20,
            Height = 20,
            CornerRadius = new CornerRadius(5),
            Background = gradient,
            BorderBrush = BrushHex("#334155"),
            BorderThickness = new Thickness(1),
            VerticalAlignment = VerticalAlignment.Center,
        };

        var canvas = new Canvas { Width = 18, Height = 18 };
        canvas.Children.Add(new Path
        {
            Data = Geometry.Parse("M 4.5,5.2 L 8.5,8.8 L 4.5,12.4"),
            Stroke = BrushHex("#60A5FA"),
            StrokeThickness = 1.7,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
            StrokeLineJoin = PenLineJoin.Round,
        });
        canvas.Children.Add(new Path
        {
            Data = Geometry.Parse("M 9.6,12.4 L 13.8,12.4"),
            Stroke = BrushHex("#F8FAFC"),
            StrokeThickness = 1.7,
            StrokeStartLineCap = PenLineCap.Round,
            StrokeEndLineCap = PenLineCap.Round,
        });
        badge.Child = canvas;
        return badge;
    }

    internal static Path CreateLightningIcon(Brush fill) => new()
    {
        Width = 14,
        Height = 14,
        Stretch = Stretch.Uniform,
        Fill = fill,
        Data = Geometry.Parse("M 8.6,1 L 3.0,8.2 L 7.3,8.2 L 5.8,14 L 11.8,6.3 L 7.5,6.3 Z"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateCloudIcon(Brush stroke) => new()
    {
        Width = 16,
        Height = 13,
        Stretch = Stretch.Uniform,
        Stroke = stroke,
        StrokeThickness = 1.45,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 4.2,11.5 L 11.8,11.5 C 13.4,11.5 14.6,10.3 14.6,8.8 C 14.6,7.4 13.5,6.2 12.1,6.1 C 11.7,3.9 9.8,2.3 7.5,2.3 C 5.1,2.3 3.1,4.1 2.9,6.5 C 1.7,6.8 0.9,7.9 0.9,9.1 C 0.9,10.5 2.1,11.5 4.2,11.5 Z"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateRefreshIcon(Brush stroke) => new()
    {
        Width = 13.5,
        Height = 13.5,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.5,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 11.2,4.8 A 4.6,4.6 0 1 0 11.7,8.2 M 11.5,2.0 L 11.5,5.0 L 8.5,5.0"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateCopyIcon(Brush stroke) => new()
    {
        Width = 14,
        Height = 14,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.35,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 5.2,4.6 L 11.0,4.6 C 11.6,4.6 12.0,5.0 12.0,5.6 L 12.0,11.4 C 12.0,12.0 11.6,12.4 11.0,12.4 L 5.2,12.4 C 4.6,12.4 4.2,12.0 4.2,11.4 L 4.2,5.6 C 4.2,5.0 4.6,4.6 5.2,4.6 Z M 9.4,4.6 L 9.4,3.0 C 9.4,2.4 9.0,2.0 8.4,2.0 L 3.0,2.0 C 2.4,2.0 2.0,2.4 2.0,3.0 L 2.0,9.4 C 2.0,10.0 2.4,10.4 3.0,10.4 L 4.2,10.4"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateShieldCheckIcon(Brush stroke) => new()
    {
        Width = 15,
        Height = 15,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.4,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 7.5,1.3 L 12.8,3.2 L 12.8,7.2 C 12.8,10.5 10.5,12.8 7.5,13.7 C 4.5,12.8 2.2,10.5 2.2,7.2 L 2.2,3.2 Z M 5.1,7.5 L 6.8,9.1 L 10.1,5.8"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateSmallShieldOutlineIcon(Brush stroke) => new()
    {
        Width = 13,
        Height = 13,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.2,
        StrokeLineJoin = PenLineJoin.Round,
        Data = Geometry.Parse("M 6.5,1.2 L 11.1,2.9 L 11.1,6.3 C 11.1,9.1 9.1,11.1 6.5,11.9 C 3.9,11.1 1.9,9.1 1.9,6.3 L 1.9,2.9 Z"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateChevronIcon(Brush stroke, bool expanded) => new()
    {
        Width = 11,
        Height = 11,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.5,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse(expanded ? "M 2.2,3.8 L 5.5,7.4 L 8.8,3.8" : "M 3.6,2.2 L 7.2,5.5 L 3.6,8.8"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateBellIcon(Brush stroke) => new()
    {
        Width = 15,
        Height = 15,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.45,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 7.5,1.6 C 5.0,1.6 3.4,3.4 3.4,5.9 L 3.4,8.8 L 2.1,10.5 L 12.9,10.5 L 11.6,8.8 L 11.6,5.9 C 11.6,3.4 10.0,1.6 7.5,1.6 Z M 6.0,11.6 C 6.3,12.5 6.9,13.0 7.5,13.0 C 8.1,13.0 8.7,12.5 9.0,11.6"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateWarningTriangleIcon(Brush stroke) => new()
    {
        Width = 15,
        Height = 15,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.45,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 7.5,1.8 L 13.5,12.6 L 1.5,12.6 Z M 7.5,5.6 L 7.5,8.8 M 7.5,10.8 L 7.5,11.0"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateCheckIcon(Brush stroke) => new()
    {
        Width = 13,
        Height = 13,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.75,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 2.0,6.8 L 5.4,10.2 L 11.2,3.4"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Path CreateCrossIcon(Brush stroke) => new()
    {
        Width = 11.5,
        Height = 11.5,
        Stretch = Stretch.None,
        Stroke = stroke,
        StrokeThickness = 1.6,
        StrokeLineJoin = PenLineJoin.Round,
        StrokeStartLineCap = PenLineCap.Round,
        StrokeEndLineCap = PenLineCap.Round,
        Data = Geometry.Parse("M 2.0,2.0 L 9.5,9.5 M 9.5,2.0 L 2.0,9.5"),
        VerticalAlignment = VerticalAlignment.Center,
    };

    internal static Border CreateStepBadge(string numberText)
    {
        return new Border
        {
            Width = 24,
            Height = 24,
            CornerRadius = new CornerRadius(12),
            Background = BrushHex("#2563EB"),
            VerticalAlignment = VerticalAlignment.Center,
            Margin = new Thickness(0, 0, 10, 0),
            Child = new TextBlock
            {
                Text = numberText,
                Foreground = Brushes.White,
                FontSize = 13,
                FontWeight = FontWeights.Bold,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
            },
        };
    }

    internal static DropShadowEffect CreateCardShadow() => new()
    {
        Color = (Color)ColorConverter.ConvertFromString("#0F172A"),
        BlurRadius = 10,
        ShadowDepth = 1.5,
        Direction = 270,
        Opacity = 0.035,
    };

    internal static DropShadowEffect CreatePillElevationShadow() => new()
    {
        Color = (Color)ColorConverter.ConvertFromString("#0F172A"),
        BlurRadius = 5,
        ShadowDepth = 1,
        Direction = 270,
        Opacity = 0.07,
    };

    internal static Style CreateRoundedButtonStyle(
        string normalBg,
        string normalBorder,
        string normalFg,
        string hoverBg,
        string hoverBorder,
        string pressedBg,
        string disabledBg,
        string disabledBorder,
        string disabledFg,
        double cornerRadius = 7.5,
        FontWeight? fontWeight = null)
    {
        var style = new Style(typeof(Button));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, UiFontFamily));
        style.Setters.Add(new Setter(Control.FontSizeProperty, 13.0));
        style.Setters.Add(new Setter(Control.FontWeightProperty, fontWeight ?? FontWeights.SemiBold));
        style.Setters.Add(new Setter(Control.BackgroundProperty, BrushHex(normalBg)));
        style.Setters.Add(new Setter(Control.BorderBrushProperty, BrushHex(normalBorder)));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex(normalFg)));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));
        style.Setters.Add(new Setter(FrameworkElement.CursorProperty, Cursors.Hand));
        style.Setters.Add(new Setter(UIElement.SnapsToDevicePixelsProperty, true));

        var template = new ControlTemplate(typeof(Button));
        var border = new FrameworkElementFactory(typeof(Border), "border");
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        border.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        border.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        border.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(cornerRadius));
        border.SetValue(UIElement.SnapsToDevicePixelsProperty, true);

        var presenter = new FrameworkElementFactory(typeof(ContentPresenter), "presenter");
        presenter.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        presenter.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        presenter.SetValue(ContentPresenter.RecognizesAccessKeyProperty, false);
        border.AppendChild(presenter);
        template.VisualTree = border;

        var hoverTrigger = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hoverTrigger.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex(hoverBg), "border"));
        hoverTrigger.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex(hoverBorder), "border"));
        template.Triggers.Add(hoverTrigger);

        var pressedTrigger = new Trigger { Property = ButtonBase.IsPressedProperty, Value = true };
        pressedTrigger.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex(pressedBg), "border"));
        template.Triggers.Add(pressedTrigger);

        var disabledTrigger = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabledTrigger.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex(disabledBg), "border"));
        disabledTrigger.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex(disabledBorder), "border"));
        disabledTrigger.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex(disabledFg)));
        template.Triggers.Add(disabledTrigger);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreatePrimaryCtaButtonStyle() => CreateRoundedButtonStyle(
        normalBg: "#2563EB",
        normalBorder: "#1D4ED8",
        normalFg: "#FFFFFF",
        hoverBg: "#1D4ED8",
        hoverBorder: "#1E40AF",
        pressedBg: "#1E40AF",
        disabledBg: "#93C5FD",
        disabledBorder: "#93C5FD",
        disabledFg: "#FFFFFF",
        cornerRadius: 8,
        fontWeight: FontWeights.SemiBold);

    internal static Style CreateSecondaryButtonStyle() => CreateRoundedButtonStyle(
        normalBg: "#FFFFFF",
        normalBorder: "#CBD5E1",
        normalFg: "#0F172A",
        hoverBg: "#F8FAFC",
        hoverBorder: "#94A3B8",
        pressedBg: "#F1F5F9",
        disabledBg: "#F8FAFC",
        disabledBorder: "#E2E8F0",
        disabledFg: "#94A3B8",
        cornerRadius: 7.5,
        fontWeight: FontWeights.SemiBold);

    internal static Style CreateCobaltOutlineButtonStyle() => CreateRoundedButtonStyle(
        normalBg: "#EFF6FF",
        normalBorder: "#93C5FD",
        normalFg: "#1D4ED8",
        hoverBg: "#DBEAFE",
        hoverBorder: "#60A5FA",
        pressedBg: "#BFDBFE",
        disabledBg: "#F8FAFC",
        disabledBorder: "#E2E8F0",
        disabledFg: "#94A3B8",
        cornerRadius: 8,
        fontWeight: FontWeights.SemiBold);

    internal static Style CreateGhostButtonStyle()
    {
        var style = new Style(typeof(Button));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, UiFontFamily));
        style.Setters.Add(new Setter(Control.BackgroundProperty, Brushes.Transparent));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
        style.Setters.Add(new Setter(FrameworkElement.CursorProperty, Cursors.Hand));

        var template = new ControlTemplate(typeof(Button));
        var border = new FrameworkElementFactory(typeof(Border), "border");
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        border.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(6));

        var presenter = new FrameworkElementFactory(typeof(ContentPresenter));
        presenter.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        presenter.SetValue(ContentPresenter.RecognizesAccessKeyProperty, false);
        border.AppendChild(presenter);
        template.VisualTree = border;

        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex("#F1F5F9"), "border"));
        template.Triggers.Add(hover);

        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(UIElement.OpacityProperty, 0.55));
        template.Triggers.Add(disabled);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreateCaptionButtonStyle(bool isCloseButton)
    {
        var style = new Style(typeof(Button));
        style.Setters.Add(new Setter(FrameworkElement.WidthProperty, 44.0));
        style.Setters.Add(new Setter(FrameworkElement.HeightProperty, 34.0));
        style.Setters.Add(new Setter(Control.BackgroundProperty, Brushes.Transparent));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#334155")));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
        style.Setters.Add(new Setter(Control.IsTabStopProperty, false));

        var template = new ControlTemplate(typeof(Button));
        var border = new FrameworkElementFactory(typeof(Border), "border");
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        border.SetValue(Border.CornerRadiusProperty, isCloseButton ? new CornerRadius(0, 7, 0, 0) : new CornerRadius(0));

        var presenter = new FrameworkElementFactory(typeof(ContentPresenter));
        presenter.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        presenter.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        border.AppendChild(presenter);
        template.VisualTree = border;

        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex(isCloseButton ? "#E81123" : "#E2E8F0"), "border"));
        if (isCloseButton)
            hover.Setters.Add(new Setter(Control.ForegroundProperty, Brushes.White));
        template.Triggers.Add(hover);

        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(UIElement.OpacityProperty, 0.35));
        template.Triggers.Add(disabled);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreateFluentTextBoxStyle(bool readOnlyTinted = false)
    {
        var style = new Style(typeof(TextBox));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, readOnlyTinted ? MonoFontFamily : UiFontFamily));
        style.Setters.Add(new Setter(Control.FontSizeProperty, readOnlyTinted ? 13.5 : 13.5));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#0F172A")));
        style.Setters.Add(new Setter(Control.BackgroundProperty, BrushHex(readOnlyTinted ? "#F1F5F9" : "#FFFFFF")));
        style.Setters.Add(new Setter(Control.BorderBrushProperty, BrushHex("#CBD5E1")));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));
        style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(11, 0, 11, 0)));
        style.Setters.Add(new Setter(Control.VerticalContentAlignmentProperty, VerticalAlignment.Center));
        style.Setters.Add(new Setter(TextBoxBase.CaretBrushProperty, BrushHex("#0F172A")));
        style.Setters.Add(new Setter(UIElement.SnapsToDevicePixelsProperty, true));

        var template = new ControlTemplate(typeof(TextBox));
        var border = new FrameworkElementFactory(typeof(Border), "border");
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        border.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        border.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(7.5));
        border.SetValue(UIElement.SnapsToDevicePixelsProperty, true);

        var host = new FrameworkElementFactory(typeof(ScrollViewer), "PART_ContentHost");
        host.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        host.SetValue(FrameworkElement.MarginProperty, new Thickness(0));
        border.AppendChild(host);
        template.VisualTree = border;

        if (!readOnlyTinted)
        {
            var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#94A3B8"), "border"));
            template.Triggers.Add(hover);

            var focus = new Trigger { Property = UIElement.IsKeyboardFocusWithinProperty, Value = true };
            focus.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#2563EB"), "border"));
            template.Triggers.Add(focus);
        }

        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex("#F8FAFC"), "border"));
        disabled.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#E2E8F0"), "border"));
        disabled.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#64748B")));
        template.Triggers.Add(disabled);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreateBareInnerTextBoxStyle()
    {
        var style = new Style(typeof(TextBox));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, UiFontFamily));
        style.Setters.Add(new Setter(Control.FontSizeProperty, 13.5));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#0F172A")));
        style.Setters.Add(new Setter(Control.BackgroundProperty, Brushes.Transparent));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
        style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(11, 0, 4, 0)));
        style.Setters.Add(new Setter(Control.VerticalContentAlignmentProperty, VerticalAlignment.Center));
        style.Setters.Add(new Setter(TextBoxBase.CaretBrushProperty, BrushHex("#0F172A")));

        var template = new ControlTemplate(typeof(TextBox));
        var host = new FrameworkElementFactory(typeof(ScrollViewer), "PART_ContentHost");
        host.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        host.SetValue(FrameworkElement.MarginProperty, new Thickness(0));
        template.VisualTree = host;

        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#64748B")));
        template.Triggers.Add(disabled);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreateBarePasswordBoxStyle()
    {
        var style = new Style(typeof(PasswordBox));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, UiFontFamily));
        style.Setters.Add(new Setter(Control.FontSizeProperty, 13.5));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#0F172A")));
        style.Setters.Add(new Setter(Control.BackgroundProperty, Brushes.Transparent));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(0)));
        style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(11, 0, 11, 0)));
        style.Setters.Add(new Setter(Control.VerticalContentAlignmentProperty, VerticalAlignment.Center));
        style.Setters.Add(new Setter(PasswordBox.CaretBrushProperty, BrushHex("#0F172A")));

        var template = new ControlTemplate(typeof(PasswordBox));
        var host = new FrameworkElementFactory(typeof(ScrollViewer), "PART_ContentHost");
        host.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        host.SetValue(FrameworkElement.MarginProperty, new Thickness(0));
        template.VisualTree = host;

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreateFluentEditableComboBoxStyle()
    {
        var style = new Style(typeof(ComboBox));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, UiFontFamily));
        style.Setters.Add(new Setter(Control.FontSizeProperty, 13.5));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#0F172A")));
        style.Setters.Add(new Setter(Control.BackgroundProperty, BrushHex("#FFFFFF")));
        style.Setters.Add(new Setter(Control.BorderBrushProperty, BrushHex("#CBD5E1")));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));
        style.Setters.Add(new Setter(ComboBox.IsEditableProperty, true));
        style.Setters.Add(new Setter(UIElement.SnapsToDevicePixelsProperty, true));

        var toggleTemplate = new ControlTemplate(typeof(ToggleButton));
        var toggleBorder = new FrameworkElementFactory(typeof(Border));
        toggleBorder.SetValue(Border.BackgroundProperty, Brushes.Transparent);
        var arrow = new FrameworkElementFactory(typeof(Path));
        arrow.SetValue(Path.DataProperty, Geometry.Parse("M 1.5,3.2 L 5.5,7.2 L 9.5,3.2"));
        arrow.SetValue(Shape.StrokeProperty, BrushHex("#64748B"));
        arrow.SetValue(Shape.StrokeThicknessProperty, 1.5);
        arrow.SetValue(Shape.StrokeStartLineCapProperty, PenLineCap.Round);
        arrow.SetValue(Shape.StrokeEndLineCapProperty, PenLineCap.Round);
        arrow.SetValue(Shape.StrokeLineJoinProperty, PenLineJoin.Round);
        arrow.SetValue(FrameworkElement.WidthProperty, 11.0);
        arrow.SetValue(FrameworkElement.HeightProperty, 10.0);
        arrow.SetValue(FrameworkElement.HorizontalAlignmentProperty, HorizontalAlignment.Center);
        arrow.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        toggleBorder.AppendChild(arrow);
        toggleTemplate.VisualTree = toggleBorder;

        var template = new ControlTemplate(typeof(ComboBox));
        var rootGrid = new FrameworkElementFactory(typeof(Grid));

        var border = new FrameworkElementFactory(typeof(Border), "border");
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        border.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        border.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(7.5));
        border.SetValue(UIElement.SnapsToDevicePixelsProperty, true);

        var innerGrid = new FrameworkElementFactory(typeof(Grid));
        var col0 = new FrameworkElementFactory(typeof(ColumnDefinition));
        col0.SetValue(ColumnDefinition.WidthProperty, new GridLength(1, GridUnitType.Star));
        var col1 = new FrameworkElementFactory(typeof(ColumnDefinition));
        col1.SetValue(ColumnDefinition.WidthProperty, new GridLength(32));
        innerGrid.AppendChild(col0);
        innerGrid.AppendChild(col1);

        var editableBox = new FrameworkElementFactory(typeof(TextBox), "PART_EditableTextBox");
        editableBox.SetValue(Grid.ColumnProperty, 0);
        editableBox.SetValue(FrameworkElement.StyleProperty, CreateBareInnerTextBoxStyle());
        editableBox.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Stretch);
        innerGrid.AppendChild(editableBox);

        var toggle = new FrameworkElementFactory(typeof(ToggleButton), "toggleButton");
        toggle.SetValue(Grid.ColumnProperty, 1);
        toggle.SetValue(Control.TemplateProperty, toggleTemplate);
        toggle.SetValue(UIElement.FocusableProperty, false);
        toggle.SetValue(ButtonBase.ClickModeProperty, ClickMode.Press);
        toggle.SetBinding(ToggleButton.IsCheckedProperty, new Binding(nameof(ComboBox.IsDropDownOpen))
        {
            RelativeSource = RelativeSource.TemplatedParent,
            Mode = BindingMode.TwoWay,
        });
        innerGrid.AppendChild(toggle);

        border.AppendChild(innerGrid);
        rootGrid.AppendChild(border);

        var popup = new FrameworkElementFactory(typeof(Popup), "PART_Popup");
        popup.SetValue(Popup.PlacementProperty, PlacementMode.Bottom);
        popup.SetValue(Popup.AllowsTransparencyProperty, true);
        popup.SetValue(UIElement.FocusableProperty, false);
        popup.SetValue(Popup.PopupAnimationProperty, PopupAnimation.Slide);
        popup.SetBinding(Popup.IsOpenProperty, new Binding(nameof(ComboBox.IsDropDownOpen))
        {
            RelativeSource = RelativeSource.TemplatedParent,
        });

        var popupBorder = new FrameworkElementFactory(typeof(Border));
        popupBorder.SetValue(Border.BackgroundProperty, BrushHex("#FFFFFF"));
        popupBorder.SetValue(Border.BorderBrushProperty, BrushHex("#CBD5E1"));
        popupBorder.SetValue(Border.BorderThicknessProperty, new Thickness(1));
        popupBorder.SetValue(Border.CornerRadiusProperty, new CornerRadius(7.5));
        popupBorder.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 4, 0, 8));
        popupBorder.SetValue(Border.PaddingProperty, new Thickness(2));
        popupBorder.SetBinding(FrameworkElement.MinWidthProperty, new Binding(nameof(ActualWidth))
        {
            RelativeSource = RelativeSource.TemplatedParent,
        });

        var scroll = new FrameworkElementFactory(typeof(ScrollViewer));
        scroll.SetValue(FrameworkElement.MaxHeightProperty, 180.0);
        var itemsHost = new FrameworkElementFactory(typeof(StackPanel));
        itemsHost.SetValue(Panel.IsItemsHostProperty, true);
        itemsHost.SetValue(KeyboardNavigation.DirectionalNavigationProperty, KeyboardNavigationMode.Contained);
        scroll.AppendChild(itemsHost);
        popupBorder.AppendChild(scroll);
        popup.AppendChild(popupBorder);
        rootGrid.AppendChild(popup);

        template.VisualTree = rootGrid;

        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#94A3B8"), "border"));
        template.Triggers.Add(hover);

        var focus = new Trigger { Property = UIElement.IsKeyboardFocusWithinProperty, Value = true };
        focus.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#2563EB"), "border"));
        template.Triggers.Add(focus);

        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex("#F8FAFC"), "border"));
        disabled.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#E2E8F0"), "border"));
        template.Triggers.Add(disabled);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreateFluentDirectCodeTextBoxStyle()
    {
        var style = new Style(typeof(TextBox));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, MonoFontFamily));
        style.Setters.Add(new Setter(Control.FontSizeProperty, 12.8));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#0F172A")));
        style.Setters.Add(new Setter(Control.BackgroundProperty, BrushHex("#F8FAFC")));
        style.Setters.Add(new Setter(Control.BorderBrushProperty, BrushHex("#CBD5E1")));
        style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));
        style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(11, 0, 11, 0)));
        style.Setters.Add(new Setter(Control.VerticalContentAlignmentProperty, VerticalAlignment.Center));
        style.Setters.Add(new Setter(TextBoxBase.CaretBrushProperty, BrushHex("#2563EB")));
        style.Setters.Add(new Setter(TextBoxBase.SelectionBrushProperty, BrushHex("#93C5FD")));
        style.Setters.Add(new Setter(UIElement.SnapsToDevicePixelsProperty, true));

        var template = new ControlTemplate(typeof(TextBox));
        var border = new FrameworkElementFactory(typeof(Border), "border");
        border.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
        border.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
        border.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
        border.SetValue(Border.CornerRadiusProperty, new CornerRadius(7.5));
        border.SetValue(UIElement.SnapsToDevicePixelsProperty, true);

        var host = new FrameworkElementFactory(typeof(ScrollViewer), "PART_ContentHost");
        host.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        host.SetValue(FrameworkElement.MarginProperty, new Thickness(0));
        border.AppendChild(host);
        template.VisualTree = border;

        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#94A3B8"), "border"));
        template.Triggers.Add(hover);

        var focus = new Trigger { Property = UIElement.IsKeyboardFocusWithinProperty, Value = true };
        focus.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#2563EB"), "border"));
        focus.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex("#FFFFFF"), "border"));
        template.Triggers.Add(focus);

        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex("#F8FAFC"), "border"));
        disabled.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#E2E8F0"), "border"));
        disabled.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#64748B")));
        template.Triggers.Add(disabled);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }

    internal static Style CreateFluentCheckBoxStyle()
    {
        var style = new Style(typeof(CheckBox));
        style.Setters.Add(new Setter(Control.FontFamilyProperty, UiFontFamily));
        style.Setters.Add(new Setter(Control.FontSizeProperty, 12.6));
        style.Setters.Add(new Setter(Control.ForegroundProperty, BrushHex("#1E293B")));
        style.Setters.Add(new Setter(FrameworkElement.CursorProperty, Cursors.Hand));
        style.Setters.Add(new Setter(Control.VerticalContentAlignmentProperty, VerticalAlignment.Center));
        style.Setters.Add(new Setter(UIElement.SnapsToDevicePixelsProperty, true));

        var template = new ControlTemplate(typeof(CheckBox));
        var root = new FrameworkElementFactory(typeof(StackPanel));
        root.SetValue(StackPanel.OrientationProperty, Orientation.Horizontal);
        root.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        root.SetValue(Panel.BackgroundProperty, Brushes.Transparent);

        var box = new FrameworkElementFactory(typeof(Border), "checkBoxBorder");
        box.SetValue(FrameworkElement.WidthProperty, 17.5);
        box.SetValue(FrameworkElement.HeightProperty, 17.5);
        box.SetValue(Border.CornerRadiusProperty, new CornerRadius(4.5));
        box.SetValue(Border.BackgroundProperty, BrushHex("#FFFFFF"));
        box.SetValue(Border.BorderBrushProperty, BrushHex("#94A3B8"));
        box.SetValue(Border.BorderThicknessProperty, new Thickness(1.2));
        box.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        box.SetValue(FrameworkElement.MarginProperty, new Thickness(0, 0, 8, 0));

        var glyph = new FrameworkElementFactory(typeof(Path), "checkGlyph");
        glyph.SetValue(Path.DataProperty, Geometry.Parse("M 3.2,8.8 L 6.8,12.2 L 13.8,4.6"));
        glyph.SetValue(Shape.StrokeProperty, Brushes.White);
        glyph.SetValue(Shape.StrokeThicknessProperty, 1.85);
        glyph.SetValue(Shape.StrokeStartLineCapProperty, PenLineCap.Round);
        glyph.SetValue(Shape.StrokeEndLineCapProperty, PenLineCap.Round);
        glyph.SetValue(Shape.StrokeLineJoinProperty, PenLineJoin.Round);
        glyph.SetValue(UIElement.VisibilityProperty, Visibility.Collapsed);
        box.AppendChild(glyph);

        var content = new FrameworkElementFactory(typeof(ContentPresenter));
        content.SetValue(FrameworkElement.VerticalAlignmentProperty, VerticalAlignment.Center);
        content.SetValue(ContentPresenter.RecognizesAccessKeyProperty, false);

        root.AppendChild(box);
        root.AppendChild(content);
        template.VisualTree = root;

        var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
        hover.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#2563EB"), "checkBoxBorder"));
        template.Triggers.Add(hover);

        var checkedTrigger = new Trigger { Property = ToggleButton.IsCheckedProperty, Value = true };
        checkedTrigger.Setters.Add(new Setter(Border.BackgroundProperty, BrushHex("#2563EB"), "checkBoxBorder"));
        checkedTrigger.Setters.Add(new Setter(Border.BorderBrushProperty, BrushHex("#1D4ED8"), "checkBoxBorder"));
        checkedTrigger.Setters.Add(new Setter(UIElement.VisibilityProperty, Visibility.Visible, "checkGlyph"));
        template.Triggers.Add(checkedTrigger);

        var disabled = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
        disabled.Setters.Add(new Setter(UIElement.OpacityProperty, 0.58));
        template.Triggers.Add(disabled);

        style.Setters.Add(new Setter(Control.TemplateProperty, template));
        return style;
    }
}
