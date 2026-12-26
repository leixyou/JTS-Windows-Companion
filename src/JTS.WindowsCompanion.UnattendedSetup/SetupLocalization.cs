using System.Globalization;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal enum SetupLanguage
{
    Chinese,
    English,
}

internal enum SetupStatusBadgeKind
{
    AbsentReady,
    InstalledUnpaired,
    InstalledInProgress,
    InstalledInstalling,
    InstalledBound,
    NeedsReview,
}

internal sealed record SetupStatusBadgeVisual(
    string BackgroundHex,
    string BorderHex,
    string DotHex,
    string TextHex,
    string Label);

internal sealed class SetupLocalization
{
    internal static readonly SetupLocalization Chinese = new(SetupLanguage.Chinese);
    internal static readonly SetupLocalization English = new(SetupLanguage.English);

    private SetupLocalization(SetupLanguage language)
    {
        Language = language;
    }

    internal SetupLanguage Language { get; }
    internal bool IsChinese => Language == SetupLanguage.Chinese;

    internal static SetupLanguage DetectDefaultLanguage(CultureInfo? uiCulture = null)
    {
        var culture = uiCulture ?? CultureInfo.CurrentUICulture;
        return string.Equals(culture.TwoLetterISOLanguageName, "zh", StringComparison.OrdinalIgnoreCase)
            ? SetupLanguage.Chinese
            : SetupLanguage.English;
    }

    internal static SetupLocalization Get(SetupLanguage language)
        => language == SetupLanguage.Chinese ? Chinese : English;

    internal static SetupLocalization ForCurrentCulture(CultureInfo? uiCulture = null)
        => Get(DetectDefaultLanguage(uiCulture));

    internal string WindowTitle => SetupText.Title;

    internal string Heading => IsChinese
        ? "连接此 Windows 电脑"
        : "Connect this Windows computer";

    internal string Subtitle => IsChinese
        ? "端到端 P-256 双向钉扎 mTLS · 支持无 RDP 桌面流与 AI 自动化"
        : "End-to-end P-256 pinned mutual TLS · Non-RDP desktop streaming & AI automation";

    internal string LanguageChineseLabel => "中文";
    internal string LanguageEnglishLabel => "EN";

    internal string LanDirectTab => IsChinese
        ? "局域网无 RDP 直连 (端口 8443)"
        : "LAN Direct (No RDP, Port 8443)";

    internal string ExternalRelayTab => IsChinese
        ? "外部中继服务器 (JTS Relay)"
        : "External Relay Server (JTS Relay)";

    internal string LanCardTitle => IsChinese
        ? "启动本机局域网 HTTPS/WSS 端点"
        : "Start local LAN HTTPS/WSS endpoint";

    internal string LanIpLabel => IsChinese
        ? "本机局域网 IPv4"
        : "Local LAN IPv4";

    internal string RefreshButton => IsChinese
        ? "刷新"
        : "Refresh";

    internal string LanPortLabel => IsChinese
        ? "HTTPS / WSS 端口"
        : "HTTPS / WSS Port";

    internal string LanUrlLabel => IsChinese
        ? "复制到 Mac JTS Terminal 的中继站地址"
        : "Relay Station URL to copy into Mac JTS Terminal";

    internal string CopyUrlButton => IsChinese
        ? "复制地址"
        : "Copy URL";

    internal string CopyInfoButton => IsChinese
        ? "复制信息"
        : "Copy info";

    internal string CopiedFeedback => IsChinese
        ? "✓ 已复制"
        : "✓ Copied";

    internal string AdvancedToggleLabel => IsChinese
        ? "高级选项：预准入 Mac 控制器公钥 (单连接码配对可留空)"
        : "Advanced: Pre-admit Mac controller public key (optional)";

    internal string AdvancedSpkiPlaceholder => IsChinese
        ? "可选：粘贴标准 Base64 P-256 SPKI 公钥（多个公钥可用逗号分隔，单连接码配对请留空）"
        : "Optional: Paste canonical Base64 P-256 SPKI public key(s); leave blank for one-code pairing";

    internal string FormatInstallLanDirectButton(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"安装服务并授权放行 {portText} 端口"
            : $"Install & Authorize Port {portText}";
    }

    internal string LanFirewallCaption => IsChinese
        ? "防火墙策略：绝不静默开端口，点击后将请求管理员显式确认（仅限专用网络 LocalSubnet，绑定 AuthorityService.exe）。"
        : "Firewall policy: never opens ports silently; requests explicit admin approval (default: No, Private LocalSubnet, bound to AuthorityService.exe).";

    internal string ExternalCardTitle => IsChinese
        ? "配置外部 JTS Relay 服务器 (可选预安装)"
        : "Configure external JTS Relay server (optional pre-install)";

    internal string ExternalUrlLabel => IsChinese
        ? "外部 JTS Relay HTTPS 根地址"
        : "External JTS Relay HTTPS Root URL";

    internal string ExternalUrlPlaceholder => "https://relay.example.com:8443";

    internal string InstallExternalOnlyButton => IsChinese
        ? "安装服务 (暂不配对)"
        : "Install service (without pairing)";

    internal string ExternalSkipHint => IsChinese
        ? "提示：若您已在 Mac JTS Terminal 生成 jts-pair://enroll 一次性连接码，可直接跳至第 2 步粘贴绑定，一步完成安装与配对。"
        : "Tip: If you already have a jts-pair://enroll code from Mac JTS Terminal, you can skip directly to Step 2 to install and pair in one step.";

    internal string InstalledBannerDevicePrefix => IsChinese ? "设备 ID" : "Device ID";
    internal string InstalledBannerRelayPrefix => IsChinese ? "端点" : "Endpoint";

    internal string Step2CardTitle => IsChinese
        ? "输入 Mac 一次性连接码绑定设备"
        : "Enter one-use Mac connection code to pair";

    internal string Step2CodeLabel => IsChinese
        ? "Mac JTS Terminal 生成的一次性连接码 (jts-pair://enroll)"
        : "One-use connection code from Mac JTS Terminal (jts-pair://enroll)";

    internal string FormatCodePlaceholder(string? previewUrl)
    {
        var relaySample = string.IsNullOrWhiteSpace(previewUrl)
            ? "https%3A%2F%2F..."
            : Uri.EscapeDataString(previewUrl) + "...";
        return IsChinese
            ? $"粘贴 jts-pair://enroll?relay={relaySample} 连接码"
            : $"Paste jts-pair://enroll?relay={relaySample} connection code";
    }

    internal string PasteButton => IsChinese
        ? "粘贴"
        : "Paste";

    internal string RevokeButton => IsChinese
        ? "吊销授权"
        : "Revoke access";

    internal string CancelPairingButton => IsChinese
        ? "取消配对"
        : "Cancel pairing";

    internal string ConnectPrimaryButton => IsChinese
        ? "连接并绑定 Mac"
        : "Connect & Pair Mac";

    internal string CloseButton => IsChinese
        ? "关闭"
        : "Close";

    internal string ReadyPrefix => IsChinese ? "就绪：" : "Ready: ";
    internal string ReadingStatusPrefix => IsChinese ? "状态同步：" : "Checking status: ";
    internal string InstallingPrefix => IsChinese ? "正在安装：" : "Installing: ";
    internal string NeedsReviewPrefix => IsChinese ? "需本地检查：" : "Needs review: ";

    internal string FormatAbsentLanReadyDetail(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"请先完成第 1 步启动 {portText} 服务，将地址填入 Mac 生成连接码后粘贴绑定"
            : $"Complete Step 1 to start port {portText}, add the URL in Mac to generate a code, then paste below.";
    }

    internal string AbsentExternalReadyDetail => IsChinese
        ? "请在下方粘贴 Mac 生成的 jts-pair://enroll 一次性连接码，或先执行第 1 步预安装服务"
        : "Paste a one-use jts-pair://enroll code from Mac below, or pre-install the service in Step 1 first.";

    internal string ReadingStatusDetail => IsChinese
        ? "正在读取受保护服务的配对状态…"
        : "Reading pairing status from the protected local service…";

    internal string InstallingBusyDetail => IsChinese
        ? "正在配置本地服务，请保持此窗口开启直至安装事务完成。"
        : SetupText.Busy;

    internal string NeedsReviewDetail => IsChinese
        ? "检测到不完整或状态不一致的本地安装，程序不会覆盖现有服务或记录。"
        : SetupText.Review;

    internal string FormatCopiedUrlDetail(string url) => IsChinese
        ? $"已复制 {url} 到剪贴板，请在 Mac JTS Terminal 中添加此中继站地址并生成一次性连接码。"
        : $"Copied {url} to clipboard. Add this address as a Relay Station in Mac JTS Terminal.";

    internal string FormatCopiedDeviceInfoDetail() => IsChinese
        ? "已复制当前设备 ID 与端点地址到剪贴板。"
        : "Copied active Device ID and Endpoint origin to clipboard.";

    internal string FormatLanInstalledSuccessDetail(string url, int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"局域网直连端点 {url} 已启动，Windows 防火墙 TCP {portText} 专用网络规则已授权放行。请复制上方地址填入 Mac 生成连接码后粘贴绑定。"
            : $"LAN Direct is active at {url} and Windows Firewall TCP port {portText} (Private LocalSubnet) is authorized. Copy the URL above into Mac JTS Terminal, generate a one-use code, and paste it here.";
    }

    internal string ServiceTimeoutDetail => IsChinese
        ? "本地服务未及时响应，已保存的配对状态不受影响，稍后将自动重试读取状态。"
        : "The service did not respond in time. Its saved pairing state is preserved; status will be checked again.";

    internal string FormatFirewallDialogTitle(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"授权 Windows 防火墙入站规则 (TCP 端口 {portText})"
            : $"Authorize Windows Firewall Rule (TCP Port {portText})";
    }

    internal string SafeOpenFailureMessage => IsChinese
        ? "无法安全打开连接管理器。请保持完整、未经修改的发行包文件位于同一目录并检查本地服务状态，程序未尝试自动修复。"
        : "The connection manager could not be opened safely. Keep the complete, unmodified release bundle together and check the local service. No automatic repair was attempted.";

    internal SetupStatusBadgeVisual GetStatusBadge(SetupStatusBadgeKind kind) => kind switch
    {
        SetupStatusBadgeKind.AbsentReady => new(
            "#FEF3C7",
            "#FDE68A",
            "#F59E0B",
            "#B45309",
            IsChinese ? "未安装 · 待启用" : "Not installed · Ready"),
        SetupStatusBadgeKind.InstalledUnpaired => new(
            "#DBEAFE",
            "#BFDBFE",
            "#2563EB",
            "#1D4ED8",
            IsChinese ? "服务已就绪 · 待配对" : "Service ready · Unpaired"),
        SetupStatusBadgeKind.InstalledInProgress => new(
            "#DBEAFE",
            "#BFDBFE",
            "#2563EB",
            "#1D4ED8",
            IsChinese ? "正在配对…" : "Pairing in progress…"),
        SetupStatusBadgeKind.InstalledInstalling => new(
            "#DBEAFE",
            "#BFDBFE",
            "#2563EB",
            "#1D4ED8",
            IsChinese ? "正在安装服务…" : "Installing services…"),
        SetupStatusBadgeKind.InstalledBound => new(
            "#D1FAE5",
            "#A7F3D0",
            "#10B981",
            "#047857",
            IsChinese ? "已绑定 Mac 设备" : "Mac device paired"),
        _ => new(
            "#FFE4E6",
            "#FECDD3",
            "#E11D48",
            "#BE123C",
            IsChinese ? "需本地检查" : "Needs review"),
    };
}
