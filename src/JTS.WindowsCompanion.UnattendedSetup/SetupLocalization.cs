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
    InstalledPendingApproval,
    InstalledLegacyUpgrade,
    InstalledInProgress,
    InstalledInstalling,
    InstalledBound,
    NeedsReview,
}

internal enum DirectExpiryPillKind
{
    BeforeInstall,
    BeforeUpgrade,
    RegenerateOnDemand,
    ActiveHealthy,
    ActiveExpiringSoon,
    Expired,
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
        ? "局域网无 RDP 直连 (端口 49872)"
        : "LAN Direct (No RDP, Port 49872)";

    internal string ExternalRelayTab => IsChinese
        ? "外部中继服务器 (JTS Relay)"
        : "External Relay Server (JTS Relay)";

    internal string FormatLanCardTitle(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"本机局域网直连服务 · 端口 {portText}"
            : $"Local LAN Direct Service · Port {portText}";
    }

    internal string LanCardTitle => FormatLanCardTitle(LanDirectInput.DefaultPort);

    internal string LanIpLabel => IsChinese
        ? "本机局域网 IPv4"
        : "Local LAN IPv4";

    internal string RefreshButton => IsChinese
        ? "刷新"
        : "Refresh";

    internal string LanPortLabel => IsChinese
        ? "直连 TCP 端口 (mTLS)"
        : "Direct TCP Port (mTLS)";

    internal string AllowWindows10Tls12Label => IsChinese
        ? "兼容 Windows 10 / Server 2019 (允许 TLS 1.2)"
        : "Windows 10 / Server 2019 compatibility (allow TLS 1.2)";

    internal string FormatActiveDirectPortBadge(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"直连监听中 · TCP {portText}"
            : $"Direct active · TCP {portText}";
    }

    internal string FormatLegacyUpgradeAmberNotice(int targetPort)
    {
        var portText = targetPort.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"检测到旧版后台服务（如 :8443 兼容模式），尚不支持原生直连协议。请点击下方按钮一键升级至端口 {portText}。"
            : $"Legacy service detected (pre-direct :8443 build). Click the upgrade button below to enable native LAN Direct on port {portText}.";
    }

    internal string FormatDirectInactiveAmberNotice(int targetPort)
    {
        var portText = targetPort.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"当前后台服务未开启局域网无 RDP 直连（当前为外部中继模式）。点击下方按钮一键启用并授权放行 {portText} 端口。"
            : $"LAN Direct is not active on this installation (currently External Relay). Click below to enable LAN Direct on port {portText}.";
    }

    internal string FormatPortChangedAmberNotice(int activePort, int targetPort)
    {
        var activeText = activePort.ToString(CultureInfo.InvariantCulture);
        var targetText = targetPort.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"当前运行端口 ({activeText}) 与所填目标端口 ({targetText}) 不同，请点击下方按钮应用新端口并更新防火墙规则。"
            : $"Running port ({activeText}) differs from configured port ({targetText}). Click below to apply and authorize port {targetText}.";
    }

    internal string FormatInstallLanDirectButton(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"安装直连服务并授权放行 {portText} 端口"
            : $"Install Direct Service & Authorize Port {portText}";
    }

    internal string FormatUpgradeLanDirectButton(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"升级/应用直连配置并授权放行 {portText} 端口"
            : $"Upgrade / Apply Direct Config & Authorize Port {portText}";
    }

    internal string LanFirewallCaption => IsChinese
        ? "防火墙策略：绝不静默开端口，点击后将请求管理员显式确认放行 TCP 49872 + mDNS UDP 5353 (专用网络本地子网，默认：否，绑定 AuthorityService.exe)。"
        : "Firewall policy: never opens ports silently; requests explicit admin approval for TCP 49872 + mDNS UDP 5353 (Private LocalSubnet, default: No, bound to AuthorityService.exe).";

    internal string CopyInfoButton => IsChinese
        ? "复制信息"
        : "Copy info";

    internal string CopiedFeedback => IsChinese
        ? "✓ 已复制"
        : "✓ Copied";

    // External Relay Card 1
    internal string ExternalCardTitle => IsChinese
        ? "外部 JTS Relay 服务器配置"
        : "External JTS Relay Server Configuration";

    internal string ExternalUrlLabel => IsChinese
        ? "外部 JTS Relay HTTPS 根地址"
        : "External JTS Relay HTTPS Root URL";

    internal string ExternalUrlPlaceholder => "https://relay.example.com";

    internal string InstallExternalOnlyButton => IsChinese
        ? "仅安装后台服务"
        : "Install Background Service";

    internal string ReconfigureExternalButton => IsChinese
        ? "应用外部中继配置"
        : "Apply Relay Config";

    internal string ExternalSkipHint => IsChinese
        ? "提示：若您已在 Mac 端生成 jts-pair://enroll 一次性中继配对码，可直接跳至第 2 步粘贴，一步完成安装与配对。"
        : "Tip: If you already have a jts-pair://enroll relay code from your Mac, skip directly to Step 2 to install and pair in one step.";

    // LAN Direct Card 2
    internal string LanStep2CardTitle => IsChinese
        ? "复制此 Windows 配对码到 Mac，并在此批准连接"
        : "Copy Windows Pairing Code to Mac & Approve Here";

    internal string LanAutoDiscoveryBannerText => IsChinese
        ? "在同一局域网的 Mac 上打开 JTS Terminal 2 即可自动发现本机，核对 6 位数字并点击桌面弹窗「批准」即可绑定；下方配对码仅作跨网段备用"
        : "Open JTS Terminal 2 on your Mac on the same LAN to auto-discover this PC, verify the 6-digit code, and click Approve on the desktop popup; the pairing code below is only a cross-subnet fallback";

    internal string LanStep2Subtitle => IsChinese
        ? "跨网段备用配对码（同一局域网无需复制，直接在 Mac 端点击发现的设备即可）："
        : "Cross-subnet fallback pairing code (not needed on the same LAN — just click the discovered PC on your Mac):";

    internal string DirectCodePlaceholderBeforeInstall => IsChinese
        ? "完成第 1 步安装直连服务后，将自动生成 jtswin://pair/... 配对码"
        : "Complete Step 1 to install LAN Direct and auto-generate a jtswin://pair/... code";

    internal string DirectCodePlaceholderBeforeUpgrade => IsChinese
        ? "完成第 1 步升级/应用直连配置后，将自动生成 jtswin://pair/... 配对码"
        : "Upgrade or apply LAN Direct in Step 1 to auto-generate a jtswin://pair/... code";

    internal string DirectCodePlaceholderBound => IsChinese
        ? "当前已绑定 Mac 设备；如需重新配对请点击右侧「重新生成」"
        : "Mac device is paired; click Regenerate on the right to mint a new code";

    internal string DirectCodePlaceholderIdle => IsChinese
        ? "点击右侧「重新生成」获取新的 jtswin://pair/... 一次性配对码"
        : "Click Regenerate on the right to create a fresh jtswin://pair/... pairing code";

    internal string CopyDirectCodeButton => IsChinese
        ? "复制配对码到 Mac"
        : "Copy Code to Mac";

    internal string CopiedDirectCodeFeedback => IsChinese
        ? "✓ 已复制配对码"
        : "✓ Code Copied";

    internal string RegenerateDirectCodeButton => IsChinese
        ? "重新生成"
        : "Regenerate";

    internal SetupStatusBadgeVisual GetDirectExpiryPill(DirectExpiryPillKind kind, int remainingSeconds = 0)
    {
        var clamped = Math.Max(0, remainingSeconds);
        var mm = (clamped / 60).ToString("00", CultureInfo.InvariantCulture);
        var ss = (clamped % 60).ToString("00", CultureInfo.InvariantCulture);
        var countdown = IsChinese ? $"有效期 {mm}:{ss}" : $"Expires in {mm}:{ss}";

        return kind switch
        {
            DirectExpiryPillKind.BeforeInstall => new(
                "#F1F5F9",
                "#CBD5E1",
                "#64748B",
                "#475569",
                IsChinese ? "安装后自动生成" : "Auto-generated after install"),
            DirectExpiryPillKind.BeforeUpgrade => new(
                "#FEF3C7",
                "#FDE68A",
                "#F59E0B",
                "#B45309",
                IsChinese ? "升级后自动生成" : "Auto-generated after upgrade"),
            DirectExpiryPillKind.RegenerateOnDemand => new(
                "#F1F5F9",
                "#CBD5E1",
                "#64748B",
                "#475569",
                IsChinese ? "按需重新生成" : "Regenerate on demand"),
            DirectExpiryPillKind.ActiveHealthy => new(
                "#EFF6FF",
                "#BFDBFE",
                "#2563EB",
                "#1D4ED8",
                countdown),
            DirectExpiryPillKind.ActiveExpiringSoon => new(
                "#FEF3C7",
                "#FDE68A",
                "#F59E0B",
                "#B45309",
                countdown),
            _ => new(
                "#FFE4E6",
                "#FECDD3",
                "#E11D48",
                "#BE123C",
                IsChinese ? "已过期" : "Expired"),
        };
    }

    internal string FormatIncomingApprovalHeader(string? controllerName)
    {
        var safeName = string.IsNullOrWhiteSpace(controllerName)
            ? (IsChinese ? "未知 Mac 设备" : "Unknown Mac")
            : controllerName.Trim();
        return IsChinese
            ? $"收到 Mac 直连配对请求：{safeName}"
            : $"Incoming Mac Direct Pairing Request: {safeName}";
    }

    internal string ApprovalFingerprintPrefix => IsChinese
        ? "控制器设备指纹："
        : "Controller Fingerprint:";

    internal string ApprovalSasPrefix => IsChinese
        ? "核对码："
        : "Verification Code:";

    internal string ApproveDirectButton => IsChinese
        ? "批准并绑定此 Mac"
        : "Approve & Pair Mac";

    internal string RejectDirectButton => IsChinese
        ? "拒绝"
        : "Reject";

    // External Relay Card 2
    internal string RelayStep2CardTitle => IsChinese
        ? "粘贴来自 Mac 的一次性中继配对码"
        : "Paste One-Use Relay Pairing Code from Mac";

    internal string Step2CodeLabel => IsChinese
        ? "Mac JTS Terminal 生成的一次性中继配对码 (jts-pair://enroll)"
        : "One-use relay pairing code from Mac JTS Terminal (jts-pair://enroll)";

    internal string FormatRelayCodePlaceholder()
        => IsChinese
            ? "粘贴 jts-pair://enroll?relay=https%3A%2F%2F... 一次性中继配对码"
            : "Paste jts-pair://enroll?relay=https%3A%2F%2F... relay pairing code";

    internal string PasteButton => IsChinese
        ? "粘贴"
        : "Paste";

    // Footer
    internal string RevokePairingButton => IsChinese
        ? "撤销配对"
        : "Revoke Pairing";

    internal string CancelPairingButton => IsChinese
        ? "取消配对"
        : "Cancel Pairing";

    internal string ConnectPrimaryButton => IsChinese
        ? "连接并绑定 Mac"
        : "Connect & Pair Mac";

    internal string CloseButton => IsChinese
        ? "关闭"
        : "Close";

    internal string ReadyPrefix => IsChinese ? "就绪：" : "Ready: ";
    internal string ReadingStatusPrefix => IsChinese ? "状态同步：" : "Checking status: ";
    internal string InstallingPrefix => IsChinese ? "正在配置服务：" : "Configuring services: ";
    internal string NeedsReviewPrefix => IsChinese ? "需本地检查：" : "Needs review: ";
    internal string PendingApprovalPrefix => IsChinese ? "等待批准：" : "Approval required: ";
    internal string PairedPrefix => IsChinese ? "已绑定：" : "Paired: ";

    internal string FormatAbsentLanReadyDetail(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"点击第 1 步按钮安装直连服务并放行 TCP {portText} 端口，系统将自动生成配对码供 Mac 连接。"
            : $"Install LAN Direct in Step 1 to authorize TCP port {portText} and auto-generate a Mac pairing code.";
    }

    internal string AbsentExternalReadyDetail => IsChinese
        ? "请在下方粘贴来自 Mac 的 jts-pair://enroll 一次性中继配对码，或先执行第 1 步仅安装后台服务。"
        : "Paste a one-use jts-pair://enroll relay code from your Mac below, or pre-install the service in Step 1.";

    internal string ReadingStatusDetail => IsChinese
        ? "正在读取受保护本地服务的直连与配对状态…"
        : "Reading LAN Direct and pairing status from the protected local service…";

    internal string InstallingBusyDetail => IsChinese
        ? "正在安装或升级本地服务配置，请保持此窗口开启直至事务完成。"
        : SetupText.Busy;

    internal string NeedsReviewDetail => IsChinese
        ? "检测到不完整或状态不一致的本地安装，程序不会覆盖现有服务或记录。"
        : SetupText.Review;

    internal string FormatCopiedDirectCodeDetail() => IsChinese
        ? "已复制一次性直连配对码到剪贴板，请粘贴到 Mac 端 JTS Terminal 2，随后在此窗口批准连接。"
        : "Copied one-use pairing code to clipboard. Paste it into JTS Terminal 2 on your Mac, then approve here.";

    internal string FormatCopiedDeviceInfoDetail() => IsChinese
        ? "已复制当前设备 ID 与直连端点信息到剪贴板。"
        : "Copied active Device ID and endpoint details to clipboard.";

    internal string FormatLanInstalledSuccessDetail(string directEndpoint, int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"局域网直连 {directEndpoint} 与自动发现已就绪（防火墙 TCP {portText} + mDNS UDP 5353 专用网络本地子网已授权），直接在 Mac 端选择本机并核对 6 位数字即可绑定。"
            : $"LAN Direct {directEndpoint} and mDNS auto-discovery are active (Firewall TCP {portText} + mDNS UDP 5353 Private LocalSubnet authorized). Select this PC on your Mac to pair.";
    }

    internal string FormatLanWaitingForMacDetail(string directEndpoint) => IsChinese
        ? $"直连端点 {directEndpoint} 与局域网自动发现正在广播，在 Mac 端打开 JTS Terminal 2 一键发起配对并核对桌面弹窗 6 位数字即可。"
        : $"Direct endpoint {directEndpoint} and LAN auto-discovery are active. Open JTS Terminal 2 on your Mac to pair and verify the 6-digit popup code.";

    internal string FormatLanPendingApprovalDetail(string? controllerName, string? sasCode = null)
    {
        var safeName = string.IsNullOrWhiteSpace(controllerName)
            ? (IsChinese ? "Mac 设备" : "Mac controller")
            : controllerName.Trim();
        if (!string.IsNullOrWhiteSpace(sasCode))
        {
            return IsChinese
                ? $"已收到「{safeName}」的直连配对请求（核对码：{sasCode}），请确认与 Mac 屏幕显示的 6 位数字一致后点击「批准并绑定此 Mac」。"
                : $"Received direct pairing request from \"{safeName}\" (Code: {sasCode}). Confirm the 6-digit code matches your Mac and click Approve.";
        }

        return IsChinese
            ? $"已收到「{safeName}」的直连握手请求，请核对上方设备指纹并点击「批准并绑定此 Mac」。"
            : $"Received direct pairing request from \"{safeName}\". Verify the fingerprint above and click Approve.";
    }

    internal string FormatLanBoundDetail(string? controllerName, string directEndpoint)
    {
        if (!string.IsNullOrWhiteSpace(controllerName))
        {
            return IsChinese
                ? $"已与 Mac「{controllerName.Trim()}」建立双向钉扎直连 ({directEndpoint})，支持无 RDP 桌面流与自动重连。"
                : $"Paired with Mac \"{controllerName.Trim()}\" on {directEndpoint} via pinned mutual TLS (no RDP required).";
        }

        return IsChinese
            ? $"已与 Mac 设备完成双向钉扎直连绑定 ({directEndpoint})，支持无 RDP 桌面流与自动重连。"
            : $"Mac device paired on {directEndpoint} via pinned mutual TLS. Reconnects automatically without RDP.";
    }

    internal string FormatLanLegacyOrInactiveDetail(int targetPort)
    {
        var portText = targetPort.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"请先点击第 1 步升级/应用按钮启用端口 {portText} 原生直连服务，随后将自动生成配对码。"
            : $"Click Upgrade / Apply in Step 1 to activate native LAN Direct on port {portText} and generate a pairing code.";
    }

    internal string ServiceTimeoutDetail => IsChinese
        ? "本地服务未及时响应，已保存的配对状态不受影响，稍后将自动重试读取状态。"
        : "The service did not respond in time. Its saved pairing state is preserved; status will be checked again.";

    internal string FormatFirewallDialogTitle(int port)
    {
        var portText = port.ToString(CultureInfo.InvariantCulture);
        return IsChinese
            ? $"授权 Windows 防火墙入站规则 (TCP {portText} + mDNS UDP 5353 专用网络本地子网)"
            : $"Authorize Windows Firewall Rules (TCP {portText} + mDNS UDP 5353 Private LocalSubnet)";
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
        SetupStatusBadgeKind.InstalledPendingApproval => new(
            "#FEF3C7",
            "#FDE68A",
            "#D97706",
            "#B45309",
            IsChinese ? "待批准 Mac 连接" : "Approval pending"),
        SetupStatusBadgeKind.InstalledLegacyUpgrade => new(
            "#FEF3C7",
            "#FDE68A",
            "#F59E0B",
            "#B45309",
            IsChinese ? "旧版服务 · 待升级" : "Upgrade required"),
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
            IsChinese ? "正在配置服务…" : "Configuring services…"),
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
