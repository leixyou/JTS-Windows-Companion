using JTS.WindowsCompanion.Pairing;
using JTS.WindowsCompanion.UnattendedInstallation;

namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed record SetupFailure(string Text, bool MayRetry = false, string? DiagnosticCode = null)
{
    private static string? ExtractDiagnosticCode(Exception error, bool isFallback)
    {
        if (error is UnattendedInstallationException u)
        {
            if (InstallSnapshot.IsSafeDiagnosticCode(u.DiagnosticCode))
                return u.DiagnosticCode;
            if (isFallback && InstallSnapshot.IsSafeDiagnosticCode(u.Code))
                return u.Code;
            return null;
        }

        if (isFallback && error is RelayIdentityStoreException r && InstallSnapshot.IsSafeDiagnosticCode(r.Code))
            return r.Code;

        return null;
    }

    // Equality against complete fixed codes is intentional. Never display an arbitrary exception.Message or InnerException.
    internal static SetupFailure From(Exception error)
    {
        var isFallback = false;
        SetupFailure Fallback()
        {
            isFallback = true;
            return new SetupFailure("Installation could not be completed safely. Do not delete installation records or retry blindly: local review is required. No automatic repair was attempted.");
        }

        var baseFailure = error.Message switch
        {
            "INSTALL_LOCAL_CONSENT_DECLINED" when error is OperationCanceledException =>
                new SetupFailure("Installation or firewall authorization was declined. No uncommitted firewall rule or service change was applied.", MayRetry: true),
            "LAN_FIREWALL_AUTHORIZATION_REQUIRED" =>
                new SetupFailure("Explicit user authorization is required before opening the LAN Direct port in Windows Firewall.", MayRetry: true),
            "LAN_FIREWALL_PORT_INVALID" =>
                new SetupFailure("The LAN Direct TCP port is invalid. Enter a port number between 1024 and 65535 (default: 49872).", MayRetry: true),
            "DIRECT_ENDPOINT_INVALID" =>
                new SetupFailure("The selected LAN Direct IPv4 address or port is invalid. Select a private LAN IPv4 address and a port between 1024 and 65535 (default: 49872).", MayRetry: true),
            "LAN_FIREWALL_PORT_MISMATCH" or "LAN_ORIGIN_MISMATCH" =>
                new SetupFailure("The connection code's HTTPS port or origin does not match the selected LAN Direct configuration. Generate a code on your Mac using the displayed LAN Direct URL.", MayRetry: true),
            "LAN_CONTROLLER_SPKI_INVALID" =>
                new SetupFailure("The Mac Controller Public Key (SPKI Base64) is invalid. Enter a canonical Base64 P-256 DER SPKI or leave the field blank for one-code LAN pairing.", MayRetry: true),
            "LAN_CONTROLLER_CAPACITY_EXCEEDED" =>
                new SetupFailure("At most 32 pre-admitted controller public keys can be specified during setup.", MayRetry: true),
            "LAN_FIREWALL_ELEVATION_REQUIRED" =>
                new SetupFailure("Opening the LAN Direct firewall rule requires an elevated Windows administrator session."),
            "LAN_FIREWALL_APPLY_FAILED" =>
                new SetupFailure("Services were installed, but Windows Defender Firewall rejected the inbound LAN Direct rule. Review Windows Firewall locally for rule 'JTS Companion 2.5 LAN Direct (TCP-In)'."),
            "INSTALL_RELAY_ORIGIN_REJECTED" =>
                new SetupFailure("The relay address was rejected. Use an HTTPS root address without credentials, a path, query or fragment.", MayRetry: true),
            "INSTALL_INTERACTIVE_ELEVATED_ADMIN_REQUIRED" or "INSTALL_ELEVATION_REQUIRED" =>
                new SetupFailure("Setup requires a signed-in administrator and an approved Windows elevation prompt. No automatic retry will occur."),
            "UNATTENDED_INSTALL_WINDOWS_REQUIRED" =>
                new SetupFailure("This setup requires a supported 64-bit Windows installation."),
            "INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW" or "INSTALL_ALREADY_ATTEMPTED" =>
                new SetupFailure("An existing installation or unresolved attempt needs local review. Setup will not overwrite, adopt or automatically repair it."),
            "INSTALL_ACCOUNT_OWNERSHIP_UNCERTAIN" =>
                new SetupFailure("Account ownership could not be confirmed. Setup preserved the installation record. Local review is required before another attempt."),
            "INSTALL_PROVISIONING_REQUIRES_LOCAL_REPAIR" =>
                new SetupFailure("The initialization process or its profile could not be confirmed closed. Accounts and state were preserved. Local review is required."),
            "INSTALL_ACTIVATION_REQUIRES_LOCAL_REPAIR" =>
                new SetupFailure("Service activation was attempted but installation completion could not be confirmed. Services may be running. State was preserved; local review is required."),
            "INSTALL_ROLLBACK_REQUIRES_LOCAL_REPAIR" =>
                new SetupFailure("Cleanup could not be fully confirmed. Setup preserved the installation record. Local review is required before another attempt."),
            "INSTALL_FAILED_ROLLED_BACK" =>
                new SetupFailure("Installation failed before activation. This attempt's confirmed-owned accounts and service registrations were removed; diagnostic state was retained. Local review is required before trying again."),
            "INSTALL_PAYLOAD_REJECTED" =>
                new SetupFailure("The installation payload was rejected. Use the complete, unmodified release bundle. No automatic retry will occur."),
            _ => Fallback()
        };

        return ExtractDiagnosticCode(error, isFallback) is { } diag
            ? new SetupFailure($"{baseFailure.Text} (Diagnostic code: {diag})", baseFailure.MayRetry, diag)
            : baseFailure;
    }

    internal static SetupFailure From(Exception error, SetupLanguage language)
    {
        var english = From(error);
        if (language == SetupLanguage.English)
            return english;

        var localizedText = error.Message switch
        {
            "INSTALL_LOCAL_CONSENT_DECLINED" when error is OperationCanceledException =>
                "已取消安装或拒绝防火墙放行授权，未应用任何未提交的防火墙规则或服务变更。",
            "LAN_FIREWALL_AUTHORIZATION_REQUIRED" =>
                "开启 Windows 防火墙局域网直连端口前，必须获得管理员显式确认授权。",
            "LAN_FIREWALL_PORT_INVALID" =>
                "局域网直连 TCP 端口无效，请输入 1024 至 65535 之间的端口号（默认 49872）。",
            "DIRECT_ENDPOINT_INVALID" =>
                "所选本机局域网 IPv4 地址或直连端口无效，请选择私有局域网 IPv4 地址并输入 1024 至 65535 之间的端口号（默认 49872）。",
            "LAN_FIREWALL_PORT_MISMATCH" or "LAN_ORIGIN_MISMATCH" =>
                "连接码中的 HTTPS 端口或局域网地址与当前配置不一致，请使用上方显示的中继站地址在 Mac 端重新生成连接码。",
            "LAN_CONTROLLER_SPKI_INVALID" =>
                "预准入 Mac 控制器公钥 (SPKI Base64) 格式无效，请输入标准 Base64 P-256 DER SPKI 公钥，或留空使用单连接码配对。",
            "LAN_CONTROLLER_CAPACITY_EXCEEDED" =>
                "单次安装最多可配置 32 个预准入控制器公钥。",
            "LAN_FIREWALL_ELEVATION_REQUIRED" =>
                "配置局域网直连防火墙入站规则需要提权的 Windows 管理员会话。",
            "LAN_FIREWALL_APPLY_FAILED" =>
                "本地服务已安装，但 Windows Defender 防火墙拒绝创建入站规则，请在本机防火墙中检查规则 'JTS Companion 2.5 LAN Direct (TCP-In)'。",
            "INSTALL_RELAY_ORIGIN_REJECTED" =>
                "外部中继服务器地址无效，请输入不包含凭据、路径、查询参数或片段的纯 HTTPS 根地址。",
            "INSTALL_INTERACTIVE_ELEVATED_ADMIN_REQUIRED" or "INSTALL_ELEVATION_REQUIRED" =>
                "安装需要已登录的 Windows 管理员并批准 UAC 提权确认，程序不会自动重试。",
            "UNATTENDED_INSTALL_WINDOWS_REQUIRED" =>
                "此安装程序需要受支持的 64 位 Windows 操作系统。",
            "INSTALL_EXISTING_STATE_REQUIRES_LOCAL_REVIEW" or "INSTALL_ALREADY_ATTEMPTED" =>
                "检测到已有安装或未决事务需本地检查，程序不会覆盖、接管或自动修复现有记录。",
            "INSTALL_ACCOUNT_OWNERSHIP_UNCERTAIN" =>
                "无法确认服务账户归属，安装记录已保留，请先进行本地检查。",
            "INSTALL_PROVISIONING_REQUIRES_LOCAL_REPAIR" =>
                "无法确认初始化进程或其配置文件已正常关闭，账户与状态记录已保留，请进行本地检查。",
            "INSTALL_ACTIVATION_REQUIRES_LOCAL_REPAIR" =>
                "已尝试启动服务但无法确认安装事务完整闭合，状态记录已保留，请进行本地检查。",
            "INSTALL_ROLLBACK_REQUIRES_LOCAL_REPAIR" =>
                "回滚清理未能完全确认完成，安装记录已保留，请先进行本地检查。",
            "INSTALL_FAILED_ROLLED_BACK" =>
                "激活前安装失败，本次已确认归属的账户与服务注册已回滚移除，诊断状态已保留供本地检查。",
            "INSTALL_PAYLOAD_REJECTED" =>
                "安装包载荷校验未通过，请使用完整、未经修改的官方发行包。",
            _ => "安装未能安全完成。请勿盲目删除安装记录或重复重试，需先进行本地检查（未执行自动修复）。"
        };

        return english.DiagnosticCode is { } diag
            ? new SetupFailure($"{localizedText}（诊断代码：{diag}）", english.MayRetry, diag)
            : new SetupFailure(localizedText, english.MayRetry);
    }
}
