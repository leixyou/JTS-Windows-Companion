namespace JTS.WindowsCompanion.UnattendedSetup;

internal sealed record EnrollmentPresentation(string Pairing, string Detail, bool MaySubmit, bool MayRevoke)
{
    internal const string RdpStatus = "RDP login: not checked. Pairing and Windows login are separate. A failed RDP login does not consume an unbound, unexpired code or revoke a bound device.";

    internal static EnrollmentPresentation From(string state, bool hasInvitation) => state switch
    {
        "bound" => new("Device paired", "The device stays bound for reconnects until you revoke access. You do not need another code for an RDP login retry.", false, hasInvitation),
        "pending" => new("Pairing in progress", "The code is saved by the protected service. It will continue when the relay is reachable; keep the same code rather than creating another attempt.", false, hasInvitation),
        "claimed" => new("Finishing device binding", "The endpoint identities are being verified. Windows login is not part of code consumption.", false, hasInvitation),
        "committing" => new("Saving device binding", "The verified device permissions are being saved. This operation resumes automatically if interrupted.", false, hasInvitation),
        "revoking" => new("Revoking access", "The service is removing this binding and closing its active channels. Wait for revocation to finish before using another code.", false, false),
        "cancelled" or "revoked" => new("Access revoked", "Paste a new code to authorize another binding.", true, false),
        "expired" => new("Code expired", "The unbound code expired. Create a fresh code on your Mac and paste it here.", true, false),
        "idle" => new("No device paired", "Paste the one-use code from your AI-enabled Mac device. No additional pairing approval is needed.", true, false),
        _ => new("Pairing unavailable", "The protected service could not report its state. Existing credentials have not been cleared. Check the service before retrying.", false, hasInvitation),
    };

    internal static EnrollmentPresentation From(string state, bool hasInvitation, SetupLanguage language)
    {
        if (language == SetupLanguage.English)
            return From(state, hasInvitation);

        return state switch
        {
            "bound" => new("已绑定 Mac 设备", "设备绑定持久有效并支持自动重连，直至您主动吊销授权；无需启用或登录 Windows RDP。", false, hasInvitation),
            "pending" => new("正在配对", "受保护服务已保存连接码，中继可达后将自动继续握手；请保持当前连接码，无需重复生成。", false, hasInvitation),
            "claimed" => new("正在核验设备身份", "正在验证双端 P-256 设备身份钉扎，此过程无需 Windows 桌面或 RDP 登录。", false, hasInvitation),
            "committing" => new("正在保存绑定凭证", "正在持久化已验证的设备授权记录，若遇短暂中断将自动恢复完成。", false, hasInvitation),
            "revoking" => new("正在吊销授权", "服务正在移除当前设备绑定并关闭活动通道，请等待吊销完成后再粘贴新连接码。", false, false),
            "cancelled" or "revoked" => new("授权已吊销", "当前设备绑定已解除，可粘贴新的 Mac 一次性连接码重新绑定。", true, false),
            "expired" => new("连接码已过期", "该未绑定的一次性连接码已超时失效，请在 Mac 端重新生成新连接码后粘贴。", true, false),
            "idle" => new("服务已就绪 · 待配对", "请粘贴来自 Mac JTS Terminal 的一次性连接码完成绑定，无需额外人工确认。", true, false),
            _ => new("配对状态不可用", "受保护服务暂无法报告状态，现有凭证未被清除，请检查本地服务状态后重试。", false, hasInvitation),
        };
    }
}
