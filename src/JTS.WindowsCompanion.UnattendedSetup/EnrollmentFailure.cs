namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class EnrollmentFailure
{
    // Unknown codes fall back to fixed guidance so service output cannot become a secret echo channel.
    internal static string FromCode(string code) => code switch
    {
        "ENROLLMENT_ACCESS_DENIED" => "Open this connection manager as a signed-in Windows administrator.",
        "ENROLLMENT_SERVICE_UNAVAILABLE" => "The connection service is unavailable or its installed version does not support pairing management. Existing state is preserved. Check its version and local status; do not rerun first installation.",
        "ENROLLMENT_DIRECT_UNAVAILABLE" => "LAN Direct is not active on the running service. Upgrade or apply the LAN Direct configuration in Step 1 first.",
        "ENROLLMENT_REQUEST_INVALID" => "The installed service uses a legacy protocol version. Upgrade the LAN Direct configuration in Step 1 to port 49872.",
        "ENROLLMENT_CODE_INVALID" => "The connection code is invalid. Copy the complete code from your Mac.",
        "ENROLLMENT_ORIGIN_MISMATCH" => "This code uses a different relay from this installation. Use a code for the configured relay.",
        "ENROLLMENT_ATTEMPT_ACTIVE" => "A pairing attempt or bound device already exists. Use its status, or revoke it before submitting a new code.",
        "ENROLLMENT_INVITATION_CLOSED" or "DIRECT_ENROLL_EXPIRED" => "This pairing code has expired or closed. Click Regenerate to create a fresh code.",
        "DIRECT_ENROLL_NOT_FOUND" or "ENROLLMENT_NOT_FOUND" => "The pairing request is no longer active or has already been handled.",
        "DIRECT_ENROLL_ALREADY_BOUND" or "DIRECT_ENROLL_PEER_ALREADY_PAIRED" or "ENROLLMENT_PEER_ALREADY_PAIRED" => "A Mac controller is already paired. Revoke the current pairing first if you want to bind a different Mac.",
        "DIRECT_ENROLL_REJECTED" => "The incoming Mac pairing request was rejected.",
        "DIRECT_ENROLL_TLS_DOWNGRADE_REJECTED" => "This Mac requested Windows 10 TLS 1.2 compatibility, which was not enabled for this code. Enable TLS 1.2 compatibility and regenerate.",
        "DIRECT_INVITATION_CAPACITY_EXCEEDED" => "Too many pairing codes were generated recently. Wait a moment before regenerating.",
        "DIRECT_ENDPOINT_INVALID" => "Select a valid private LAN IPv4 address and TCP port (1024-65535) before generating a pairing code.",
        "ENROLLMENT_RELAY_UNAVAILABLE" => "The relay is unavailable. The saved attempt will resume when it can reconnect.",
        "ENROLLMENT_VERIFICATION_FAILED" or "DIRECT_ENROLL_SIGNATURE_INVALID" or "DIRECT_ENROLL_HMAC_INVALID" => "Device cryptographic verification failed. Regenerate a new pairing code and try again.",
        _ => "Pairing could not be completed. Existing state is preserved. Check the service and retry its status."
    };

    internal static string FromCode(string code, SetupLanguage language)
    {
        if (language == SetupLanguage.English)
            return FromCode(code);

        return code switch
        {
            "ENROLLMENT_ACCESS_DENIED" => "请以已登录的 Windows 管理员身份打开此连接管理器。",
            "ENROLLMENT_SERVICE_UNAVAILABLE" => "本地连接服务不可用，或当前已安装版本不支持配对管理。现有状态已完整保留，请检查本地服务状态。",
            "ENROLLMENT_DIRECT_UNAVAILABLE" => "当前运行的服务未启用局域网直连，请先在第 1 步升级或应用直连配置。",
            "ENROLLMENT_REQUEST_INVALID" => "当前后台服务为旧版协议，请先在第 1 步一键升级至端口 49872 直连模式。",
            "ENROLLMENT_CODE_INVALID" => "连接码格式无效，请从 Mac JTS Terminal 完整复制一次性连接码。",
            "ENROLLMENT_ORIGIN_MISMATCH" => "此连接码中的中继端点地址与当前服务配置不一致，请使用指向当前端点的连接码。",
            "ENROLLMENT_ATTEMPT_ACTIVE" => "当前已存在进行中的配对请求或已绑定设备，请先取消或撤销现有配对后再试。",
            "ENROLLMENT_INVITATION_CLOSED" or "DIRECT_ENROLL_EXPIRED" => "该一次性配对码已过期或已关闭，请点击「重新生成」获取新配对码。",
            "DIRECT_ENROLL_NOT_FOUND" or "ENROLLMENT_NOT_FOUND" => "该直连配对请求已失效或已处理完毕。",
            "DIRECT_ENROLL_ALREADY_BOUND" or "DIRECT_ENROLL_PEER_ALREADY_PAIRED" or "ENROLLMENT_PEER_ALREADY_PAIRED" => "当前已绑定一台 Mac 设备；如需更换设备，请先点击底部「撤销配对」。",
            "DIRECT_ENROLL_REJECTED" => "已拒绝该 Mac 直连配对请求。",
            "DIRECT_ENROLL_TLS_DOWNGRADE_REJECTED" => "对端请求使用 TLS 1.2 兼容握手，但当前配对码未开启此选项；请勾选 Windows 10 兼容选项后重新生成。",
            "DIRECT_INVITATION_CAPACITY_EXCEEDED" => "短时间内生成的配对码过多，请稍候再点击重新生成。",
            "DIRECT_ENDPOINT_INVALID" => "所选局域网 IPv4 地址或端口无效，请选择私有局域网 IPv4 地址后再生成配对码。",
            "ENROLLMENT_RELAY_UNAVAILABLE" => "中继端点暂不可达，已保存的配对请求将在连接恢复后自动继续。",
            "ENROLLMENT_VERIFICATION_FAILED" or "DIRECT_ENROLL_SIGNATURE_INVALID" or "DIRECT_ENROLL_HMAC_INVALID" => "设备双向身份签名校验失败，请重新生成配对码后再试。",
            _ => "配对未能完成，现有服务状态已安全保留。请检查本地服务状态后重试。"
        };
    }
}
