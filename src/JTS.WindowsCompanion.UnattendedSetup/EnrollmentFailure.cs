namespace JTS.WindowsCompanion.UnattendedSetup;

internal static class EnrollmentFailure
{
    internal static string FromCode(string code) => code switch
    {
        "ENROLLMENT_ACCESS_DENIED" => "Open this connection manager as a signed-in Windows administrator.",
        "ENROLLMENT_SERVICE_UNAVAILABLE" => "The connection service is unavailable or its installed version does not support pairing management. Existing state is preserved. Check its version and local status; do not rerun first installation.",
        "ENROLLMENT_CODE_INVALID" => "The connection code is invalid. Copy the complete code from your Mac.",
        "ENROLLMENT_ORIGIN_MISMATCH" => "This code uses a different relay from this installation. Use a code for the configured relay.",
        "ENROLLMENT_ATTEMPT_ACTIVE" => "A pairing attempt or bound device already exists. Use its status, or revoke it before submitting a new code.",
        "ENROLLMENT_INVITATION_CLOSED" => "This code has already expired or been revoked. Create a new code on your Mac.",
        "ENROLLMENT_RELAY_UNAVAILABLE" => "The relay is unavailable. The saved attempt will resume when it can reconnect.",
        "ENROLLMENT_VERIFICATION_FAILED" => "Device verification failed. Cancel this attempt before using a new code.",
        _ => "Pairing could not be completed. Existing state is preserved. Check the service and retry its status."
    };

    internal static string FromCode(string code, SetupLanguage language)
    {
        if (language == SetupLanguage.English)
            return FromCode(code);

        return code switch
        {
            "ENROLLMENT_ACCESS_DENIED" => "请以已登录的 Windows 管理员身份打开此连接管理器。",
            "ENROLLMENT_SERVICE_UNAVAILABLE" => "本地连接服务不可用，或当前已安装版本不支持配对管理。现有状态已完整保留，请检查本地服务状态，切勿重复执行首次安装。",
            "ENROLLMENT_CODE_INVALID" => "连接码格式无效，请从 Mac JTS Terminal 完整复制一次性连接码。",
            "ENROLLMENT_ORIGIN_MISMATCH" => "此连接码中的中继端点地址与当前服务配置不一致，请使用指向当前端点的连接码。",
            "ENROLLMENT_ATTEMPT_ACTIVE" => "当前已存在进行中的配对请求或已绑定设备，请先取消或吊销现有授权后再提交新连接码。",
            "ENROLLMENT_INVITATION_CLOSED" => "此连接码已过期或已被撤销，请在 Mac 端重新生成新连接码。",
            "ENROLLMENT_RELAY_UNAVAILABLE" => "中继端点暂不可达，已保存的配对请求将在连接恢复后自动继续。",
            "ENROLLMENT_VERIFICATION_FAILED" => "设备双向身份校验失败，请先取消当前配对请求后再使用新连接码。",
            _ => "配对未能完成，现有服务状态已安全保留。请检查本地服务状态后重试。"
        };
    }
}
