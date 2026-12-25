namespace JTS.WindowsCompanion.Desktop;

public static class DesktopErrorCodes
{
    public const string FrameInvalid = "DESKTOP_FRAME_INVALID";
    public const string RequestInvalid = "DESKTOP_REQUEST_INVALID";
    public const string OperationUnsupported = "DESKTOP_OPERATION_UNSUPPORTED";
    public const string ObservationStale = "DESKTOP_OBSERVATION_STALE";
    public const string ObservationInvalid = "DESKTOP_OBSERVATION_INVALID";
    public const string SessionChanged = "DESKTOP_SESSION_CHANGED";
    public const string SessionNotFound = "DESKTOP_SESSION_NOT_FOUND";
    public const string MonitorNotFound = "DESKTOP_MONITOR_NOT_FOUND";
    public const string Unavailable = "DESKTOP_UNAVAILABLE";
    public const string Busy = "DESKTOP_BUSY";
    public const string KeyUnsupported = "DESKTOP_KEY_UNSUPPORTED";
    public const string InputFailed = "DESKTOP_INPUT_FAILED";
    public const string CredentialDesktopMismatch = "CREDENTIAL_DESKTOP_MISMATCH";
    public const string CredentialInvalid = "CREDENTIAL_INVALID";
    public const string StreamUnavailable = "DESKTOP_STREAM_UNAVAILABLE";
    public const string UserIdentityNotVerified = "DESKTOP_USER_IDENTITY_NOT_VERIFIED";
    public const string UserSessionUnavailable = "DESKTOP_USER_SESSION_UNAVAILABLE";
    public const string UserNotBound = "DESKTOP_USER_NOT_BOUND";
    public const string UiaObservationUnavailable = "DESKTOP_UIA_OBSERVATION_UNAVAILABLE";
    public const string UiaObservationStale = "DESKTOP_UIA_OBSERVATION_STALE";
    public const string UiaElementNotFound = "UIA_ELEMENT_NOT_FOUND";
    public const string UiaSelectorAmbiguous = "UIA_SELECTOR_AMBIGUOUS";
    public const string ElevationLeaseUnavailable = "DESKTOP_ELEVATION_LEASE_UNAVAILABLE";
    public const string BinaryTransferRequired = "BINARY_TRANSFER_REQUIRED";

    public static bool IsValidCode(string? code)
    {
        if (string.IsNullOrEmpty(code) || code.Length > 80)
        {
            return false;
        }

        foreach (var ch in code)
        {
            var valid = (ch is >= 'A' and <= 'Z') || (ch is >= '0' and <= '9') || ch == '_';
            if (!valid)
            {
                return false;
            }
        }

        return true;
    }

    public static string EnsureValid(string? code, string fallback = RequestInvalid) =>
        IsValidCode(code) ? code! : fallback;
}

public sealed class DesktopProtocolException : Exception
{
    public DesktopProtocolException(string errorCode, string? message = null, Exception? innerException = null)
        : base(message ?? errorCode, innerException)
    {
        ErrorCode = DesktopErrorCodes.EnsureValid(errorCode, DesktopErrorCodes.FrameInvalid);
    }

    public string ErrorCode { get; }
}

public sealed class DesktopOperationException : Exception
{
    public DesktopOperationException(string errorCode, string? message = null, Exception? innerException = null)
        : base(message ?? errorCode, innerException)
    {
        ErrorCode = DesktopErrorCodes.EnsureValid(errorCode, DesktopErrorCodes.RequestInvalid);
    }

    public string ErrorCode { get; }
}
