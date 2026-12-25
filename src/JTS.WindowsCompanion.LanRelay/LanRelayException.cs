namespace JTS.WindowsCompanion.LanRelay;

public sealed class LanRelayException : InvalidOperationException
{
    public string Code { get; }
    public int HttpStatusCode { get; }

    public LanRelayException(string code, int httpStatusCode = 400)
        : base(code)
    {
        Code = string.IsNullOrWhiteSpace(code) ? "LAN_RELAY_ERROR" : code;
        HttpStatusCode = httpStatusCode;
    }

    public LanRelayException(string code, Exception innerException, int httpStatusCode = 400)
        : base(code, innerException)
    {
        Code = string.IsNullOrWhiteSpace(code) ? "LAN_RELAY_ERROR" : code;
        HttpStatusCode = httpStatusCode;
    }
}
