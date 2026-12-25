namespace JTS.WindowsCompanion.Desktop.Encoding;

/// <summary>
/// Manages desktop-v1 H.264 stream pacing, streamFeedback bitrate/FPS adaptation
/// within 500 kbps..4 Mbps and 5..30 fps, and the 30-second stream/input activity lease.
/// </summary>
public sealed class AdaptiveStreamController
{
    public const int MinimumBitrateBps = 500_000;
    public const int MaximumBitrateBps = 4_000_000;
    public const int DefaultBitrateBps = 2_000_000;

    public const int MinimumFrameRate = 5;
    public const int MaximumFrameRate = 30;
    public const int DefaultFrameRate = 30;

    public const int MinimumDeliveryLatencyMs = 1;
    public const int MaximumDeliveryLatencyMs = 30_000;
    public const int MinimumDeliveredBytes = 1;
    public const int MaximumDeliveredBytes = 8 * 1024 * 1024;

    public static readonly TimeSpan LeaseDuration = TimeSpan.FromSeconds(30);

    private readonly object _gate = new();
    private int _requestedMaxFrameRate = DefaultFrameRate;
    private int _targetFrameRate = DefaultFrameRate;
    private int _targetBitrateBps = DefaultBitrateBps;
    private DateTimeOffset _leaseExpiresAt;

    public AdaptiveStreamController(DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;
        _leaseExpiresAt = timestamp + LeaseDuration;
    }

    public int TargetBitrateBps
    {
        get { lock (_gate) { return _targetBitrateBps; } }
    }

    public int TargetFrameRate
    {
        get { lock (_gate) { return _targetFrameRate; } }
    }

    public int RequestedMaxFrameRate
    {
        get { lock (_gate) { return _requestedMaxFrameRate; } }
    }

    public TimeSpan FrameInterval
    {
        get
        {
            var fps = TargetFrameRate;
            return TimeSpan.FromMilliseconds(Math.Max(1, 1000.0 / fps));
        }
    }

    public void ConfigureStream(int? requestedFrameRate, DateTimeOffset? now = null)
    {
        var fps = requestedFrameRate ?? DefaultFrameRate;
        if (fps is < MinimumFrameRate or > MaximumFrameRate)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.RequestInvalid,
                "startStream frameRate must be between 5 and 30.");
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_gate)
        {
            _requestedMaxFrameRate = fps;
            _targetFrameRate = fps;
            _targetBitrateBps = DefaultBitrateBps;
            _leaseExpiresAt = timestamp + LeaseDuration;
        }
    }

    public void RefreshLease(DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_gate)
        {
            _leaseExpiresAt = timestamp + LeaseDuration;
        }
    }

    public bool IsLeaseExpired(DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;
        lock (_gate)
        {
            return timestamp > _leaseExpiresAt;
        }
    }

    public (int BitrateBps, int FrameRate) RecordFeedback(
        long deliveryLatencyMs,
        long deliveredBytes,
        DateTimeOffset? now = null)
    {
        if (deliveryLatencyMs is < MinimumDeliveryLatencyMs or > MaximumDeliveryLatencyMs)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.RequestInvalid,
                "streamFeedback deliveryLatencyMs must be in 1..30000.");
        }

        if (deliveredBytes is < MinimumDeliveredBytes or > MaximumDeliveredBytes)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.RequestInvalid,
                "streamFeedback deliveredBytes must be in 1..8388608.");
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        var observedThroughputBps = (deliveredBytes * 8L * 1000L) / deliveryLatencyMs;

        lock (_gate)
        {
            _leaseExpiresAt = timestamp + LeaseDuration;

            var nextBitrate = _targetBitrateBps;
            var nextFps = _targetFrameRate;

            if (deliveryLatencyMs >= 300)
            {
                // Severe congestion: aggressive multiplicative decrease.
                var cappedByDelivery = (int)Math.Clamp(observedThroughputBps * 8 / 10, MinimumBitrateBps, MaximumBitrateBps);
                nextBitrate = Math.Min((int)(nextBitrate * 0.65), cappedByDelivery);
                nextFps = Math.Max(MinimumFrameRate, nextFps - 8);
            }
            else if (deliveryLatencyMs >= 140)
            {
                // Moderate congestion: step down gently.
                nextBitrate = (int)(nextBitrate * 0.82);
                nextFps = Math.Max(MinimumFrameRate, nextFps - 4);
            }
            else if (deliveryLatencyMs <= 75)
            {
                // Healthy link: additive increase toward ceiling.
                nextBitrate += 250_000;
                nextFps += 3;
            }

            _targetBitrateBps = Math.Clamp(nextBitrate, MinimumBitrateBps, MaximumBitrateBps);
            _targetFrameRate = Math.Clamp(nextFps, MinimumFrameRate, _requestedMaxFrameRate);
            return (_targetBitrateBps, _targetFrameRate);
        }
    }
}
