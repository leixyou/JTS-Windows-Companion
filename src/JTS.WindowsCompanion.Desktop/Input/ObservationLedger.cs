using JTS.WindowsCompanion.Desktop.Capture;

namespace JTS.WindowsCompanion.Desktop.Input;

public sealed record ObservationRecord(
    Guid ObservationId,
    Guid FrameId,
    Guid Generation,
    int SessionId,
    DesktopMonitorBounds MonitorBounds,
    DateTimeOffset CapturedAt);

/// <summary>
/// Bounded (max 128), 30-second TTL, single-use actionable observation ledger.
/// Every action or fillCredential request atomically consumes its observationID so no stale,
/// cross-session, or replayed input can ever execute.
/// </summary>
public sealed class ObservationLedger
{
    public const int MaximumEntries = 128;
    public static readonly TimeSpan DefaultTtl = TimeSpan.FromSeconds(30);

    private readonly object _gate = new();
    private readonly Dictionary<Guid, ObservationRecord> _entries = new();
    private readonly TimeSpan _ttl;

    public ObservationLedger(TimeSpan? ttl = null)
    {
        _ttl = ttl ?? DefaultTtl;
        if (_ttl <= TimeSpan.Zero || _ttl > TimeSpan.FromMinutes(5))
        {
            throw new ArgumentOutOfRangeException(nameof(ttl));
        }
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _entries.Count;
            }
        }
    }

    public ObservationRecord Record(
        Guid observationId,
        Guid frameId,
        Guid generation,
        int sessionId,
        DesktopMonitorBounds monitorBounds,
        DateTimeOffset? now = null)
    {
        if (observationId == Guid.Empty || frameId == Guid.Empty || generation == Guid.Empty)
        {
            throw new ArgumentException("Observation, frame, and generation UUIDs must be non-empty.");
        }

        var timestamp = now ?? DateTimeOffset.UtcNow;
        var entry = new ObservationRecord(observationId, frameId, generation, sessionId, monitorBounds, timestamp);

        lock (_gate)
        {
            PruneExpiredLocked(timestamp);
            while (_entries.Count >= MaximumEntries)
            {
                Guid? oldestKey = null;
                var oldestTime = DateTimeOffset.MaxValue;
                foreach (var kvp in _entries)
                {
                    if (kvp.Value.CapturedAt < oldestTime)
                    {
                        oldestTime = kvp.Value.CapturedAt;
                        oldestKey = kvp.Key;
                    }
                }

                if (oldestKey is null)
                {
                    break;
                }

                _entries.Remove(oldestKey.Value);
            }

            _entries[observationId] = entry;
        }

        return entry;
    }

    public ObservationRecord Consume(
        Guid observationId,
        Guid currentGeneration,
        int currentSessionId,
        DateTimeOffset? now = null)
    {
        var timestamp = now ?? DateTimeOffset.UtcNow;

        ObservationRecord? entry;
        lock (_gate)
        {
            if (!_entries.Remove(observationId, out entry))
            {
                PruneExpiredLocked(timestamp);
                throw new DesktopOperationException(
                    DesktopErrorCodes.ObservationStale,
                    "Observation ID is unknown, expired, or already consumed.");
            }

            PruneExpiredLocked(timestamp);
        }

        if (entry.Generation != currentGeneration || entry.SessionId != currentSessionId)
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.SessionChanged,
                "Observation belongs to a retired desktop generation or Windows session.");
        }

        var age = timestamp - entry.CapturedAt;
        if (age > _ttl || age < TimeSpan.FromSeconds(-5))
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.ObservationStale,
                $"Observation has exceeded its {(int)_ttl.TotalSeconds}-second actionable lifetime.");
        }

        return entry;
    }

    public void Clear()
    {
        lock (_gate)
        {
            _entries.Clear();
        }
    }

    private void PruneExpiredLocked(DateTimeOffset now)
    {
        List<Guid>? expired = null;
        foreach (var kvp in _entries)
        {
            if (now - kvp.Value.CapturedAt > _ttl)
            {
                expired ??= [];
                expired.Add(kvp.Key);
            }
        }

        if (expired is not null)
        {
            foreach (var key in expired)
            {
                _entries.Remove(key);
            }
        }
    }
}
