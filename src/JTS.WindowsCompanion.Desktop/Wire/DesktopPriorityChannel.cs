namespace JTS.WindowsCompanion.Desktop.Wire;

/// <summary>
/// Implements the desktop-v1 priority &amp; flow-control contract:
/// - 1 bounded high-priority RPC/state queue (always takes the next writer turn before video)
/// - 1 single-slot bounded video queue
/// - Pre-encode capture credit so congestion drops unencoded captures rather than encoded H.264 P-frames
/// - Strict GOP invariant: never sends a mid-GOP P-frame after any reset/abort; any reset triggers RequestKeyframe().
/// </summary>
public sealed class DesktopPriorityChannel : IDisposable
{
    private readonly object _gate = new();
    private readonly Queue<DesktopEnvelope> _priorityQueue;
    private readonly int _priorityCapacity;
    private readonly Action? _onKeyframeRequired;
    private readonly SemaphoreSlim _itemsAvailable = new(0);
    private readonly SemaphoreSlim _prioritySpaceAvailable;

    private DesktopEnvelope? _videoSlot;
    private long _activeCreditId;
    private long _nextCreditId;
    private bool _needsKeyframe = true;
    private bool _completed;
    private bool _disposed;

    public DesktopPriorityChannel(int priorityCapacity = 64, Action? onKeyframeRequired = null)
    {
        if (priorityCapacity is < 1 or > 4096)
        {
            throw new ArgumentOutOfRangeException(nameof(priorityCapacity));
        }

        _priorityCapacity = priorityCapacity;
        _priorityQueue = new Queue<DesktopEnvelope>(Math.Min(priorityCapacity, 64));
        _onKeyframeRequired = onKeyframeRequired;
        _prioritySpaceAvailable = new SemaphoreSlim(priorityCapacity, priorityCapacity);
    }

    public bool NeedsKeyframe
    {
        get
        {
            lock (_gate)
            {
                return _needsKeyframe;
            }
        }
    }

    public int PriorityQueueCount
    {
        get
        {
            lock (_gate)
            {
                return _priorityQueue.Count;
            }
        }
    }

    public bool HasBufferedVideoFrame
    {
        get
        {
            lock (_gate)
            {
                return _videoSlot is not null;
            }
        }
    }

    public bool TryEnqueuePriority(DesktopEnvelope envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidatePriorityEnvelope(envelope);

        if (!_prioritySpaceAvailable.Wait(0))
        {
            return false;
        }

        lock (_gate)
        {
            if (_disposed || _completed || _priorityQueue.Count >= _priorityCapacity)
            {
                _prioritySpaceAvailable.Release();
                return false;
            }

            _priorityQueue.Enqueue(envelope);
        }

        _itemsAvailable.Release();
        return true;
    }

    public async ValueTask EnqueuePriorityAsync(DesktopEnvelope envelope, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        ValidatePriorityEnvelope(envelope);

        await _prioritySpaceAvailable.WaitAsync(cancellationToken).ConfigureAwait(false);
        lock (_gate)
        {
            if (_disposed || _completed)
            {
                _prioritySpaceAvailable.Release();
                throw new InvalidOperationException("The desktop priority channel is closed.");
            }

            _priorityQueue.Enqueue(envelope);
        }

        _itemsAvailable.Release();
    }

    /// <summary>
    /// Attempts to acquire capture credit BEFORE capturing/encoding a video frame.
    /// Returns false when the single video slot is still occupied or another capture is in flight,
    /// allowing the producer to skip encoding and capture fresh pixels once congestion clears.
    /// </summary>
    public bool TryAcquireVideoCaptureCredit(out VideoCaptureCredit credit)
    {
        lock (_gate)
        {
            if (_disposed || _completed || _activeCreditId != 0 || _videoSlot is not null)
            {
                credit = default;
                return false;
            }

            var id = ++_nextCreditId;
            _activeCreditId = id;
            credit = new VideoCaptureCredit(this, id, _needsKeyframe);
            return true;
        }
    }

    /// <summary>
    /// Resets the single video slot (used on stopStream, generation rotation, or codec error).
    /// Forces keyframe recovery so no dependent P-frame can ever follow a discarded frame.
    /// </summary>
    public void ResetVideoSlot()
    {
        var notifyKeyframe = false;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            var invalidated = _videoSlot is not null || _activeCreditId != 0 || !_needsKeyframe;
            _videoSlot = null;
            _activeCreditId = 0;
            _needsKeyframe = true;
            notifyKeyframe = invalidated;
        }

        if (notifyKeyframe)
        {
            _onKeyframeRequired?.Invoke();
        }
    }

    public bool TryDequeueNext(out DesktopEnvelope? envelope)
    {
        var releasedPrioritySlot = false;
        lock (_gate)
        {
            // RPC responses and state transitions ALWAYS preempt queued video frames.
            if (_priorityQueue.Count > 0)
            {
                envelope = _priorityQueue.Dequeue();
                releasedPrioritySlot = true;
            }
            else if (_videoSlot is not null)
            {
                envelope = _videoSlot;
                _videoSlot = null;
            }
            else
            {
                envelope = null;
            }
        }

        if (releasedPrioritySlot)
        {
            _prioritySpaceAvailable.Release();
        }

        return envelope is not null;
    }

    public async ValueTask<DesktopEnvelope?> DequeueNextAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            if (TryDequeueNext(out var envelope))
            {
                return envelope;
            }

            lock (_gate)
            {
                if (_completed || _disposed)
                {
                    return null;
                }
            }

            await _itemsAvailable.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task PumpToStreamAsync(Stream stream, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(stream);
        while (true)
        {
            var next = await DequeueNextAsync(cancellationToken).ConfigureAwait(false);
            if (next is null)
            {
                return;
            }

            await DesktopEnvelopeWire.WriteAsync(stream, next, cancellationToken).ConfigureAwait(false);
        }
    }

    public void Complete()
    {
        lock (_gate)
        {
            if (_completed || _disposed)
            {
                return;
            }

            _completed = true;
            _activeCreditId = 0;
        }

        // Wake any awaiting reader.
        _itemsAvailable.Release();
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _completed = true;
            _videoSlot = null;
            _priorityQueue.Clear();
            _activeCreditId = 0;
        }

        _itemsAvailable.Dispose();
        _prioritySpaceAvailable.Dispose();
    }

    internal bool CommitVideoCredit(long creditId, DesktopEnvelope frameEnvelope, bool isKeyframe)
    {
        ArgumentNullException.ThrowIfNull(frameEnvelope);
        if (frameEnvelope.Kind != "frame" || frameEnvelope.Id is not null || frameEnvelope.Operation is not null)
        {
            throw new ArgumentException("Pushed video slot only accepts unsolicited kind='frame' envelopes with null id and operation.", nameof(frameEnvelope));
        }

        var notifyKeyframe = false;
        var committed = false;
        lock (_gate)
        {
            if (_disposed || _completed || _activeCreditId != creditId)
            {
                // Credit was invalidated by ResetVideoSlot / generation switch while capture was running.
                _needsKeyframe = true;
                notifyKeyframe = true;
            }
            else if (_needsKeyframe && !isKeyframe)
            {
                // Strict H.264 GOP invariant: never enqueue a dependent P-frame when keyframe recovery is required.
                _activeCreditId = 0;
                _needsKeyframe = true;
                notifyKeyframe = true;
            }
            else
            {
                _activeCreditId = 0;
                _videoSlot = frameEnvelope;
                _needsKeyframe = false;
                committed = true;
            }
        }

        if (notifyKeyframe)
        {
            _onKeyframeRequired?.Invoke();
            return false;
        }

        if (committed)
        {
            _itemsAvailable.Release();
        }

        return committed;
    }

    internal void ReleaseVideoCredit(long creditId, bool encodedFrameDiscarded)
    {
        var notifyKeyframe = false;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            if (_activeCreditId == creditId)
            {
                _activeCreditId = 0;
            }

            if (encodedFrameDiscarded)
            {
                _needsKeyframe = true;
                notifyKeyframe = true;
            }
        }

        if (notifyKeyframe)
        {
            _onKeyframeRequired?.Invoke();
        }
    }

    private static void ValidatePriorityEnvelope(DesktopEnvelope envelope)
    {
        var isCorrelatedObserveFrame = envelope.Kind == "frame" && envelope.Id is not null;
        if (envelope.Kind is not ("response" or "state" or "request") && !isCorrelatedObserveFrame)
        {
            throw new ArgumentException("Unsolicited video frames must be enqueued via VideoCaptureCredit, not the priority RPC queue.", nameof(envelope));
        }
    }
}

public struct VideoCaptureCredit : IDisposable
{
    private DesktopPriorityChannel? _channel;
    private readonly long _creditId;
    private bool _completed;

    internal VideoCaptureCredit(DesktopPriorityChannel channel, long creditId, bool requiresKeyframe)
    {
        _channel = channel;
        _creditId = creditId;
        RequiresKeyframe = requiresKeyframe;
        _completed = false;
    }

    public bool IsValid => _channel is not null && !_completed;

    public bool RequiresKeyframe { get; }

    public bool Commit(DesktopEnvelope frameEnvelope, bool isKeyframe)
    {
        if (_channel is null || _completed)
        {
            throw new InvalidOperationException("This video capture credit has already been consumed or disposed.");
        }

        var channel = _channel;
        _completed = true;
        _channel = null;
        return channel.CommitVideoCredit(_creditId, frameEnvelope, isKeyframe);
    }

    public void AbortAfterEncode()
    {
        if (_channel is null || _completed)
        {
            return;
        }

        var channel = _channel;
        _completed = true;
        _channel = null;
        channel.ReleaseVideoCredit(_creditId, encodedFrameDiscarded: true);
    }

    public void Dispose()
    {
        if (_channel is null || _completed)
        {
            return;
        }

        var channel = _channel;
        _completed = true;
        _channel = null;
        channel.ReleaseVideoCredit(_creditId, encodedFrameDiscarded: false);
    }
}
