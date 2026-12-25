using JTS.WindowsCompanion.Desktop.Wire;
using Xunit;

namespace JTS.WindowsCompanion.Desktop.Tests;

public sealed class DesktopPriorityChannelTests
{
    [Fact]
    public void TryDequeueNext_AlwaysPrioritizesRpcRepliesAndStateBeforeVideo()
    {
        var keyframeRequests = 0;
        using var channel = new DesktopPriorityChannel(priorityCapacity: 8, onKeyframeRequired: () => keyframeRequests++);
        var generation = Guid.NewGuid();

        // 1. Acquire video credit and commit an IDR keyframe first.
        Assert.True(channel.TryAcquireVideoCaptureCredit(out var credit));
        Assert.True(credit.RequiresKeyframe);
        var videoFrame = DesktopEnvelope.CreateFrame(null, null, generation, 1, new { seq = 1 }, [0, 0, 0, 1, 0x65]);
        Assert.True(credit.Commit(videoFrame, isKeyframe: true));

        // 2. While the video frame sits in the single video slot, enqueue two RPC/state messages.
        var rpcReply = DesktopEnvelope.CreateResponse(Guid.NewGuid().ToString("D"), "status", generation, 1, new { ok = true });
        var statePush = DesktopEnvelope.CreateState(generation, 1, new { status = "ready" });
        Assert.True(channel.TryEnqueuePriority(rpcReply));
        Assert.True(channel.TryEnqueuePriority(statePush));

        // 3. Writer MUST dequeue RPC reply and state push BEFORE the queued video frame!
        Assert.True(channel.TryDequeueNext(out var first));
        Assert.Same(rpcReply, first);

        Assert.True(channel.TryDequeueNext(out var second));
        Assert.Same(statePush, second);

        Assert.True(channel.TryDequeueNext(out var third));
        Assert.Same(videoFrame, third);

        Assert.False(channel.TryDequeueNext(out _));
        Assert.Equal(0, keyframeRequests);
    }

    [Fact]
    public void VideoCaptureCredit_BlocksPreEncodeDuringCongestionAndNeverDropsMidGopPFrames()
    {
        var keyframeRequested = 0;
        using var channel = new DesktopPriorityChannel(priorityCapacity: 8, onKeyframeRequired: () => keyframeRequested++);
        var generation = Guid.NewGuid();

        // Initial state requires an IDR keyframe: attempting to commit a P-frame first must be rejected!
        Assert.True(channel.TryAcquireVideoCaptureCredit(out var badInitialCredit));
        var orphanPFrame = DesktopEnvelope.CreateFrame(null, null, generation, 1, new { type = "P" }, [0, 0, 0, 1, 0x41]);
        Assert.False(badInitialCredit.Commit(orphanPFrame, isKeyframe: false));
        Assert.True(channel.NeedsKeyframe);
        Assert.Equal(1, keyframeRequested);

        // Commit valid IDR keyframe (GOP frame 0).
        Assert.True(channel.TryAcquireVideoCaptureCredit(out var idrCredit));
        var idrFrame = DesktopEnvelope.CreateFrame(null, null, generation, 1, new { seq = 0 }, [0, 0, 0, 1, 0x67, 0, 0, 0, 1, 0x68, 0, 0, 0, 1, 0x65]);
        Assert.True(idrCredit.Commit(idrFrame, isKeyframe: true));
        Assert.False(channel.NeedsKeyframe);

        // Simulate writer busy/congested (idrFrame still sitting in single video slot):
        // Next capture tick tries to acquire credit BEFORE encoding -> returns false, so zero P-frames are encoded or dropped!
        Assert.False(channel.TryAcquireVideoCaptureCredit(out _));

        // Writer drains idrFrame -> slot becomes free -> ordered P1 and P2 flow without drop.
        Assert.True(channel.TryDequeueNext(out var sent0));
        Assert.Same(idrFrame, sent0);

        for (var p = 1; p <= 2; p++)
        {
            Assert.True(channel.TryAcquireVideoCaptureCredit(out var pCredit));
            Assert.False(pCredit.RequiresKeyframe);
            var pFrame = DesktopEnvelope.CreateFrame(null, null, generation, 1, new { seq = p }, [0, 0, 0, 1, 0x41, (byte)p]);
            Assert.True(pCredit.Commit(pFrame, isKeyframe: false));
            Assert.True(channel.TryDequeueNext(out var sentP));
            Assert.Same(pFrame, sentP);
        }

        // Now simulate a stream reset (e.g. stopStream or desktop switch) while a P-frame is buffered:
        Assert.True(channel.TryAcquireVideoCaptureCredit(out var p3Credit));
        var p3Frame = DesktopEnvelope.CreateFrame(null, null, generation, 1, new { seq = 3 }, [0, 0, 0, 1, 0x41, 3]);
        Assert.True(p3Credit.Commit(p3Frame, isKeyframe: false));

        channel.ResetVideoSlot();
        Assert.True(channel.NeedsKeyframe);
        Assert.Equal(2, keyframeRequested);

        // A dependent P4 frame MUST NOT be accepted until a new IDR keyframe is committed!
        Assert.True(channel.TryAcquireVideoCaptureCredit(out var p4Credit));
        Assert.True(p4Credit.RequiresKeyframe);
        Assert.False(p4Credit.Commit(orphanPFrame, isKeyframe: false));
        Assert.Equal(3, keyframeRequested);

        // Fresh IDR recovers the stream cleanly.
        Assert.True(channel.TryAcquireVideoCaptureCredit(out var recoveryCredit));
        Assert.True(recoveryCredit.Commit(idrFrame, isKeyframe: true));
        Assert.False(channel.NeedsKeyframe);
    }
}
