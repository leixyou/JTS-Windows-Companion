using System.Runtime.InteropServices;
using JTS.WindowsCompanion.Desktop.Capture;

namespace JTS.WindowsCompanion.Desktop.Encoding;

public sealed record H264EncodedAccessUnit(
    byte[] AnnexBBytes,
    bool IsKeyframe,
    int Width,
    int Height,
    bool IsHardwareAccelerated);

public interface IH264VideoEncoder : IDisposable
{
    H264EncodedAccessUnit Encode(DesktopRawFrame frame);

    void RequestKeyframe();

    void UpdateTargetBitrateAndFrameRate(int bitrateBps, int frameRate);

    void Reset();
}

/// <summary>
/// Native Windows Media Foundation H.264 encoder (MFStartup + MFTEnumEx MFT_CATEGORY_VIDEO_ENCODER
/// preferring synchronous hardware H.264 MFT with automatic fallback to inbox software CLSID_CMSH264EncoderMFT).
/// Configured for NV12 -> H.264 Baseline profile, CODECAPI_AVLowLatencyMode = true, 0 B-frames,
/// outputting normalized Annex-B NAL units starting at offset 0 with 00 00 00 01 and SPS(7)+PPS(8)+IDR(5) on keyframes.
/// </summary>
public sealed unsafe class MediaFoundationH264Encoder : IH264VideoEncoder
{
    private const uint MfVersion = 0x00020070u;
    private const uint MfStartupNoSocket = 0x1u;

    private const uint MftEnumFlagSyncMft = 0x00000001u;
    private const uint MftEnumFlagLocalMft = 0x00000002u;
    private const uint MftEnumFlagHardware = 0x00000004u;
    private const uint MftEnumFlagSortAndFilter = 0x00000040u;

    private const int MftMessageCommandFlush = 0x00000000;
    private const int MftMessageCommandDrain = 0x00000001;
    private const int MftMessageNotifyBeginStreaming = 0x10000000;
    private const int MftMessageNotifyEndOfStream = 0x10000002;
    private const int MftMessageNotifyStartOfStream = 0x10000003;

    private const int MfETransformNeedMoreInput = unchecked((int)0xC00D6D72);
    private const int MfETransformStreamChange = unchecked((int)0xC00D6D61);
    private const int MfENoMoreTypes = unchecked((int)0xC00D36B9);

    private const uint MftOutputStreamProvidesSamples = 0x00000100u;
    private const uint MftOutputStreamCanProvideSamples = 0x00000200u;

    private const uint H264BaselineProfile = 66u; // eAVEncH264VProfile_Base
    private const uint VideoInterlaceProgressive = 2u; // MFVideoInterlace_Progressive

    private static readonly Guid MftCategoryVideoEncoder = new("f79eac7d-e545-4387-bdee-d647d7bde42a");
    private static readonly Guid ClsidCmsH264EncoderMft = new("6ca50344-051a-4ded-9779-a43305165e35");
    private static readonly Guid IidImfTransform = new("bf94c121-5b05-4e6f-8000-ba598961414d");
    private static readonly Guid IidICodecApi = new("901db4c7-31ce-41a2-85dc-8fa0bf41b8da");

    private static readonly Guid MfMediaTypeVideo = new("73646976-0000-0010-8000-00aa00389b71");
    private static readonly Guid MfVideoFormatH264 = new("34363248-0000-0010-8000-00aa00389b71"); // FCC('H264')
    private static readonly Guid MfVideoFormatNv12 = new("3231564e-0000-0010-8000-00aa00389b71"); // FCC('NV12')

    private static readonly Guid MfMtMajorType = new("48eba18e-f8c9-4687-bf11-0a74c9f96a8f");
    private static readonly Guid MfMtSubtype = new("f7e34c9a-42e8-4714-b74b-cb29d72c35e5");
    private static readonly Guid MfMtFrameSize = new("1652c33d-d6b2-4012-b834-72030849a37d");
    private static readonly Guid MfMtFrameRate = new("c459a2e8-3d2c-4e44-b132-fee5156c7bb0");
    private static readonly Guid MfMtPixelAspectRatio = new("c6376a1e-8d0a-4027-be45-6d9a0ad39bb6");
    private static readonly Guid MfMtInterlaceMode = new("e2724bb8-e676-4806-b4b2-a8d6efb44ccd");
    private static readonly Guid MfMtAvgBitrate = new("20332624-fb0d-4d9e-bd0d-cbf6786c102e");
    private static readonly Guid MfMtMpeg2Profile = new("ad76a80b-2d5c-4e0b-b375-64e520137036");
    private static readonly Guid MfMtMpegSequenceHeader = new("3c036de7-3ad0-4c9e-9216-ee6d6ac21cb3");

    private static readonly Guid CodecApiAvLowLatencyMode = new("9c27891a-ed7a-40e1-88e8-b22727a024ee");
    private static readonly Guid CodecApiAvEncMpvDefaultBPictureCount = new("8d390aac-dc5c-4200-b57f-814d04babab2");
    private static readonly Guid CodecApiAvEncCommonMeanBitRate = new("f7222374-2144-4815-b550-a37f8e12ee52");
    private static readonly Guid CodecApiAvEncVideoForceKeyFrame = new("398c1b98-8353-475a-9ef2-8f265d260345");
    private static readonly Guid CodecApiAvEncMpvGopSize = new("95f31b26-95a4-41aa-9303-246a7fc6eef1");

    private readonly object _gate = new();
    private readonly H264AnnexBNormalizer _normalizer = new();
    private readonly bool _preferHardwareMft;

    private bool _mfStarted;
    private IntPtr _transform;
    private IntPtr _codecApi;
    private bool _isHardware;
    private int _configuredWidth;
    private int _configuredHeight;
    private int _targetBitrateBps = AdaptiveStreamController.DefaultBitrateBps;
    private int _targetFrameRate = AdaptiveStreamController.DefaultFrameRate;
    private long _sampleTimestampHns;
    private bool _forceNextKeyframe = true;
    private byte[]? _nv12Scratch;
    private bool _disposed;

    public MediaFoundationH264Encoder(bool preferHardwareMft = true)
    {
        _preferHardwareMft = preferHardwareMft;
    }

    public bool IsHardwareAccelerated
    {
        get { lock (_gate) { return _isHardware; } }
    }

    public void RequestKeyframe()
    {
        lock (_gate)
        {
            _forceNextKeyframe = true;
        }
    }

    public void UpdateTargetBitrateAndFrameRate(int bitrateBps, int frameRate)
    {
        var clampedBitrate = Math.Clamp(bitrateBps, AdaptiveStreamController.MinimumBitrateBps, AdaptiveStreamController.MaximumBitrateBps);
        var clampedFps = Math.Clamp(frameRate, AdaptiveStreamController.MinimumFrameRate, AdaptiveStreamController.MaximumFrameRate);

        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _targetBitrateBps = clampedBitrate;
            _targetFrameRate = clampedFps;
            if (_codecApi != IntPtr.Zero)
            {
                TrySetCodecApiUInt32(_codecApi, in CodecApiAvEncCommonMeanBitRate, (uint)_targetBitrateBps);
            }
        }
    }

    public void Reset()
    {
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            DestroyTransformLocked();
            _normalizer.Reset();
            _configuredWidth = 0;
            _configuredHeight = 0;
            _sampleTimestampHns = 0;
            _forceNextKeyframe = true;
        }
    }

    public H264EncodedAccessUnit Encode(DesktopRawFrame frame)
    {
        ArgumentNullException.ThrowIfNull(frame);
        var aligned = frame.EnsureEvenDimensions();

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            EnsureTransformConfiguredLocked(aligned.Width, aligned.Height);

            var nv12Length = BgraToNv12Converter.GetNv12ByteCount(aligned.Width, aligned.Height);
            if (_nv12Scratch is null || _nv12Scratch.Length < nv12Length)
            {
                _nv12Scratch = new byte[nv12Length];
            }

            BgraToNv12Converter.Convert(
                aligned.BgraPixels,
                aligned.Stride,
                aligned.Width,
                aligned.Height,
                _nv12Scratch.AsSpan(0, nv12Length));

            var mustForceIdr = _forceNextKeyframe;
            try
            {
                return EncodeNv12FrameLocked(aligned.Width, aligned.Height, _nv12Scratch.AsSpan(0, nv12Length), mustForceIdr);
            }
            catch when (_isHardware)
            {
                // Seamless runtime fallback to inbox software H.264 MFT if a hardware GPU encoder resets/fails.
                DestroyTransformLocked();
                _normalizer.Reset();
                InitializeSoftwareTransformLocked(aligned.Width, aligned.Height);
                return EncodeNv12FrameLocked(aligned.Width, aligned.Height, _nv12Scratch.AsSpan(0, nv12Length), forceKeyframe: true);
            }
        }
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
            DestroyTransformLocked();
            if (_mfStarted)
            {
                _ = MFShutdown();
                _mfStarted = false;
            }
        }
    }

    private void EnsureTransformConfiguredLocked(int width, int height)
    {
        if (!_mfStarted)
        {
            var hr = MFStartup(MfVersion, MfStartupNoSocket);
            if (hr < 0)
            {
                throw new DesktopOperationException(
                    DesktopErrorCodes.StreamUnavailable,
                    $"MFStartup failed with HRESULT 0x{hr:X8}.");
            }

            _mfStarted = true;
        }

        if (_transform != IntPtr.Zero && _configuredWidth == width && _configuredHeight == height)
        {
            return;
        }

        DestroyTransformLocked();
        _normalizer.Reset();
        _sampleTimestampHns = 0;
        _forceNextKeyframe = true;

        if (_preferHardwareMft && TryInitializeEnumeratedTransformLocked(width, height, hardware: true))
        {
            _isHardware = true;
            _configuredWidth = width;
            _configuredHeight = height;
            return;
        }

        InitializeSoftwareTransformLocked(width, height);
    }

    private void InitializeSoftwareTransformLocked(int width, int height)
    {
        if (!TryInitializeEnumeratedTransformLocked(width, height, hardware: false)
            && !TryInitializeDirectClsidSoftwareTransformLocked(width, height))
        {
            throw new DesktopOperationException(
                DesktopErrorCodes.StreamUnavailable,
                "Failed to initialize Windows Media Foundation H.264 encoder MFT.");
        }

        _isHardware = false;
        _configuredWidth = width;
        _configuredHeight = height;
    }

    private bool TryInitializeEnumeratedTransformLocked(int width, int height, bool hardware)
    {
        var inputInfo = new MftRegisterTypeInfo { MajorType = MfMediaTypeVideo, Subtype = MfVideoFormatNv12 };
        var outputInfo = new MftRegisterTypeInfo { MajorType = MfMediaTypeVideo, Subtype = MfVideoFormatH264 };
        var flags = hardware
            ? (MftEnumFlagHardware | MftEnumFlagSyncMft | MftEnumFlagSortAndFilter)
            : (MftEnumFlagSyncMft | MftEnumFlagLocalMft | MftEnumFlagSortAndFilter);

        var hr = MFTEnumEx(
            MftCategoryVideoEncoder,
            flags,
            in inputInfo,
            in outputInfo,
            out var activatesPtr,
            out var count);

        if (hr < 0 || activatesPtr == IntPtr.Zero || count == 0)
        {
            if (activatesPtr != IntPtr.Zero)
            {
                Marshal.FreeCoTaskMem(activatesPtr);
            }

            return false;
        }

        var initialized = false;
        try
        {
            for (uint i = 0; i < count; i++)
            {
                var activate = ((IntPtr*)activatesPtr)[i];
                if (activate == IntPtr.Zero)
                {
                    continue;
                }

                if (!initialized && ActivateTransform(activate, out var candidateTransform))
                {
                    if (TryConfigureTransformInstanceLocked(candidateTransform, width, height))
                    {
                        initialized = true;
                    }
                    else
                    {
                        ReleaseCom(ref candidateTransform);
                    }
                }
            }

            return initialized;
        }
        finally
        {
            for (uint i = 0; i < count; i++)
            {
                var activate = ((IntPtr*)activatesPtr)[i];
                if (activate != IntPtr.Zero)
                {
                    if (!initialized)
                    {
                        _ = ActivateShutdown(activate);
                    }

                    ReleaseCom(ref activate);
                }
            }

            Marshal.FreeCoTaskMem(activatesPtr);
        }
    }

    private bool TryInitializeDirectClsidSoftwareTransformLocked(int width, int height)
    {
        const uint ClsctxInprocServer = 0x1u;
        var hr = CoCreateInstance(in ClsidCmsH264EncoderMft, IntPtr.Zero, ClsctxInprocServer, in IidImfTransform, out var candidate);
        if (hr < 0 || candidate == IntPtr.Zero)
        {
            return false;
        }

        if (TryConfigureTransformInstanceLocked(candidate, width, height))
        {
            return true;
        }

        ReleaseCom(ref candidate);
        return false;
    }

    private bool TryConfigureTransformInstanceLocked(IntPtr transform, int width, int height)
    {
        IntPtr codecApi = IntPtr.Zero;
        IntPtr outputType = IntPtr.Zero;
        IntPtr inputType = IntPtr.Zero;
        IntPtr currentOutputType = IntPtr.Zero;

        try
        {
            _ = QueryInterface(transform, in IidICodecApi, out codecApi);
            if (codecApi != IntPtr.Zero)
            {
                TrySetCodecApiBool(codecApi, in CodecApiAvLowLatencyMode, value: true);
                TrySetCodecApiUInt32(codecApi, in CodecApiAvEncMpvDefaultBPictureCount, 0u);
                TrySetCodecApiUInt32(codecApi, in CodecApiAvEncMpvGopSize, (uint)Math.Max(10, _targetFrameRate * 2));
                TrySetCodecApiUInt32(codecApi, in CodecApiAvEncCommonMeanBitRate, (uint)_targetBitrateBps);
            }

            // Also set MF_LOW_LATENCY on transform attributes if supported.
            if (TransformGetAttributes(transform, out var transformAttrs) >= 0 && transformAttrs != IntPtr.Zero)
            {
                try
                {
                    _ = AttributesSetUInt32(transformAttrs, in CodecApiAvLowLatencyMode, 1u);
                }
                finally
                {
                    ReleaseCom(ref transformAttrs);
                }
            }

            // 1. Configure Output Media Type FIRST (required by Media Foundation H.264 encoders).
            if (MFCreateMediaType(out outputType) < 0 || outputType == IntPtr.Zero)
            {
                return false;
            }

            var packedSize = PackTwoUInt32((uint)width, (uint)height);
            var packedRate = PackTwoUInt32((uint)_targetFrameRate, 1u);
            var packedAspect = PackTwoUInt32(1u, 1u);

            if (AttributesSetGuid(outputType, in MfMtMajorType, in MfMediaTypeVideo) < 0
                || AttributesSetGuid(outputType, in MfMtSubtype, in MfVideoFormatH264) < 0
                || AttributesSetUInt32(outputType, in MfMtAvgBitrate, (uint)_targetBitrateBps) < 0
                || AttributesSetUInt32(outputType, in MfMtInterlaceMode, VideoInterlaceProgressive) < 0
                || AttributesSetUInt64(outputType, in MfMtFrameSize, packedSize) < 0
                || AttributesSetUInt64(outputType, in MfMtFrameRate, packedRate) < 0
                || AttributesSetUInt64(outputType, in MfMtPixelAspectRatio, packedAspect) < 0
                || AttributesSetUInt32(outputType, in MfMtMpeg2Profile, H264BaselineProfile) < 0)
            {
                return false;
            }

            if (TransformSetOutputType(transform, 0, outputType, 0) < 0)
            {
                return false;
            }

            // 2. Configure Input Media Type (NV12) SECOND.
            inputType = FindMatchingNv12InputType(transform, packedSize, packedRate, packedAspect);
            if (inputType == IntPtr.Zero)
            {
                if (MFCreateMediaType(out inputType) < 0 || inputType == IntPtr.Zero)
                {
                    return false;
                }

                if (AttributesSetGuid(inputType, in MfMtMajorType, in MfMediaTypeVideo) < 0
                    || AttributesSetGuid(inputType, in MfMtSubtype, in MfVideoFormatNv12) < 0
                    || AttributesSetUInt32(inputType, in MfMtInterlaceMode, VideoInterlaceProgressive) < 0
                    || AttributesSetUInt64(inputType, in MfMtFrameSize, packedSize) < 0
                    || AttributesSetUInt64(inputType, in MfMtFrameRate, packedRate) < 0
                    || AttributesSetUInt64(inputType, in MfMtPixelAspectRatio, packedAspect) < 0)
                {
                    return false;
                }
            }

            if (TransformSetInputType(transform, 0, inputType, 0) < 0)
            {
                return false;
            }

            // Re-apply low-latency & 0 B-frames post type-negotiation so no MFT resets defaults.
            if (codecApi != IntPtr.Zero)
            {
                TrySetCodecApiBool(codecApi, in CodecApiAvLowLatencyMode, value: true);
                TrySetCodecApiUInt32(codecApi, in CodecApiAvEncMpvDefaultBPictureCount, 0u);
                TrySetCodecApiUInt32(codecApi, in CodecApiAvEncCommonMeanBitRate, (uint)_targetBitrateBps);
            }

            // Seed sequence header (SPS/PPS) from negotiated output type if the MFT publishes it there.
            if (TransformGetOutputCurrentType(transform, 0, out currentOutputType) >= 0 && currentOutputType != IntPtr.Zero)
            {
                TrySeedSequenceHeaderFromMediaType(currentOutputType);
            }

            if (TransformProcessMessage(transform, MftMessageNotifyBeginStreaming, IntPtr.Zero) < 0
                || TransformProcessMessage(transform, MftMessageNotifyStartOfStream, IntPtr.Zero) < 0)
            {
                return false;
            }

            _transform = transform;
            _codecApi = codecApi;
            codecApi = IntPtr.Zero; // Ownership transferred.
            return true;
        }
        finally
        {
            ReleaseCom(ref currentOutputType);
            ReleaseCom(ref inputType);
            ReleaseCom(ref outputType);
            ReleaseCom(ref codecApi);
        }
    }

    private static IntPtr FindMatchingNv12InputType(IntPtr transform, ulong packedSize, ulong packedRate, ulong packedAspect)
    {
        for (uint index = 0; index < 64; index++)
        {
            var hr = TransformGetInputAvailableType(transform, 0, index, out var candidate);
            if (hr == MfENoMoreTypes || hr < 0 || candidate == IntPtr.Zero)
            {
                break;
            }

            if (AttributesGetGuid(candidate, in MfMtSubtype, out var subtype) >= 0 && subtype == MfVideoFormatNv12)
            {
                _ = AttributesSetUInt32(candidate, in MfMtInterlaceMode, VideoInterlaceProgressive);
                _ = AttributesSetUInt64(candidate, in MfMtFrameSize, packedSize);
                _ = AttributesSetUInt64(candidate, in MfMtFrameRate, packedRate);
                _ = AttributesSetUInt64(candidate, in MfMtPixelAspectRatio, packedAspect);
                return candidate;
            }

            ReleaseCom(ref candidate);
        }

        return IntPtr.Zero;
    }

    private H264EncodedAccessUnit EncodeNv12FrameLocked(
        int width,
        int height,
        ReadOnlySpan<byte> nv12Bytes,
        bool forceKeyframe)
    {
        if (forceKeyframe && _codecApi != IntPtr.Zero)
        {
            TrySetCodecApiUInt32(_codecApi, in CodecApiAvEncVideoForceKeyFrame, 1u);
        }

        var durationHns = Math.Max(10_000L, 10_000_000L / Math.Max(1, _targetFrameRate));

        for (var attempt = 0; attempt < 4; attempt++)
        {
            FeedInputSampleLocked(nv12Bytes, _sampleTimestampHns, durationHns);
            _sampleTimestampHns += durationHns;

            var rawOutput = PullEncodedBytesLocked();
            if (rawOutput is not null && rawOutput.Length > 0)
            {
                var (annexB, isKeyframe) = _normalizer.NormalizeAccessUnit(rawOutput);
                if (annexB.Length > 0)
                {
                    if (forceKeyframe && !isKeyframe)
                    {
                        // Re-request IDR if an MFT emitted a trailing P-frame before honoring force keyframe.
                        if (_codecApi != IntPtr.Zero)
                        {
                            TrySetCodecApiUInt32(_codecApi, in CodecApiAvEncVideoForceKeyFrame, 1u);
                        }

                        continue;
                    }

                    _forceNextKeyframe = false;
                    return new H264EncodedAccessUnit(annexB, isKeyframe, width, height, _isHardware);
                }
            }
        }

        // Final drain fallback if an MFT buffered despite low-latency mode.
        _ = TransformProcessMessage(_transform, MftMessageCommandDrain, IntPtr.Zero);
        var drained = PullEncodedBytesLocked();
        _ = TransformProcessMessage(_transform, MftMessageNotifyStartOfStream, IntPtr.Zero);
        if (drained is not null && drained.Length > 0)
        {
            var (annexB, isKeyframe) = _normalizer.NormalizeAccessUnit(drained);
            if (annexB.Length > 0)
            {
                _forceNextKeyframe = false;
                return new H264EncodedAccessUnit(annexB, isKeyframe, width, height, _isHardware);
            }
        }

        throw new DesktopOperationException(
            DesktopErrorCodes.StreamUnavailable,
            "Media Foundation H.264 encoder did not produce an encoded access unit.");
    }

    private void FeedInputSampleLocked(ReadOnlySpan<byte> nv12Bytes, long timestampHns, long durationHns)
    {
        IntPtr sample = IntPtr.Zero;
        IntPtr mediaBuffer = IntPtr.Zero;
        try
        {
            var hrBuf = MFCreateMemoryBuffer((uint)nv12Bytes.Length, out mediaBuffer);
            if (hrBuf < 0 || mediaBuffer == IntPtr.Zero)
            {
                throw new DesktopOperationException(DesktopErrorCodes.StreamUnavailable, $"MFCreateMemoryBuffer failed: 0x{hrBuf:X8}.");
            }

            var hrLock = MediaBufferLock(mediaBuffer, out var bufferPtr, out _, out _);
            if (hrLock < 0 || bufferPtr == null)
            {
                throw new DesktopOperationException(DesktopErrorCodes.StreamUnavailable, $"IMFMediaBuffer::Lock failed: 0x{hrLock:X8}.");
            }

            try
            {
                nv12Bytes.CopyTo(new Span<byte>(bufferPtr, nv12Bytes.Length));
            }
            finally
            {
                _ = MediaBufferUnlock(mediaBuffer);
            }

            _ = MediaBufferSetCurrentLength(mediaBuffer, (uint)nv12Bytes.Length);

            var hrSample = MFCreateSample(out sample);
            if (hrSample < 0 || sample == IntPtr.Zero)
            {
                throw new DesktopOperationException(DesktopErrorCodes.StreamUnavailable, $"MFCreateSample failed: 0x{hrSample:X8}.");
            }

            _ = SampleAddBuffer(sample, mediaBuffer);
            _ = SampleSetSampleTime(sample, timestampHns);
            _ = SampleSetSampleDuration(sample, durationHns);

            var hrIn = TransformProcessInput(_transform, 0, sample, 0);
            if (hrIn < 0)
            {
                throw new DesktopOperationException(DesktopErrorCodes.StreamUnavailable, $"IMFTransform::ProcessInput failed: 0x{hrIn:X8}.");
            }
        }
        finally
        {
            ReleaseCom(ref mediaBuffer);
            ReleaseCom(ref sample);
        }
    }

    private byte[]? PullEncodedBytesLocked()
    {
        using var combined = new MemoryStream();

        while (true)
        {
            if (TransformGetOutputStreamInfo(_transform, 0, out var streamInfo) < 0)
            {
                break;
            }

            var mftAllocatesSample = (streamInfo.Flags & (MftOutputStreamProvidesSamples | MftOutputStreamCanProvideSamples)) != 0;
            IntPtr allocatedSample = IntPtr.Zero;
            IntPtr allocatedBuffer = IntPtr.Zero;

            try
            {
                if (!mftAllocatesSample)
                {
                    var bufferSize = Math.Max(streamInfo.Size, 512u * 1024u);
                    if (MFCreateMemoryBuffer(bufferSize, out allocatedBuffer) < 0
                        || MFCreateSample(out allocatedSample) < 0)
                    {
                        break;
                    }

                    _ = SampleAddBuffer(allocatedSample, allocatedBuffer);
                }

                var outputData = new MftOutputDataBuffer
                {
                    StreamId = 0,
                    Sample = allocatedSample,
                    Status = 0,
                    Events = IntPtr.Zero,
                };

                var hr = TransformProcessOutput(_transform, 0, 1, ref outputData, out _);
                if (outputData.Events != IntPtr.Zero)
                {
                    ReleaseCom(ref outputData.Events);
                }

                if (hr == MfETransformStreamChange)
                {
                    if (TransformGetOutputAvailableType(_transform, 0, 0, out var newOutType) >= 0 && newOutType != IntPtr.Zero)
                    {
                        try
                        {
                            _ = TransformSetOutputType(_transform, 0, newOutType, 0);
                            TrySeedSequenceHeaderFromMediaType(newOutType);
                        }
                        finally
                        {
                            ReleaseCom(ref newOutType);
                        }
                    }

                    if (mftAllocatesSample && outputData.Sample != IntPtr.Zero)
                    {
                        ReleaseCom(ref outputData.Sample);
                    }

                    continue;
                }

                if (hr == MfETransformNeedMoreInput)
                {
                    if (mftAllocatesSample && outputData.Sample != IntPtr.Zero)
                    {
                        ReleaseCom(ref outputData.Sample);
                    }

                    break;
                }

                if (hr < 0)
                {
                    if (mftAllocatesSample && outputData.Sample != IntPtr.Zero)
                    {
                        ReleaseCom(ref outputData.Sample);
                    }

                    throw new DesktopOperationException(DesktopErrorCodes.StreamUnavailable, $"IMFTransform::ProcessOutput failed: 0x{hr:X8}.");
                }

                var outSample = outputData.Sample;
                if (outSample != IntPtr.Zero)
                {
                    try
                    {
                        // Refresh sequence header if published after first frame.
                        if (_normalizer.CachedSps is null && TransformGetOutputCurrentType(_transform, 0, out var curOut) >= 0 && curOut != IntPtr.Zero)
                        {
                            try
                            {
                                TrySeedSequenceHeaderFromMediaType(curOut);
                            }
                            finally
                            {
                                ReleaseCom(ref curOut);
                            }
                        }

                        if (SampleConvertToContiguousBuffer(outSample, out var contiguousBuffer) >= 0 && contiguousBuffer != IntPtr.Zero)
                        {
                            try
                            {
                                if (MediaBufferLock(contiguousBuffer, out var ptr, out _, out var currentLength) >= 0
                                    && ptr != null
                                    && currentLength > 0)
                                {
                                    try
                                    {
                                        combined.Write(new ReadOnlySpan<byte>(ptr, (int)currentLength));
                                    }
                                    finally
                                    {
                                        _ = MediaBufferUnlock(contiguousBuffer);
                                    }
                                }
                            }
                            finally
                            {
                                ReleaseCom(ref contiguousBuffer);
                            }
                        }
                    }
                    finally
                    {
                        if (mftAllocatesSample)
                        {
                            ReleaseCom(ref outSample);
                        }
                    }
                }
            }
            finally
            {
                ReleaseCom(ref allocatedBuffer);
                ReleaseCom(ref allocatedSample);
            }
        }

        return combined.Length > 0 ? combined.ToArray() : null;
    }

    private void TrySeedSequenceHeaderFromMediaType(IntPtr mediaType)
    {
        if (AttributesGetBlobSize(mediaType, in MfMtMpegSequenceHeader, out var blobSize) >= 0
            && blobSize is > 0 and <= 16384)
        {
            var blob = new byte[blobSize];
            fixed (byte* blobPtr = blob)
            {
                if (AttributesGetBlob(mediaType, in MfMtMpegSequenceHeader, blobPtr, blobSize, out var actual) >= 0 && actual > 0)
                {
                    _normalizer.SeedSequenceHeader(blob.AsSpan(0, (int)actual));
                }
            }
        }
    }

    private void DestroyTransformLocked()
    {
        if (_transform != IntPtr.Zero)
        {
            _ = TransformProcessMessage(_transform, MftMessageNotifyEndOfStream, IntPtr.Zero);
            _ = TransformProcessMessage(_transform, MftMessageCommandFlush, IntPtr.Zero);
        }

        ReleaseCom(ref _codecApi);
        ReleaseCom(ref _transform);
    }

    private static ulong PackTwoUInt32(uint high, uint low) => ((ulong)high << 32) | low;

    private static bool ActivateTransform(IntPtr activate, out IntPtr transform)
    {
        fixed (Guid* iidPtr = &IidImfTransform)
        {
            IntPtr outPtr = IntPtr.Zero;
            var vtbl = *(IntPtr**)activate;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, IntPtr*, int>)vtbl[33]; // IMFActivate::ActivateObject
            var hr = fn(activate, iidPtr, &outPtr);
            transform = outPtr;
            return hr >= 0 && outPtr != IntPtr.Zero;
        }
    }

    private static int ActivateShutdown(IntPtr activate)
    {
        var vtbl = *(IntPtr**)activate;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, int>)vtbl[34]; // IMFActivate::ShutdownObject
        return fn(activate);
    }

    private static int QueryInterface(IntPtr unk, in Guid iid, out IntPtr result)
    {
        fixed (Guid* iidPtr = &iid)
        {
            IntPtr outPtr = IntPtr.Zero;
            var vtbl = *(IntPtr**)unk;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, IntPtr*, int>)vtbl[0];
            var hr = fn(unk, iidPtr, &outPtr);
            result = outPtr;
            return hr;
        }
    }

    private static void ReleaseCom(ref IntPtr unk)
    {
        var ptr = unk;
        unk = IntPtr.Zero;
        if (ptr != IntPtr.Zero)
        {
            var vtbl = *(IntPtr**)ptr;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint>)vtbl[2];
            _ = fn(ptr);
        }
    }

    private static void TrySetCodecApiBool(IntPtr codecApi, in Guid key, bool value)
    {
        // Try VT_BOOL (11) first, then VT_UI4 (19) for drivers that type boolean properties as UINT32.
        var boolVariant = new ComVariant
        {
            Vt = 11, // VT_BOOL
            Data0 = value ? 0xFFFFUL : 0UL, // VARIANT_TRUE = -1 (0xFFFF)
        };
        if (CodecApiSetValue(codecApi, in key, in boolVariant) >= 0)
        {
            return;
        }

        TrySetCodecApiUInt32(codecApi, in key, value ? 1u : 0u);
    }

    private static void TrySetCodecApiUInt32(IntPtr codecApi, in Guid key, uint value)
    {
        var uintVariant = new ComVariant
        {
            Vt = 19, // VT_UI4
            Data0 = value,
        };
        _ = CodecApiSetValue(codecApi, in key, in uintVariant);
    }

    private static int CodecApiSetValue(IntPtr codecApi, in Guid api, in ComVariant variant)
    {
        fixed (Guid* apiPtr = &api)
        fixed (ComVariant* varPtr = &variant)
        {
            var vtbl = *(IntPtr**)codecApi;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, ComVariant*, int>)vtbl[9]; // ICodecAPI::SetValue
            return fn(codecApi, apiPtr, varPtr);
        }
    }

    private static int AttributesGetGuid(IntPtr attrs, in Guid key, out Guid value)
    {
        fixed (Guid* keyPtr = &key)
        {
            Guid local = default;
            var vtbl = *(IntPtr**)attrs;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, Guid*, int>)vtbl[10]; // IMFAttributes::GetGUID
            var hr = fn(attrs, keyPtr, &local);
            value = local;
            return hr;
        }
    }

    private static int AttributesGetBlobSize(IntPtr attrs, in Guid key, out uint size)
    {
        fixed (Guid* keyPtr = &key)
        {
            uint local = 0;
            var vtbl = *(IntPtr**)attrs;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, uint*, int>)vtbl[14]; // IMFAttributes::GetBlobSize
            var hr = fn(attrs, keyPtr, &local);
            size = local;
            return hr;
        }
    }

    private static int AttributesGetBlob(IntPtr attrs, in Guid key, byte* buffer, uint bufferSize, out uint blobSize)
    {
        fixed (Guid* keyPtr = &key)
        {
            uint local = 0;
            var vtbl = *(IntPtr**)attrs;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, byte*, uint, uint*, int>)vtbl[15]; // IMFAttributes::GetBlob
            var hr = fn(attrs, keyPtr, buffer, bufferSize, &local);
            blobSize = local;
            return hr;
        }
    }

    private static int AttributesSetUInt32(IntPtr attrs, in Guid key, uint value)
    {
        fixed (Guid* keyPtr = &key)
        {
            var vtbl = *(IntPtr**)attrs;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, uint, int>)vtbl[21]; // IMFAttributes::SetUINT32
            return fn(attrs, keyPtr, value);
        }
    }

    private static int AttributesSetUInt64(IntPtr attrs, in Guid key, ulong value)
    {
        fixed (Guid* keyPtr = &key)
        {
            var vtbl = *(IntPtr**)attrs;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, ulong, int>)vtbl[22]; // IMFAttributes::SetUINT64
            return fn(attrs, keyPtr, value);
        }
    }

    private static int AttributesSetGuid(IntPtr attrs, in Guid key, in Guid value)
    {
        fixed (Guid* keyPtr = &key)
        fixed (Guid* valPtr = &value)
        {
            var vtbl = *(IntPtr**)attrs;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, Guid*, Guid*, int>)vtbl[24]; // IMFAttributes::SetGUID
            return fn(attrs, keyPtr, valPtr);
        }
    }

    private static int MediaBufferLock(IntPtr buffer, out byte* dataPtr, out uint maxLen, out uint curLen)
    {
        byte* ptr = null;
        uint max = 0, cur = 0;
        var vtbl = *(IntPtr**)buffer;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, byte**, uint*, uint*, int>)vtbl[3]; // IMFMediaBuffer::Lock
        var hr = fn(buffer, &ptr, &max, &cur);
        dataPtr = ptr;
        maxLen = max;
        curLen = cur;
        return hr;
    }

    private static int MediaBufferUnlock(IntPtr buffer)
    {
        var vtbl = *(IntPtr**)buffer;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, int>)vtbl[4]; // IMFMediaBuffer::Unlock
        return fn(buffer);
    }

    private static int MediaBufferSetCurrentLength(IntPtr buffer, uint length)
    {
        var vtbl = *(IntPtr**)buffer;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, int>)vtbl[6]; // IMFMediaBuffer::SetCurrentLength
        return fn(buffer, length);
    }

    private static int SampleSetSampleTime(IntPtr sample, long hnsSampleTime)
    {
        var vtbl = *(IntPtr**)sample;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, long, int>)vtbl[36]; // IMFSample::SetSampleTime
        return fn(sample, hnsSampleTime);
    }

    private static int SampleSetSampleDuration(IntPtr sample, long hnsSampleDuration)
    {
        var vtbl = *(IntPtr**)sample;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, long, int>)vtbl[38]; // IMFSample::SetSampleDuration
        return fn(sample, hnsSampleDuration);
    }

    private static int SampleConvertToContiguousBuffer(IntPtr sample, out IntPtr buffer)
    {
        IntPtr outPtr = IntPtr.Zero;
        var vtbl = *(IntPtr**)sample;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)vtbl[41]; // IMFSample::ConvertToContiguousBuffer
        var hr = fn(sample, &outPtr);
        buffer = outPtr;
        return hr;
    }

    private static int SampleAddBuffer(IntPtr sample, IntPtr buffer)
    {
        var vtbl = *(IntPtr**)sample;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, int>)vtbl[42]; // IMFSample::AddBuffer
        return fn(sample, buffer);
    }

    private static int TransformGetOutputStreamInfo(IntPtr transform, uint streamId, out MftOutputStreamInfo info)
    {
        MftOutputStreamInfo local = default;
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, MftOutputStreamInfo*, int>)vtbl[7];
        var hr = fn(transform, streamId, &local);
        info = local;
        return hr;
    }

    private static int TransformGetAttributes(IntPtr transform, out IntPtr attributes)
    {
        IntPtr outPtr = IntPtr.Zero;
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)vtbl[8];
        var hr = fn(transform, &outPtr);
        attributes = outPtr;
        return hr;
    }

    private static int TransformGetInputAvailableType(IntPtr transform, uint streamId, uint typeIndex, out IntPtr mediaType)
    {
        IntPtr outPtr = IntPtr.Zero;
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr*, int>)vtbl[13];
        var hr = fn(transform, streamId, typeIndex, &outPtr);
        mediaType = outPtr;
        return hr;
    }

    private static int TransformGetOutputAvailableType(IntPtr transform, uint streamId, uint typeIndex, out IntPtr mediaType)
    {
        IntPtr outPtr = IntPtr.Zero;
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, uint, IntPtr*, int>)vtbl[14];
        var hr = fn(transform, streamId, typeIndex, &outPtr);
        mediaType = outPtr;
        return hr;
    }

    private static int TransformSetInputType(IntPtr transform, uint streamId, IntPtr mediaType, uint flags)
    {
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)vtbl[15];
        return fn(transform, streamId, mediaType, flags);
    }

    private static int TransformSetOutputType(IntPtr transform, uint streamId, IntPtr mediaType, uint flags)
    {
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)vtbl[16];
        return fn(transform, streamId, mediaType, flags);
    }

    private static int TransformGetOutputCurrentType(IntPtr transform, uint streamId, out IntPtr mediaType)
    {
        IntPtr outPtr = IntPtr.Zero;
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr*, int>)vtbl[18];
        var hr = fn(transform, streamId, &outPtr);
        mediaType = outPtr;
        return hr;
    }

    private static int TransformProcessMessage(IntPtr transform, int message, IntPtr param)
    {
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, int, IntPtr, int>)vtbl[23];
        return fn(transform, message, param);
    }

    private static int TransformProcessInput(IntPtr transform, uint streamId, IntPtr sample, uint flags)
    {
        var vtbl = *(IntPtr**)transform;
        var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, IntPtr, uint, int>)vtbl[24];
        return fn(transform, streamId, sample, flags);
    }

    private static int TransformProcessOutput(
        IntPtr transform,
        uint flags,
        uint outputBufferCount,
        ref MftOutputDataBuffer outputSample,
        out uint status)
    {
        fixed (MftOutputDataBuffer* outPtr = &outputSample)
        {
            uint localStatus = 0;
            var vtbl = *(IntPtr**)transform;
            var fn = (delegate* unmanaged[Stdcall]<IntPtr, uint, uint, MftOutputDataBuffer*, uint*, int>)vtbl[25];
            var hr = fn(transform, flags, outputBufferCount, outPtr, &localStatus);
            status = localStatus;
            return hr;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MftRegisterTypeInfo
    {
        public Guid MajorType;
        public Guid Subtype;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MftOutputStreamInfo
    {
        public uint Flags;
        public uint Size;
        public uint Alignment;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MftOutputDataBuffer
    {
        public uint StreamId;
        public IntPtr Sample;
        public uint Status;
        public IntPtr Events;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ComVariant
    {
        public ushort Vt;
        public ushort Reserved1;
        public ushort Reserved2;
        public ushort Reserved3;
        public ulong Data0;
        public ulong Data1;
    }

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFStartup(uint version, uint dwFlags);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFShutdown();

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFTEnumEx(
        Guid guidCategory,
        uint flags,
        in MftRegisterTypeInfo pInputType,
        in MftRegisterTypeInfo pOutputType,
        out IntPtr pppMFTActivate,
        out uint pnumMFTActivate);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateMediaType(out IntPtr ppMFType);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateSample(out IntPtr ppIMFSample);

    [DllImport("mfplat.dll", ExactSpelling = true)]
    private static extern int MFCreateMemoryBuffer(uint cbMaxLength, out IntPtr ppBuffer);

    [DllImport("ole32.dll", ExactSpelling = true)]
    private static extern int CoCreateInstance(
        in Guid rclsid,
        IntPtr pUnkOuter,
        uint dwClsContext,
        in Guid riid,
        out IntPtr ppv);
}
