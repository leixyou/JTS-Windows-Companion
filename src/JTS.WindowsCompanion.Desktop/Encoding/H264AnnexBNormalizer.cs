using System.Buffers.Binary;
using JTS.WindowsCompanion.Desktop.Wire;

namespace JTS.WindowsCompanion.Desktop.Encoding;

/// <summary>
/// Normalizes raw Media Foundation H.264 access units into strict Annex-B byte streams
/// compatible with Mac CompanionDesktopFrameDecoder.annexBNALs:
/// - Always starts at byte offset 0 with 00 00 00 01
/// - Strips AUD (9), SEI (6), and Filler (12) NALs
/// - Caches SPS (7) and PPS (8) and guarantees every IDR (5) access unit starts with SPS + PPS + IDR
/// - Caps total NAL units at 256 and total byte size at 6 MiB.
/// </summary>
public sealed class H264AnnexBNormalizer
{
    public const int NalTypeNonIdrSlice = 1;
    public const int NalTypeIdrSlice = 5;
    public const int NalTypeSei = 6;
    public const int NalTypeSps = 7;
    public const int NalTypePps = 8;
    public const int NalTypeAud = 9;
    public const int NalTypeFiller = 12;

    private static readonly byte[] FourByteStartCode = [0x00, 0x00, 0x00, 0x01];

    private byte[]? _cachedSps;
    private byte[]? _cachedPps;

    public byte[]? CachedSps => _cachedSps is null ? null : (byte[])_cachedSps.Clone();

    public byte[]? CachedPps => _cachedPps is null ? null : (byte[])_cachedPps.Clone();

    public void Reset()
    {
        _cachedSps = null;
        _cachedPps = null;
    }

    public void SeedSequenceHeader(ReadOnlySpan<byte> sequenceHeader)
    {
        if (sequenceHeader.IsEmpty)
        {
            return;
        }

        foreach (var nal in SplitNalUnits(sequenceHeader))
        {
            if (nal.Length == 0)
            {
                continue;
            }

            var nalType = nal[0] & 0x1F;
            if (nalType == NalTypeSps)
            {
                _cachedSps = nal;
            }
            else if (nalType == NalTypePps)
            {
                _cachedPps = nal;
            }
        }
    }

    public (byte[] AnnexBBytes, bool IsKeyframe) NormalizeAccessUnit(ReadOnlySpan<byte> rawSample)
    {
        var rawNals = SplitNalUnits(rawSample);
        if (rawNals.Count == 0)
        {
            throw new DesktopOperationException(DesktopErrorCodes.FrameInvalid, "H.264 encoder produced an empty access unit.");
        }

        byte[]? inlineSps = null;
        byte[]? inlinePps = null;
        var vclAndOtherNals = new List<byte[]>(rawNals.Count);
        var hasIdr = false;

        foreach (var nal in rawNals)
        {
            if (nal.Length == 0)
            {
                continue;
            }

            var nalType = nal[0] & 0x1F;
            switch (nalType)
            {
                case NalTypeSps:
                    inlineSps = nal;
                    _cachedSps = nal;
                    break;

                case NalTypePps:
                    inlinePps = nal;
                    _cachedPps = nal;
                    break;

                case NalTypeAud:
                case NalTypeSei:
                case NalTypeFiller:
                    // Strip AUD/SEI/Filler so VideoToolbox receives clean parameter sets + VCL slices.
                    break;

                case NalTypeIdrSlice:
                    hasIdr = true;
                    vclAndOtherNals.Add(nal);
                    break;

                default:
                    vclAndOtherNals.Add(nal);
                    break;
            }
        }

        if (vclAndOtherNals.Count == 0)
        {
            // Parameter-set-only buffer; cache updated above, caller should pull next VCL frame.
            return ([], false);
        }

        var orderedNals = new List<byte[]>(vclAndOtherNals.Count + 2);
        if (hasIdr)
        {
            var sps = inlineSps ?? _cachedSps
                ?? throw new DesktopOperationException(DesktopErrorCodes.FrameInvalid, "IDR access unit is missing H.264 SPS (NAL 7).");
            var pps = inlinePps ?? _cachedPps
                ?? throw new DesktopOperationException(DesktopErrorCodes.FrameInvalid, "IDR access unit is missing H.264 PPS (NAL 8).");
            orderedNals.Add(sps);
            orderedNals.Add(pps);
        }
        else
        {
            if (inlineSps is not null && inlinePps is not null)
            {
                orderedNals.Add(inlineSps);
                orderedNals.Add(inlinePps);
            }
        }

        orderedNals.AddRange(vclAndOtherNals);
        if (orderedNals.Count > 256)
        {
            throw new DesktopOperationException(DesktopErrorCodes.FrameInvalid, "H.264 access unit exceeds 256 NAL units.");
        }

        var totalBytes = 0;
        foreach (var nal in orderedNals)
        {
            totalBytes = checked(totalBytes + 4 + nal.Length);
        }

        if (totalBytes is <= 0 or > DesktopEnvelopeWire.MaximumDecodedPayloadBytes)
        {
            throw new DesktopOperationException(DesktopErrorCodes.FrameInvalid, "H.264 access unit exceeds 6 MiB limit.");
        }

        var output = new byte[totalBytes];
        var offset = 0;
        foreach (var nal in orderedNals)
        {
            FourByteStartCode.CopyTo(output, offset);
            offset += 4;
            Buffer.BlockCopy(nal, 0, output, offset, nal.Length);
            offset += nal.Length;
        }

        return (output, hasIdr);
    }

    public static IReadOnlyList<byte[]> ParseStrictAnnexBNals(ReadOnlySpan<byte> annexB)
    {
        var starts = new List<(int Offset, int PrefixLength)>();
        var i = 0;
        while (i + 3 <= annexB.Length)
        {
            if (annexB[i] == 0 && annexB[i + 1] == 0 && annexB[i + 2] == 1)
            {
                starts.Add((i, 3));
                i += 3;
            }
            else if (i + 4 <= annexB.Length && annexB[i] == 0 && annexB[i + 1] == 0 && annexB[i + 2] == 0 && annexB[i + 3] == 1)
            {
                starts.Add((i, 4));
                i += 4;
            }
            else
            {
                i++;
            }
        }

        if (starts.Count == 0 || starts[0].Offset != 0 || starts.Count > 256)
        {
            throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Invalid Annex-B H.264 start codes.");
        }

        var nals = new List<byte[]>(starts.Count);
        for (var idx = 0; idx < starts.Count; idx++)
        {
            var payloadStart = starts[idx].Offset + starts[idx].PrefixLength;
            var payloadEnd = idx + 1 < starts.Count ? starts[idx + 1].Offset : annexB.Length;
            if (payloadEnd <= payloadStart)
            {
                throw new DesktopProtocolException(DesktopErrorCodes.FrameInvalid, "Empty NAL unit in Annex-B stream.");
            }

            nals.Add(annexB[payloadStart..payloadEnd].ToArray());
        }

        return nals;
    }

    /// <summary>
    /// Decodes H.264 SPS RBSP (ISO/IEC 14496-10 7.3.2.1.1) to extract exact cropped frame width &amp; height,
    /// matching CoreMedia CMVideoFormatDescriptionGetDimensions on macOS.
    /// </summary>
    public static bool TryParseSpsDimensions(ReadOnlySpan<byte> spsNal, out int width, out int height)
    {
        width = 0;
        height = 0;
        if (spsNal.Length < 4 || (spsNal[0] & 0x1F) != NalTypeSps)
        {
            return false;
        }

        var rbsp = UnescapeRbsp(spsNal[1..]);
        var reader = new BitReader(rbsp);
        try
        {
            var profileIdc = reader.ReadBits(8);
            _ = reader.ReadBits(8); // constraint flags + reserved
            _ = reader.ReadBits(8); // level_idc
            _ = reader.ReadUe(); // seq_parameter_set_id

            uint chromaFormatIdc = 1;
            if (profileIdc is 100 or 110 or 122 or 244 or 44 or 83 or 86 or 118 or 128 or 138 or 139 or 134 or 135)
            {
                chromaFormatIdc = reader.ReadUe();
                if (chromaFormatIdc == 3)
                {
                    _ = reader.ReadBits(1); // separate_colour_plane_flag
                }

                _ = reader.ReadUe(); // bit_depth_luma_minus8
                _ = reader.ReadUe(); // bit_depth_chroma_minus8
                _ = reader.ReadBits(1); // qpprime_y_zero_transform_bypass_flag
                var seqScalingMatrixPresent = reader.ReadBits(1);
                if (seqScalingMatrixPresent != 0)
                {
                    var count = chromaFormatIdc != 3 ? 8 : 12;
                    for (var i = 0; i < count; i++)
                    {
                        if (reader.ReadBits(1) != 0)
                        {
                            SkipScalingList(ref reader, i < 6 ? 16 : 64);
                        }
                    }
                }
            }

            _ = reader.ReadUe(); // log2_max_frame_num_minus4
            var picOrderCntType = reader.ReadUe();
            if (picOrderCntType == 0)
            {
                _ = reader.ReadUe(); // log2_max_pic_order_cnt_lsb_minus4
            }
            else if (picOrderCntType == 1)
            {
                _ = reader.ReadBits(1); // delta_pic_order_always_zero_flag
                _ = reader.ReadSe(); // offset_for_non_ref_pic
                _ = reader.ReadSe(); // offset_for_top_to_bottom_field
                var numRefFramesInCycle = reader.ReadUe();
                for (uint i = 0; i < numRefFramesInCycle; i++)
                {
                    _ = reader.ReadSe();
                }
            }

            _ = reader.ReadUe(); // max_num_ref_frames
            _ = reader.ReadBits(1); // gaps_in_frame_num_value_allowed_flag

            var picWidthInMbsMinus1 = reader.ReadUe();
            var picHeightInMapUnitsMinus1 = reader.ReadUe();
            var frameMbsOnlyFlag = reader.ReadBits(1);
            if (frameMbsOnlyFlag == 0)
            {
                _ = reader.ReadBits(1); // mb_adaptive_frame_field_flag
            }

            _ = reader.ReadBits(1); // direct_8x8_inference_flag
            var frameCroppingFlag = reader.ReadBits(1);

            uint cropLeft = 0, cropRight = 0, cropTop = 0, cropBottom = 0;
            if (frameCroppingFlag != 0)
            {
                cropLeft = reader.ReadUe();
                cropRight = reader.ReadUe();
                cropTop = reader.ReadUe();
                cropBottom = reader.ReadUe();
            }

            var subWidthC = chromaFormatIdc is 1 or 2 ? 2 : 1;
            var subHeightC = chromaFormatIdc == 1 ? 2 : 1;
            var cropUnitX = chromaFormatIdc == 0 ? 1 : subWidthC;
            var cropUnitY = (chromaFormatIdc == 0 ? 1 : subHeightC) * (2 - (int)frameMbsOnlyFlag);

            var rawW = ((int)picWidthInMbsMinus1 + 1) * 16;
            var rawH = (2 - (int)frameMbsOnlyFlag) * ((int)picHeightInMapUnitsMinus1 + 1) * 16;

            width = rawW - cropUnitX * ((int)cropLeft + (int)cropRight);
            height = rawH - cropUnitY * ((int)cropTop + (int)cropBottom);
            return width > 0 && height > 0;
        }
        catch
        {
            return false;
        }
    }

    private static List<byte[]> SplitNalUnits(ReadOnlySpan<byte> data)
    {
        var results = new List<byte[]>();
        var starts = new List<(int Offset, int PrefixLength)>();

        var i = 0;
        while (i + 3 <= data.Length)
        {
            if (i + 4 <= data.Length && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 0 && data[i + 3] == 1)
            {
                starts.Add((i, 4));
                i += 4;
            }
            else if (data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 1)
            {
                starts.Add((i, 3));
                i += 3;
            }
            else
            {
                i++;
            }
        }

        if (starts.Count > 0)
        {
            for (var idx = 0; idx < starts.Count; idx++)
            {
                var start = starts[idx].Offset + starts[idx].PrefixLength;
                var end = idx + 1 < starts.Count ? starts[idx + 1].Offset : data.Length;
                // Trim trailing zero padding bytes between NAL units if present.
                while (end > start && data[end - 1] == 0 && idx + 1 < starts.Count)
                {
                    end--;
                }

                if (end > start)
                {
                    results.Add(data[start..end].ToArray());
                }
            }

            return results;
        }

        // Fallback: length-prefixed AVCC (4-byte big-endian lengths).
        var pos = 0;
        while (pos + 4 <= data.Length)
        {
            var len = BinaryPrimitives.ReadUInt32BigEndian(data.Slice(pos, 4));
            pos += 4;
            if (len == 0 || len > (uint)(data.Length - pos))
            {
                return [];
            }

            results.Add(data.Slice(pos, (int)len).ToArray());
            pos += (int)len;
        }

        return pos == data.Length ? results : [];
    }

    private static byte[] UnescapeRbsp(ReadOnlySpan<byte> ebsp)
    {
        var list = new List<byte>(ebsp.Length);
        var zeroCount = 0;
        for (var i = 0; i < ebsp.Length; i++)
        {
            var b = ebsp[i];
            if (zeroCount == 2 && b == 0x03)
            {
                zeroCount = 0;
                continue;
            }

            list.Add(b);
            zeroCount = b == 0 ? zeroCount + 1 : 0;
        }

        return list.ToArray();
    }

    private static void SkipScalingList(ref BitReader reader, int size)
    {
        var lastScale = 8;
        var nextScale = 8;
        for (var j = 0; j < size; j++)
        {
            if (nextScale != 0)
            {
                var deltaScale = reader.ReadSe();
                nextScale = (lastScale + deltaScale + 256) % 256;
            }

            lastScale = nextScale == 0 ? lastScale : nextScale;
        }
    }

    private ref struct BitReader
    {
        private readonly ReadOnlySpan<byte> _bytes;
        private int _bitOffset;

        public BitReader(ReadOnlySpan<byte> bytes)
        {
            _bytes = bytes;
            _bitOffset = 0;
        }

        public uint ReadBits(int count)
        {
            uint result = 0;
            for (var i = 0; i < count; i++)
            {
                var byteIndex = _bitOffset >> 3;
                if (byteIndex >= _bytes.Length)
                {
                    throw new EndOfStreamException();
                }

                var bitIndex = 7 - (_bitOffset & 7);
                var bit = (uint)((_bytes[byteIndex] >> bitIndex) & 1);
                result = (result << 1) | bit;
                _bitOffset++;
            }

            return result;
        }

        public uint ReadUe()
        {
            var leadingZeroBits = 0;
            while (ReadBits(1) == 0)
            {
                leadingZeroBits++;
                if (leadingZeroBits > 31)
                {
                    throw new InvalidDataException();
                }
            }

            if (leadingZeroBits == 0)
            {
                return 0;
            }

            return ((1u << leadingZeroBits) - 1u) + ReadBits(leadingZeroBits);
        }

        public int ReadSe()
        {
            var codeNum = ReadUe();
            var magnitude = (int)((codeNum + 1) >> 1);
            return (codeNum & 1) != 0 ? magnitude : -magnitude;
        }
    }
}
