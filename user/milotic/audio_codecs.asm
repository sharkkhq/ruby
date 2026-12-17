// user/milotic/audio_codecs.asm — Multi-Codec Audio Decoder & Resampler Bridge
// Wraps Sapphire Layer-1 std/audio/ (WAV, AIFF, AU, ADPCM, QOA, FLAC, MP3, Ogg Vorbis, Opus
// + std/audio/pcm.asm channel matrix + std/audio/resample.asm -> 48 kHz stereo S16_LE).
// Dual-arch (sysv_x64 + aapcs64), zero OS imports, zero hidden globals, 0 bytes on import.
//
// Hydro Host FFI Declarations:
// hydro: const WORKSPACE_BYTES: u64 = 1048576
// hydro: function codecs_probe(ws: *u8, data: *const u8, len: u64): u32
// hydro: function codecs_open(ws: *u8, data: *const u8, len: u64): u32
// hydro: function codecs_close(ws: *u8)
// hydro: function codecs_read_i16(ws: *u8, dst_i16: *i16, max_frames: u32, vol_pct: u32): u32
// hydro: function codecs_seek_ms(ws: *u8, pos_ms: u64): u64
// hydro: function codecs_info(ws: *const u8, out_fields: *u64)

import "std/atomic.asm" as atom
import "std/math_f64_bits.asm" as fb
import "std/enc/bitstream.asm" as bs
import "std/audio/types.asm" as at
import "std/audio/stream.asm" as astream
import "std/audio/pcm.asm" as pcm
import "std/audio/resample.asm" as rs
import "std/audio/ogg.asm" as ogg
import "std/audio/adpcm.asm" as adpcm
import "std/audio/wav_io.asm" as wavio
import "std/audio/aiff.asm" as aiff
import "std/audio/au.asm" as au
import "std/audio/qoa.asm" as qoa
import "std/audio/flac.asm" as flac
import "std/audio/mp3.asm" as mp3
import "std/audio/vorbis.asm" as vorbis
import "std/audio/opus_ec.asm" as opus_ec
import "std/audio/opus_celt.asm" as opus_celt
import "std/audio/opus_silk.asm" as opus_silk
import "std/audio/opus.asm" as opus
import "std/audio/audio.asm" as audio

// ============================================================================
// Workspace Memory Layout (1 MiB, Lazily Mapped via SYS_VM_MAP -> 0 B Idle RAM)
// ============================================================================

WORKSPACE_BYTES  = 1048576
OUT_SAMPLE_RATE  = 48000
MAX_SAMPLE_RATE  = 384000
MAX_OUT_SECS     = 384307168202282
MAX_CHANNELS     = 8
CHUNK_FRAMES     = 512

WS_OFF_STATE     = 4096      // 4 KiB decoder state_buf (max codec state is 440 B)
WS_OFF_DEC_F32   = 8192      // 16 KiB raw decoded interleaved f32 (512 * 8 * 4)
WS_OFF_STEREO    = 24576     // 4 KiB stereo f32 staging buffer (512 * 2 * 4)
WS_OFF_OUT_F32   = 28672     // 4 KiB resampled 48 kHz stereo f32 (512 * 2 * 4)
WS_OFF_SCRATCH   = 32768     // 917504 B OpenDesc.scratch (covers Vorbis/FLAC/Opus/MP3/QOA/WAV/AIFF/AU)
WS_SCRATCH_BYTES = 917504

assert WS_OFF_SCRATCH + WS_SCRATCH_BYTES <= WORKSPACE_BYTES

struct CodecWorkspace, layout=c
    // Registry & vtables (8 decoders)
    reg:              at.CodecRegistry
    dec_slots:        u64[16]
    ops_wav:          at.DecoderOps
    ops_aiff:         at.DecoderOps
    ops_au:           at.DecoderOps
    ops_qoa:          at.DecoderOps
    ops_flac:         at.DecoderOps
    ops_mp3:          at.DecoderOps
    ops_vorbis:       at.DecoderOps
    ops_opus:         at.DecoderOps

    // Active stream, decoder & resampler state
    mem_src:          at.MemSource
    byte_src:         at.ByteSource
    dec:              at.AudioDecoder
    info:             at.StreamInfo
    resampler:        at.Resampler

    // Status & metadata
    reg_ready:        u32
    active:           u32
    eof:              u32
    need_matrix:      u32
    need_resample:    u32
    src_rate:         u32
    src_channels:     u32
    codec_id:         u32
    total_src_frames: u64
    total_out_frames: u64

    // Staging queue for unconsumed stereo input frames into resampler
    stereo_off:       u32
    stereo_len:       u32
    rs_flushed:       u32

    // Channel matrix (max 2 * 8 = 16 floats) & resampler history (64 floats = 32 stereo frames for 32-tap HIGH sinc)
    ch_matrix:        u32[16]
    rs_history:       u32[64]
end

assert CodecWorkspace.SIZE <= WS_OFF_STATE

// ============================================================================
// Machine-Checked Dual-Arch Contracts
// ============================================================================

contract _udivmod64
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0, abi.ret1
    clobbers  abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _ensure_registry
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile, abi.lr, flags
    stack_max 128
    stack_net 0
end

contract codecs_probe
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile, abi.lr, flags
    stack_max 192
    stack_net 0
end

contract codecs_open
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile, abi.lr, flags
    stack_max 512
    stack_net 0
end

contract codecs_close
    inputs    abi.arg0
    outputs   none
    clobbers  abi.t0, flags
    stack_max 0
    stack_net 0
end

contract codecs_read_i16
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile, abi.lr, flags
    stack_max 1536
    stack_net 0
end

contract codecs_seek_ms
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile, abi.lr, flags
    stack_max 256
    stack_net 0
end

contract codecs_info
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.t0, flags
    stack_max 0
    stack_net 0
end

// ============================================================================
// Read-Only Tables (Emitted at END of host rodata for AArch64 +/-1 MiB adr)
// ============================================================================

region rodata, align=16
    emit ogg.rodata
    emit adpcm.rodata
    emit wavio.rodata
    emit qoa.rodata
    emit flac.rodata
    emit mp3.rodata
    emit vorbis.rodata
    emit opus_celt.rodata
    emit opus_silk.rodata
    emit opus.rodata
end

// ============================================================================
// Executable Code (Emitted at START of host text for AArch64 +/-1 MiB adr)
// ============================================================================

region text, align=16
    emit atom.text
    emit fb.text
    emit bs.text
    emit astream.text
    emit pcm.text
    emit rs.text
    emit ogg.text
    emit adpcm.text
    emit wavio.text
    emit aiff.text
    emit au.text
    emit qoa.text
    emit flac.text
    emit mp3.text
    emit vorbis.text
    emit opus_ec.text
    emit opus_celt.text
    emit opus_silk.text
    emit opus.text
    emit audio.text

    // _udivmod64(num=arg0, den=arg1) -> (quot=ret0, rem=ret1), den must be > 0
    align 16
    _udivmod64:
        do
            let num @ abi.arg0, den @ abi.arg1
            let r0 @ abi.ret0, r1 @ abi.ret1
            let t0 @ abi.t0, t1 @ abi.t1
            if_arch aarch64
                mov @t0, @num
                mov @t1, @den
                udiv @r0, @t0, @t1
                mul @r1, @r0, @t1
                sub @r1, @t0, @r1
            elseif_arch x86_64
                mov @t0, @den
                mov rax, @num
                xor rdx, rdx
                div @t0
            end
            ret
        end

    // _ensure_registry(ws=arg0) — initializes CodecRegistry with all 8 decoders once
    align 16
    _ensure_registry:
        do
            let ws @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let t0 @ abi.t0

            t0:32 = mem32[a0 + CodecWorkspace.reg_ready]
            if t0:32 ~= 0 then
                ret
            end

            frame save abi.lr, abi.s0, align 16
                ws := a0

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.dec_slots
                a2 = 16
                invoke audio.registry_init_decoders

                a0 := ws
                a0 += CodecWorkspace.ops_wav
                invoke wavio.fill_decoder_ops
                a0 := ws
                a0 += CodecWorkspace.ops_aiff
                invoke aiff.fill_decoder_ops
                a0 := ws
                a0 += CodecWorkspace.ops_au
                invoke au.fill_decoder_ops
                a0 := ws
                a0 += CodecWorkspace.ops_qoa
                invoke qoa.fill_decoder_ops
                a0 := ws
                a0 += CodecWorkspace.ops_flac
                invoke flac.fill_decoder_ops
                a0 := ws
                a0 += CodecWorkspace.ops_mp3
                invoke mp3.fill_decoder_ops
                a0 := ws
                a0 += CodecWorkspace.ops_vorbis
                invoke vorbis.fill_decoder_ops
                a0 := ws
                a0 += CodecWorkspace.ops_opus
                invoke opus.fill_decoder_ops

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_wav
                invoke audio.register_decoder

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_aiff
                invoke audio.register_decoder

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_au
                invoke audio.register_decoder

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_qoa
                invoke audio.register_decoder

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_flac
                invoke audio.register_decoder

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_mp3
                invoke audio.register_decoder

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_vorbis
                invoke audio.register_decoder

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := ws
                a1 += CodecWorkspace.ops_opus
                invoke audio.register_decoder

                t0 = 1
                mem32[ws + CodecWorkspace.reg_ready] = t0:32
            end
            ret
        end

    // codecs_probe(ws=arg0, data=arg1, len=arg2) -> CodecId (0 if unrecognized)
    // Pure read-only check; does not touch active decoder state or scratch.
    align 16
    codecs_probe:
        do
            let ws @ abi.s0, dptr @ abi.s1, dlen @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0

            if a0 == 0 then
                r0 = 0
                ret
            end
            if a1 == 0 then
                r0 = 0
                ret
            end
            if a2 <u 4 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                ws := a0
                dptr := a1
                dlen := a2
                if dlen >u 64 then
                    dlen = 64
                end

                a0 := ws
                invoke _ensure_registry

                a0 := ws
                a0 += CodecWorkspace.reg
                a1 := dptr
                a2 := dlen
                invoke audio.probe_registry
                if r0 ~= 0 then
                    r0:32 = mem32[r0 + at.DecoderOps.codec_id]
                end
            end
            ret
        end

    // codecs_open(ws=arg0, data=arg1, len=arg2) -> u32 (1 ok, 0 fail)
    align 16
    codecs_open:
        do
            let ws @ abi.s0, dptr @ abi.s1, dlen @ abi.s2, sr @ abi.s3, nch @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a0 == 0 then
                r0 = 0
                ret
            end
            if a1 == 0 then
                r0 = 0
                ret
            end
            if a2 <u 12 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(odesc: u8[audio.OpenDesc.SIZE]), align 16
                ws := a0
                dptr := a1
                dlen := a2

                a0 := ws
                invoke _ensure_registry

                t0 = 0
                mem32[ws + CodecWorkspace.active] = t0:32
                mem32[ws + CodecWorkspace.eof] = t0:32
                mem32[ws + CodecWorkspace.stereo_off] = t0:32
                mem32[ws + CodecWorkspace.stereo_len] = t0:32
                mem32[ws + CodecWorkspace.need_matrix] = t0:32
                mem32[ws + CodecWorkspace.need_resample] = t0:32

                // Initialize MemSource over full mapped buffer (zero artificial file cap)
                a0 := ws
                a0 += CodecWorkspace.mem_src
                a1 := ws
                a1 += CodecWorkspace.byte_src
                a2 := dptr
                a3 := dlen
                invoke astream.mem_source_init
                if r0 ~= at.Status.OK then
                    r0 = 0
                    goto .done
                end

                // Build OpenDesc
                addr_stack @t0, frame.odesc
                t1 := ws
                t1 += CodecWorkspace.byte_src
                mem64[t0 + audio.OpenDesc.src] = t1
                t1 := ws
                t1 += CodecWorkspace.reg
                mem64[t0 + audio.OpenDesc.reg] = t1
                t1 = 0
                mem64[t0 + audio.OpenDesc.ops_override] = t1
                movi @t1, WS_OFF_STATE
                t1 += ws
                mem64[t0 + audio.OpenDesc.state_buf] = t1
                movi @t1, WS_OFF_SCRATCH
                t1 += ws
                mem64[t0 + audio.OpenDesc.scratch + at.ScratchSlice.buf] = t1
                movi @t1, WS_SCRATCH_BYTES
                mem64[t0 + audio.OpenDesc.scratch + at.ScratchSlice.len] = t1

                a0 := ws
                a0 += CodecWorkspace.dec
                addr_stack @a1, frame.odesc
                invoke audio.open
                if r0 ~= at.Status.OK then
                    r0 = 0
                    goto .done
                end

                a0 := ws
                a0 += CodecWorkspace.dec
                a1 := ws
                a1 += CodecWorkspace.info
                invoke audio.info
                if r0 ~= at.Status.OK then
                    r0 = 0
                    goto .done
                end

                // Adversarial validation: reject sample_rate == 0 / > 384 kHz, channels == 0 / > 8
                sr:32 = mem32[ws + CodecWorkspace.info + at.StreamInfo.format + at.AudioFormat.sample_rate]
                nch:32 = mem32[ws + CodecWorkspace.info + at.StreamInfo.format + at.AudioFormat.channels]
                if sr:32 == 0 then
                    r0 = 0
                    goto .done
                end
                movi @t0, MAX_SAMPLE_RATE
                if sr:32 >u t0:32 then
                    r0 = 0
                    goto .done
                end
                if nch:32 == 0 then
                    r0 = 0
                    goto .done
                end
                if nch:32 >u MAX_CHANNELS then
                    r0 = 0
                    goto .done
                end

                // Build channel matrix if channels != 2 (downmix/upmix -> stereo)
                if nch:32 ~= 2 then
                    a0 := ws
                    a0 += CodecWorkspace.ch_matrix
                    a1:32 := nch:32
                    a2 = 2
                    invoke pcm.build_channel_matrix
                    if r0 ~= at.Status.OK then
                        r0 = 0
                        goto .done
                    end
                    t0 = 1
                    mem32[ws + CodecWorkspace.need_matrix] = t0:32
                end

                // Initialize stereo resampler if sample_rate != 48000 Hz
                movi @t0, OUT_SAMPLE_RATE
                if sr:32 ~= t0:32 then
                    a0 := ws
                    a0 += CodecWorkspace.resampler
                    a1:32 := sr:32
                    movi @a2, OUT_SAMPLE_RATE
                    a3 = 2
                    invoke rs.init
                    if r0 ~= at.Status.OK then
                        r0 = 0
                        goto .done
                    end

                    a0 := ws
                    a0 += CodecWorkspace.resampler
                    a1 := ws
                    a1 += CodecWorkspace.rs_history
                    a2 = 64
                    movi @a3, (32 << 32) | at.ResampleQuality.HIGH
                    invoke rs.configure
                    if r0 ~= at.Status.OK then
                        r0 = 0
                        goto .done
                    end
                    t0 = 1
                    mem32[ws + CodecWorkspace.need_resample] = t0:32
                    t0 = 0
                    mem32[ws + CodecWorkspace.rs_flushed] = t0:32
                end

                // Compute overflow-safe total_out_frames @ 48 kHz
                t0 = mem64[ws + CodecWorkspace.info + at.StreamInfo.total_frames]
                mem64[ws + CodecWorkspace.total_src_frames] = t0
                if t0 == 0 then
                    mem64[ws + CodecWorkspace.total_out_frames] = t0
                else
                    // out = (total_src / sr) * 48000 + ((total_src % sr) * 48000) / sr
                    // Guard against u64 overflow on crafted huge 64-bit granule_pos / ds64 headers
                    a0 := t0
                    a1:32 := sr:32
                    invoke _udivmod64
                    // r0 = quot, r1 = rem
                    movi @t1, MAX_OUT_SECS
                    if r0 >=u t1 then
                        dptr = 0
                        mem64[ws + CodecWorkspace.total_out_frames] = dptr
                    else
                        movi @t0, OUT_SAMPLE_RATE
                        r0 *= t0
                        dptr := r0        // reuse dptr for quot * 48000
                        a0 := r1
                        a0 *= t0
                        a1:32 := sr:32
                        invoke _udivmod64
                        dptr += r0
                        if dptr == 0 then
                            dptr = 1
                        end
                        mem64[ws + CodecWorkspace.total_out_frames] = dptr
                    end
                end

                mem32[ws + CodecWorkspace.src_rate] = sr:32
                mem32[ws + CodecWorkspace.src_channels] = nch:32
                t0:32 = mem32[ws + CodecWorkspace.info + at.StreamInfo.codec]
                mem32[ws + CodecWorkspace.codec_id] = t0:32
                t0 = 1
                mem32[ws + CodecWorkspace.active] = t0:32
                r0 = 1
            .done:
            end
            ret
        end

    // codecs_close(ws=arg0)
    align 16
    codecs_close:
        do
            let a0 @ abi.arg0, t0 @ abi.t0
            if a0 == 0 then
                ret
            end
            t0 = 0
            mem32[a0 + CodecWorkspace.active] = t0:32
            mem32[a0 + CodecWorkspace.eof] = t0:32
            mem32[a0 + CodecWorkspace.stereo_off] = t0:32
            mem32[a0 + CodecWorkspace.stereo_len] = t0:32
            ret
        end

    // codecs_info(ws=arg0, out_fields=arg1) -> writes [0]=codec_id, [1]=src_rate, [2]=src_ch, [3]=dur_frames
    align 16
    codecs_info:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0
            if a1 == 0 then
                ret
            end
            if a0 == 0 then
                t0 = 0
                mem64[a1] = t0
                mem64[a1 + 8] = t0
                mem64[a1 + 16] = t0
                mem64[a1 + 24] = t0
                ret
            end
            t0:32 = mem32[a0 + CodecWorkspace.codec_id]
            mem64[a1] = t0
            t0:32 = mem32[a0 + CodecWorkspace.src_rate]
            mem64[a1 + 8] = t0
            t0:32 = mem32[a0 + CodecWorkspace.src_channels]
            mem64[a1 + 16] = t0
            t0 = mem64[a0 + CodecWorkspace.total_out_frames]
            mem64[a1 + 24] = t0
            ret
        end

    // codecs_seek_ms(ws=arg0, pos_ms=arg1) -> ret0 = target 48 kHz frame (overflow-safe, clamped)
    align 16
    codecs_seek_ms:
        do
            let ws @ abi.s0, pos_ms @ abi.s1, sr @ abi.s2, src_f @ abi.s3, out_f @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a0 == 0 then
                r0 = 0
                ret
            end
            t0:32 = mem32[a0 + CodecWorkspace.active]
            if t0:32 == 0 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                ws := a0
                pos_ms := a1
                sr:32 = mem32[ws + CodecWorkspace.src_rate]
                if sr == 0 then
                    r0 = 0
                    goto .done
                end

                // Overflow-safe src_frame = (pos_ms / 1000) * sr + ((pos_ms % 1000) * sr) / 1000
                a0 := pos_ms
                movi @a1, 1000
                invoke _udivmod64
                // r0 = secs, r1 = rem_ms
                pos_ms := r0      // reuse pos_ms for secs
                out_f := r1       // reuse out_f for rem_ms

                // Guard secs * sr AND (src_f / sr) * 48000 against u64 overflow:
                // cap divisor = max(sr, 48000) so both source and 48 kHz output stay <= i64::MAX
                movi @a0, 0x7FFFFFFFFFFFFFFF
                movi @t0, OUT_SAMPLE_RATE
                a1 := sr
                if a1 <u t0 then
                    a1 := t0
                end
                invoke _udivmod64
                if pos_ms >=u r0 then
                    t0 = mem64[ws + CodecWorkspace.total_src_frames]
                    if t0 >u 0 then
                        src_f := t0
                    else
                        src_f := r0
                        src_f *= sr
                    end
                else
                    src_f := pos_ms
                    src_f *= sr
                    a0 := out_f
                    a0 *= sr
                    movi @a1, 1000
                    invoke _udivmod64
                    src_f += r0
                    t0 = mem64[ws + CodecWorkspace.total_src_frames]
                    if t0 >u 0 then
                        if src_f >u t0 then
                            src_f := t0
                        end
                    end
                end

                // Compute corresponding 48 kHz output frame position
                a0 := src_f
                a1 := sr
                invoke _udivmod64
                movi @t0, OUT_SAMPLE_RATE
                out_f := r0
                out_f *= t0
                a0 := r1
                a0 *= t0
                a1 := sr
                invoke _udivmod64
                out_f += r0
                t0 = mem64[ws + CodecWorkspace.total_out_frames]
                if t0 >u 0 then
                    if out_f >u t0 then
                        out_f := t0
                    end
                end

                // Reset staging & resampler before seeking
                t0 = 0
                mem32[ws + CodecWorkspace.stereo_off] = t0:32
                mem32[ws + CodecWorkspace.stereo_len] = t0:32
                mem32[ws + CodecWorkspace.rs_flushed] = t0:32
                mem32[ws + CodecWorkspace.eof] = t0:32

                t1:32 = mem32[ws + CodecWorkspace.need_resample]
                if t1:32 ~= 0 then
                    a0 := ws
                    a0 += CodecWorkspace.resampler
                    invoke rs.reset
                end

                // If seek landed at or past known end, mark EOF cleanly without calling decoder seek out-of-bounds
                t0 = mem64[ws + CodecWorkspace.total_src_frames]
                if t0 >u 0 then
                    if src_f >=u t0 then
                        t1 = 1
                        mem32[ws + CodecWorkspace.eof] = t1:32
                        r0 := out_f
                        goto .done
                    end
                end

                // In-bounds seek: invoke decoder & propagate failure as ~0
                a0 := ws
                a0 += CodecWorkspace.dec
                a1 := src_f
                invoke audio.seek
                if r0 ~= at.Status.OK then
                    movi @r0, 0xFFFFFFFFFFFFFFFF
                    goto .done
                end

                r0 := out_f
            .done:
            end
            ret
        end

    // codecs_read_i16(ws=arg0, dst_i16=arg1, max_frames=arg2, vol_pct=arg3) -> ret0 = 48 kHz stereo frames written
    align 16
    codecs_read_i16:
        do
            let ws @ abi.s0, dst @ abi.s1, max_f @ abi.s2, written @ abi.s3, vol_bits @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            if a0 == 0 then
                r0 = 0
                ret
            end
            if a1 == 0 then
                r0 = 0
                ret
            end
            if a2:32 == 0 then
                r0 = 0
                ret
            end
            t0:32 = mem32[a0 + CodecWorkspace.active]
            if t0:32 == 0 then
                r0 = 0
                ret
            end
            t0:32 = mem32[a0 + CodecWorkspace.eof]
            if t0:32 ~= 0 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(mdesc: u8[at.MatrixDesc.SIZE], rio: u8[at.ResampleIO.SIZE], cdesc: u8[at.ConvertDesc.SIZE], want: u64, produced: u64, src_f32: u64, vol_pct: u64, vol_f64: u64), align 16
                ws := a0
                dst := a1
                max_f:32 := a2:32
                written = 0
                t0:32 := a3:32
                if t0 >u 100 then
                    t0 = 100
                end
                mem64[stack + frame.vol_pct] = t0

                // Compute IEEE-754 f32 gain bits once for this call
                if t0 == 100 then
                    movi @vol_bits, 0x3F800000
                elseif t0 == 0 then
                    vol_bits = 0
                else
                    a0 := t0
                    invoke fb.from_u64
                    mem64[stack + frame.vol_f64] = r0
                    a0 = 100
                    invoke fb.from_u64
                    a1 := r0
                    a0 = mem64[stack + frame.vol_f64]
                    invoke fb.div
                    a0 := r0
                    invoke fb.to_f32
                    vol_bits:32 := r0:32
                end

                while written <u max_f do
                    t0 := max_f
                    t0 -= written
                    if t0 >u CHUNK_FRAMES then
                        t0 = CHUNK_FRAMES
                    end
                    mem64[stack + frame.want] = t0

                    t1:32 = mem32[ws + CodecWorkspace.need_resample]
                    if t1:32 == 0 then
                        // ---- Direct 48 kHz path ----
                        a0 := ws
                        a0 += CodecWorkspace.dec
                        movi @a1, WS_OFF_DEC_F32
                        a1 += ws
                        a2 = mem64[stack + frame.want]
                        invoke audio.read_f32
                        if r0 <=s 0 then
                            t0 = 1
                            mem32[ws + CodecWorkspace.eof] = t0:32
                            break
                        end
                        mem64[stack + frame.produced] = r0

                        t0:32 = mem32[ws + CodecWorkspace.need_matrix]
                        if t0:32 ~= 0 then
                            addr_stack @t0, frame.mdesc
                            movi @t1, WS_OFF_DEC_F32
                            t1 += ws
                            mem64[t0 + at.MatrixDesc.src] = t1
                            movi @t1, WS_OFF_OUT_F32
                            t1 += ws
                            mem64[t0 + at.MatrixDesc.dst] = t1
                            mem64[stack + frame.src_f32] = t1
                            t1 := ws
                            t1 += CodecWorkspace.ch_matrix
                            mem64[t0 + at.MatrixDesc.matrix] = t1
                            t1 = mem64[stack + frame.produced]
                            mem32[t0 + at.MatrixDesc.frames] = t1:32
                            t1:32 = mem32[ws + CodecWorkspace.src_channels]
                            mem32[t0 + at.MatrixDesc.in_ch] = t1:32
                            t1 = 2
                            mem32[t0 + at.MatrixDesc.out_ch] = t1:32
                            t1 = 0
                            mem32[t0 + at.MatrixDesc._pad] = t1:32
                            a0 := t0
                            invoke pcm.matrix_mix_f32
                        else
                            movi @t1, WS_OFF_DEC_F32
                            t1 += ws
                            mem64[stack + frame.src_f32] = t1
                        end
                    else
                        // ---- Resampled path (src_rate -> 48 kHz stereo) ----
                        t0:32 = mem32[ws + CodecWorkspace.stereo_off]
                        t1:32 = mem32[ws + CodecWorkspace.stereo_len]
                        if t0:32 >=u t1:32 then
                            // Refill stereo staging buffer
                            a0 := ws
                            a0 += CodecWorkspace.dec
                            t0:32 = mem32[ws + CodecWorkspace.need_matrix]
                            if t0:32 ~= 0 then
                                movi @a1, WS_OFF_DEC_F32
                                a1 += ws
                            else
                                movi @a1, WS_OFF_STEREO
                                a1 += ws
                            end
                            movi @a2, CHUNK_FRAMES
                            invoke audio.read_f32
                            if r0 <s 0 then
                                t0 = 1
                                mem32[ws + CodecWorkspace.eof] = t0:32
                                break
                            end
                            if r0 == 0 then
                                // Flush 16 zero stereo frames (taps/2) through 32-tap sinc resampler before EOF
                                t0:32 = mem32[ws + CodecWorkspace.rs_flushed]
                                if t0:32 ~= 0 then
                                    t0 = 1
                                    mem32[ws + CodecWorkspace.eof] = t0:32
                                    break
                                end
                                t0 = 1
                                mem32[ws + CodecWorkspace.rs_flushed] = t0:32
                                movi @a0, WS_OFF_STEREO
                                a0 += ws
                                a1 = 0
                                while a1 <u 128 do
                                    t1 = 0
                                    mem64[a0 + a1] = t1
                                    a1 += 8
                                end
                                t0 = 0
                                mem32[ws + CodecWorkspace.stereo_off] = t0:32
                                t0 = 16
                                mem32[ws + CodecWorkspace.stereo_len] = t0:32
                                goto .run_resamp
                            end
                            mem64[stack + frame.produced] = r0

                            t0:32 = mem32[ws + CodecWorkspace.need_matrix]
                            if t0:32 ~= 0 then
                                addr_stack @t0, frame.mdesc
                                movi @t1, WS_OFF_DEC_F32
                                t1 += ws
                                mem64[t0 + at.MatrixDesc.src] = t1
                                movi @t1, WS_OFF_STEREO
                                t1 += ws
                                mem64[t0 + at.MatrixDesc.dst] = t1
                                t1 := ws
                                t1 += CodecWorkspace.ch_matrix
                                mem64[t0 + at.MatrixDesc.matrix] = t1
                                t1 = mem64[stack + frame.produced]
                                mem32[t0 + at.MatrixDesc.frames] = t1:32
                                t1:32 = mem32[ws + CodecWorkspace.src_channels]
                                mem32[t0 + at.MatrixDesc.in_ch] = t1:32
                                t1 = 2
                                mem32[t0 + at.MatrixDesc.out_ch] = t1:32
                                t1 = 0
                                mem32[t0 + at.MatrixDesc._pad] = t1:32
                                a0 := t0
                                invoke pcm.matrix_mix_f32
                            end

                            t0 = 0
                            mem32[ws + CodecWorkspace.stereo_off] = t0:32
                            t1 = mem64[stack + frame.produced]
                            mem32[ws + CodecWorkspace.stereo_len] = t1:32
                        end

                        // Run resampler on staged stereo f32 frames
                    .run_resamp:
                        addr_stack @t0, frame.rio
                        t1:32 = mem32[ws + CodecWorkspace.stereo_off]
                        movi @a0, WS_OFF_STEREO
                        a0 += ws
                        a1 := t1
                        a1 <<= 3            // stereo f32 = 8 bytes/frame
                        a0 += a1
                        mem64[t0 + at.ResampleIO.src] = a0
                        movi @a1, WS_OFF_OUT_F32
                        a1 += ws
                        mem64[t0 + at.ResampleIO.dst] = a1
                        mem64[stack + frame.src_f32] = a1
                        a2:32 = mem32[ws + CodecWorkspace.stereo_len]
                        a2:32 -= t1:32
                        mem32[t0 + at.ResampleIO.src_frames] = a2:32
                        a3 = 0
                        mem32[t0 + at.ResampleIO.src_consumed] = a3:32
                        a2 = mem64[stack + frame.want]
                        mem32[t0 + at.ResampleIO.dst_cap] = a2:32
                        mem32[t0 + at.ResampleIO.dst_written] = a3:32

                        a0 := ws
                        a0 += CodecWorkspace.resampler
                        a1 := t0
                        invoke rs.process_f32

                        addr_stack @t0, frame.rio
                        t1:32 = mem32[t0 + at.ResampleIO.src_consumed]
                        a0:32 = mem32[ws + CodecWorkspace.stereo_off]
                        a0:32 += t1:32
                        mem32[ws + CodecWorkspace.stereo_off] = a0:32

                        a1:32 = mem32[t0 + at.ResampleIO.dst_written]
                        if a1:32 == 0 then
                            if t1:32 == 0 then
                                // Defensive guard against zero-progress loop
                                t0 = 1
                                mem32[ws + CodecWorkspace.eof] = t0:32
                                break
                            end
                            continue
                        end
                        mem64[stack + frame.produced] = a1
                    end

                    // Apply volume_pct (0..100) if < 100
                    t0 = mem64[stack + frame.vol_pct]
                    if t0 <u 100 then
                        a0 = mem64[stack + frame.src_f32]
                        a1 = mem64[stack + frame.produced]
                        a1 <<= 1            // stereo samples = frames * 2
                        a2:32 := vol_bits:32
                        invoke pcm.scale_f32
                    end

                    // Convert stereo f32 -> S16_LE into dst[written * 2 ..]
                    addr_stack @t0, frame.cdesc
                    t1 = mem64[stack + frame.src_f32]
                    mem64[t0 + at.ConvertDesc.src] = t1
                    t1 := written
                    t1 <<= 2                // stereo i16 = 4 bytes/frame
                    t1 += dst
                    mem64[t0 + at.ConvertDesc.dst] = t1
                    t1 = mem64[stack + frame.produced]
                    t1 <<= 1                // stereo samples = frames * 2
                    mem64[t0 + at.ConvertDesc.samples] = t1
                    t1 = at.SampleFormat.F32
                    mem32[t0 + at.ConvertDesc.src_fmt] = t1:32
                    t1 = at.SampleFormat.I16
                    mem32[t0 + at.ConvertDesc.dst_fmt] = t1:32
                    t1 = 0
                    mem32[t0 + at.ConvertDesc.dither] = t1:32
                    mem32[t0 + at.ConvertDesc._pad] = t1:32
                    mem64[t0 + at.ConvertDesc.rng_state] = t1
                    a0 := t0
                    invoke pcm.convert

                    t1 = mem64[stack + frame.produced]
                    written += t1
                end

                r0 := written
            end
            ret
        end
end
