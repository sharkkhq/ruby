// user/tests/audio_engine_host_test.asm — Freestanding Linux Host Test Suite for Multi-Codec Audio Engine
// Exercises:
//   1. Built-in polyphonic synth tracks 0..7 (PCM non-silence, 16-band spectrum, pause zeroing, resume, seek)
//   2. Multi-codec decode + channel matrix + resample to 48 kHz stereo S16_LE:
//      WAV (22050 Hz mono -> 48 kHz stereo), AU (44100 Hz stereo -> 48 kHz stereo),
//      AIFF (48000 Hz stereo), QOA (encoded -> decoded), FLAC (encoded -> decoded)
//   3. Adversarial inputs: empty, 4-byte truncated, corrupt magic, WAV sample_rate=0 / channels=0 / channels=99 /
//      data_len=0xFFFFFFFF, truncated FLAC/MP3/Ogg/Opus headers, and seek(0xFFFFFFFF) past EOF.

org 0x400000
import "std/elf64_exe.asm" as elf_exe
import "std/audio/types.asm" as at
import "std/audio/audio.asm" as audio
import "std/audio/stream.asm" as astream
import "std/audio/pcm.asm" as pcm
import "std/audio/qoa.asm" as qoa
import "std/audio/flac.asm" as flac
import "user/milotic/audio_codecs.asm" as acodecs
import "user/milotic/audio_engine.asm" as aeng
import "user/tests/host_harness.asm" as harness

emit elf_exe.wx(entry=_start, text_end=_text_end, mem_end=_mem_end)

// ============================================================================
// Helper Contracts
// ============================================================================

contract _fail_code
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile, flags
    stack_max 128
    noreturn
end

contract _sum_abs_i16
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _sum_bars
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _build_test_tone_i16
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _build_wav_mono22k
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _build_au_stereo44k
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _build_aiff_stereo48k
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

// ============================================================================
// Read-Only Data
// ============================================================================

align 16
emit acodecs.rodata
emit aeng.rodata
emit harness.rodata

    msg_synth:     byte "synth tracks 0..7 (PCM + spectrum + pause/resume/seek)"
    msg_synth_end:
    msg_wav:       byte "WAV 22050 Hz mono -> 48 kHz stereo (matrix + resample + seek + EOF)"
    msg_wav_end:
    msg_au:        byte "AU 44100 Hz stereo -> 48 kHz stereo (resample + EOF)"
    msg_au_end:
    msg_aiff:      byte "AIFF 48000 Hz stereo (direct decode + spectrum)"
    msg_aiff_end:
    msg_qoa:       byte "QOA 48000 Hz stereo (encode -> decode + EOF)"
    msg_qoa_end:
    msg_flac:      byte "FLAC 48000 Hz stereo (encode -> decode + seek + EOF)"
    msg_flac_end:
    msg_adv:       byte "adversarial inputs (empty/trunc/corrupt/bad-hdr/huge-seek)"
    msg_adv_end:
    msg_real_mus:  byte "real /Home/Music assets (MP3 44.1k, Opus 48k, Ogg Vorbis 44.1k, FLAC 48k)"
    msg_real_mus_end:
    path_mp3:      byte "assets/emerald/music/Midnight-Lofi.mp3", 0
    path_opus:     byte "assets/emerald/music/Emerald-Horizon.opus", 0
    path_ogg:      byte "assets/emerald/music/Velvet-Chords.ogg", 0
    path_flac:     byte "assets/emerald/music/Solstice-Arp.flac", 0
    msg_fail_pfx:  byte "[FAIL] audio_engine_host_test step=", 0
    msg_nl:        byte 10, 0

    // Adversarial test vectors
    adv_trunc4:    byte "RIFF"
    adv_corrupt:   byte "JUNK000000000000"
    adv_flac_tr:   byte "fLaC", 0, 0, 0, 34, 0, 0, 0, 0
    adv_mp3_tr:    byte "ID3", 3, 0, 0, 0, 0, 0, 0, 0xFF, 0xFB
    adv_ogg_tr:    byte "OggS", 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
    adv_opus_tr:   byte "OggS", 0, 2, 0, 0, 0, 0, 0, 0, "OpusHead", 1, 2

// ============================================================================
// Executable Code
// ============================================================================

align 16
emit acodecs.text
emit aeng.text
emit harness.text

    align 16
    _fail_code:
        do
            let code @ abi.s0
            let a0 @ abi.arg0
            frame save abi.lr, abi.s0, align 16
                code := a0
                addr @a0, msg_fail_pfx
                invoke harness.print_cstr
                a0 := code
                invoke harness.print_u64
                addr @a0, msg_nl
                invoke harness.print_cstr
                a0 := code
                invoke harness.exit_process
            end
        end

    // _sum_abs_i16(ptr=arg0, nsamples=arg1) -> u64 sum of |sample|
    align 16
    _sum_abs_i16:
        do
            let p @ abi.arg0, n @ abi.arg1, acc @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            acc = 0
            while n >u 0 do
                t0 = mem16[p]
                movi @t1, 32768
                if t0 >=u t1 then
                    movi @t1, 65536
                    t1 -= t0
                    t0 := t1
                end
                acc += t0
                p += 2
                n -= 1
            end
            ret
        end

    // _sum_bars(eng=arg0) -> u64 sum of bars[0..15]
    align 16
    _sum_bars:
        do
            let eng @ abi.arg0, acc @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            acc = 0
            eng += aeng.AudioEngine.bars
            t0 = 0
            while t0 <u 16 do
                t1 = mem8[eng + t0]
                acc += t1
                t0 += 1
            end
            ret
        end

    // _build_test_tone_i16(dst=arg0, nframes=arg1) — fills stereo S16_LE square/triangle tone
    align 16
    _build_test_tone_i16:
        do
            let dst @ abi.arg0, n @ abi.arg1, i @ abi.t0, s @ abi.t1
            i = 0
            while i <u n do
                // Period 64 frames (~750 Hz @ 48 kHz), amplitude +/- 12000
                s := i
                s &= 32
                if s == 0 then
                    movi @s, 12000
                else
                    movi @s, -12000
                end
                mem16[dst] = s
                mem16[dst + 2] = s
                dst += 4
                i += 1
            end
            ret
        end

    // _build_wav_mono22k(dst=arg0, rate=arg1, ch=arg2) -> total_bytes (512 frames PCM16)
    // Used for both valid 22050 Hz mono WAV and adversarial rate=0 / ch=0 / ch=99 WAVs!
    align 16
    _build_wav_mono22k:
        do
            let dst @ abi.arg0, rate @ abi.arg1, nch @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            // RIFF header (44 bytes + 1024 bytes data = 1068 bytes)
            movi @t0, 0x46464952        // "RIFF"
            mem32[dst + 0] = t0:32
            movi @t0, 1060              // chunk size = 36 + 1024
            mem32[dst + 4] = t0:32
            movi @t0, 0x45564157        // "WAVE"
            mem32[dst + 8] = t0:32
            movi @t0, 0x20746D66        // "fmt "
            mem32[dst + 12] = t0:32
            t0 = 16
            mem32[dst + 16] = t0:32
            t0 = 1                      // PCM
            mem16[dst + 20] = t0
            mem16[dst + 22] = nch       // channels
            mem32[dst + 24] = rate:32   // sample_rate
            t0 := rate
            t0 <<= 1
            mem32[dst + 28] = t0:32     // byte_rate
            t0 = 2
            mem16[dst + 32] = t0        // block_align
            t0 = 16
            mem16[dst + 34] = t0        // bits_per_sample
            movi @t0, 0x61746164        // "data"
            mem32[dst + 36] = t0:32
            movi @t0, 1024              // 512 mono i16 samples
            mem32[dst + 40] = t0:32

            dst += 44
            t0 = 0
            while t0 <u 512 do
                t1 := t0
                t1 &= 16
                if t1 == 0 then
                    movi @t1, 14000
                else
                    movi @t1, -14000
                end
                mem16[dst + t0 * 2] = t1
                t0 += 1
            end
            movi @r0, 1068
            ret
        end

    // _build_au_stereo44k(dst=arg0) -> total_bytes (24B header + 2048B = 2072B, 512 stereo frames @ 44100 Hz)
    align 16
    _build_au_stereo44k:
        do
            let dst @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            // Big-endian Sun/NeXT ".snd" header
            movi @t0, 0x646E732E        // ".snd" in memory bytes
            mem32[dst + 0] = t0:32
            movi @t0, 0x18000000        // data_offset = 24 BE
            mem32[dst + 4] = t0:32
            movi @t0, 0x00080000        // data_size = 2048 BE (0x00000800)
            mem32[dst + 8] = t0:32
            movi @t0, 0x03000000        // encoding = 3 (PCM16 BE)
            mem32[dst + 12] = t0:32
            movi @t0, 0x44AC0000        // sample_rate = 44100 = 0x0000AC44 BE
            mem32[dst + 16] = t0:32
            movi @t0, 0x02000000        // channels = 2 BE
            mem32[dst + 20] = t0:32

            dst += 24
            t0 = 0
            while t0 <u 512 do
                t1 := t0
                t1 &= 16
                if t1 == 0 then
                    movi @t1, 0x0030    // 0x3000 BE (+12288)
                else
                    movi @t1, 0x00D0    // 0xD000 BE (-12288)
                end
                mem16[dst] = t1
                mem16[dst + 2] = t1
                dst += 4
                t0 += 1
            end
            movi @r0, 2072
            ret
        end

    // _build_aiff_stereo48k(dst=arg0) -> total_bytes (54B header + 2048B = 2102B, 512 stereo frames @ 48000 Hz)
    align 16
    _build_aiff_stereo48k:
        do
            let dst @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            // FORM (12) + COMM (26) + SSND (16 + 2048) = 2102 bytes; FORM size = 2094 = 0x0000082E
            movi @t0, 0x4D524F46        // "FORM"
            mem32[dst + 0] = t0:32
            movi @t0, 0x2E080000        // 2094 BE
            mem32[dst + 4] = t0:32
            movi @t0, 0x46464941        // "AIFF"
            mem32[dst + 8] = t0:32

            // COMM chunk (size = 18 = 0x00000012 BE)
            movi @t0, 0x4D4D4F43        // "COMM"
            mem32[dst + 12] = t0:32
            movi @t0, 0x12000000        // 18 BE
            mem32[dst + 16] = t0:32
            movi @t0, 0x0200            // channels = 2 BE
            mem16[dst + 20] = t0
            movi @t0, 0x00020000        // numSampleFrames = 512 = 0x00000200 BE
            mem32[dst + 22] = t0:32
            movi @t0, 0x1000            // sampleSize = 16 BE
            mem16[dst + 26] = t0
            // 80-bit IEEE extended 48000.0 = 40 0E BB 80 00 00 00 00 00 00
            movi @t0, 0x80BB0E40
            mem32[dst + 28] = t0:32
            t0 = 0
            mem32[dst + 32] = t0:32
            mem16[dst + 36] = t0

            // SSND chunk (size = 2056 = 8 + 2048 = 0x00000808 BE)
            movi @t0, 0x444E5353        // "SSND"
            mem32[dst + 38] = t0:32
            movi @t0, 0x08080000        // 2056 BE
            mem32[dst + 42] = t0:32
            t0 = 0
            mem32[dst + 46] = t0:32     // offset = 0
            mem32[dst + 50] = t0:32     // blockSize = 0

            dst += 54
            t0 = 0
            while t0 <u 512 do
                t1 := t0
                t1 &= 16
                if t1 == 0 then
                    movi @t1, 0x0030    // +12288 BE
                else
                    movi @t1, 0x00D0    // -12288 BE
                end
                mem16[dst] = t1
                mem16[dst + 2] = t1
                dst += 4
                t0 += 1
            end
            movi @r0, 2102
            ret
        end

    align 16
    _start:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            let sv0 @ abi.s0, sv1 @ abi.s1

            frame save abi.lr, abi.s0, abi.s1, locals(reg: at.CodecRegistry, enc_slots: u64[4], eops_qoa: at.EncoderOps, eops_flac: at.EncoderOps, ecfg: at.EncoderConfig, edesc: audio.EncodeOpenDesc, msink: at.MemSink, sink: at.ByteSink, enc: at.AudioEncoder), align 16

                // ============================================================
                // TEST 1: Built-in Synth Tracks 0..7 + Pause/Resume/Seek
                // ============================================================
                addr @a0, eng
                invoke aeng.init

                sv0 = 0
                while sv0 <u 8 do
                    addr @a0, eng
                    a1 := sv0
                    a2 = 0
                    invoke aeng.play_synth
                    if r0 == 0 then
                        a0 = 10
                        invoke _fail_code
                    end

                    addr @t0, eng
                    t1:32 = mem32[t0 + aeng.AudioEngine.src_rate]
                    movi @a0, 48000
                    if t1:32 ~= a0:32 then
                        a0 = 11
                        invoke _fail_code
                    end
                    t1:32 = mem32[t0 + aeng.AudioEngine.src_channels]
                    if t1:32 ~= 2 then
                        a0 = 12
                        invoke _fail_code
                    end

                    addr @a0, eng
                    addr @a1, pcm_out
                    movi @a2, 1024
                    invoke aeng.render_frames

                    addr @a0, pcm_out
                    movi @a1, 2048
                    invoke _sum_abs_i16
                    movi @t0, 50000
                    if r0 <u t0 then
                        a0 = 13
                        invoke _fail_code
                    end

                    addr @a0, eng
                    invoke _sum_bars
                    if r0 == 0 then
                        a0 = 14
                        invoke _fail_code
                    end

                    sv0 += 1
                end

                // Pause -> playing == 0 & bars zeroed
                addr @a0, eng
                invoke aeng.pause
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 ~= 0 then
                    a0 = 15
                    invoke _fail_code
                end
                addr @a0, eng
                invoke _sum_bars
                if r0 ~= 0 then
                    a0 = 16
                    invoke _fail_code
                end

                // Resume -> playing == 1
                addr @a0, eng
                invoke aeng.resume
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 ~= 1 then
                    a0 = 17
                    invoke _fail_code
                end

                // Seek to 5000 ms -> pos_frames == 240000
                addr @a0, eng
                movi @a1, 5000
                invoke aeng.seek_ms
                addr @t0, eng
                t1 = mem64[t0 + aeng.AudioEngine.pos_frames]
                movi @a0, 240000
                if t1 ~= a0 then
                    a0 = 18
                    invoke _fail_code
                end

                addr @a0, eng
                invoke aeng.stop

                addr @a0, msg_synth
                movi @a1, msg_synth_end - msg_synth
                invoke harness.report_pass

                // ============================================================
                // TEST 2a: WAV 22050 Hz mono -> 48 kHz stereo (matrix + resample + seek + EOF)
                // ============================================================
                addr @a0, file_buf
                movi @a1, 22050
                a2 = 1
                invoke _build_wav_mono22k
                sv0 := r0

                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 1 then
                    a0 = 20
                    invoke _fail_code
                end

                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.codec_id]
                if t1:32 ~= at.CodecId.WAV then
                    a0 = 21
                    invoke _fail_code
                end
                t1:32 = mem32[t0 + aeng.AudioEngine.src_rate]
                movi @a0, 22050
                if t1:32 ~= a0:32 then
                    a0 = 22
                    invoke _fail_code
                end
                t1:32 = mem32[t0 + aeng.AudioEngine.src_channels]
                if t1:32 ~= 1 then
                    a0 = 23
                    invoke _fail_code
                end

                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames

                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 50000
                if r0 <u t0 then
                    a0 = 24
                    invoke _fail_code
                end
                addr @a0, eng
                invoke _sum_bars
                if r0 == 0 then
                    a0 = 25
                    invoke _fail_code
                end

                // Seek to 5 ms (240 frames @ 48 kHz) -> resample.reset -> non-silent
                addr @a0, eng
                a1 = 5
                invoke aeng.seek_ms
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 256
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 512
                invoke _sum_abs_i16
                movi @t0, 20000
                if r0 <u t0 then
                    a0 = 26
                    invoke _fail_code
                end

                // Render past EOF -> playing == 0 & 0-tail
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 2048
                invoke aeng.render_frames
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 ~= 0 then
                    a0 = 27
                    invoke _fail_code
                end
                // Last 64 samples of 2048-frame buffer must be 0-tail
                addr @a0, pcm_out
                movi @t0, 3968 * 2
                a0 += t0
                a1 = 128
                invoke _sum_abs_i16
                if r0 ~= 0 then
                    a0 = 28
                    invoke _fail_code
                end

                addr @a0, msg_wav
                movi @a1, msg_wav_end - msg_wav
                invoke harness.report_pass

                // ============================================================
                // TEST 2b: AU 44100 Hz stereo -> 48 kHz stereo
                // ============================================================
                addr @a0, file_buf
                invoke _build_au_stereo44k
                sv0 := r0

                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 1 then
                    a0 = 30
                    invoke _fail_code
                end
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.codec_id]
                if t1:32 ~= at.CodecId.AU then
                    a0 = 31
                    invoke _fail_code
                end
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 50000
                if r0 <u t0 then
                    a0 = 32
                    invoke _fail_code
                end
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 1024
                invoke aeng.render_frames
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 ~= 0 then
                    a0 = 33
                    invoke _fail_code
                end

                addr @a0, msg_au
                movi @a1, msg_au_end - msg_au
                invoke harness.report_pass

                // ============================================================
                // TEST 2c: AIFF 48000 Hz stereo
                // ============================================================
                addr @a0, file_buf
                invoke _build_aiff_stereo48k
                sv0 := r0

                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 1 then
                    a0 = 40
                    invoke _fail_code
                end
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.codec_id]
                if t1:32 ~= at.CodecId.AIFF then
                    a0 = 41
                    invoke _fail_code
                end
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 50000
                if r0 <u t0 then
                    a0 = 42
                    invoke _fail_code
                end

                addr @a0, msg_aiff
                movi @a1, msg_aiff_end - msg_aiff
                invoke harness.report_pass

                // ============================================================
                // Prepare QOA & FLAC Encoders for Tests 2d & 2e
                // ============================================================
                addr @a0, tone_in
                movi @a1, 512
                invoke _build_test_tone_i16

                addr_stack @a0, frame.reg
                addr_stack @a1, frame.enc_slots
                a2 = 4
                invoke audio.registry_init_encoders

                addr_stack @a0, frame.eops_qoa
                invoke qoa.fill_encoder_ops
                addr_stack @a0, frame.eops_flac
                invoke flac.fill_encoder_ops

                addr_stack @a0, frame.reg
                addr_stack @a1, frame.eops_qoa
                invoke audio.register_encoder
                addr_stack @a0, frame.reg
                addr_stack @a1, frame.eops_flac
                invoke audio.register_encoder

                // ============================================================
                // TEST 2d: QOA 48000 Hz stereo (encode -> decode + EOF)
                // ============================================================
                addr_stack @a0, frame.msink
                addr_stack @a1, frame.sink
                addr @a2, file_buf
                movi @a3, 65536
                invoke astream.mem_sink_init

                addr_stack @a0, frame.ecfg
                movi @a1, 48000
                a2 = 2
                a3 = at.SampleFormat.I16
                invoke pcm.format_init
                t0 = at.CodecId.QOA
                mem32[stack + frame.ecfg + at.EncoderConfig.codec] = t0:32
                t0 = 0
                mem32[stack + frame.ecfg + at.EncoderConfig.flags] = t0:32

                addr_stack @t0, frame.sink
                mem64[stack + frame.edesc + audio.EncodeOpenDesc.sink] = t0
                addr_stack @t0, frame.reg
                mem64[stack + frame.edesc + audio.EncodeOpenDesc.reg] = t0
                t0 = 0
                mem64[stack + frame.edesc + audio.EncodeOpenDesc.ops_override] = t0
                addr @t0, enc_state
                mem64[stack + frame.edesc + audio.EncodeOpenDesc.state_buf] = t0
                addr_stack @t0, frame.ecfg
                mem64[stack + frame.edesc + audio.EncodeOpenDesc.cfg] = t0
                addr @t0, enc_scratch
                mem64[stack + frame.edesc + audio.EncodeOpenDesc.scratch + at.ScratchSlice.buf] = t0
                movi @t0, 524288
                mem64[stack + frame.edesc + audio.EncodeOpenDesc.scratch + at.ScratchSlice.len] = t0

                addr_stack @a0, frame.enc
                addr_stack @a1, frame.edesc
                invoke audio.encode_open
                if r0 ~= at.Status.OK then
                    a0 = 50
                    invoke _fail_code
                end
                addr_stack @a0, frame.enc
                addr @a1, tone_in
                movi @a2, 512
                invoke audio.encode_i16
                movi @t0, 512
                if r0 ~= t0 then
                    a0 = 51
                    invoke _fail_code
                end
                addr_stack @a0, frame.enc
                invoke audio.encode_finish
                if r0 ~= at.Status.OK then
                    a0 = 52
                    invoke _fail_code
                end
                sv0 = mem64[stack + frame.msink + at.MemSink.written]

                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 1 then
                    a0 = 53
                    invoke _fail_code
                end
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.codec_id]
                if t1:32 ~= at.CodecId.QOA then
                    a0 = 54
                    invoke _fail_code
                end
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 50000
                if r0 <u t0 then
                    a0 = 55
                    invoke _fail_code
                end
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 ~= 0 then
                    a0 = 56
                    invoke _fail_code
                end

                addr @a0, msg_qoa
                movi @a1, msg_qoa_end - msg_qoa
                invoke harness.report_pass

                // ============================================================
                // TEST 2e: FLAC 48000 Hz stereo (encode -> decode + seek + EOF)
                // ============================================================
                addr_stack @a0, frame.msink
                addr_stack @a1, frame.sink
                addr @a2, file_buf
                movi @a3, 65536
                invoke astream.mem_sink_init

                addr_stack @a0, frame.ecfg
                movi @a1, 48000
                a2 = 2
                a3 = at.SampleFormat.I16
                invoke pcm.format_init
                t0 = at.CodecId.FLAC
                mem32[stack + frame.ecfg + at.EncoderConfig.codec] = t0:32
                t0 = 0
                mem32[stack + frame.ecfg + at.EncoderConfig.flags] = t0:32

                addr_stack @a0, frame.enc
                addr_stack @a1, frame.edesc
                invoke audio.encode_open
                if r0 ~= at.Status.OK then
                    a0 = 60
                    invoke _fail_code
                end
                addr_stack @a0, frame.enc
                addr @a1, tone_in
                movi @a2, 512
                invoke audio.encode_i16
                movi @t0, 512
                if r0 ~= t0 then
                    a0 = 61
                    invoke _fail_code
                end
                addr_stack @a0, frame.enc
                invoke audio.encode_finish
                if r0 ~= at.Status.OK then
                    a0 = 62
                    invoke _fail_code
                end
                sv0 = mem64[stack + frame.msink + at.MemSink.written]

                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 1 then
                    a0 = 63
                    invoke _fail_code
                end
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.codec_id]
                if t1:32 ~= at.CodecId.FLAC then
                    a0 = 64
                    invoke _fail_code
                end
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 50000
                if r0 <u t0 then
                    a0 = 65
                    invoke _fail_code
                end
                // Seek back to 0 and decode again
                addr @a0, eng
                a1 = 0
                invoke aeng.seek_ms
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 256
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 512
                invoke _sum_abs_i16
                movi @t0, 20000
                if r0 <u t0 then
                    a0 = 66
                    invoke _fail_code
                end
                // Seek past EOF (0xFFFFFFFF ms) -> must clamp cleanly, stop with 0-tail!
                addr @a0, eng
                movi @a1, 0xFFFFFFFF
                invoke aeng.seek_ms
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 128
                invoke aeng.render_frames
                addr @t0, eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 ~= 0 then
                    a0 = 67
                    invoke _fail_code
                end
                addr @a0, pcm_out
                movi @a1, 256
                invoke _sum_abs_i16
                if r0 ~= 0 then
                    a0 = 68
                    invoke _fail_code
                end

                addr @a0, msg_flac
                movi @a1, msg_flac_end - msg_flac
                invoke harness.report_pass

                // ============================================================
                // TEST 3: Adversarial & Malformed Inputs (all must fail cleanly!)
                // ============================================================
                // 3a. Empty buffer (0 B)
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, adv_corrupt
                a3 = 0
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 70
                    invoke _fail_code
                end

                // 3b. 4-byte truncated buffer
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, adv_trunc4
                a3 = 4
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 71
                    invoke _fail_code
                end

                // 3c. Corrupt magic
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, adv_corrupt
                a3 = 16
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 72
                    invoke _fail_code
                end

                // 3d. WAV with sample_rate = 0
                addr @a0, file_buf
                a1 = 0
                a2 = 1
                invoke _build_wav_mono22k
                sv0 := r0
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 73
                    invoke _fail_code
                end

                // 3e. WAV with channels = 0
                addr @a0, file_buf
                movi @a1, 48000
                a2 = 0
                invoke _build_wav_mono22k
                sv0 := r0
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 74
                    invoke _fail_code
                end

                // 3f. WAV with channels = 99 (> 8)
                addr @a0, file_buf
                movi @a1, 48000
                a2 = 99
                invoke _build_wav_mono22k
                sv0 := r0
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 75
                    invoke _fail_code
                end

                // 3g. WAV with data_len = 0xFFFFFFFF (bounded decode must not crash/loop!)
                addr @a0, file_buf
                movi @a1, 48000
                a2 = 1
                invoke _build_wav_mono22k
                sv0 := r0
                addr @t0, file_buf
                movi @t1, 0xFFFFFFFF
                mem32[t0 + 40] = t1:32
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, file_buf
                a3 := sv0
                invoke aeng.open_file
                if r0 == 1 then
                    // If decoder clamped data chunk to file length, rendering past actual file must hit EOF cleanly
                    addr @a0, eng
                    addr @a1, pcm_out
                    movi @a2, 2048
                    invoke aeng.render_frames
                    addr @t0, eng
                    t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                    if t1:32 ~= 0 then
                        a0 = 76
                        invoke _fail_code
                    end
                end

                // 3h. Truncated FLAC header
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, adv_flac_tr
                a3 = 12
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 77
                    invoke _fail_code
                end

                // 3i. Truncated MP3 header
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, adv_mp3_tr
                a3 = 12
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 78
                    invoke _fail_code
                end

                // 3j. Truncated Ogg/Vorbis header
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, adv_ogg_tr
                a3 = 16
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 79
                    invoke _fail_code
                end

                // 3k. Truncated Opus header
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, adv_opus_tr
                a3 = 22
                invoke aeng.open_file
                if r0 ~= 0 then
                    a0 = 80
                    invoke _fail_code
                end

                addr @a0, msg_adv
                movi @a1, msg_adv_end - msg_adv
                invoke harness.report_pass

                // ============================================================
                // TEST 4: Real /Home/Music assets (MP3, Opus, Ogg Vorbis, FLAC)
                // ============================================================
                // 4a. Midnight-Lofi.mp3 (44.1 kHz stereo MP3 -> 48 kHz resampled)
                addr @a0, path_mp3
                addr @a1, real_buf
                movi @a2, 2097152
                invoke harness.read_entire_file
                if r0 <=s 0 then
                    a0 = 81
                    invoke _fail_code
                end
                a3 := r0
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, real_buf
                invoke aeng.open_file
                if r0 == 0 then
                    a0 = 82
                    invoke _fail_code
                end
                addr @a0, eng
                movi @a1, 5000
                invoke aeng.seek_ms
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 10000
                if r0 <u t0 then
                    a0 = 83
                    invoke _fail_code
                end

                // 4b. Emerald-Horizon.opus (48 kHz stereo Ogg Opus)
                addr @a0, path_opus
                addr @a1, real_buf
                movi @a2, 2097152
                invoke harness.read_entire_file
                if r0 <=s 0 then
                    a0 = 84
                    invoke _fail_code
                end
                a3 := r0
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, real_buf
                invoke aeng.open_file
                if r0 == 0 then
                    a0 = 85
                    invoke _fail_code
                end
                addr @a0, eng
                movi @a1, 5000
                invoke aeng.seek_ms
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 10000
                if r0 <u t0 then
                    a0 = 86
                    invoke _fail_code
                end

                // 4c. Velvet-Chords.ogg (44.1 kHz stereo Ogg Vorbis -> 48 kHz resampled)
                addr @a0, path_ogg
                addr @a1, real_buf
                movi @a2, 2097152
                invoke harness.read_entire_file
                if r0 <=s 0 then
                    a0 = 87
                    invoke _fail_code
                end
                a3 := r0
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, real_buf
                invoke aeng.open_file
                if r0 == 0 then
                    a0 = 88
                    invoke _fail_code
                end
                addr @a0, eng
                movi @a1, 5000
                invoke aeng.seek_ms
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 10000
                if r0 <u t0 then
                    a0 = 89
                    invoke _fail_code
                end

                // 4d. Solstice-Arp.flac (48 kHz stereo lossless FLAC)
                addr @a0, path_flac
                addr @a1, real_buf
                movi @a2, 2097152
                invoke harness.read_entire_file
                if r0 <=s 0 then
                    a0 = 90
                    invoke _fail_code
                end
                a3 := r0
                addr @a0, eng
                addr @a1, codec_ws
                addr @a2, real_buf
                invoke aeng.open_file
                if r0 == 0 then
                    a0 = 91
                    invoke _fail_code
                end
                addr @a0, eng
                movi @a1, 5000
                invoke aeng.seek_ms
                addr @a0, eng
                addr @a1, pcm_out
                movi @a2, 512
                invoke aeng.render_frames
                addr @a0, pcm_out
                movi @a1, 1024
                invoke _sum_abs_i16
                movi @t0, 10000
                if r0 <u t0 then
                    a0 = 92
                    invoke _fail_code
                end

                addr @a0, msg_real_mus
                movi @a1, msg_real_mus_end - msg_real_mus
                invoke harness.report_pass

                a0 = 0
                invoke harness.exit_process
            end
        end

_text_end:

// ============================================================================
// BSS Test Buffers (Host Test Only; milotic.exe allocates CodecWorkspace lazily!)
// ============================================================================

region bss_data, nobits, align=0x1000
    eng:         reserve u8[aeng.AudioEngine.SIZE]
    codec_ws:    reserve u8[acodecs.WORKSPACE_BYTES]
    file_buf:    reserve u8[65536]
    tone_in:     reserve u8[2048]
    pcm_out:     reserve u8[8192]
    enc_state:   reserve u8[4096]
    enc_scratch: reserve u8[524288]
    real_buf:    reserve u8[2097152]
_mem_end:
end
emit bss_data
