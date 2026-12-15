// user/drivers/audio/host_test.asm — Deterministic Native Host Test Suite for AUD1 & audio_core.asm
// Exercises:
//   Suite 1: AUD1 wire & audio_core struct size proofs (AudReq, AudResp, AudRingHeader, StreamSlot, HdaWidget, HdaPathResult)
//   Suite 2: Lock-free PCM ring wraparound across 16368 frames + hostile write_idx=0xFFFFFFFF clamping (no OOB read!)
//   Suite 3: Multi-stream i32 -> i16 saturation (+32767 / -32768 clamping without wrap, 3-stream exact sum)
//   Suite 4: Perceptual quadratic master volume (0%, 50%, 100%) & mute flag
//   Suite 5: Idle drain detection (returns 1 with frames, 0 when drained + underruns incremented -> 0% idle CPU)
//   Suite 6: HDA widget graph BFS (QEMU hda-duplex, Realtek ALC256 DAC->Mixer->Pin, malicious cyclic graph)
//   Suite 7: 3D constant-power panning (hard-left, center ~0.7071, hard-right, non-unit basis clamp, diagonal power)
//   Suite 8: 3D distance rolloff (inverse/linear/exponential 1m>2m>4m>10m, zero-dist safety, extreme +/-20,000m)
//   Suite 9: Per-bus volume & mute isolation (SFX muted while Music plays, smooth unmute, 0% idle mute)
//   Suite 10: Occlusion damping + 1-pole LPF attenuation + Doppler pitch shift (approach/recede/Mach-1) + clip clamp
//   Suite 11: Multi-voice 64-bit accumulation clipping prevention (16x +32767 and 16x -32768 zero wraparound)
//   Suite 12: Lock-free SPSC VoiceCmdRing wraparound, full-ring rejection, u32 wrap, hostile write_idx=0xFFFFFFFF
//
// Cross-OS standalone executable (zero libc, zero linker).

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
    import "std/abi/darwin.asm" as dsys
else
    org 0x400000
    import "std/elf64_exe.asm" as elf_exe
end

import "std/mem.asm" as mem
import "user/lib/audio_messages.asm" as aud
import "user/drivers/audio/audio_core.asm" as core
import "user/drivers/audio/atomic_ops.asm" as atom
import "user/drivers/audio/spatial_mixer.asm" as smix

if_arch x86
    bits 64
end

// Compile-time struct size proofs (Suite 1 + Spatial Mixer)
assert aud.AudReq.SIZE == 32
assert aud.AudResp.SIZE == 48
assert aud.AudStateResp.SIZE == 48
assert aud.AudOpenResp.SIZE == 48
assert aud.AudRingHeader.SIZE == 64
assert core.StreamSlot.SIZE == 32
assert core.HdaWidget.SIZE == 24
assert core.HdaPathResult.SIZE == 16
assert smix.Vec3Q16.SIZE == 12
assert smix.AudioListener.SIZE == 64
assert smix.AudioBus.SIZE == 8
assert smix.SpatialVoice.SIZE == 128
assert smix.VoiceCmd.SIZE == 64
assert smix.VoiceCmdRing.SIZE == 128
assert smix.VoiceCmdRing.write_idx == 0
assert smix.VoiceCmdRing.read_idx == 64
assert smix.SpatialMixer.SIZE == 272

struct TestArena, layout=c
    ring0:       u8[aud.AUD_RING_VMO_BYTES]      // +0x00000 (64 KiB)
    ring1:       u8[aud.AUD_RING_VMO_BYTES]      // +0x10000 (64 KiB)
    ring2:       u8[aud.AUD_RING_VMO_BYTES]      // +0x20000 (64 KiB)
    out_pcm:     u8[aud.AUD_PERIOD_BYTES]        // +0x30000 (4 KiB)
    streams:     u8[256]                         // +0x31000 (8 * 32B StreamSlot)
    widgets:     u8[1536]                        // +0x31100 (64 * 24B HdaWidget)
    hda_path:    u8[core.HdaPathResult.SIZE]     // +0x31700 (16B HdaPathResult)
    fail_buf:    u8[16]                          // +0x31710
    mixer:       u8[smix.SpatialMixer.SIZE]      // +0x31720 (272 B)
    voices:      u8[2048]                        // +0x31830 (16 * 128B SpatialVoice)
    cmds:        u8[2048]                        // +0x32030 (32 * 64B VoiceCmd)
    pcm_dc:      u8[128]                         // 64 mono S16_LE frames
    pcm_nyq:     u8[128]                         // 64 mono S16_LE frames (+16000/-16000)
    pcm_ramp:    u8[128]                         // 64 mono S16_LE frames (0, 500, 1000, ...)
    pcm_pos_max: u8[64]                          // 32 mono S16_LE frames (+32767)
    pcm_neg_max: u8[64]                          // 32 mono S16_LE frames (-32768)
    pcm_short:   u8[16]                          // 4 valid frames + 4 sentinel frames
    pcm_zero:    u8[128]                         // 64 silent frames
    tmp_cmd:     u8[smix.VoiceCmd.SIZE]          // 64 B
    tmp_lis:     u8[smix.AudioListener.SIZE]     // 64 B
    tmp_v0:      u8[16]                          // Vec3Q16 (12B + 4B pad)
    tmp_v1:      u8[16]                          // Vec3Q16
    tmp_v2:      u8[16]                          // Vec3Q16
end

BSS_SIZE     = TestArena.SIZE
MSG_PASS_LEN = 146
MSG_FAIL_LEN = 31

if_abi darwin_a64
ehdr:
    emit mo_exe.hdr_minimal_bss(entry=_start, base=ehdr, text_end=text_end, file_end=file_end, bss_size=BSS_SIZE, uuid0=0x31647561, uuid1=0x74736f68, uuid2=0x74736574, uuid3=0x30303031)
else
ehdr:
    emit elf_exe.wx(entry=_start, text_end=file_end, mem_end=file_end + BSS_SIZE)
end

contract host_write
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract host_exit
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
    noreturn
end

contract fail_step
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.s0, abi.lr, flags
    stack_max 64
    stack_net 0
    noreturn
end

contract ring_write_frame
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   none
    clobbers  abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract run_spatial_tests_7_9
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 2048
    stack_net 0
end

contract run_spatial_tests_10_12
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 2048
    stack_net 0
end

contract run_all_tests
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 2304
    stack_net 0
end

align 4
_start:
if_arch aarch64
    bl run_all_tests
    bl host_exit
else
    and rsp, -16
    call run_all_tests
    mov rdi, rax
    call host_exit
end

align 4
host_write:
if_abi darwin_a64
    mov x16, dsys.SYS_WRITE
    svc 0x80
    ret
elseif_arch aarch64
    mov x8, 64
    svc 0
    ret
else
    mov eax, 1
    syscall
    ret
end

align 4
host_exit:
if_abi darwin_a64
    mov x16, dsys.SYS_EXIT
    svc 0x80
    ret
elseif_arch aarch64
    mov x8, 94
    svc 0
    ret
else
    mov eax, 231
    syscall
    ret
end

// fail_step(arg0=u32 step_id 0..999)
align 4
fail_step:
    do
        let code_s @ abi.s0
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, align 16
            code_s := a0
            a0 = 2
            addr @a1, msg_fail
            a2 = MSG_FAIL_LEN
            invoke host_write

            addr @a1, bss_base
            movi @t0, TestArena.fail_buf
            a1 += t0
            // Format 3-digit decimal step code without div/rem
            t0 := code_s
            t1 = 0
            while t0 >=u 100 do
                t0 -= 100
                t1 += 1
            end
            t1 += 48
            mem8[a1 + 0] = t1
            t1 = 0
            while t0 >=u 10 do
                t0 -= 10
                t1 += 1
            end
            t1 += 48
            mem8[a1 + 1] = t1
            t0 += 48
            mem8[a1 + 2] = t0
            t0 = 10
            mem8[a1 + 3] = t0

            a0 = 2
            a2 = 4
            invoke host_write

            a0 = 1
            invoke host_exit
        end
        ret
    end

// ring_write_frame(arg0=ring_va, arg1=slot_idx, arg2=left_i16, arg3=right_i16)
align 4
ring_write_frame:
    do
        let rva @ abi.arg0, sidx @ abi.arg1, lval @ abi.arg2, rval @ abi.arg3
        let t0 @ abi.t0, t1 @ abi.t1
        t0 := sidx
        t0 <<= 2
        t0 += aud.AUD_RING_HEADER_BYTES
        t0 += rva
        mem16[t0 + 0] = lval
        mem16[t0 + 2] = rval
        ret
    end

align 4
run_all_tests:
    do
        let arena @ abi.s0, r0_p @ abi.s1, r1_p @ abi.s2, out_p @ abi.s3, st_p @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
            addr @arena, bss_base
            r0_p := arena
            r1_p := arena
            movi @t0, TestArena.ring1
            r1_p += t0
            out_p := arena
            movi @t0, TestArena.out_pcm
            out_p += t0
            st_p := arena
            movi @t0, TestArena.streams
            st_p += t0

            // ================================================================
            // Suite 1: Runtime Struct Size & Constant Sanity
            // ================================================================
            t0 = aud.AudReq.SIZE
            if t0 ~= 32 then
                a0 = 101
                invoke fail_step
            end
            t0 = aud.AudResp.SIZE
            if t0 ~= 48 then
                a0 = 102
                invoke fail_step
            end
            t0 = aud.AudRingHeader.SIZE
            if t0 ~= 64 then
                a0 = 103
                invoke fail_step
            end

            // ================================================================
            // Suite 2: Ring Wraparound + Hostile write_idx=0xFFFFFFFF Clamping
            // ================================================================
            // 2a. Hostile write_idx = 0xFFFFFFFF with server_read_idx = 0 -> clamps to 16368!
            movi @t0, 0xffffffff
            mem32[r0_p + aud.AudRingHeader.write_idx] = t0:32
            a0 := r0_p
            a1 = 0
            movi @a2, aud.AUD_RING_CAP_FRAMES
            invoke core.ring_avail_frames
            movi @t0, aud.AUD_RING_CAP_FRAMES
            if r0 ~= t0 then
                a0 = 201
                invoke fail_step
            end

            // 2b. Ring wraparound across 16368 boundary:
            // Set stream 0 server read_idx = 16360, client write_idx = 16376 (16 frames: slots 16360..16367 and 0..7)
            a0 := st_p
            a1 = 256
            invoke mem.zero
            t0 = 1
            mem32[st_p + core.StreamSlot.active] = t0:32
            mem64[st_p + core.StreamSlot.ring_va] = r0_p
            movi @t0, 16360
            mem32[st_p + core.StreamSlot.read_idx] = t0:32
            movi @t0, 16376
            mem32[r0_p + aud.AudRingHeader.write_idx] = t0:32

            // Write distinct stereo samples into pre-wrap slot 16360 and post-wrap slot 0 (frame 8)
            a0 := r0_p
            movi @a1, 16360
            movi @a2, 1234
            movi @a3, 0xfb2e                            // -1234 as u16
            invoke ring_write_frame

            a0 := r0_p
            a1 = 0                                      // wrapped frame 8 (16368 % 16368 == 0)
            movi @a2, 5678
            movi @a3, 0xe9d2                            // -5678 as u16
            invoke ring_write_frame

            a0 := st_p
            a1 = 1
            a2 := out_p
            a3 = 16
            a4 = 100
            a5 = 0
            invoke core.mix_period
            if r0 ~= 1 then
                a0 = 202
                invoke fail_step
            end

            // Verify frame 0 output == (+1234, -1234)
            t0 = mem16[out_p + 0]
            if t0 ~= 1234 then
                a0 = 203
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            movi @t1, 0xfb2e
            if t0 ~= t1 then
                a0 = 204
                invoke fail_step
            end

            // Verify wrapped frame 8 output == (+5678, -5678)
            t0 = mem16[out_p + 32]
            movi @t1, 5678
            if t0 ~= t1 then
                a0 = 205
                invoke fail_step
            end
            t0 = mem16[out_p + 34]
            movi @t1, 0xe9d2
            if t0 ~= t1 then
                a0 = 206
                invoke fail_step
            end

            // Verify read_idx advanced to 16376 both in StreamSlot and shared header
            t0:32 = mem32[st_p + core.StreamSlot.read_idx]
            movi @t1, 16376
            if t0 ~= t1 then
                a0 = 207
                invoke fail_step
            end
            t0:32 = mem32[r0_p + aud.AudRingHeader.read_idx]
            if t0 ~= t1 then
                a0 = 208
                invoke fail_step
            end

            // 2c. Mix with hostile write_idx = 0xFFFFFFFF (must not crash or read OOB!)
            movi @t0, 0xffffffff
            mem32[r0_p + aud.AudRingHeader.write_idx] = t0:32
            a0 := st_p
            a1 = 1
            a2 := out_p
            a3 = 64
            a4 = 100
            a5 = 0
            invoke core.mix_period
            if r0 ~= 1 then
                a0 = 209
                invoke fail_step
            end

            // ================================================================
            // Suite 3: Multi-Stream i32 -> i16 Saturation & Exact Sum
            // ================================================================
            a0 := st_p
            a1 = 256
            invoke mem.zero

            // Stream 0: active, read_idx=0, write_idx=4
            t0 = 1
            mem32[st_p + 0 + core.StreamSlot.active] = t0:32
            mem64[st_p + 0 + core.StreamSlot.ring_va] = r0_p
            t0 = 4
            mem32[r0_p + aud.AudRingHeader.write_idx] = t0:32

            // Stream 1: active, read_idx=0, write_idx=4
            t0 = 1
            mem32[st_p + 32 + core.StreamSlot.active] = t0:32
            mem64[st_p + 32 + core.StreamSlot.ring_va] = r1_p
            t0 = 4
            mem32[r1_p + aud.AudRingHeader.write_idx] = t0:32

            // Stream 2: active, read_idx=0, write_idx=4
            t1 := arena
            movi @t0, TestArena.ring2
            t1 += t0
            t0 = 1
            mem32[st_p + 64 + core.StreamSlot.active] = t0:32
            mem64[st_p + 64 + core.StreamSlot.ring_va] = t1
            t0 = 4
            mem32[t1 + aud.AudRingHeader.write_idx] = t0:32

            // Frame 0: +25000 + +25000 + 0 -> +50000 -> saturates to +32767 (0x7FFF)
            //          -25000 + -25000 + 0 -> -50000 -> saturates to -32768 (0x8000)
            a0 := r0_p
            a1 = 0
            movi @a2, 25000
            movi @a3, 0x9e58                            // -25000 as u16
            invoke ring_write_frame

            a0 := r1_p
            a1 = 0
            movi @a2, 25000
            movi @a3, 0x9e58
            invoke ring_write_frame

            a0 := arena
            movi @t0, TestArena.ring2
            a0 += t0
            a1 = 0
            a2 = 0
            a3 = 0
            invoke ring_write_frame

            // Frame 1: +10000 + (-4000) + (+2000) = +8000 (both channels)
            a0 := r0_p
            a1 = 1
            movi @a2, 10000
            movi @a3, 10000
            invoke ring_write_frame

            a0 := r1_p
            a1 = 1
            movi @a2, 0xf060                            // -4000 as u16
            movi @a3, 0xf060
            invoke ring_write_frame

            a0 := arena
            movi @t0, TestArena.ring2
            a0 += t0
            a1 = 1
            movi @a2, 2000
            movi @a3, 2000
            invoke ring_write_frame

            a0 := st_p
            a1 = 3
            a2 := out_p
            a3 = 4
            a4 = 100
            a5 = 0
            invoke core.mix_period
            if r0 ~= 1 then
                a0 = 301
                invoke fail_step
            end

            // Frame 0 L == +32767 (0x7FFF), R == -32768 (0x8000)
            t0 = mem16[out_p + 0]
            movi @t1, 0x7fff
            if t0 ~= t1 then
                a0 = 302
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            movi @t1, 0x8000
            if t0 ~= t1 then
                a0 = 303
                invoke fail_step
            end

            // Frame 1 L == 8000, R == 8000
            t0 = mem16[out_p + 4]
            movi @t1, 8000
            if t0 ~= t1 then
                a0 = 304
                invoke fail_step
            end
            t0 = mem16[out_p + 6]
            if t0 ~= t1 then
                a0 = 305
                invoke fail_step
            end

            // ================================================================
            // Suite 4: Perceptual Master Volume (0%, 50%, 100%) & Mute Flag
            // ================================================================
            // 4a. gain_q16 curve check
            a0 = 0
            a1 = 0
            invoke core.gain_q16
            if r0 ~= 0 then
                a0 = 401
                invoke fail_step
            end

            a0 = 50
            a1 = 0
            invoke core.gain_q16
            movi @t0, 16384                             // 50*50*65536/10000 = 16384 (0.25x = -12 dB)
            if r0 ~= t0 then
                a0 = 402
                invoke fail_step
            end

            a0 = 100
            a1 = 0
            invoke core.gain_q16
            movi @t0, 65536
            if r0 ~= t0 then
                a0 = 403
                invoke fail_step
            end

            a0 = 100
            a1 = 1                                      // muted=1 -> 0
            invoke core.gain_q16
            if r0 ~= 0 then
                a0 = 404
                invoke fail_step
            end

            // 4b. Mix sample +20000 at 50% volume -> +5000
            a0 := st_p
            a1 = 256
            invoke mem.zero
            t0 = 1
            mem32[st_p + core.StreamSlot.active] = t0:32
            mem64[st_p + core.StreamSlot.ring_va] = r0_p
            t0 = 1
            mem32[r0_p + aud.AudRingHeader.write_idx] = t0:32
            a0 := r0_p
            a1 = 0
            movi @a2, 20000
            movi @a3, 20000
            invoke ring_write_frame

            a0 := st_p
            a1 = 1
            a2 := out_p
            a3 = 1
            a4 = 50
            a5 = 0
            invoke core.mix_period
            t0 = mem16[out_p + 0]
            movi @t1, 5000
            if t0 ~= t1 then
                a0 = 405
                invoke fail_step
            end

            // 4c. Mix sample +20000 at 100% volume with muted=1 -> 0
            t0 = 0
            mem32[st_p + core.StreamSlot.read_idx] = t0:32
            a0 := st_p
            a1 = 1
            a2 := out_p
            a3 = 1
            a4 = 100
            a5 = 1
            invoke core.mix_period
            t0 = mem16[out_p + 0]
            if t0 ~= 0 then
                a0 = 406
                invoke fail_step
            end

            // ================================================================
            // Suite 5: Idle Drain Detection (0% Idle CPU Trigger!)
            // ================================================================
            // Stream 0 has read_idx == 1 == write_idx (drained!), underruns = 0
            t0 = 0
            mem32[r0_p + aud.AudRingHeader.underruns] = t0:32
            a0 := st_p
            a1 = 1
            a2 := out_p
            a3 = 32
            a4 = 100
            a5 = 0
            invoke core.mix_period
            if r0 ~= 0 then
                a0 = 501
                invoke fail_step
            end
            t0:32 = mem32[r0_p + aud.AudRingHeader.underruns]
            if t0 ~= 1 then
                a0 = 502
                invoke fail_step
            end

            // ================================================================
            // Suite 6: HDA Widget Graph BFS (QEMU, ALC256, Malicious Cycle)
            // ================================================================
            // Use r0_p as widgets ptr, r1_p as path result ptr
            r0_p := arena
            movi @t0, TestArena.widgets
            r0_p += t0
            r1_p := arena
            movi @t0, TestArena.hda_path
            r1_p += t0

            // 6a. QEMU hda-duplex: DAC (0x02) <- Pin (0x03, OUT_CAP, conn=0 Jack)
            a0 := r0_p
            a1 = 1536
            invoke mem.zero
            // Widget 0: DAC NID=0x02
            t0 = 0x02
            mem8[r0_p + 0 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_AUDIO_OUT
            mem8[r0_p + 0 + core.HdaWidget.wtype] = t0
            // Widget 1: Pin NID=0x03, conn=[0x02]
            t0 = 0x03
            mem8[r0_p + 24 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_PIN
            mem8[r0_p + 24 + core.HdaWidget.wtype] = t0
            t0 = 1
            mem8[r0_p + 24 + core.HdaWidget.conn_count] = t0
            t0 = 0                                      // Jack
            mem8[r0_p + 24 + core.HdaWidget.pin_conn] = t0
            t0 = core.HDA_PIN_CAP_OUT
            mem32[r0_p + 24 + core.HdaWidget.pin_caps] = t0:32
            t0 = 0x02
            mem8[r0_p + 24 + core.HdaWidget.conns] = t0

            a0 := r0_p
            a1 = 2
            a2 := r1_p
            invoke core.hda_find_output_path
            if r0 ~= 1 then
                a0 = 601
                invoke fail_step
            end
            t0:32 = mem32[r1_p + core.HdaPathResult.path_len]
            if t0 ~= 2 then
                a0 = 602
                invoke fail_step
            end
            t0 = mem8[r1_p + core.HdaPathResult.nids + 0]
            if t0 ~= 0x02 then
                a0 = 603
                invoke fail_step
            end
            t0 = mem8[r1_p + core.HdaPathResult.nids + 1]
            if t0 ~= 0x03 then
                a0 = 604
                invoke fail_step
            end

            // 6b. Realtek ALC256: DAC (0x02) <- Mixer (0x0C) <- Pin (0x14, Fixed)
            //     Plus disconnected Pin (0x12, pin_conn=1 No-Physical) listed FIRST (must be skipped!)
            a0 := r0_p
            a1 = 1536
            invoke mem.zero
            // Widget 0: Disconnected Pin NID=0x12 (pin_conn = 1 -> MUST skip!)
            t0 = 0x12
            mem8[r0_p + 0 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_PIN
            mem8[r0_p + 0 + core.HdaWidget.wtype] = t0
            t0 = 1
            mem8[r0_p + 0 + core.HdaWidget.conn_count] = t0
            t0 = core.HDA_PIN_CONN_NONE
            mem8[r0_p + 0 + core.HdaWidget.pin_conn] = t0
            t0 = core.HDA_PIN_CAP_OUT
            mem32[r0_p + 0 + core.HdaWidget.pin_caps] = t0:32
            t0 = 0x02
            mem8[r0_p + 0 + core.HdaWidget.conns] = t0
            // Widget 1: DAC NID=0x02
            t0 = 0x02
            mem8[r0_p + 24 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_AUDIO_OUT
            mem8[r0_p + 24 + core.HdaWidget.wtype] = t0
            // Widget 2: Mixer NID=0x0C, conn=[0x02]
            t0 = 0x0c
            mem8[r0_p + 48 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_MIXER
            mem8[r0_p + 48 + core.HdaWidget.wtype] = t0
            t0 = 1
            mem8[r0_p + 48 + core.HdaWidget.conn_count] = t0
            t0 = 0x02
            mem8[r0_p + 48 + core.HdaWidget.conns] = t0
            // Widget 3: Speaker Pin NID=0x14, pin_conn=2 (Fixed), conn=[0x0C]
            t0 = 0x14
            mem8[r0_p + 72 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_PIN
            mem8[r0_p + 72 + core.HdaWidget.wtype] = t0
            t0 = 1
            mem8[r0_p + 72 + core.HdaWidget.conn_count] = t0
            t0 = 2                                      // Fixed internal speaker
            mem8[r0_p + 72 + core.HdaWidget.pin_conn] = t0
            t0 = core.HDA_PIN_CAP_OUT
            mem32[r0_p + 72 + core.HdaWidget.pin_caps] = t0:32
            t0 = 0x0c
            mem8[r0_p + 72 + core.HdaWidget.conns] = t0

            a0 := r0_p
            a1 = 4
            a2 := r1_p
            invoke core.hda_find_output_path
            if r0 ~= 1 then
                a0 = 605
                invoke fail_step
            end
            t0:32 = mem32[r1_p + core.HdaPathResult.path_len]
            if t0 ~= 3 then
                a0 = 606
                invoke fail_step
            end
            t0 = mem8[r1_p + core.HdaPathResult.nids + 0]
            if t0 ~= 0x02 then
                a0 = 607
                invoke fail_step
            end
            t0 = mem8[r1_p + core.HdaPathResult.nids + 1]
            if t0 ~= 0x0c then
                a0 = 608
                invoke fail_step
            end
            t0 = mem8[r1_p + core.HdaPathResult.nids + 2]
            if t0 ~= 0x14 then
                a0 = 609
                invoke fail_step
            end

            // 6c. Malicious Cyclic Widget Graph: Pin(0x10) -> Mixer(0x11) -> Selector(0x12) -> Mixer(0x11)
            //     Must terminate immediately with found == 0 (zero hang!)
            a0 := r0_p
            a1 = 1536
            invoke mem.zero
            // Widget 0: Pin 0x10 -> [0x11]
            t0 = 0x10
            mem8[r0_p + 0 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_PIN
            mem8[r0_p + 0 + core.HdaWidget.wtype] = t0
            t0 = 1
            mem8[r0_p + 0 + core.HdaWidget.conn_count] = t0
            t0 = 0
            mem8[r0_p + 0 + core.HdaWidget.pin_conn] = t0
            t0 = core.HDA_PIN_CAP_OUT
            mem32[r0_p + 0 + core.HdaWidget.pin_caps] = t0:32
            t0 = 0x11
            mem8[r0_p + 0 + core.HdaWidget.conns] = t0
            // Widget 1: Mixer 0x11 -> [0x12]
            t0 = 0x11
            mem8[r0_p + 24 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_MIXER
            mem8[r0_p + 24 + core.HdaWidget.wtype] = t0
            t0 = 1
            mem8[r0_p + 24 + core.HdaWidget.conn_count] = t0
            t0 = 0x12
            mem8[r0_p + 24 + core.HdaWidget.conns] = t0
            // Widget 2: Selector 0x12 -> [0x11] (CYCLE!)
            t0 = 0x12
            mem8[r0_p + 48 + core.HdaWidget.nid] = t0
            t0 = core.HDA_WTYPE_SELECTOR
            mem8[r0_p + 48 + core.HdaWidget.wtype] = t0
            t0 = 1
            mem8[r0_p + 48 + core.HdaWidget.conn_count] = t0
            t0 = 0x11
            mem8[r0_p + 48 + core.HdaWidget.conns] = t0

            a0 := r0_p
            a1 = 3
            a2 := r1_p
            invoke core.hda_find_output_path
            if r0 ~= 0 then
                a0 = 610
                invoke fail_step
            end
            t0:32 = mem32[r1_p + core.HdaPathResult.found]
            if t0 ~= 0 then
                a0 = 611
                invoke fail_step
            end

            // ================================================================
            // Suites 7-12: 3D Spatializer & Lock-Free SPSC Ring-Buffer Mixer
            // ================================================================
            a0 := arena
            invoke run_spatial_tests_7_9
            a0 := arena
            invoke run_spatial_tests_10_12

            // All 12 suites passed!
            a0 = 1
            addr @a1, msg_pass
            a2 = MSG_PASS_LEN
            invoke host_write
            r0 = 0
        end
        ret
    end

// ============================================================================
// Suites 7-9: Constant-Power Panning, Distance Rolloff, Per-Bus Volume & Mute
// ============================================================================
align 4
run_spatial_tests_7_9:
    do
        let arena @ abi.s0, mix_p @ abi.s1, out_p @ abi.s2, cmd_p @ abi.s3, dc_p @ abi.s4, idx @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(m1: u64, m2: u64, m4: u64, m10: u64), align 16
            arena := a0
            mix_p := arena
            movi @t0, TestArena.mixer
            mix_p += t0
            out_p := arena
            movi @t0, TestArena.out_pcm
            out_p += t0
            cmd_p := arena
            movi @t0, TestArena.tmp_cmd
            cmd_p += t0
            dc_p := arena
            movi @t0, TestArena.pcm_dc
            dc_p += t0

            // Populate pcm_dc with 64 frames of +20000 (0x4E20)
            idx = 0
            while idx <u 64 do
                t0 := idx
                t0 <<= 1
                t0 += dc_p
                movi @t1, 20000
                mem16[t0] = t1
                idx += 1
            end

            // ================================================================
            // Suite 7: Constant-Power Panning (Hard-Left, Center, Hard-Right, Non-Unit Basis)
            // ================================================================
            // 7a. Direct spatial_pan_gains unit proofs
            movi @a0, -65536
            invoke smix.spatial_pan_gains
            movi @t0, 65536
            if r0 ~= t0 then
                a0 = 701
                invoke fail_step
            end
            if r1 ~= 0 then
                a0 = 702
                invoke fail_step
            end

            a0 = 0
            invoke smix.spatial_pan_gains
            movi @t0, 46341                             // round(cos(pi/4)*65536) = 46341
            if r0 ~= t0 then
                a0 = 703
                invoke fail_step
            end
            if r1 ~= t0 then
                a0 = 704
                invoke fail_step
            end

            movi @a0, 65536
            invoke smix.spatial_pan_gains
            if r0 ~= 0 then
                a0 = 705
                invoke fail_step
            end
            movi @t0, 65536
            if r1 ~= t0 then
                a0 = 706
                invoke fail_step
            end

            // Out-of-bounds pan clamp safety (+200000 -> (0, 65536), -200000 -> (65536, 0))
            movi @a0, 200000
            invoke smix.spatial_pan_gains
            if r0 ~= 0 then
                a0 = 707
                invoke fail_step
            end
            movi @t0, 65536
            if r1 ~= t0 then
                a0 = 708
                invoke fail_step
            end

            // Initialize mixer: 16 voices, 32-slot SPSC ring
            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 32
            invoke smix.spatial_mixer_init
            if r0 ~= 1 then
                a0 = 709
                invoke fail_step
            end

            // 7b. Hard-left PCM: voice at (-1m, 0, 0), DC +20000 -> (20000, 0)
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.target_idx] = t0:32
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = dc_p
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_SPATIAL | smix.VOICE_FLAG_LOOP
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            movi @t0, -65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            if r0 ~= 1 then
                a0 = 710
                invoke fail_step
            end
            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            if r0 ~= 1 then
                a0 = 711
                invoke fail_step
            end
            t0 = mem16[out_p + 0]
            movi @t1, 20000
            if t0 ~= t1 then
                a0 = 712
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            if t0 ~= 0 then
                a0 = 713
                invoke fail_step
            end

            // 7c. Center PCM: voice at (0, 0, -1m) -> (~14142, ~14142)
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            movi @t0, -65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            movi @t1, 14142                             // (20000 * 46341) >> 16 = 14142
            if t0 ~= t1 then
                a0 = 714
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            if t0 ~= t1 then
                a0 = 715
                invoke fail_step
            end

            // 7d. Hard-right PCM: voice at (+1m, 0, 0) -> (0, 20000)
            movi @t0, 65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            if t0 ~= 0 then
                a0 = 716
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            movi @t1, 20000
            if t0 ~= t1 then
                a0 = 717
                invoke fail_step
            end

            // 7e. Diagonal (+1m, 0, -1m): constant-power out_l^2 + out_r^2 ~= 20000^2 (within 1%), out_r > out_l > 0
            movi @t0, 65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            movi @t0, -65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            // ref_dist = 2m so atten = 1.0 at sqrt(2)m
            movi @t0, 131072
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            t1 = mem16[out_p + 2]
            if t0 == 0 then
                a0 = 718
                invoke fail_step
            end
            if t1 <=u t0 then
                a0 = 719
                invoke fail_step
            end
            // Power sum t0^2 + t1^2 must lie in [396000000, 404000000] (+/- 1% of 400,000,000)
            a0 := t0
            a0 *= t0
            a1 := t1
            a1 *= t1
            a0 += a1
            movi @t0, 396000000
            if a0 <u t0 then
                a0 = 720
                invoke fail_step
            end
            movi @t0, 404000000
            if a0 >u t0 then
                a0 = 721
                invoke fail_step
            end

            // 7f. Non-unit listener.right = (+10.0, 0, 0) must clamp cleanly to hard-right (0, 20000)
            movi @t0, 655360                            // 10.0 in Q16.16 (non-unit!)
            mem32[mix_p + smix.SpatialMixer.listener + smix.AudioListener.right + smix.Vec3Q16.x] = t0:32
            movi @t0, 65536
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            if t0 ~= 0 then
                a0 = 722
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            movi @t1, 20000
            if t0 ~= t1 then
                a0 = 723
                invoke fail_step
            end
            // Restore unit listener.right = (+1.0, 0, 0)
            movi @t0, 65536
            mem32[mix_p + smix.SpatialMixer.listener + smix.AudioListener.right + smix.Vec3Q16.x] = t0:32

            // ================================================================
            // Suite 8: Distance Rolloff (Inverse, Linear, Exponential, Zero-Dist, +/-20,000m)
            // ================================================================
            // 8a. Inverse rolloff monotonicity across 1m, 2m, 4m, 10m (center ahead along -Z)
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = dc_p
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_SPATIAL | smix.VOICE_FLAG_LOOP
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32 // ref = 1m
            movi @t0, 6553600                           // max = 100m
            mem32[cmd_p + smix.VoiceCmd.param_b] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.param_c] = t0:32 // factor = 1.0
            t0 = smix.ROLLOFF_INVERSE
            mem32[cmd_p + smix.VoiceCmd.rolloff_mode] = t0:32

            // 1m -> 14142
            movi @t0, -65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m1] = t0

            // 2m -> 7071
            movi @t0, -131072
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m2] = t0

            // 4m -> 3535
            movi @t0, -262144
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m4] = t0

            // 10m -> 1414
            movi @t0, -655360
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m10] = t0

            // Verify strict inverse monotonicity: 1m (14142) > 2m (7071) > 4m (3535) > 10m (1414) > 0
            t0 = mem64[stack + frame.m1]
            t1 = mem64[stack + frame.m2]
            if t0 <=u t1 then
                a0 = 751
                invoke fail_step
            end
            t0 = mem64[stack + frame.m4]
            if t1 <=u t0 then
                a0 = 752
                invoke fail_step
            end
            t1 = mem64[stack + frame.m10]
            if t0 <=u t1 then
                a0 = 753
                invoke fail_step
            end
            if t1 == 0 then
                a0 = 754
                invoke fail_step
            end
            movi @t0, 7070                              // ((20000 * ((32768 * 46341) >> 16)) >> 16) = 7070
            t1 = mem64[stack + frame.m2]
            if t1 ~= t0 then
                a0 = 755
                invoke fail_step
            end

            // 8b. Linear rolloff (ref=1m, max=10m): strict 1m > 2m > 4m > 10m == 0
            t0 = smix.ROLLOFF_LINEAR
            mem32[cmd_p + smix.VoiceCmd.rolloff_mode] = t0:32
            movi @t0, 655360                            // max = 10m
            mem32[cmd_p + smix.VoiceCmd.param_b] = t0:32

            movi @t0, -65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m1] = t0

            movi @t0, -131072
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m2] = t0

            movi @t0, -262144
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m4] = t0

            movi @t0, -655360
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            mem64[stack + frame.m10] = t0

            t0 = mem64[stack + frame.m1]
            t1 = mem64[stack + frame.m2]
            if t0 <=u t1 then
                a0 = 756
                invoke fail_step
            end
            t0 = mem64[stack + frame.m4]
            if t1 <=u t0 then
                a0 = 757
                invoke fail_step
            end
            t1 = mem64[stack + frame.m10]
            if t0 <=u t1 then
                a0 = 758
                invoke fail_step
            end
            if t1 ~= 0 then
                a0 = 759
                invoke fail_step
            end

            // 8c. Exponential rolloff exact check at 2m (0.5x) and 4m (0.25x)
            movi @a0, 131072                            // 2m
            movi @a1, 65536                             // ref=1m
            movi @a2, 6553600                           // max=100m
            a3 = smix.ROLLOFF_EXPONENTIAL
            movi @a4, 65536                             // rf=1.0
            invoke smix.spatial_rolloff_q16
            movi @t0, 32768
            if r0 ~= t0 then
                a0 = 760
                invoke fail_step
            end

            // 8d. Zero-distance safety: source == listener == (0,0,0) -> center (14142, 14142), zero div-by-zero!
            t0 = smix.ROLLOFF_INVERSE
            mem32[cmd_p + smix.VoiceCmd.rolloff_mode] = t0:32
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.y] = t0:32
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.z] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            movi @t1, 14142
            if t0 ~= t1 then
                a0 = 761
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            if t0 ~= t1 then
                a0 = 762
                invoke fail_step
            end

            // 8e. Extreme +/-20,000m overflow safety:
            //     listener = (-20000m, 0, 0), source = (+20000m, 0, 0) -> dist = 40000m = 2,621,440,000 (> i32::MAX!)
            a0 := arena
            movi @t0, TestArena.tmp_v0
            a0 += t0
            a1 := arena
            movi @t0, TestArena.tmp_v1
            a1 += t0
            movi @t0, 1310720000                        // +20,000 m in Q16.16
            mem32[a0 + smix.Vec3Q16.x] = t0:32
            t1 = 0
            mem32[a0 + smix.Vec3Q16.y] = t1:32
            mem32[a0 + smix.Vec3Q16.z] = t1:32
            movi @t0, -1310720000                       // -20,000 m in Q16.16
            mem32[a1 + smix.Vec3Q16.x] = t0:32
            mem32[a1 + smix.Vec3Q16.y] = t1:32
            mem32[a1 + smix.Vec3Q16.z] = t1:32
            invoke smix.spatial_distance_q16
            movi @t0, 2621440000                        // exact 40,000 m in Q16.16!
            if r0 ~= t0 then
                a0 = 763
                invoke fail_step
            end

            // Render actual PCM at +/-20,000m (must NOT overflow, hard-right quiet output!)
            movi @t0, -1310720000
            mem32[mix_p + smix.SpatialMixer.listener + smix.AudioListener.pos + smix.Vec3Q16.x] = t0:32
            movi @t0, 1310720000
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 2
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            if t0 ~= 0 then                             // hard-right -> L == 0
                a0 = 764
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            if t0 >u 10 then                            // attenuated by 1/40000 -> quiet (<= 10)
                a0 = 765
                invoke fail_step
            end

            // ================================================================
            // Suite 9: Per-Bus Volume & Mute Isolation (SFX Muted While Music Plays)
            // ================================================================
            // Re-init clean mixer
            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 32
            invoke smix.spatial_mixer_init

            // Bus 0 (Music) = 0.5x (32768), unmuted; Bus 1 (SFX) = 1.0x (65536), MUTED!
            a0 := mix_p
            a1 = 0
            movi @a2, 32768
            a3 = 0
            invoke smix.spatial_mixer_set_bus

            a0 := mix_p
            a1 = 1
            movi @a2, 65536
            a3 = 1
            invoke smix.spatial_mixer_set_bus

            // Voice 0 on Bus 0 (Music, non-spatial, DC +20000 * 0.5x = +10000)
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.target_idx] = t0:32
            mem32[cmd_p + smix.VoiceCmd.bus_id] = t0:32
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = dc_p
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_LOOP
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            // Voice 1 on Bus 1 (SFX, non-spatial, DC +20000, bus MUTED -> must contribute 0!)
            t0 = 1
            mem32[cmd_p + smix.VoiceCmd.target_idx] = t0:32
            mem32[cmd_p + smix.VoiceCmd.bus_id] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := mix_p
            a1 := out_p
            a2 = 16
            invoke smix.spatial_mixer_process
            if r0 ~= 1 then
                a0 = 801
                invoke fail_step
            end
            t0 = mem16[out_p + 0]
            movi @t1, 10000                             // ONLY Music (20000 * 0.5)
            if t0 ~= t1 then
                a0 = 802
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            if t0 ~= t1 then
                a0 = 803
                invoke fail_step
            end

            // Unmute Bus 1 via CMD_SET_BUS -> next block ramps up, following block hits steady 30000!
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_SET_BUS
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 = 1
            mem32[cmd_p + smix.VoiceCmd.target_idx] = t0:32
            movi @t0, 65536
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            // Block 1: anti-zipper ramp from 10000 -> 30000
            a0 := mix_p
            a1 := out_p
            a2 = 16
            invoke smix.spatial_mixer_process
            // Block 2: steady state == 30000 (10000 Music + 20000 SFX)
            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 0]
            movi @t1, 30000
            if t0 ~= t1 then
                a0 = 804
                invoke fail_step
            end

            // Mute BOTH buses -> output 0 and returns 0 (0% idle CPU!)
            a0 := mix_p
            a1 = 0
            movi @a2, 32768
            a3 = 1
            invoke smix.spatial_mixer_set_bus
            a0 := mix_p
            a1 = 1
            movi @a2, 65536
            a3 = 1
            invoke smix.spatial_mixer_set_bus
            // First block ramps down to 0, second block is completely silent -> returns 0!
            a0 := mix_p
            a1 := out_p
            a2 = 16
            invoke smix.spatial_mixer_process
            a0 := mix_p
            a1 := out_p
            a2 = 16
            invoke smix.spatial_mixer_process
            if r0 ~= 0 then
                a0 = 805
                invoke fail_step
            end
            t0 = mem16[out_p + 0]
            if t0 ~= 0 then
                a0 = 806
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suites 10-12: Occlusion/LPF/Doppler, 16-Voice Clipping, Lock-Free SPSC Ring
// ============================================================================
align 4
run_spatial_tests_10_12:
    do
        let arena @ abi.s0, mix_p @ abi.s1, out_p @ abi.s2, cmd_p @ abi.s3, sv_p @ abi.s4, idx @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(occ_dc: u64, occ_nyq: u64, dop_app: u64, dop_rec: u64), align 16
            arena := a0
            mix_p := arena
            movi @t0, TestArena.mixer
            mix_p += t0
            out_p := arena
            movi @t0, TestArena.out_pcm
            out_p += t0
            cmd_p := arena
            movi @t0, TestArena.tmp_cmd
            cmd_p += t0

            // Prepare PCM buffers:
            //   pcm_dc:      64 frames of +16000
            //   pcm_nyq:     64 frames alternating +16000, -16000 (Nyquist 24 kHz!)
            //   pcm_ramp:    64 frames of 0, 500, 1000, 1500, ...
            //   pcm_pos_max: 32 frames of +32767
            //   pcm_neg_max: 32 frames of -32768
            //   pcm_short:   4 frames of +12000 followed by 4 sentinel frames of +32767
            idx = 0
            while idx <u 64 do
                // pcm_dc
                t0 := arena
                movi @t1, TestArena.pcm_dc
                t0 += t1
                t1 := idx
                t1 <<= 1
                t0 += t1
                movi @a0, 16000
                mem16[t0] = a0

                // pcm_nyq
                t0 := arena
                movi @t1, TestArena.pcm_nyq
                t0 += t1
                t1 := idx
                t1 <<= 1
                t0 += t1
                t1 := idx
                t1 &= 1
                if t1 == 0 then
                    movi @a0, 16000
                else
                    movi @a0, 0xc180                    // -16000 as u16
                end
                mem16[t0] = a0

                // pcm_ramp: idx * 500
                t0 := arena
                movi @t1, TestArena.pcm_ramp
                t0 += t1
                t1 := idx
                t1 <<= 1
                t0 += t1
                a0 := idx
                movi @a1, 500
                a0 *= a1
                mem16[t0] = a0

                // pcm_zero
                t0 := arena
                movi @t1, TestArena.pcm_zero
                t0 += t1
                t1 := idx
                t1 <<= 1
                t0 += t1
                a0 = 0
                mem16[t0] = a0

                idx += 1
            end

            idx = 0
            while idx <u 32 do
                t0 := arena
                movi @t1, TestArena.pcm_pos_max
                t0 += t1
                t1 := idx
                t1 <<= 1
                t0 += t1
                movi @a0, 0x7fff
                mem16[t0] = a0

                t0 := arena
                movi @t1, TestArena.pcm_neg_max
                t0 += t1
                t1 := idx
                t1 <<= 1
                t0 += t1
                movi @a0, 0x8000
                mem16[t0] = a0
                idx += 1
            end

            t0 := arena
            movi @t1, TestArena.pcm_short
            t0 += t1
            movi @a0, 12000
            mem16[t0 + 0] = a0
            mem16[t0 + 2] = a0
            mem16[t0 + 4] = a0
            mem16[t0 + 6] = a0
            movi @a0, 0x7fff                            // sentinel after frame_count=4!
            mem16[t0 + 8] = a0
            mem16[t0 + 10] = a0
            mem16[t0 + 12] = a0
            mem16[t0 + 14] = a0

            // ================================================================
            // Suite 10: Occlusion Damping + 1-Pole LPF + Doppler Pitch + Clip End Guard
            // ================================================================
            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 32
            invoke smix.spatial_mixer_init

            // 10a. Unoccluded Nyquist: frame 32 == +16000
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 := arena
            movi @t1, TestArena.pcm_nyq
            t0 += t1
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_LOOP
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            a0 := mix_p
            a1 := out_p
            a2 = 64
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 128]                     // frame 32 L (even -> +16000)
            movi @t1, 16000
            if t0 ~= t1 then
                a0 = 851
                invoke fail_step
            end

            // 10b. Fully occluded DC (+16000, occ=65536): settles near +3900 (~0.25x = -12 dB gain damping)
            t0 := arena
            movi @t1, TestArena.pcm_dc
            t0 += t1
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_SET_OCCLUSION
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := mix_p
            a1 := out_p
            a2 = 64
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 252]                     // frame 63 L
            mem64[stack + frame.occ_dc] = t0
            // Must be damped significantly below 16000 (in [3500, 4100])
            movi @t1, 3500
            if t0 <u t1 then
                a0 = 852
                invoke fail_step
            end
            movi @t1, 4100
            if t0 >u t1 then
                a0 = 853
                invoke fail_step
            end

            // 10c. Fully occluded Nyquist (+16000/-16000, occ=65536): 1-pole LPF crushes HF far below occluded DC!
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 := arena
            movi @t1, TestArena.pcm_nyq
            t0 += t1
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_LOOP
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_SET_OCCLUSION
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := mix_p
            a1 := out_p
            a2 = 64
            invoke smix.spatial_mixer_process
            // Frame 62 (even, +16000 input): signed magnitude must be < 300 (>10x quieter than occluded DC!)
            t0 = smem16[out_p + 248]
            if t0 <s 0 then
                t0 = -t0
            end
            mem64[stack + frame.occ_nyq] = t0
            if t0 >=u 300 then
                a0 = 854
                invoke fail_step
            end

            // 10d. Anti-DC-limit-cycle buzz: swap voice 0 to silent PCM with occ=65536 -> lpf_state_l snaps to exact 0!
            sv_p := arena
            movi @t0, TestArena.voices
            sv_p += t0
            t0 := arena
            movi @t1, TestArena.pcm_zero
            t0 += t1
            mem64[sv_p + smix.SpatialVoice.pcm_ptr] = t0
            // Render 128 silent frames (2 chunks) so LPF decays and snaps to exact 0
            a0 := mix_p
            a1 := out_p
            a2 = 128
            invoke smix.spatial_mixer_process
            t0 = mem64[sv_p + smix.SpatialVoice.lpf_state_l]
            if t0 ~= 0 then
                a0 = 855
                invoke fail_step
            end

            // 10e. Doppler pitch unit proofs: approaching > 1.0, receding < 1.0, Mach-1 clamps to 4.0x (262144)
            // tmp_v0 = src_vel, tmp_v1 = lis_vel (0), tmp_v2 = dir (+1, 0, 0)
            a0 := arena
            movi @t0, TestArena.tmp_v0
            a0 += t0
            a1 := arena
            movi @t0, TestArena.tmp_v1
            a1 += t0
            a2 := arena
            movi @t0, TestArena.tmp_v2
            a2 += t0
            t0 = 0
            mem32[a0 + smix.Vec3Q16.y] = t0:32
            mem32[a0 + smix.Vec3Q16.z] = t0:32
            mem32[a1 + smix.Vec3Q16.x] = t0:32
            mem32[a1 + smix.Vec3Q16.y] = t0:32
            mem32[a1 + smix.Vec3Q16.z] = t0:32
            movi @t1, 65536
            mem32[a2 + smix.Vec3Q16.x] = t1:32
            mem32[a2 + smix.Vec3Q16.y] = t0:32
            mem32[a2 + smix.Vec3Q16.z] = t0:32

            // Approaching: src.vel.x = -100 m/s (-6553600) -> ratio = 343/243 * 65536 ~= 92502 > 65536
            movi @t0, -6553600
            mem32[a0 + smix.Vec3Q16.x] = t0:32
            movi @a3, smix.SPEED_OF_SOUND_Q16
            movi @a4, smix.FIXED_ONE
            invoke smix.spatial_doppler_q16
            mem64[stack + frame.dop_app] = r0
            movi @t0, 90000
            if r0 <u t0 then
                a0 = 856
                invoke fail_step
            end

            // Receding: src.vel.x = +100 m/s (+6553600) -> ratio = 343/443 * 65536 ~= 50742 < 65536
            a0 := arena
            movi @t0, TestArena.tmp_v0
            a0 += t0
            a1 := arena
            movi @t0, TestArena.tmp_v1
            a1 += t0
            a2 := arena
            movi @t0, TestArena.tmp_v2
            a2 += t0
            movi @t0, 6553600
            mem32[a0 + smix.Vec3Q16.x] = t0:32
            movi @a3, smix.SPEED_OF_SOUND_Q16
            movi @a4, smix.FIXED_ONE
            invoke smix.spatial_doppler_q16
            mem64[stack + frame.dop_rec] = r0
            movi @t0, 55000
            if r0 >u t0 then
                a0 = 857
                invoke fail_step
            end
            movi @t0, 45000
            if r0 <u t0 then
                a0 = 858
                invoke fail_step
            end

            // Mach-1 / Supersonic singularity: src.vel.x = -400 m/s (-26214400) -> MUST clamp to 262144 (4.0x)!
            a0 := arena
            movi @t0, TestArena.tmp_v0
            a0 += t0
            a1 := arena
            movi @t0, TestArena.tmp_v1
            a1 += t0
            a2 := arena
            movi @t0, TestArena.tmp_v2
            a2 += t0
            movi @t0, -26214400
            mem32[a0 + smix.Vec3Q16.x] = t0:32
            movi @a3, smix.SPEED_OF_SOUND_Q16
            movi @a4, smix.FIXED_ONE
            invoke smix.spatial_doppler_q16
            movi @t0, smix.PITCH_MAX_Q16
            if r0 ~= t0 then
                a0 = 859
                invoke fail_step
            end

            // 10f. End-to-end Doppler PCM ramp test: approaching voice advances faster than receding!
            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 32
            invoke smix.spatial_mixer_init

            // Play approaching ramp at (+1m, 0, 0) with ref=1m (hard-right R channel, unity atten!)
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 := arena
            movi @t1, TestArena.pcm_ramp
            t0 += t1
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_SPATIAL | smix.VOICE_FLAG_DOPPLER
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            // Set velocity = (-100 m/s, 0, 0) (approaching!)
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_UPDATE_VOICE_3D
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            movi @t0, 0xffffffff
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            movi @t0, 65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            movi @t0, -6553600
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            // Frame 1 R should be ~500 * 1.411 = ~705 (> 600!)
            t0 = mem16[out_p + 6]
            movi @t1, 600
            if t0 <=u t1 then
                a0 = 860
                invoke fail_step
            end
            mem64[stack + frame.dop_app] = t0

            // Now replay receding (+100 m/s): frame 1 R should be ~500 * 0.774 = ~387 (< 450!)
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 := arena
            movi @t1, TestArena.pcm_ramp
            t0 += t1
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_SPATIAL | smix.VOICE_FLAG_DOPPLER
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_UPDATE_VOICE_3D
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            movi @t0, 0xffffffff
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            movi @t0, 65536
            mem32[cmd_p + smix.VoiceCmd.pos + smix.Vec3Q16.x] = t0:32
            movi @t0, 6553600
            mem32[cmd_p + smix.VoiceCmd.param_a] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            t0 = mem16[out_p + 6]
            movi @t1, 450
            if t0 >=u t1 then
                a0 = 861
                invoke fail_step
            end
            if t0 == 0 then
                a0 = 862
                invoke fail_step
            end

            // 10g. End-of-clip zero-overread guard: 4-frame non-looping clip followed by 0x7FFF sentinel!
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 := arena
            movi @t1, TestArena.pcm_short
            t0 += t1
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
            t0 = 4
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = 0                                      // non-looping, non-spatial
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := mix_p
            a1 := out_p
            a2 = 8
            invoke smix.spatial_mixer_process
            // Frame 3 == 12000, Frame 4 == 0 (never read 0x7FFF sentinel!), voice.active == 0!
            t0 = mem16[out_p + 12]
            movi @t1, 12000
            if t0 ~= t1 then
                a0 = 863
                invoke fail_step
            end
            t0 = mem16[out_p + 16]
            if t0 ~= 0 then
                a0 = 864
                invoke fail_step
            end
            t0:32 = mem32[sv_p + smix.SpatialVoice.active]
            if t0 ~= 0 then
                a0 = 865
                invoke fail_step
            end

            // ================================================================
            // Suite 11: Multi-Voice Clipping Prevention (16x +32767 and 16x -32768)
            // ================================================================
            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 32
            invoke smix.spatial_mixer_init

            // 11a. Launch 16 full-scale +32767 voices simultaneously
            idx = 0
            while idx <u 16 do
                a0 := cmd_p
                a1 = smix.VoiceCmd.SIZE
                invoke mem.zero
                t0 = smix.CMD_PLAY_VOICE
                mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
                mem32[cmd_p + smix.VoiceCmd.target_idx] = idx:32
                t0 := arena
                movi @t1, TestArena.pcm_pos_max
                t0 += t1
                mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
                t0 = 32
                mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
                t0 = smix.VOICE_FLAG_LOOP
                mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
                movi @t0, smix.FIXED_ONE
                mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
                a0 := mix_p
                a1 := cmd_p
                invoke smix.voice_ring_push
                if r0 ~= 1 then
                    a0 = 901
                    invoke fail_step
                end
                idx += 1
            end

            a0 := mix_p
            a1 := out_p
            a2 = 16
            invoke smix.spatial_mixer_process
            if r0 ~= 1 then
                a0 = 902
                invoke fail_step
            end
            // Every frame L and R must be exact +32767 (0x7FFF), zero wraparound!
            idx = 0
            while idx <u 16 do
                t0 := idx
                t0 <<= 2
                t0 += out_p
                a0 = mem16[t0 + 0]
                movi @t1, 0x7fff
                if a0 ~= t1 then
                    a0 = 903
                    invoke fail_step
                end
                a0 = mem16[t0 + 2]
                if a0 ~= t1 then
                    a0 = 904
                    invoke fail_step
                end
                idx += 1
            end

            // 11b. Launch 16 full-scale -32768 voices simultaneously
            idx = 0
            while idx <u 16 do
                a0 := cmd_p
                a1 = smix.VoiceCmd.SIZE
                invoke mem.zero
                t0 = smix.CMD_PLAY_VOICE
                mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
                mem32[cmd_p + smix.VoiceCmd.target_idx] = idx:32
                t0 := arena
                movi @t1, TestArena.pcm_neg_max
                t0 += t1
                mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
                t0 = 32
                mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
                t0 = smix.VOICE_FLAG_LOOP
                mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
                movi @t0, smix.FIXED_ONE
                mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
                a0 := mix_p
                a1 := cmd_p
                invoke smix.voice_ring_push
                idx += 1
            end

            a0 := mix_p
            a1 := out_p
            a2 = 16
            invoke smix.spatial_mixer_process
            idx = 0
            while idx <u 16 do
                t0 := idx
                t0 <<= 2
                t0 += out_p
                a0 = mem16[t0 + 0]
                movi @t1, 0x8000
                if a0 ~= t1 then
                    a0 = 905
                    invoke fail_step
                end
                a0 = mem16[t0 + 2]
                if a0 ~= t1 then
                    a0 = 906
                    invoke fail_step
                end
                idx += 1
            end

            // ================================================================
            // Suite 12: Lock-Free SPSC VoiceCmdRing Wrap, Full Reject, Hostile TOCTOU
            // ================================================================
            // 12a. Non-power-of-2 cmd_cap rejection (cap=3 -> 0; cap=6 -> 0; cap=8 -> 1)
            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 3
            invoke smix.spatial_mixer_init
            if r0 ~= 0 then
                a0 = 951
                invoke fail_step
            end

            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 8                                      // small power-of-2 ring for wrap tests
            invoke smix.spatial_mixer_init
            if r0 ~= 1 then
                a0 = 952
                invoke fail_step
            end

            // 12b. Push 8 commands (fills cap=8), 9th push MUST return 0 (full rejection!)
            idx = 0
            while idx <u 8 do
                a0 := cmd_p
                a1 = smix.VoiceCmd.SIZE
                invoke mem.zero
                t0 = smix.CMD_SET_BUS
                mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
                mem32[cmd_p + smix.VoiceCmd.target_idx] = idx:32
                t0 := idx
                t0 += 1
                t0 <<= 12                               // distinct gain per bus: (idx+1)*4096
                mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
                a0 := mix_p
                a1 := cmd_p
                invoke smix.voice_ring_push
                if r0 ~= 1 then
                    a0 = 953
                    invoke fail_step
                end
                idx += 1
            end
            // 9th push on full ring -> 0!
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            if r0 ~= 0 then
                a0 = 954
                invoke fail_step
            end

            // Drain all 8 commands -> returns 8, read_idx == 8, bus 7 gain == 8*4096 = 32768
            a0 := mix_p
            invoke smix.spatial_mixer_drain_cmds
            if r0 ~= 8 then
                a0 = 955
                invoke fail_step
            end
            t0:32 = mem32[mix_p + smix.VoiceCmdRing.read_idx]
            if t0 ~= 8 then
                a0 = 956
                invoke fail_step
            end
            t0:32 = mem32[mix_p + smix.SpatialMixer.buses + 56 + smix.AudioBus.gain_q16]
            movi @t1, 32768
            if t0 ~= t1 then
                a0 = 957
                invoke fail_step
            end

            // 12c. Unsigned u32 wraparound across 0xFFFFFFFC -> 0x00000004!
            movi @t0, 0xfffffffc
            mem32[mix_p + smix.VoiceCmdRing.write_idx] = t0:32
            mem32[mix_p + smix.VoiceCmdRing.read_idx] = t0:32
            idx = 0
            while idx <u 8 do
                a0 := cmd_p
                a1 = smix.VoiceCmd.SIZE
                invoke mem.zero
                t0 = smix.CMD_SET_BUS
                mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
                t0 = 0
                mem32[cmd_p + smix.VoiceCmd.target_idx] = t0:32
                movi @t0, 50000
                t0 += idx
                mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
                a0 := mix_p
                a1 := cmd_p
                invoke smix.voice_ring_push
                if r0 ~= 1 then
                    a0 = 958
                    invoke fail_step
                end
                idx += 1
            end
            // 9th push across wrapped boundary MUST return 0!
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push
            if r0 ~= 0 then
                a0 = 959
                invoke fail_step
            end
            // Drain wrapped commands -> returns 8, read_idx == 4, bus 0 gain == 50007
            a0 := mix_p
            invoke smix.spatial_mixer_drain_cmds
            if r0 ~= 8 then
                a0 = 960
                invoke fail_step
            end
            t0:32 = mem32[mix_p + smix.VoiceCmdRing.read_idx]
            if t0 ~= 4 then
                a0 = 961
                invoke fail_step
            end
            t0:32 = mem32[mix_p + smix.SpatialMixer.buses + 0 + smix.AudioBus.gain_q16]
            movi @t1, 50007
            if t0 ~= t1 then
                a0 = 962
                invoke fail_step
            end

            // 12d. Hostile TOCTOU attack: write_idx = 0xFFFFFFFF with read_idx = 0!
            // Place a valid CMD_SET_BUS (bus 0 -> gain 12345) in slot 0 and hostile OOB cmds in slots 1..7.
            // On overrun ((w - r) > cap), drain_cmds MUST snap read_idx = 0xFFFFFFFF and execute 0 stale cmds!
            sv_p := arena
            movi @t0, TestArena.cmds
            sv_p += t0
            a0 := sv_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            a0 = smix.CMD_SET_BUS
            mem32[sv_p + smix.VoiceCmd.opcode] = a0:32
            a0 = 0
            mem32[sv_p + smix.VoiceCmd.target_idx] = a0:32
            movi @a0, 12345
            mem32[sv_p + smix.VoiceCmd.gain_q16] = a0:32
            idx = 1
            while idx <u 8 do
                t0 := idx
                t0 <<= 6                                // * 64B VoiceCmd
                t0 += sv_p
                a0 = smix.CMD_PLAY_VOICE
                mem32[t0 + smix.VoiceCmd.opcode] = a0:32
                movi @a0, 9999                          // OOB voice_idx!
                mem32[t0 + smix.VoiceCmd.target_idx] = a0:32
                a0 = 0
                mem64[t0 + smix.VoiceCmd.pcm_ptr] = a0  // null PCM!
                a0 = 99                                 // OOB bus_id!
                mem32[t0 + smix.VoiceCmd.bus_id] = a0:32
                idx += 1
            end
            t0 = 0
            mem32[mix_p + smix.VoiceCmdRing.read_idx] = t0:32
            movi @t0, 0xffffffff                        // HOSTILE write_idx!
            mem32[mix_p + smix.VoiceCmdRing.write_idx] = t0:32

            a0 := mix_p
            invoke smix.spatial_mixer_drain_cmds
            // Must execute 0 stale commands and snap read_idx == 0xFFFFFFFF!
            if r0 ~= 0 then
                a0 = 963
                invoke fail_step
            end
            t0:32 = mem32[mix_p + smix.VoiceCmdRing.read_idx]
            movi @t1, 0xffffffff
            if t0:32 ~= t1:32 then
                a0 = 964
                invoke fail_step
            end
            // Bus 0 gain (50007) must remain untouched (slot 0 stale CMD_SET_BUS was NOT executed)!
            t0:32 = mem32[mix_p + smix.SpatialMixer.buses + 0 + smix.AudioBus.gain_q16]
            movi @t1, 50007
            if t0 ~= t1 then
                a0 = 965
                invoke fail_step
            end

            // 12e. Hostile Q16.16 gain clamping (0xFFFFFFFF -> MAX_GAIN_Q16 = 0x00040000, zero wrap/phase-invert!)
            // Re-init clean mixer
            a0 := mix_p
            a1 := arena
            movi @t0, TestArena.voices
            a1 += t0
            a2 = 16
            a3 := arena
            movi @t0, TestArena.cmds
            a3 += t0
            a4 = 8
            invoke smix.spatial_mixer_init

            // Set bus 0 gain = 0xFFFFFFFF via CMD_SET_BUS -> must clamp to MAX_GAIN_Q16!
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_SET_BUS
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 = 0
            mem32[cmd_p + smix.VoiceCmd.target_idx] = t0:32
            movi @t0, 0xffffffff
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            // Set listener master_gain_q16 = 0xFFFFFFFF via CMD_SET_LISTENER -> must clamp to MAX_GAIN_Q16!
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_SET_LISTENER
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            movi @t0, 0xffffffff
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32    // master_gain_q16
            movi @t0, smix.FIXED_ONE
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32       // right.x = +1.0
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            // Play voice 0 on bus 0 with gain_q16 = 0xFFFFFFFF and positive DC (+16000) -> must clamp & saturate to +32767!
            a0 := cmd_p
            a1 = smix.VoiceCmd.SIZE
            invoke mem.zero
            t0 = smix.CMD_PLAY_VOICE
            mem32[cmd_p + smix.VoiceCmd.opcode] = t0:32
            t0 := arena
            movi @t1, TestArena.pcm_dc
            t0 += t1
            mem64[cmd_p + smix.VoiceCmd.pcm_ptr] = t0
            t0 = 64
            mem32[cmd_p + smix.VoiceCmd.frame_count] = t0:32
            t0 = smix.VOICE_FLAG_LOOP
            mem32[cmd_p + smix.VoiceCmd.flags] = t0:32
            movi @t0, 0xffffffff
            mem32[cmd_p + smix.VoiceCmd.gain_q16] = t0:32
            a0 := mix_p
            a1 := cmd_p
            invoke smix.voice_ring_push

            a0 := mix_p
            a1 := out_p
            a2 = 4
            invoke smix.spatial_mixer_process
            if r0 ~= 1 then
                a0 = 966
                invoke fail_step
            end
            // Verify bus 0, master, and voice 0 gains all clamped cleanly to MAX_GAIN_Q16 (0x00040000)
            movi @t1, smix.MAX_GAIN_Q16
            t0:32 = mem32[mix_p + smix.SpatialMixer.buses + 0 + smix.AudioBus.gain_q16]
            if t0:32 ~= t1:32 then
                a0 = 967
                invoke fail_step
            end
            t0:32 = mem32[mix_p + smix.SpatialMixer.listener + smix.AudioListener.master_gain_q16]
            if t0:32 ~= t1:32 then
                a0 = 968
                invoke fail_step
            end
            sv_p := arena
            movi @t0, TestArena.voices
            sv_p += t0
            t0:32 = mem32[sv_p + smix.SpatialVoice.gain_q16]
            if t0:32 ~= t1:32 then
                a0 = 969
                invoke fail_step
            end
            // Rendered stereo samples MUST be exact +32767 (0x7FFF), zero wrap to 0 or negative phase-inversion!
            t0 = mem16[out_p + 0]
            movi @t1, 0x7fff
            if t0 ~= t1 then
                a0 = 970
                invoke fail_step
            end
            t0 = mem16[out_p + 2]
            if t0 ~= t1 then
                a0 = 971
                invoke fail_step
            end
        end
        ret
    end

emit mem.text
emit core.text
emit atom.text
emit smix.text

msg_pass:
    byte "[AUDIO HOST TEST] ALL 12 SUITES PASSED (AUD1, Ring, Sat, Gain, Idle, HDA BFS, 3D Pan, Rolloff, Buses, Occlusion/LPF/Doppler, 16-Voice, SPSC Ring)\n"
msg_pass_end:
assert (msg_pass_end - msg_pass) == MSG_PASS_LEN

msg_fail:
    byte "[AUDIO HOST TEST] FAIL at step "
msg_fail_end:
assert (msg_fail_end - msg_fail) == MSG_FAIL_LEN

text_end:
if_abi darwin_a64
    align 0x4000
else
    align 0x1000
end
file_end:
bss_base:
