// user/drivers/audio/host_test.asm — Deterministic Native Host Test Suite for AUD1 & audio_core.asm
// Exercises:
//   Suite 1: AUD1 wire & audio_core struct size proofs (AudReq, AudResp, AudRingHeader, StreamSlot, HdaWidget, HdaPathResult)
//   Suite 2: Lock-free PCM ring wraparound across 16368 frames + hostile write_idx=0xFFFFFFFF clamping (no OOB read!)
//   Suite 3: Multi-stream i32 -> i16 saturation (+32767 / -32768 clamping without wrap, 3-stream exact sum)
//   Suite 4: Perceptual quadratic master volume (0%, 50%, 100%) & mute flag
//   Suite 5: Idle drain detection (returns 1 with frames, 0 when drained + underruns incremented -> 0% idle CPU)
//   Suite 6: HDA widget graph BFS (QEMU hda-duplex, Realtek ALC256 DAC->Mixer->Pin, malicious cyclic graph)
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

if_arch x86
    bits 64
end

// Compile-time struct size proofs (Suite 1)
assert aud.AudReq.SIZE == 32
assert aud.AudResp.SIZE == 48
assert aud.AudStateResp.SIZE == 48
assert aud.AudOpenResp.SIZE == 48
assert aud.AudRingHeader.SIZE == 64
assert core.StreamSlot.SIZE == 32
assert core.HdaWidget.SIZE == 24
assert core.HdaPathResult.SIZE == 16

struct TestArena, layout=c
    ring0:      u8[aud.AUD_RING_VMO_BYTES]      // +0x00000 (64 KiB)
    ring1:      u8[aud.AUD_RING_VMO_BYTES]      // +0x10000 (64 KiB)
    ring2:      u8[aud.AUD_RING_VMO_BYTES]      // +0x20000 (64 KiB)
    out_pcm:    u8[aud.AUD_PERIOD_BYTES]        // +0x30000 (4 KiB)
    streams:    u8[256]                         // +0x31000 (8 * 32B StreamSlot)
    widgets:    u8[1536]                        // +0x31100 (64 * 24B HdaWidget)
    hda_path:   u8[core.HdaPathResult.SIZE]     // +0x31700 (16B HdaPathResult)
    fail_buf:   u8[16]                          // +0x31710
end

BSS_SIZE     = TestArena.SIZE
MSG_PASS_LEN = 118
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
end

contract fail_step
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract ring_write_frame
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   none
    clobbers  abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract run_all_tests
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 256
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

            // All 6 suites passed!
            a0 = 1
            addr @a1, msg_pass
            a2 = MSG_PASS_LEN
            invoke host_write
            r0 = 0
        end
        ret
    end

emit mem.text
emit core.text

msg_pass:
    byte "[AUDIO HOST TEST] ALL 6 SUITES PASSED (AUD1 Structs, Ring Wrap/Hostile, i32->i16 Sat, Gain/Mute, Idle Drain, HDA BFS)\n"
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
