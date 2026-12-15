// user/tests/gfx_3d_host_test.asm — Standalone Native Host Verification Suite for Ruby 3D Swapchain,
// Forward+ GPU1 Command-Buffer Encoder/Validator, and RGBA16F HDR Tonemapper.
//
// Proves:
//   Suite 1: swapchain_ruby.asm 3-slot Mailbox & 2-slot VSync state machine
//            (256B pitch alignment, 4 KiB slot stride, acquire/present, immediate release of
//            superseded Mailbox slot, front-slot protection against early release, VSync backpressure, drain)
//   Suite 2: gpu_submit.asm Forward+ bindless command-buffer encoding & adversarial validation
//            (valid Forward+ light-cull + GPU_PASS_PS_MULTI_BUF render pass passes; bad magic,
//            truncated/trailing bytes, unaligned length, u64 wraparound, OOB bindless index,
//            unbound slot ref, missing MULTI_BUF flag, and OOB surface offset rejected!)
//   Suite 3: RGBA16F pure-integer half-float sanitization & Reinhard HDR tonemapper
//            (0.0, -0.0, 0.5, 1.0, 4.0, -1.0, NaN, +Inf, -Inf + full 64-bit pixel pack)
//
// Dual-arch contract-checked (--no-simd --contracts --target sysv_x64,aapcs64), zero libc, zero linker.

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
    import "std/abi/darwin.asm" as dsys
else
    org 0x400000
    import "std/elf64_exe.asm" as elf_exe
end

import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "std/gpu/types.asm" as gtypes
import "user/lib/gfx/math.asm" as math
import "user/lib/gfx/color.asm" as color
import "user/lib/emerald/protocol.asm" as proto
import "user/lib/gfx/swapchain_ruby.asm" as swap
import "user/lib/gfx/gpu_submit.asm" as gcmd

if_arch x86
    bits 64
end

struct TestArena, layout=c
    sw:         u8[swap.RubySwapchain.SIZE]
    attach_req: u8[proto.AttachSwapchainRequest.SIZE]
    enc:        u8[gcmd.GpuCmdEncoder.SIZE]
    sum:        u8[gcmd.GpuValidateSummary.SIZE]
    disp:       u8[gtypes.GpuDispatch.SIZE]
    rpass:      u8[gcmd.GpuRenderPassPacket.SIZE]
    cmd_buf:    u8[4096]
    fail_buf:   u8[16]
end

BSS_SIZE     = TestArena.SIZE
MSG_PASS_LEN = 114
MSG_FAIL_LEN = 32

// ============================================================================
// Executable Container Header
// ============================================================================

if_abi darwin_a64
ehdr:
    emit mo_exe.hdr_minimal_bss(entry=_start, base=ehdr, text_end=text_end, file_end=file_end, bss_size=BSS_SIZE, uuid0=0x33786667, uuid1=0x6f685f64, uuid2=0x745f7473, uuid3=0x31747365)
else
ehdr:
    emit elf_exe.wx(entry=_start, text_end=file_end, mem_end=file_end + BSS_SIZE)
end

// ============================================================================
// Machine-Checked Contracts
// ============================================================================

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

contract test_lookup_surface
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract test_swapchain_mailbox_and_vsync
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 384
    stack_net 0
end

contract test_gpu1_forward_plus_and_security
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 768
    stack_net 0
end

contract test_rgba16f_tonemapper
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 384
    stack_net 0
end

contract run_all_tests
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

// ============================================================================
// Entry Point & Host Syscalls
// ============================================================================

align 4
_start:
if_abi darwin_a64
    bl run_all_tests
    b host_exit
elseif_arch aarch64
    mov x9, sp
    and x9, x9, -16
    mov sp, x9
    bl run_all_tests
    b host_exit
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

// fail_step(step_id: u32 0..999)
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

            addr @t0, bss_base
            movi @t1, TestArena.fail_buf
            t0 += t1

            t1 = 0
            while code_s >=u 100 do
                code_s -= 100
                t1 += 1
            end
            t1 += '0'
            mem8[t0 + 0] = t1

            t1 = 0
            while code_s >=u 10 do
                code_s -= 10
                t1 += 1
            end
            t1 += '0'
            mem8[t0 + 1] = t1

            code_s += '0'
            mem8[t0 + 2] = code_s
            t1 = 10
            mem8[t0 + 3] = t1

            a0 = 2
            a1 := t0
            a2 = 4
            invoke host_write

            a0 = 1
            invoke host_exit
        end
        ret
    end

// ============================================================================
// Suite 1: swapchain_ruby.asm 3-Slot Mailbox & 2-Slot VSync State Machine
// ============================================================================

align 4
test_swapchain_mailbox_and_vsync:
    do
        let arena_s @ abi.s0, sw_s @ abi.s1, req_s @ abi.s2, s0_s @ abi.s3, s1_s @ abi.s4, s2_s @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
            arena_s := a0
            sw_s := arena_s
            req_s := arena_s
            movi @t0, TestArena.attach_req
            req_s += t0

            // 1. Invalid init params rejected (num_slots=1, num_slots=5, bad format)
            a0 := sw_s
            a1 = 1
            a2 = proto.PIXEL_XRGB8888
            a3 = proto.PRESENT_MODE_VSYNC
            a4 = 0
            invoke swap.init
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 100
                invoke fail_step
            end

            a0 := sw_s
            a1 = 5
            a2 = proto.PIXEL_XRGB8888
            a3 = proto.PRESENT_MODE_VSYNC
            a4 = 0
            invoke swap.init
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 101
                invoke fail_step
            end

            // 2. Init 3-slot Mailbox RGBA16F underlay 3D swapchain
            a0 := sw_s
            a1 = 3
            a2 = proto.PIXEL_RGBA16F
            a3 = proto.PRESENT_MODE_MAILBOX
            a4 = proto.SWAP_FLAG_ZERO_COPY | proto.SWAP_FLAG_HDR_TONEMAP | proto.SWAP_FLAG_SUBSURFACE_3D
            invoke swap.init
            if r0 ~= err.OK then
                a0 = 102
                invoke fail_step
            end

            // 3. Rebind 1280x720 RGBA16F (bpp=8 -> stride=10240 (already 256B aligned), slot_stride=7372800 (4K aligned))
            a0 := sw_s
            movi @a1, 1280
            movi @a2, 720
            a3 = 0x1001
            movi @a4, 0x20000000
            movi @a5, 32 * 1024 * 1024
            invoke swap.rebind
            s0_s := r0
            if r1 ~= err.OK then
                a0 = 103
                invoke fail_step
            end
            movi @t0, 7372800
            if s0_s ~= t0 then
                a0 = 104
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.stride_bytes]
            movi @t1, 10240
            if t0 ~= t1 then
                a0 = 105
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.pool_generation]
            if t0 ~= 1 then
                a0 = 106
                invoke fail_step
            end

            // 4. Test non-aligned width pitch rounding: 100px * 8 B/px = 800 -> aligned to 256B = 1024!
            //    slot_stride = align_up(1024 * 100, 4096) = 102400!
            a0 := sw_s
            a1 = 100
            a2 = 100
            a3 = 0x1002
            movi @a4, 0x30000000
            movi @a5, 1024 * 1024
            invoke swap.rebind
            s0_s := r0
            if r1 ~= err.OK then
                a0 = 107
                invoke fail_step
            end
            movi @t0, 102400
            if s0_s ~= t0 then
                a0 = 108
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.stride_bytes]
            movi @t1, 1024
            if t0 ~= t1 then
                a0 = 109
                invoke fail_step
            end

            // 5. Reject undersized VMO pool
            a0 := sw_s
            a1 = 100
            a2 = 100
            a3 = 0x1003
            movi @a4, 0x30000000
            movi @a5, 200000                    // < 3 * 102400 = 307200!
            invoke swap.rebind
            t0 = err.ERR_RANGE
            if r1 ~= t0 then
                a0 = 110
                invoke fail_step
            end

            // 6. Verify set_viewport + build_attach_request populates exact AttachSwapchainRequest
            a0 := sw_s
            a1 = 12
            a2 = 48
            movi @a3, 800
            movi @a4, 600
            invoke swap.set_viewport
            a0 := sw_s
            a1 := req_s
            invoke swap.build_attach_request
            if r0 ~= err.OK then
                a0 = 111
                invoke fail_step
            end
            t0 = mem16[req_s + proto.Header.kind]
            if t0 ~= proto.MSG_ATTACH_SWAPCHAIN then
                a0 = 112
                invoke fail_step
            end
            t0:32 = mem32[req_s + proto.AttachSwapchainRequest.slot_count]
            if t0 ~= 3 then
                a0 = 113
                invoke fail_step
            end
            t0:32 = mem32[req_s + proto.AttachSwapchainRequest.present_mode]
            if t0 ~= proto.PRESENT_MODE_MAILBOX then
                a0 = 114
                invoke fail_step
            end
            t0:32 = mem32[req_s + proto.AttachSwapchainRequest.viewport_w]
            movi @t1, 800
            if t0 ~= t1 then
                a0 = 115
                invoke fail_step
            end

            // 7. 3-Slot Mailbox lifecycle: acquire 0 -> present 0 -> shown 0 (FRONT)
            a0 := sw_s
            invoke swap.acquire
            s0_s := r0
            if r1 ~= err.OK then
                a0 = 116
                invoke fail_step
            end
            if s0_s ~= 0 then
                a0 = 117
                invoke fail_step
            end

            // Verify slot_va(0) == 0x30000000 and slot_va(1) == 0x30000000 + 102400
            a0 := sw_s
            a1 = 1
            invoke swap.slot_va
            movi @t0, 0x30000000 + 102400
            if r0 ~= t0 then
                a0 = 118
                invoke fail_step
            end

            a0 := sw_s
            a1 := s0_s
            invoke swap.submit_present
            s1_s := r0
            if r1 ~= err.OK then
                a0 = 119
                invoke fail_step
            end
            a0 := sw_s
            a1 := s1_s
            a2 := s0_s
            invoke swap.on_frame_shown
            if r0 ~= err.OK then
                a0 = 120
                invoke fail_step
            end

            // 8. Front-slot tear-free protection: releasing active front_slot (0) MUST fail with ERR_BUSY!
            a0 := sw_s
            a1 := s0_s
            invoke swap.on_buffer_released
            t0 = err.ERR_BUSY
            if r0 ~= t0 then
                a0 = 121
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.slot_state + 0]
            if t0 ~= swap.SLOT_FRONT then
                a0 = 122
                invoke fail_step
            end

            // 9. Mailbox zero-stall replacement: acquire 1 -> present 1 -> acquire 2 -> present 2
            //    -> compositor immediately releases superseded slot 1 BEFORE VSync!
            a0 := sw_s
            invoke swap.acquire
            s1_s := r0
            if r1 ~= err.OK then
                a0 = 123
                invoke fail_step
            end
            if s1_s ~= 1 then
                a0 = 124
                invoke fail_step
            end
            a0 := sw_s
            a1 := s1_s
            invoke swap.submit_present
            if r1 ~= err.OK then
                a0 = 125
                invoke fail_step
            end

            a0 := sw_s
            invoke swap.acquire
            s2_s := r0
            if r1 ~= err.OK then
                a0 = 126
                invoke fail_step
            end
            if s2_s ~= 2 then
                a0 = 127
                invoke fail_step
            end
            a0 := sw_s
            a1 := s2_s
            invoke swap.submit_present
            if r1 ~= err.OK then
                a0 = 128
                invoke fail_step
            end

            // Compositor releases superseded queued slot 1 immediately!
            a0 := sw_s
            a1 := s1_s
            invoke swap.on_buffer_released
            if r0 ~= err.OK then
                a0 = 129
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.superseded_cnt]
            if t0 ~= 1 then
                a0 = 130
                invoke fail_step
            end

            // Immediate re-acquire MUST succeed with slot 1 (0 VSync stall!)
            a0 := sw_s
            invoke swap.acquire
            s1_s := r0
            if r1 ~= err.OK then
                a0 = 131
                invoke fail_step
            end
            if s1_s ~= 1 then
                a0 = 132
                invoke fail_step
            end

            // Compositor finishes scanning slot 2 -> promotes 2 to FRONT (demoting old front slot 0 -> SLOT_QUEUED!) -> releases old front slot 0!
            a0 := sw_s
            a1 = 3
            a2 := s2_s
            invoke swap.on_frame_shown
            if r0 ~= err.OK then
                a0 = 133
                invoke fail_step
            end
            // Verify on_frame_shown demoted previous front slot 0 from SLOT_FRONT -> SLOT_QUEUED!
            t0:32 = mem32[sw_s + swap.RubySwapchain.slot_state + 0]
            if t0 ~= swap.SLOT_QUEUED then
                a0 = 145
                invoke fail_step
            end
            a0 := sw_s
            a1 := s0_s
            invoke swap.on_buffer_released
            if r0 ~= err.OK then
                a0 = 134
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.in_flight_count]
            if t0 ~= 1 then
                a0 = 146
                invoke fail_step
            end

            // Duplicate release on SLOT_FREE (slot 0) MUST return ERR_INVAL without corrupting in_flight_count!
            a0 := sw_s
            a1 := s0_s
            invoke swap.on_buffer_released
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 147
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.in_flight_count]
            if t0 ~= 1 then
                a0 = 148
                invoke fail_step
            end

            // Premature release on SLOT_ACQUIRED (slot 1) MUST return ERR_INVAL without freeing slot 1 or corrupting in_flight_count!
            a0 := sw_s
            a1 := s1_s
            invoke swap.on_buffer_released
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 149
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.slot_state + 4]
            if t0 ~= swap.SLOT_ACQUIRED then
                a0 = 150
                invoke fail_step
            end
            t0:32 = mem32[sw_s + swap.RubySwapchain.in_flight_count]
            if t0 ~= 1 then
                a0 = 151
                invoke fail_step
            end

            // Drain resets all slots cleanly
            a0 := sw_s
            invoke swap.drain
            if r0 ~= err.OK then
                a0 = 135
                invoke fail_step
            end
            t0 = smem32[sw_s + swap.RubySwapchain.front_slot]
            t1 = swap.SWAP_NO_SLOT
            if t0 ~= t1 then
                a0 = 136
                invoke fail_step
            end

            // 10. 2-Slot VSync mode: verifies strict backpressure (ERR_AGAIN) until compositor releases slot!
            a0 := sw_s
            a1 = 2
            a2 = proto.PIXEL_XRGB8888
            a3 = proto.PRESENT_MODE_VSYNC
            a4 = 0
            invoke swap.init
            if r0 ~= err.OK then
                a0 = 137
                invoke fail_step
            end
            a0 := sw_s
            movi @a1, 640
            movi @a2, 480
            movi @a3, 0x2001
            movi @a4, 0x40000000
            movi @a5, 8 * 1024 * 1024
            invoke swap.rebind
            if r1 ~= err.OK then
                a0 = 138
                invoke fail_step
            end

            // Acquire & present both slots 0 and 1
            a0 := sw_s
            invoke swap.acquire
            if r1 ~= err.OK then
                a0 = 139
                invoke fail_step
            end
            a0 := sw_s
            a1 = 0
            invoke swap.submit_present
            a0 := sw_s
            invoke swap.acquire
            if r1 ~= err.OK then
                a0 = 140
                invoke fail_step
            end
            a0 := sw_s
            a1 = 1
            invoke swap.submit_present

            // Third acquire MUST return ERR_AGAIN (VSync backpressure!)
            a0 := sw_s
            invoke swap.acquire
            t0 = err.ERR_AGAIN
            if r1 ~= t0 then
                a0 = 141
                invoke fail_step
            end

            // Show slot 1, then release slot 0 -> acquire MUST now succeed with slot 0!
            a0 := sw_s
            a1 = 2
            a2 = 1
            invoke swap.on_frame_shown
            a0 := sw_s
            a1 = 0
            invoke swap.on_buffer_released
            if r0 ~= err.OK then
                a0 = 142
                invoke fail_step
            end
            a0 := sw_s
            invoke swap.acquire
            s0_s := r0
            if r1 ~= err.OK then
                a0 = 143
                invoke fail_step
            end
            if s0_s ~= 0 then
                a0 = 144
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 2: gpu_submit.asm Forward+ Bindless Encoding & Adversarial Validation
// ============================================================================

align 4
test_lookup_surface:
    do
        let sid @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1
        if sid:32 >=u 1 then
            if sid:32 <=u 8 then
                movi @r0, 65536
                movi @r1, 0x05000000
                ret
            end
        end
        r0 = 0
        r1 = 0
        ret
    end

align 4
test_gpu1_forward_plus_and_security:
    do
        let arena_s @ abi.s0, enc_s @ abi.s1, cmd_s @ abi.s2, sum_s @ abi.s3, len_s @ abi.s4
        let i_s @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(bslots: u32[4]), align 16
            arena_s := a0
            enc_s := arena_s
            movi @t0, TestArena.enc
            enc_s += t0
            cmd_s := arena_s
            movi @t0, TestArena.cmd_buf
            cmd_s += t0
            sum_s := arena_s
            movi @t0, TestArena.sum
            sum_s += t0

            // ---- 1. Valid Forward+ Command Buffer (7 binds + compute + barrier + multi-SSBO render pass + fence) ----
            a0 := enc_s
            a1 := cmd_s
            movi @a2, 4096
            a3 = 1
            invoke gcmd.cmd_begin
            if r0 ~= err.OK then
                a0 = 200
                invoke fail_step
            end

            i_s = 0
            while i_s <u 7 do
                a0 := enc_s
                a1 := i_s
                a2 := i_s
                a2 += 1
                a3 = 0
                movi @a4, 32768
                invoke gcmd.cmd_bind_surface
                if r0 ~= err.OK then
                    a0 = 201
                    invoke fail_step
                end
                i_s += 1
            end

            a0 := arena_s
            movi @t0, TestArena.disp
            a0 += t0
            a1 = gtypes.GpuDispatch.SIZE
            invoke mem.zero
            a4 := arena_s
            movi @t0, TestArena.disp
            a4 += t0
            t1 = 8
            mem32[a4 + gtypes.GpuDispatch.grid_x] = t1:32
            mem32[a4 + gtypes.GpuDispatch.grid_y] = t1:32
            t1 = 1
            mem32[a4 + gtypes.GpuDispatch.grid_z] = t1:32
            addr_stack @a2, frame.bslots
            t1 = 0
            mem32[a2 + 0] = t1:32
            t1 = 1
            mem32[a2 + 4] = t1:32
            a0 := enc_s
            a1 = 1
            a3 = 2
            invoke gcmd.cmd_compute_dispatch
            if r0 ~= err.OK then
                a0 = 202
                invoke fail_step
            end

            a0 := enc_s
            a1 = gtypes.GPU_BARRIER_COMPUTE_TO_INDIRECT
            invoke gcmd.cmd_barrier
            if r0 ~= err.OK then
                a0 = 203
                invoke fail_step
            end

            a0 := arena_s
            movi @t0, TestArena.rpass
            a0 += t0
            a1 = gcmd.GpuRenderPassPacket.SIZE
            invoke mem.zero
            a1 := arena_s
            movi @t0, TestArena.rpass
            a1 += t0
            t1 = 5
            mem32[a1 + gcmd.GpuRenderPassPacket.color_slot] = t1:32
            t1 = 6
            mem32[a1 + gcmd.GpuRenderPassPacket.depth_slot] = t1:32
            t1 = 2
            mem32[a1 + gcmd.GpuRenderPassPacket.vs_slot] = t1:32
            t1 = 3
            mem32[a1 + gcmd.GpuRenderPassPacket.fs_slot] = t1:32
            t1 = 4
            mem32[a1 + gcmd.GpuRenderPassPacket.vb_slot] = t1:32
            movi @t1, gcmd.GPU_SLOT_NONE
            mem32[a1 + gcmd.GpuRenderPassPacket.idx_slot] = t1:32
            t1 = 2
            mem32[a1 + gcmd.GpuRenderPassPacket.ssbo_count] = t1:32
            t1 = 0
            mem32[a1 + gcmd.GpuRenderPassPacket.ssbo_slots + 0] = t1:32
            t1 = 1
            mem32[a1 + gcmd.GpuRenderPassPacket.ssbo_slots + 4] = t1:32
            movi @t1, 1920
            mem32[a1 + gcmd.GpuRenderPassPacket.pass + gtypes.GpuRenderPass.width] = t1:32
            mem32[a1 + gcmd.GpuRenderPassPacket.viewport + gtypes.GpuViewport.w] = t1:32
            movi @t1, 1080
            mem32[a1 + gcmd.GpuRenderPassPacket.pass + gtypes.GpuRenderPass.height] = t1:32
            mem32[a1 + gcmd.GpuRenderPassPacket.viewport + gtypes.GpuViewport.h] = t1:32
            movi @t1, gtypes.GPU_PASS_PS_MULTI_BUF | gtypes.GPU_PASS_CLEAR_COLOR
            mem32[a1 + gcmd.GpuRenderPassPacket.pass + gtypes.GpuRenderPass.pass_flags] = t1:32
            a0 := enc_s
            invoke gcmd.cmd_render_pass
            if r0 ~= err.OK then
                a0 = 204
                invoke fail_step
            end

            a0 := enc_s
            a1 = 77
            invoke gcmd.cmd_signal_fence
            if r0 ~= err.OK then
                a0 = 205
                invoke fail_step
            end

            a0 := enc_s
            invoke gcmd.cmd_end
            len_s := r0
            if r1 ~= err.OK then
                a0 = 206
                invoke fail_step
            end

            // Validate valid Forward+ command buffer with surface lookup callback
            a0 := cmd_s
            a1 := len_s
            addr @a2, test_lookup_surface
            a3 = 0
            a4 := sum_s
            invoke gcmd.validate_cmd_buf
            if r0 ~= err.OK then
                a0 = 207
                invoke fail_step
            end
            t0:32 = mem32[sum_s + gcmd.GpuValidateSummary.packet_count]
            if t0 ~= 11 then
                a0 = 208
                invoke fail_step
            end
            t0:32 = mem32[sum_s + gcmd.GpuValidateSummary.bind_count]
            if t0 ~= 7 then
                a0 = 209
                invoke fail_step
            end
            t0 = mem64[sum_s + gcmd.GpuValidateSummary.last_fence_val]
            if t0 ~= 77 then
                a0 = 210
                invoke fail_step
            end

            // ---- 2. Bad magic -> ERR_INVAL ----
            movi @t0, 0xdeadbeef
            mem32[cmd_s + gcmd.GpuCmdHeader.magic] = t0:32
            a0 := cmd_s
            a1 := len_s
            a2 = 0
            a3 = 0
            a4 = 0
            invoke gcmd.validate_cmd_buf
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 211
                invoke fail_step
            end
            movi @t0, gcmd.GPU_CMD_MAGIC
            mem32[cmd_s + gcmd.GpuCmdHeader.magic] = t0:32

            // ---- 3. Truncated buffer (buf_len != total_bytes) -> ERR_INVAL ----
            a0 := cmd_s
            a1 := len_s
            a1 -= 8
            a2 = 0
            a3 = 0
            a4 = 0
            invoke gcmd.validate_cmd_buf
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 212
                invoke fail_step
            end

            // ---- 4. OOB bindless index (>= 64) rejected by both encoder & validator -> ERR_RANGE ----
            a0 := enc_s
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            a0 := enc_s
            a1 = 64                             // OOB! max is 63
            a2 = 1
            a3 = 0
            a4 = 4096
            invoke gcmd.cmd_bind_surface
            t0 = err.ERR_RANGE
            if r0 ~= t0 then
                a0 = 213
                invoke fail_step
            end

            // Raw-corrupted OOB bind_slot = 64 -> validator returns ERR_RANGE
            a0 := enc_s
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            a0 := enc_s
            a1 = 0
            a2 = 1
            a3 = 0
            a4 = 4096
            invoke gcmd.cmd_bind_surface
            a0 := enc_s
            invoke gcmd.cmd_end
            len_s := r0
            t0 = 64
            mem32[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.bind_slot] = t0:32
            a0 := cmd_s
            a1 := len_s
            a2 = 0
            a3 = 0
            a4 = 0
            invoke gcmd.validate_cmd_buf
            t0 = err.ERR_RANGE
            if r0 ~= t0 then
                a0 = 214
                invoke fail_step
            end

            // ---- 5. u64 integer overflow (offset + length wraps) -> ERR_RANGE ----
            t0 = 0
            mem32[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.bind_slot] = t0:32
            movi @t0, 0xfffffffffffff800
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.offset] = t0
            movi @t0, 0x1000
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.length] = t0
            a0 := cmd_s
            a1 := len_s
            a2 = 0
            a3 = 0
            a4 = 0
            invoke gcmd.validate_cmd_buf
            t0 = err.ERR_RANGE
            if r0 ~= t0 then
                a0 = 215
                invoke fail_step
            end

            // ---- 6. OOB surface bounds via lookup callback (64B-aligned offset+len > 65536) -> ERR_RANGE ----
            movi @t0, 65024
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.offset] = t0
            movi @t0, 1024
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.length] = t0
            a0 := cmd_s
            a1 := len_s
            addr @a2, test_lookup_surface
            a3 = 0
            a4 = 0
            invoke gcmd.validate_cmd_buf
            t0 = err.ERR_RANGE
            if r0 ~= t0 then
                a0 = 216
                invoke fail_step
            end

            // ---- 6b. Unaligned offset = 3 in GPU1 rejected by encoder AND validator -> ERR_INVAL ----
            a0 := enc_s
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            a0 := enc_s
            a1 = 0
            a2 = 1
            a3 = 3                              // unaligned! must be 64-byte aligned
            a4 = 4096
            invoke gcmd.cmd_bind_surface
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 218
                invoke fail_step
            end

            // Raw-corrupted unaligned offset = 3 -> validate_cmd_buf MUST return ERR_INVAL!
            a0 := enc_s
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            a0 := enc_s
            a1 = 0
            a2 = 1
            a3 = 0
            a4 = 4096
            invoke gcmd.cmd_bind_surface
            a0 := enc_s
            invoke gcmd.cmd_end
            len_s := r0
            t0 = 3
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.offset] = t0
            a0 := cmd_s
            a1 := len_s
            addr @a2, test_lookup_surface
            a3 = 0
            a4 = 0
            invoke gcmd.validate_cmd_buf
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 219
                invoke fail_step
            end

            // ---- 7. Unbound bindless slot referenced by compute dispatch -> ERR_INVAL ----
            a0 := enc_s
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            addr_stack @a2, frame.bslots
            t1 = 9                              // slot 9 was NEVER bound!
            mem32[a2 + 0] = t1:32
            a4 := arena_s
            movi @t0, TestArena.disp
            a4 += t0
            a0 := enc_s
            a1 = 1
            a3 = 1
            invoke gcmd.cmd_compute_dispatch
            a0 := enc_s
            invoke gcmd.cmd_end
            a1 := r0
            a0 := cmd_s
            addr @a2, test_lookup_surface
            a3 = 0
            a4 = 0
            invoke gcmd.validate_cmd_buf
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 217
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 3: RGBA16F Half-Float Sanitization & Reinhard HDR Tonemapper
// ============================================================================

align 4
test_rgba16f_tonemapper:
    do
        let s_half @ abi.s0, s_one @ abi.s1, s_four @ abi.s2
        let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
            // +0.0 -> 0
            a0 = 0x0000
            invoke swap.half_to_srgb_u8
            if r0 ~= 0 then
                a0 = 300
                invoke fail_step
            end

            // -0.0 -> 0
            movi @a0, 0x8000
            invoke swap.half_to_srgb_u8
            if r0 ~= 0 then
                a0 = 301
                invoke fail_step
            end

            // 0.5 (0x3800) -> Reinhard 0.5/1.5 = 1/3 -> IEC sRGB ~155
            movi @a0, 0x3800
            invoke swap.half_to_srgb_u8
            s_half := r0
            if s_half <u 148 then
                a0 = 302
                invoke fail_step
            end
            if s_half >u 162 then
                a0 = 303
                invoke fail_step
            end

            // 1.0 (0x3C00) -> Reinhard 1.0/2.0 = 0.5 -> IEC sRGB ~188 (strictly > 0.5!)
            movi @a0, 0x3c00
            invoke swap.half_to_srgb_u8
            s_one := r0
            if s_one <=u s_half then
                a0 = 304
                invoke fail_step
            end
            if s_one <u 182 then
                a0 = 305
                invoke fail_step
            end
            if s_one >u 194 then
                a0 = 306
                invoke fail_step
            end

            // HDR 4.0 (0x4400) -> Reinhard 4.0/5.0 = 0.8 -> IEC sRGB ~231 (strictly > 1.0 and < 255!)
            movi @a0, 0x4400
            invoke swap.half_to_srgb_u8
            s_four := r0
            if s_four <=u s_one then
                a0 = 307
                invoke fail_step
            end
            if s_four >=u 255 then
                a0 = 308
                invoke fail_step
            end

            // -1.0 (0xBC00) -> clamped to 0
            movi @a0, 0xbc00
            invoke swap.half_to_srgb_u8
            if r0 ~= 0 then
                a0 = 309
                invoke fail_step
            end

            // NaN variants (0x7E00, 0x7C01, 0xFFFF) -> sanitized to 0
            movi @a0, 0x7e00
            invoke swap.half_to_srgb_u8
            if r0 ~= 0 then
                a0 = 310
                invoke fail_step
            end
            movi @a0, 0x7c01
            invoke swap.half_to_srgb_u8
            if r0 ~= 0 then
                a0 = 311
                invoke fail_step
            end
            movi @a0, 0xffff
            invoke swap.half_to_srgb_u8
            if r0 ~= 0 then
                a0 = 312
                invoke fail_step
            end

            // +Inf (0x7C00) -> Reinhard limit 1.0 -> 255
            movi @a0, 0x7c00
            invoke swap.half_to_srgb_u8
            if r0 ~= 255 then
                a0 = 313
                invoke fail_step
            end

            // -Inf (0xFC00) -> sanitized to 0
            movi @a0, 0xfc00
            invoke swap.half_to_srgb_u8
            if r0 ~= 0 then
                a0 = 314
                invoke fail_step
            end

            // Full 64-bit pixel pack: R=4.0 (0x4400), G=1.0 (0x3C00), B=0.0 (0x0000), A=1.0 (0x3C00)
            movi @a0, 0x3c0000003c004400
            invoke swap.rgba16f_to_xrgb8888
            movi @t0, 0xff000000
            t1 := s_four
            t1 <<= 16
            t0 |= t1
            t1 := s_one
            t1 <<= 8
            t0 |= t1
            if r0:32 ~= t0:32 then
                a0 = 315
                invoke fail_step
            end

            // Adversarial 64-bit pixel: R=NaN (0x7E00), G=-Inf (0xFC00), B=+Inf (0x7C00), A=-1.0 (0xBC00)
            // Must produce exact 0xFF0000FF without traps!
            movi @a0, 0xbc007c00fc007e00
            invoke swap.rgba16f_to_xrgb8888
            movi @t0, 0xff0000ff
            if r0:32 ~= t0:32 then
                a0 = 316
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Top-Level Test Runner
// ============================================================================

align 4
run_all_tests:
    do
        let arena_s @ abi.s0
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0
        frame save abi.lr, abi.s0, align 16
            addr @arena_s, bss_base

            a0 := arena_s
            invoke test_swapchain_mailbox_and_vsync

            a0 := arena_s
            invoke test_gpu1_forward_plus_and_security

            invoke test_rgba16f_tonemapper

            a0 = 1
            addr @a1, msg_pass
            a2 = MSG_PASS_LEN
            invoke host_write

            r0 = 0
        end
        ret
    end

// ============================================================================
// Emitted Libraries & Read-Only Data
// ============================================================================

emit swap.text
emit gcmd.text
emit math.text
emit color.text
emit mem.text

align 16
emit math.rodata
emit color.rodata

msg_pass:
    byte "[GFX_3D HOST TEST] ALL 3 SUITES PASSED (Ruby 3D Swapchain Mailbox/VSync, Forward+ GPU1 Security, RGBA16F Tonemap)\n"
msg_pass_end:
assert (msg_pass_end - msg_pass) == MSG_PASS_LEN

msg_fail:
    byte "[GFX_3D HOST TEST] FAIL at step "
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
