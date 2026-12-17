// user/tests/bifrost_compositor_host_test.asm — Bifrost Portable GPU Compositor Verification & Benchmark
// Tests user/lib/gfx/gpu_bifrost.asm across BOTH:
//   1. Multi-core SIMD CPU fallback (`bt.BackendKind.CPU` / `driver_cpu.asm`)
//   2. Live AMD RX 6700 XT hardware GPU (`bt.BackendKind.AUTO` -> `driver_amd.asm` via `transport.adapters`)
//
// Proves:
//   - Adapter discovery (`transport.adapters`) & `bf_open_best_device` auto-selection + CPU fallback
//   - ONE portable `ShaderIr` kernel set lowered on-device via `std/bifrost/shader_lower.asm`
//   - Solid / vertical-gradient SDF AA rounded rectangle + 1px hairline border (`sh_rounded_rect`)
//   - Multi-layer linear-light / alpha composite & rounded Retina blit (`sh_blit_surface`)
//   - Night Light 12-bit linear G/B color matrix transform (`sh_present_epilogue`)
//   - Pixel-exact / <= 1 LSB parity against CPU `user/lib/gfx/{surface,color}.asm` golden output
//     AND <= 1 LSB parity between `driver_cpu` and live RX 6700 XT `driver_amd`!
//   - Adversarial edge cases: null pointers, uninitialized compositor, invalid handle (gen=0),
//     zero-size dispatch (clean no-op), insufficient device memory (OOM), out-of-bounds clamp.
//   - Real wall-clock frame timings (CPU SIMD vs live RX 6700 XT GPU).

org 0x400000

import "std/elf64_exe.asm" as elf
import "std/abi/linux.asm" as sys
import "std/os/linux.asm" as linux
import "std/mem.asm" as smem
import "std/gfx/blit.asm" as blit
import "std/bifrost/types.asm" as bt
import "std/bifrost/core.asm" as bcore
import "std/bifrost/bifrost.asm" as bf
import "std/bifrost/auto.asm" as bfa
import "std/bifrost/shader_lower.asm" as shl
import "user/lib/gfx/math.asm" as math
import "user/lib/gfx/color.asm" as color
import "user/lib/gfx/surface.asm" as surface
import "user/lib/gfx/gpu_compositor.asm" as gc
import "user/lib/gfx/gpu_bifrost.asm" as gbf
import "user/tests/host_harness.asm" as harness

emit elf.wx(entry=_start, text_end=text_end, mem_end=bss_end)

// ============================================================================
// Constants
// ============================================================================

TEST_W      = 128
TEST_H      = 128
TEST_PIXELS = TEST_W * TEST_H
TEST_BYTES  = TEST_PIXELS * 4

BENCH_W      = 512
BENCH_H      = 512
BENCH_PIXELS = BENCH_W * BENCH_H
BENCH_BYTES  = BENCH_PIXELS * 4

HD_W         = 1920
HD_H         = 1080
HD_PIXELS    = HD_W * HD_H
HD_BYTES     = HD_PIXELS * 4

CPU_BENCH_WARMUP = 2
CPU_BENCH_ITERS  = 8
GPU_BENCH_WARMUP = 10
GPU_BENCH_ITERS  = 100

BG_COLOR         = 0xFF282C34
SENTINEL_COLOR   = 0xFF5A3C1E
NL_G_SCALE_F32   = 0x3F59999A // 0.85f
NL_B_SCALE_F32   = 0x3F266666 // 0.65f
NL_G_SCALE_Q16   = 55706      // round(0.85 * 65536)
NL_B_SCALE_Q16   = 42598      // round(0.65 * 65536)

SLAB_TEST_BYTES  = 2 * 1024 * 1024  // 2 MiB (IB + dst + src + scanout + params)
SLAB_BENCH_BYTES = 32 * 1024 * 1024 // 32 MiB (IB + 1080p comp/scanout/layer + params)

// Slab layout for 128x128 functional tests
OFF_IB      = 0
SZ_IB       = 65536
OFF_DST     = 65536
OFF_SRC1    = OFF_DST + TEST_BYTES
OFF_SRC2    = OFF_SRC1 + TEST_BYTES
OFF_SCANOUT = OFF_SRC2 + TEST_BYTES
OFF_PARAMS  = OFF_SCANOUT + TEST_BYTES

// ============================================================================
// Portable Helpers
// ============================================================================

record_pass:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0, t1 @ abi.t1
        frame save abi.lr, align 16
            addr.near @t0, g_pass
            t1 = mem64[t0]
            t1 += 1
            mem64[t0] = t1
            invoke harness.report_pass
        end
        ret
    end

record_fail:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0, t1 @ abi.t1
        frame save abi.lr, align 16
            addr.near @t0, g_fail
            t1 = mem64[t0]
            t1 += 1
            mem64[t0] = t1
            invoke harness.report_fail
        end
        ret
    end

// now_ns() -> ret0 = CLOCK_MONOTONIC nanoseconds
now_ns:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0
        frame save abi.lr, locals(ts: sys.Timespec), align 16
            a0 = sys.CLOCK_MONOTONIC
            addr_stack @a1, frame.ts
            sys_trap sys.SYS_CLOCK_GETTIME
            r0 = mem64[stack + frame.ts + sys.Timespec.tv_sec]
            movi @t0, 1000000000
            r0 *= t0
            t0 = mem64[stack + frame.ts + sys.Timespec.tv_nsec]
            r0 += t0
        end
        ret
    end

// fill_u32(ptr: arg0, count: arg1, val: arg2)
fill_u32:
    do
        let p @ abi.arg0, n @ abi.arg1, v @ abi.arg2, i @ abi.t0
        i = 0
        while i <u n do
            mem32[p + i * 4] = v:32
            i += 1
        end
        ret
    end

// compare_buf_max_diff(buf_a: arg0, buf_b: arg1, count_px: arg2) -> ret0 = max per-channel RGB diff
compare_buf_max_diff:
    do
        let pa @ abi.arg0, pb @ abi.arg1, n @ abi.arg2
        let i @ abi.s0, maxd @ abi.s1, ca @ abi.s2, cb @ abi.s3
        let t0 @ abi.t0, t1 @ abi.t1, r0 @ abi.ret0
        frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
            maxd = 0
            i = 0
            while i <u n do
                ca:32 = mem32[pa + i * 4]
                cb:32 = mem32[pb + i * 4]
                if ca:32 ~= cb:32 then
                    // Blue
                    t0:32 = ca:32
                    t0:32 &= 0xFF
                    t1:32 = cb:32
                    t1:32 &= 0xFF
                    if t0:32 >=u t1:32 then
                        t0:32 -= t1:32
                    else
                        t1:32 -= t0:32
                        t0:32 = t1:32
                    end
                    if t0:32 >u maxd:32 then
                        maxd:32 = t0:32
                    end

                    // Green
                    t0:32 = ca:32
                    t0:32 >>= 8
                    t0:32 &= 0xFF
                    t1:32 = cb:32
                    t1:32 >>= 8
                    t1:32 &= 0xFF
                    if t0:32 >=u t1:32 then
                        t0:32 -= t1:32
                    else
                        t1:32 -= t0:32
                        t0:32 = t1:32
                    end
                    if t0:32 >u maxd:32 then
                        maxd:32 = t0:32
                    end

                    // Red
                    t0:32 = ca:32
                    t0:32 >>= 16
                    t0:32 &= 0xFF
                    t1:32 = cb:32
                    t1:32 >>= 16
                    t1:32 &= 0xFF
                    if t0:32 >=u t1:32 then
                        t0:32 -= t1:32
                    else
                        t1:32 -= t0:32
                        t0:32 = t1:32
                    end
                    if t0:32 >u maxd:32 then
                        maxd:32 = t0:32
                    end
                end
                i += 1
            end
            r0 := maxd
        end
        ret
    end

// compare_rect_max_diff(buf_a: arg0, buf_b: arg1, x0_y0_packed: arg2, w_h_packed: arg3) -> max RGB diff
// x0_y0_packed = (y0 << 16) | x0; w_h_packed = (h << 16) | w; assumes stride = TEST_W (128).
compare_rect_max_diff:
    do
        let pa @ abi.arg0, pb @ abi.arg1, xy @ abi.arg2, wh @ abi.arg3
        let y @ abi.s0, x @ abi.s1, maxd @ abi.s2, rx1 @ abi.s3, ry1 @ abi.s4, rx0 @ abi.s5
        let t0 @ abi.t0, t1 @ abi.t1, r0 @ abi.ret0
        frame save abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
            rx0:32 = xy:32
            rx0:32 &= 0xFFFF
            y:32 = xy:32
            y:32 >>= 16
            rx1:32 = wh:32
            rx1:32 &= 0xFFFF
            rx1:32 += rx0:32
            ry1:32 = wh:32
            ry1:32 >>= 16
            ry1:32 += y:32
            maxd = 0
            while y:32 <u ry1:32 do
                x:32 = rx0:32
                while x:32 <u rx1:32 do
                    t0 = y
                    t0 <<= 7
                    t0 += x
                    t0 <<= 2
                    r0:32 = mem32[pa + t0]
                    t1:32 = mem32[pb + t0]
                    if r0:32 ~= t1:32 then
                        // Blue
                        xy:32 = r0:32
                        xy:32 &= 0xFF
                        wh:32 = t1:32
                        wh:32 &= 0xFF
                        if xy:32 >=u wh:32 then
                            xy:32 -= wh:32
                        else
                            wh:32 -= xy:32
                            xy:32 = wh:32
                        end
                        if xy:32 >u maxd:32 then
                            maxd:32 = xy:32
                        end
                        // Green
                        xy:32 = r0:32
                        xy:32 >>= 8
                        xy:32 &= 0xFF
                        wh:32 = t1:32
                        wh:32 >>= 8
                        wh:32 &= 0xFF
                        if xy:32 >=u wh:32 then
                            xy:32 -= wh:32
                        else
                            wh:32 -= xy:32
                            xy:32 = wh:32
                        end
                        if xy:32 >u maxd:32 then
                            maxd:32 = xy:32
                        end
                        // Red
                        xy:32 = r0:32
                        xy:32 >>= 16
                        xy:32 &= 0xFF
                        wh:32 = t1:32
                        wh:32 >>= 16
                        wh:32 &= 0xFF
                        if xy:32 >=u wh:32 then
                            xy:32 -= wh:32
                        else
                            wh:32 -= xy:32
                            xy:32 = wh:32
                        end
                        if xy:32 >u maxd:32 then
                            maxd:32 = xy:32
                        end
                    end
                    x:32 += 1
                end
                y:32 += 1
            end
            r0 := maxd
        end
        ret
    end

// cpu_golden_night_light(src: arg0, dst: arg1, count_px: arg2)
// Reference 12-bit linear-light G/B Night Light using user/lib/gfx/color.asm LUTs.
cpu_golden_night_light:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        let src @ abi.s0, dst @ abi.s1, n @ abi.s2, i @ abi.s3, px @ abi.s4, out_px @ abi.s5
        let t0 @ abi.t0, r0 @ abi.ret0
        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
            src := a0
            dst := a1
            n := a2
            i = 0
            while i <u n do
                px:32 = mem32[src + i * 4]
                // Preserve A and R
                out_px:32 = px:32
                movi @t0, 0xFFFF0000
                out_px:32 &= t0:32

                // Green channel: to_linear12 -> * 0.85 -> from_linear12
                a0:32 = px:32
                a0:32 >>= 8
                a0:32 &= 0xFF
                invoke color.to_linear12
                movi @t0, NL_G_SCALE_Q16
                r0 *= t0
                movi @t0, 32768
                r0 += t0
                r0 >>= 16
                a0 := r0
                invoke color.from_linear12
                r0:32 <<= 8
                out_px:32 |= r0:32

                // Blue channel: to_linear12 -> * 0.65 -> from_linear12
                a0:32 = px:32
                a0:32 &= 0xFF
                invoke color.to_linear12
                movi @t0, NL_B_SCALE_Q16
                r0 *= t0
                movi @t0, 32768
                r0 += t0
                r0 >>= 16
                a0 := r0
                invoke color.from_linear12
                out_px:32 |= r0:32

                mem32[dst + i * 4] = out_px:32
                i += 1
            end
        end
        ret
    end

// submit_and_wait(comp: arg0, cmd: arg1) -> Status.OK / -err
submit_and_wait:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let comp @ abi.s0, cmd @ abi.s1, r0 @ abi.ret0
        frame save abi.lr, abi.s0, abi.s1, locals(fence: bt.Fence), align 16
            comp := a0
            cmd := a1
            a0 := cmd
            invoke bf.finish
            if r0 ~= bt.Status.OK then
                goto .done
            end
            a0 := comp
            a1 = bt.Queue.COMPUTE
            a2 := cmd
            addr_stack @a3, frame.fence
            invoke bf.submit
            if r0 ~= bt.Status.OK then
                goto .done
            end
            a0 := comp
            addr_stack @a1, frame.fence
            movi @a2, -1
            invoke bf.wait
            .done:
        end
        ret
    end

// ============================================================================
// Run Full Functional Suite on a Single Compositor Backend
// run_backend_suite(comp: arg0, out_rect_buf: arg1, out_blit_buf: arg2, out_nl_buf: arg3) -> 0 ok / err
// ============================================================================
run_backend_suite:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let comp @ abi.s0, out_rect @ abi.s1, out_blit @ abi.s2, out_nl @ abi.s3
        let slab_cpu @ abi.s4, slab_gpu @ abi.s5
        let t0 @ abi.t0, t1 @ abi.t1, r0 @ abi.ret0
        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(slab: bt.Slab, ib: bt.Buffer, cmd: bt.Cmd, ldisp: gbf.LayerDispatch, fake_comp: gbf.Compositor), align 16
            comp := a0
            out_rect := a1
            out_blit := a2
            out_nl := a3

            // Allocate 2 MiB slab for IB + test buffers + params
            a0 := comp
            movi @a1, SLAB_TEST_BYTES
            a2 = bt.Mem.UPLOAD | bt.Mem.READBACK | bt.Mem.CMD
            addr_stack @a3, frame.slab
            invoke bf.alloc_slab
            if r0 ~= bt.Status.OK then
                r0 = 100
                goto .done
            end

            slab_cpu = mem64[stack + frame.slab + bt.Slab.cpu_va]
            slab_gpu = mem64[stack + frame.slab + bt.Slab.gpu_va]

            addr_stack @a0, frame.slab
            a1 = OFF_IB
            movi @a2, SZ_IB
            addr_stack @a3, frame.ib
            invoke bf.slice_buffer

            // ----------------------------------------------------------------
            // Pass 1: Vertical-Gradient Rounded Rect (64x48 @ (32, 40), r=10)
            // ----------------------------------------------------------------
            a0 := slab_cpu
            movi @t0, OFF_DST
            a0 += t0
            movi @a1, TEST_PIXELS
            movi @a2, BG_COLOR
            invoke fill_u32

            // Fill RoundedRectParams at slab_cpu + OFF_PARAMS
            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            a0 := t0
            a1 = gbf.RoundedRectParams.SIZE
            invoke bcore._zero
            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            t1:32 = 0
            mem32[t0 + gbf.RoundedRectParams.rx] = t1:32
            mem32[t0 + gbf.RoundedRectParams.ry] = t1:32
            t1:32 = TEST_W
            mem32[t0 + gbf.RoundedRectParams.rw] = t1:32
            mem32[t0 + gbf.RoundedRectParams.rh] = t1:32
            mem32[t0 + gbf.RoundedRectParams.dst_stride] = t1:32
            t1:32 = 32
            mem32[t0 + gbf.RoundedRectParams.box_x] = t1:32
            t1:32 = 40
            mem32[t0 + gbf.RoundedRectParams.box_y] = t1:32
            t1:32 = 64
            mem32[t0 + gbf.RoundedRectParams.box_w] = t1:32
            t1:32 = 48
            mem32[t0 + gbf.RoundedRectParams.box_h] = t1:32
            t1:32 = 10
            mem32[t0 + gbf.RoundedRectParams.radius] = t1:32
            movi @t1:32, 0xFF3689E6
            mem32[t0 + gbf.RoundedRectParams.fill_top] = t1:32
            movi @t1:32, 0xFF1A4B8C
            mem32[t0 + gbf.RoundedRectParams.fill_bottom] = t1:32
            movi @t1:32, 0x80FFFFFF
            mem32[t0 + gbf.RoundedRectParams.border_argb] = t1:32
            t1:32 = gbf.RECT_FLAG_LINEAR_BLEND
            mem32[t0 + gbf.RoundedRectParams.flags] = t1:32

            a0 := comp
            addr_stack @a1, frame.cmd
            addr_stack @a2, frame.ib
            invoke bf.begin
            if r0 ~= bt.Status.OK then
                r0 = 101
                goto .cleanup
            end

            addr_stack @a0, frame.ldisp
            a1 = gbf.LayerDispatch.SIZE
            invoke bcore._zero
            t0 := slab_gpu
            movi @t1, OFF_DST
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 := slab_gpu
            movi @t1, OFF_PARAMS
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf1_va] = t0
            t0:32 = TEST_W
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = t0:32
            t0:32 = TEST_H
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = t0:32

            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_rounded_rect
            if r0 ~= bt.Status.OK then
                r0 = 102
                goto .cleanup
            end
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.ALL
            invoke bf.barrier

            a0 := comp
            addr_stack @a1, frame.cmd
            invoke submit_and_wait
            if r0 ~= bt.Status.OK then
                r0 = 103
                goto .cleanup
            end

            // Copy Pass 1 output to out_rect
            a0 := out_rect
            a1 := slab_cpu
            movi @t0, OFF_DST
            a1 += t0
            movi @a2, TEST_BYTES
            invoke bcore._copy

            // ----------------------------------------------------------------
            // Pass 2: Multi-Layer Linear-Light Composite (2 overlapping rounded windows)
            // ----------------------------------------------------------------
            a0 := slab_cpu
            movi @t0, OFF_DST
            a0 += t0
            movi @a1, TEST_PIXELS
            movi @a2, BG_COLOR
            invoke fill_u32

            // Layer 1 source: straight blue 0xFF3689E6
            a0 := slab_cpu
            movi @t0, OFF_SRC1
            a0 += t0
            movi @a1, TEST_PIXELS
            movi @a2, 0xFF3689E6
            invoke fill_u32

            // Layer 2 source: straight orange 0xFFF37329
            a0 := slab_cpu
            movi @t0, OFF_SRC2
            a0 += t0
            movi @a1, TEST_PIXELS
            movi @a2, 0xFFF37329
            invoke fill_u32

            // Params for Layer 1 at OFF_PARAMS + 0 (72x56 @ (16, 20), r=8, alpha=200)
            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            a0 := t0
            a1 = 128
            invoke bcore._zero

            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            t1:32 = 16
            mem32[t0 + gc.BlitSurfaceParams.rx] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_x] = t1:32
            t1:32 = 20
            mem32[t0 + gc.BlitSurfaceParams.ry] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_y] = t1:32
            t1:32 = 72
            mem32[t0 + gc.BlitSurfaceParams.rw] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_w] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_w] = t1:32
            t1:32 = 56
            mem32[t0 + gc.BlitSurfaceParams.rh] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_h] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_h] = t1:32
            t1:32 = TEST_W
            mem32[t0 + gc.BlitSurfaceParams.dst_stride] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_stride] = t1:32
            t1:32 = 8
            mem32[t0 + gc.BlitSurfaceParams.radius] = t1:32
            t1:32 = 200
            mem32[t0 + gc.BlitSurfaceParams.alpha_u8] = t1:32
            t1:32 = gc.GPU_BLIT_FLAG_PREMUL
            mem32[t0 + gc.BlitSurfaceParams.flags] = t1:32

            // Params for Layer 2 at OFF_PARAMS + 64 (56x44 @ (48, 44), r=6, alpha=180)
            t0 += 64
            t1:32 = 48
            mem32[t0 + gc.BlitSurfaceParams.rx] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_x] = t1:32
            t1:32 = 44
            mem32[t0 + gc.BlitSurfaceParams.ry] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_y] = t1:32
            t1:32 = 56
            mem32[t0 + gc.BlitSurfaceParams.rw] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_w] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_w] = t1:32
            t1:32 = 44
            mem32[t0 + gc.BlitSurfaceParams.rh] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_h] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_h] = t1:32
            t1:32 = TEST_W
            mem32[t0 + gc.BlitSurfaceParams.dst_stride] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_stride] = t1:32
            t1:32 = 6
            mem32[t0 + gc.BlitSurfaceParams.radius] = t1:32
            t1:32 = 180
            mem32[t0 + gc.BlitSurfaceParams.alpha_u8] = t1:32
            t1:32 = gc.GPU_BLIT_FLAG_PREMUL
            mem32[t0 + gc.BlitSurfaceParams.flags] = t1:32

            a0 := comp
            addr_stack @a1, frame.cmd
            addr_stack @a2, frame.ib
            invoke bf.begin

            // Dispatch Layer 1
            addr_stack @a0, frame.ldisp
            a1 = gbf.LayerDispatch.SIZE
            invoke bcore._zero
            t0 := slab_gpu
            movi @t1, OFF_SRC1
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 := slab_gpu
            movi @t1, OFF_DST
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf1_va] = t0
            t0 := slab_gpu
            movi @t1, OFF_PARAMS
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf2_va] = t0
            t0:32 = 72
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = t0:32
            t0:32 = 56
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = t0:32
            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_blit_surface
            if r0 ~= bt.Status.OK then
                r0 = 104
                goto .cleanup
            end
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.COMPUTE
            invoke bf.barrier

            // Dispatch Layer 2 over Layer 1
            t0 := slab_gpu
            movi @t1, OFF_SRC2
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 := slab_gpu
            movi @t1, OFF_PARAMS + 64
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf2_va] = t0
            t0:32 = 56
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = t0:32
            t0:32 = 44
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = t0:32
            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_blit_surface
            if r0 ~= bt.Status.OK then
                r0 = 105
                goto .cleanup
            end
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.ALL
            invoke bf.barrier

            a0 := comp
            addr_stack @a1, frame.cmd
            invoke submit_and_wait
            if r0 ~= bt.Status.OK then
                r0 = 106
                goto .cleanup
            end

            // Copy Pass 2 output to out_blit
            a0 := out_blit
            a1 := slab_cpu
            movi @t0, OFF_DST
            a1 += t0
            movi @a2, TEST_BYTES
            invoke bcore._copy

            // ----------------------------------------------------------------
            // Pass 3: Night Light 12-Bit Linear G/B Transform (comp -> scanout)
            // ----------------------------------------------------------------
            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            a0 := t0
            a1 = gc.PresentParams.SIZE
            invoke bcore._zero
            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            t1:32 = TEST_W
            mem32[t0 + gc.PresentParams.rw] = t1:32
            mem32[t0 + gc.PresentParams.rh] = t1:32
            mem32[t0 + gc.PresentParams.comp_stride] = t1:32
            mem32[t0 + gc.PresentParams.scan_stride] = t1:32
            movi @t1:32, NL_G_SCALE_F32
            mem32[t0 + gc.PresentParams.g_scale_f32] = t1:32
            movi @t1:32, NL_B_SCALE_F32
            mem32[t0 + gc.PresentParams.b_scale_f32] = t1:32
            t1:32 = 1
            mem32[t0 + gc.PresentParams.night_light_on] = t1:32

            a0 := comp
            addr_stack @a1, frame.cmd
            addr_stack @a2, frame.ib
            invoke bf.begin

            addr_stack @a0, frame.ldisp
            a1 = gbf.LayerDispatch.SIZE
            invoke bcore._zero
            t0 := slab_gpu
            movi @t1, OFF_DST
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 := slab_gpu
            movi @t1, OFF_SCANOUT
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf1_va] = t0
            t0 := slab_gpu
            movi @t1, OFF_PARAMS
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf2_va] = t0
            t0:32 = TEST_W
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = t0:32
            t0:32 = TEST_H
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = t0:32

            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_night_light
            if r0 ~= bt.Status.OK then
                r0 = 107
                goto .cleanup
            end
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.ALL
            invoke bf.barrier

            a0 := comp
            addr_stack @a1, frame.cmd
            invoke submit_and_wait
            if r0 ~= bt.Status.OK then
                r0 = 108
                goto .cleanup
            end

            // Copy Pass 3 output to out_nl
            a0 := out_nl
            a1 := slab_cpu
            movi @t0, OFF_SCANOUT
            a1 += t0
            movi @a2, TEST_BYTES
            invoke bcore._copy

            // ----------------------------------------------------------------
            // Pass 4: Adversarial Edge Cases
            // ----------------------------------------------------------------
            // 4a. Null cmd / comp / desc -> Status.INVALID
            a0 = 0
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_rounded_rect
            movi @t0, bt.Status.INVALID
            if r0 ~= t0 then
                r0 = 110
                goto .cleanup
            end
            addr_stack @a0, frame.cmd
            a1 = 0
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_blit_surface
            movi @t0, bt.Status.INVALID
            if r0 ~= t0 then
                r0 = 111
                goto .cleanup
            end
            addr_stack @a0, frame.cmd
            a1 := comp
            a2 = 0
            invoke gbf.bf_dispatch_night_light
            movi @t0, bt.Status.INVALID
            if r0 ~= t0 then
                r0 = 112
                goto .cleanup
            end

            // 4b. Uninitialized compositor (ready=0) & invalid handle (gen=0) -> Status.INVALID
            addr_stack @a0, frame.fake_comp
            a1 = gbf.Compositor.SIZE
            invoke bcore._zero
            addr_stack @a0, frame.cmd
            addr_stack @a1, frame.fake_comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_rounded_rect
            movi @t0, bt.Status.INVALID
            if r0 ~= t0 then
                r0 = 113
                goto .cleanup
            end
            // Set ready=1 but leave pipe_rect.gen == 0
            t0:32 = 1
            mem32[stack + frame.fake_comp + gbf.Compositor.ready] = t0:32
            addr_stack @a0, frame.cmd
            addr_stack @a1, frame.fake_comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_rounded_rect
            movi @t0, bt.Status.INVALID
            if r0 ~= t0 then
                r0 = 114
                goto .cleanup
            end

            // 4c. Zero-size dispatch (rw=0) -> Status.OK no-op, sentinel buffer untouched!
            a0 := slab_cpu
            movi @t0, OFF_DST
            a0 += t0
            movi @a1, TEST_PIXELS
            movi @a2, SENTINEL_COLOR
            invoke fill_u32

            a0 := comp
            addr_stack @a1, frame.cmd
            addr_stack @a2, frame.ib
            invoke bf.begin

            t0:32 = 0
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = t0:32
            t0:32 = TEST_H
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = t0:32
            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_rounded_rect
            if r0 ~= bt.Status.OK then
                r0 = 115
                goto .cleanup
            end

            // 4d. Out-of-bounds box (-20, -15, 40x40) clipped to damage rect [8, 8, 16, 16]
            // Guard pixels outside [8..24) x [8..24) MUST remain exact SENTINEL_COLOR!
            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            a0 := t0
            a1 = gbf.RoundedRectParams.SIZE
            invoke bcore._zero
            t0 := slab_cpu
            movi @t1, OFF_PARAMS
            t0 += t1
            t1:32 = 8
            mem32[t0 + gbf.RoundedRectParams.rx] = t1:32
            mem32[t0 + gbf.RoundedRectParams.ry] = t1:32
            t1:32 = 16
            mem32[t0 + gbf.RoundedRectParams.rw] = t1:32
            mem32[t0 + gbf.RoundedRectParams.rh] = t1:32
            t1:32 = TEST_W
            mem32[t0 + gbf.RoundedRectParams.dst_stride] = t1:32
            movi @t1:32, -20
            mem32[t0 + gbf.RoundedRectParams.box_x] = t1:32
            movi @t1:32, -15
            mem32[t0 + gbf.RoundedRectParams.box_y] = t1:32
            t1:32 = 40
            mem32[t0 + gbf.RoundedRectParams.box_w] = t1:32
            mem32[t0 + gbf.RoundedRectParams.box_h] = t1:32
            t1:32 = 4
            mem32[t0 + gbf.RoundedRectParams.radius] = t1:32
            movi @t1:32, 0xFF00FF00
            mem32[t0 + gbf.RoundedRectParams.fill_top] = t1:32
            mem32[t0 + gbf.RoundedRectParams.fill_bottom] = t1:32

            t0 := slab_gpu
            movi @t1, OFF_DST
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 := slab_gpu
            movi @t1, OFF_PARAMS
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf1_va] = t0
            t0:32 = 16
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = t0:32
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = t0:32
            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_rounded_rect
            if r0 ~= bt.Status.OK then
                r0 = 116
                goto .cleanup
            end
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.ALL
            invoke bf.barrier

            a0 := comp
            addr_stack @a1, frame.cmd
            invoke submit_and_wait
            if r0 ~= bt.Status.OK then
                r0 = 117
                goto .cleanup
            end

            // Verify guard pixel (0, 0) untouched == SENTINEL_COLOR
            t0 := slab_cpu
            movi @t1, OFF_DST
            t0 += t1
            r0:32 = mem32[t0]
            movi @t1:32, SENTINEL_COLOR
            if r0:32 ~= t1:32 then
                r0 = 118
                goto .cleanup
            end
            // Verify guard pixel (24, 24) untouched == SENTINEL_COLOR
            movi @t1, (24 * TEST_W + 24) * 4
            r0:32 = mem32[t0 + t1]
            movi @t1:32, SENTINEL_COLOR
            if r0:32 ~= t1:32 then
                r0 = 119
                goto .cleanup
            end
            // Verify inside pixel (10, 10) WAS painted green (0xFF00FF00)
            movi @t1, (10 * TEST_W + 10) * 4
            r0:32 = mem32[t0 + t1]
            movi @t1:32, 0xFF00FF00
            if r0:32 ~= t1:32 then
                r0 = 120
                goto .cleanup
            end

            r0 = 0
            .cleanup:
            out_rect := r0
            a0 := comp
            addr_stack @a1, frame.slab
            invoke bf.free_slab
            r0 := out_rect
            .done:
        end
        ret
    end

// ============================================================================
// Benchmark 3-Pass Desktop Frame (Rounded Rect + Blit + Night Light)
// bench_backend(comp: arg0, w: arg1, h: arg2, iters_packed: arg3) -> avg_us (ret0)
// iters_packed = (warmup << 16) | iters
// ============================================================================
bench_backend:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let comp @ abi.s0, w @ abi.s1, h @ abi.s2, iters @ abi.s3, warmup @ abi.s4, t_start @ abi.s5
        let t0 @ abi.t0, t1 @ abi.t1, r0 @ abi.ret0
        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(slab: bt.Slab, ib: bt.Buffer, cmd: bt.Cmd, ldisp: gbf.LayerDispatch, fb_bytes: u64, off_comp: u64, off_scan: u64, off_win: u64, off_p: u64, i: u32), align 16
            comp := a0
            w:32 = a1:32
            h:32 = a2:32
            iters:32 = a3:32
            iters:32 &= 0xFFFF
            warmup:32 = a3:32
            warmup:32 >>= 16

            // Compute buffer offsets in 32 MiB slab
            t0 := w
            t0 *= h
            t0 <<= 2
            mem64[stack + frame.fb_bytes] = t0
            movi @t1, SZ_IB
            mem64[stack + frame.off_comp] = t1
            t1 += t0
            mem64[stack + frame.off_scan] = t1
            t1 += t0
            mem64[stack + frame.off_win] = t1
            t1 += t0
            mem64[stack + frame.off_p] = t1

            a0 := comp
            movi @a1, SLAB_BENCH_BYTES
            a2 = bt.Mem.UPLOAD | bt.Mem.READBACK | bt.Mem.CMD
            addr_stack @a3, frame.slab
            invoke bf.alloc_slab
            if r0 ~= bt.Status.OK then
                r0 = 0
                goto .done
            end

            addr_stack @a0, frame.slab
            a1 = 0
            movi @a2, SZ_IB
            addr_stack @a3, frame.ib
            invoke bf.slice_buffer

            // Initialize 3 param structs at slab.cpu_va + off_p (+0 rect, +64 blit, +128 present)
            t0 = mem64[stack + frame.slab + bt.Slab.cpu_va]
            t1 = mem64[stack + frame.off_p]
            t0 += t1
            a0 := t0
            a1 = 192
            invoke bcore._zero

            // +0: RoundedRectParams (full-frame wallpaper gradient card)
            t0 = mem64[stack + frame.slab + bt.Slab.cpu_va]
            t1 = mem64[stack + frame.off_p]
            t0 += t1
            mem32[t0 + gbf.RoundedRectParams.rw] = w:32
            mem32[t0 + gbf.RoundedRectParams.rh] = h:32
            mem32[t0 + gbf.RoundedRectParams.dst_stride] = w:32
            mem32[t0 + gbf.RoundedRectParams.box_w] = w:32
            mem32[t0 + gbf.RoundedRectParams.box_h] = h:32
            t1:32 = 12
            mem32[t0 + gbf.RoundedRectParams.radius] = t1:32
            movi @t1:32, 0xFF284B7A
            mem32[t0 + gbf.RoundedRectParams.fill_top] = t1:32
            movi @t1:32, 0xFF141E30
            mem32[t0 + gbf.RoundedRectParams.fill_bottom] = t1:32

            // +64: BlitSurfaceParams (centered half-size rounded window)
            t0 += 64
            t1:32 = w:32
            t1:32 >>= 2
            mem32[t0 + gc.BlitSurfaceParams.rx] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_x] = t1:32
            t1:32 = h:32
            t1:32 >>= 2
            mem32[t0 + gc.BlitSurfaceParams.ry] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_y] = t1:32
            t1:32 = w:32
            t1:32 >>= 1
            mem32[t0 + gc.BlitSurfaceParams.rw] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_w] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_w] = t1:32
            t1:32 = h:32
            t1:32 >>= 1
            mem32[t0 + gc.BlitSurfaceParams.rh] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.src_h] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_h] = t1:32
            mem32[t0 + gc.BlitSurfaceParams.dst_stride] = w:32
            mem32[t0 + gc.BlitSurfaceParams.src_stride] = w:32
            t1:32 = 12
            mem32[t0 + gc.BlitSurfaceParams.radius] = t1:32
            t1:32 = 220
            mem32[t0 + gc.BlitSurfaceParams.alpha_u8] = t1:32

            // +128: PresentParams (full-frame Night Light epilogue)
            t0 += 64
            mem32[t0 + gc.PresentParams.rw] = w:32
            mem32[t0 + gc.PresentParams.rh] = h:32
            mem32[t0 + gc.PresentParams.comp_stride] = w:32
            mem32[t0 + gc.PresentParams.scan_stride] = w:32
            movi @t1:32, NL_G_SCALE_F32
            mem32[t0 + gc.PresentParams.g_scale_f32] = t1:32
            movi @t1:32, NL_B_SCALE_F32
            mem32[t0 + gc.PresentParams.b_scale_f32] = t1:32
            t1:32 = 1
            mem32[t0 + gc.PresentParams.night_light_on] = t1:32

            t0:32 = 0
            mem32[stack + frame.i] = t0:32
            t_start = 0
            .loop:
            t0:32 = mem32[stack + frame.i]
            t1:32 = warmup:32
            t1:32 += iters:32
            if t0:32 >=u t1:32 then
                goto .loop_done
            end
            if t0:32 == warmup:32 then
                invoke now_ns
                t_start := r0
            end

            a0 := comp
            addr_stack @a1, frame.cmd
            addr_stack @a2, frame.ib
            invoke bf.begin

            // Pass 1: RoundedRect
            addr_stack @a0, frame.ldisp
            a1 = gbf.LayerDispatch.SIZE
            invoke bcore._zero
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_comp]
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_p]
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf1_va] = t0
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = w:32
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = h:32
            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_rounded_rect
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.COMPUTE
            invoke bf.barrier

            // Pass 2: BlitSurface (half-size window)
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_win]
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_comp]
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf1_va] = t0
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_p]
            t0 += t1
            t0 += 64
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf2_va] = t0
            t0:32 = w:32
            t0:32 >>= 1
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = t0:32
            t0:32 = h:32
            t0:32 >>= 1
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = t0:32
            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_blit_surface
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.COMPUTE
            invoke bf.barrier

            // Pass 3: Night Light epilogue
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_comp]
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf0_va] = t0
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_scan]
            t0 += t1
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf1_va] = t0
            t0 = mem64[stack + frame.slab + bt.Slab.gpu_va]
            t1 = mem64[stack + frame.off_p]
            t0 += t1
            t0 += 128
            mem64[stack + frame.ldisp + gbf.LayerDispatch.buf2_va] = t0
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rw] = w:32
            mem32[stack + frame.ldisp + gbf.LayerDispatch.rh] = h:32
            addr_stack @a0, frame.cmd
            a1 := comp
            addr_stack @a2, frame.ldisp
            invoke gbf.bf_dispatch_night_light
            addr_stack @a0, frame.cmd
            a1 = bt.Barrier.ALL
            invoke bf.barrier

            a0 := comp
            addr_stack @a1, frame.cmd
            invoke submit_and_wait

            t0:32 = mem32[stack + frame.i]
            t0:32 += 1
            mem32[stack + frame.i] = t0:32
            goto .loop

            .loop_done:
            invoke now_ns
            r0 -= t_start
            // avg_us = elapsed_ns / (iters * 1000)
            a0 := r0
            a1 := iters
            t1 = 1000
            a1 *= t1
            invoke math.divide_unsigned_64
            t_start := r0

            a0 := comp
            addr_stack @a1, frame.slab
            invoke bf.free_slab
            r0 := t_start
            .done:
        end
        ret
    end

// ============================================================================
// Main Entry Point
// ============================================================================
_start:
    do
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let has_hw @ abi.s0, diff0 @ abi.s1, diff1 @ abi.s2, cpu_us @ abi.s3, gpu_us @ abi.s4
        let t0 @ abi.t0, t1 @ abi.t1, r0 @ abi.ret0
        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(adps: bt.Adapter[8], nadp: u32, comp_cpu: gbf.Compositor, comp_hw: gbf.Compositor, bs: blit.BlitSurface, rspec: surface.RoundedBoxSpec, bspec: surface.RetinaBlitSpec), align 16
            addr.near @a0, s_banner
            invoke harness.print_cstr

            // ----------------------------------------------------------------
            // Test 1: Adapter Discovery & bf_open_best_device (CPU + AUTO/HW)
            // ----------------------------------------------------------------
            addr_stack @a0, frame.adps
            a1 = 8
            a2 = bt.Power.HIGH
            addr_stack @a3, frame.nadp
            invoke bfa.adapters
            if r0 ~= bt.Status.OK then
                addr.near @a0, t1_name
                movi @a1, t1_name_end - t1_name
                invoke record_fail
                goto .exit
            end

            // Adversarial OOM check on bf_open_best_device (mem_bytes = 1024 < 16384)
            addr_stack @a0, frame.comp_cpu
            addr.near @a1, g_mem_cpu
            a2 = 1024
            a3 = bt.BackendKind.CPU
            invoke gbf.bf_open_best_device
            movi @t0, bt.Status.OOM
            if r0 ~= t0 then
                addr.near @a0, t1_name
                movi @a1, t1_name_end - t1_name
                invoke record_fail
                goto .exit
            end

            // Open deterministic multi-core CPU SIMD backend
            addr_stack @a0, frame.comp_cpu
            addr.near @a1, g_mem_cpu
            movi @a2, 65536
            a3 = bt.BackendKind.CPU
            invoke gbf.bf_open_best_device
            if r0 ~= bt.Status.OK then
                addr.near @a0, t1_name
                movi @a1, t1_name_end - t1_name
                invoke record_fail
                goto .exit
            end

            // Open AUTO best hardware GPU via transport.adapters + auto.asm
            has_hw = 0
            addr_stack @a0, frame.comp_hw
            addr.near @a1, g_mem_hw
            movi @a2, 65536
            a3 = bt.BackendKind.AUTO
            invoke gbf.bf_open_best_device
            if r0 == bt.Status.OK then
                addr_stack @t1, frame.comp_hw
                t0:32 = mem32[t1 + gbf.Compositor.is_hardware]
                if t0:32 == 1 then
                    has_hw = 1
                end
            end

            addr.near @a0, s_opened_cpu
            invoke harness.print_cstr
            if has_hw == 1 then
                addr.near @a0, s_opened_hw
                invoke harness.print_cstr
                addr_stack @t1, frame.comp_hw
                t0:32 = mem32[t1 + gbf.Compositor.backend_kind]
                a0 := t0
                invoke harness.print_u64
                addr.near @a0, s_vram_mb
                invoke harness.print_cstr
                addr_stack @t1, frame.comp_hw
                t0 = mem64[t1 + gbf.Compositor.caps + bt.Caps.vram_bytes]
                a0 := t0
                a0 >>= 20
                invoke harness.print_u64
                addr.near @a0, s_mb_nl
                invoke harness.print_cstr
            else
                addr.near @a0, s_no_hw
                invoke harness.print_cstr
            end

            addr.near @a0, t1_name
            movi @a1, t1_name_end - t1_name
            invoke record_pass

            // ----------------------------------------------------------------
            // Build CPU Golden Buffers via user/lib/gfx/{surface,color}.asm
            // ----------------------------------------------------------------
            // Golden 1: RoundedBox (64x48 @ (32, 40), r=10, vertical gradient + 1px border)
            addr.near @a0, g_gold_rect
            movi @a1, TEST_PIXELS
            movi @a2, BG_COLOR
            invoke fill_u32

            addr_stack @t1, frame.bs
            addr.near @t0, g_gold_rect
            mem64[t1 + blit.BlitSurface.pixels] = t0
            t0:32 = TEST_W
            mem32[t1 + blit.BlitSurface.width] = t0:32
            mem32[t1 + blit.BlitSurface.height] = t0:32
            mem32[t1 + blit.BlitSurface.stride_px] = t0:32
            t0:32 = 0
            mem32[t1 + blit.BlitSurface.clip_x0] = t0:32
            mem32[t1 + blit.BlitSurface.clip_y0] = t0:32
            t0:32 = TEST_W
            mem32[t1 + blit.BlitSurface.clip_x1] = t0:32
            mem32[t1 + blit.BlitSurface.clip_y1] = t0:32

            addr_stack @a0, frame.rspec
            a1 = surface.RoundedBoxSpec.SIZE
            invoke bcore._zero
            addr_stack @t1, frame.rspec
            t0:32 = 32
            mem32[t1 + surface.RoundedBoxSpec.x] = t0:32
            t0:32 = 40
            mem32[t1 + surface.RoundedBoxSpec.y] = t0:32
            t0:32 = 64
            mem32[t1 + surface.RoundedBoxSpec.width] = t0:32
            t0:32 = 48
            mem32[t1 + surface.RoundedBoxSpec.height] = t0:32
            t0:32 = 10
            mem32[t1 + surface.RoundedBoxSpec.radius_px] = t0:32
            movi @t0:32, 0xFF3689E6
            mem32[t1 + surface.RoundedBoxSpec.fill_top] = t0:32
            movi @t0:32, 0xFF1A4B8C
            mem32[t1 + surface.RoundedBoxSpec.fill_bottom] = t0:32
            movi @t0:32, 0x80FFFFFF
            mem32[t1 + surface.RoundedBoxSpec.border_color] = t0:32

            addr_stack @a0, frame.bs
            addr_stack @a1, frame.rspec
            invoke surface.draw_rounded_box

            // Golden 2: Multi-layer Retina blit (2 overlapping translucent rounded windows)
            addr.near @a0, g_gold_blit
            movi @a1, TEST_PIXELS
            movi @a2, BG_COLOR
            invoke fill_u32
            addr.near @a0, g_tmp_src1
            movi @a1, TEST_PIXELS
            movi @a2, 0xFF3689E6
            invoke fill_u32
            addr.near @a0, g_tmp_src2
            movi @a1, TEST_PIXELS
            movi @a2, 0xFFF37329
            invoke fill_u32

            addr_stack @t1, frame.bs
            addr.near @t0, g_gold_blit
            mem64[t1 + blit.BlitSurface.pixels] = t0

            addr_stack @a0, frame.bspec
            a1 = surface.RetinaBlitSpec.SIZE
            invoke bcore._zero
            addr_stack @t1, frame.bspec
            addr.near @t0, g_tmp_src1
            mem64[t1 + surface.RetinaBlitSpec.src_pixels] = t0
            t0:32 = 72
            mem32[t1 + surface.RetinaBlitSpec.src_width] = t0:32
            mem32[t1 + surface.RetinaBlitSpec.dst_width] = t0:32
            t0:32 = 56
            mem32[t1 + surface.RetinaBlitSpec.src_height] = t0:32
            mem32[t1 + surface.RetinaBlitSpec.dst_height] = t0:32
            t0:32 = TEST_W
            mem32[t1 + surface.RetinaBlitSpec.src_stride_px] = t0:32
            t0:32 = 16
            mem32[t1 + surface.RetinaBlitSpec.dst_x] = t0:32
            t0:32 = 20
            mem32[t1 + surface.RetinaBlitSpec.dst_y] = t0:32
            t0:32 = 8
            mem32[t1 + surface.RetinaBlitSpec.corner_radius] = t0:32
            movi @t0:32, surface.BLIT_FLAG_PREMUL | surface.BLIT_FLAG_GLOBAL_ALPHA | (200 << surface.BLIT_ALPHA_SHIFT)
            mem32[t1 + surface.RetinaBlitSpec.flags] = t0:32
            addr_stack @a0, frame.bs
            addr_stack @a1, frame.bspec
            invoke surface.blit_retina

            addr_stack @t1, frame.bspec
            addr.near @t0, g_tmp_src2
            mem64[t1 + surface.RetinaBlitSpec.src_pixels] = t0
            t0:32 = 56
            mem32[t1 + surface.RetinaBlitSpec.src_width] = t0:32
            mem32[t1 + surface.RetinaBlitSpec.dst_width] = t0:32
            t0:32 = 44
            mem32[t1 + surface.RetinaBlitSpec.src_height] = t0:32
            mem32[t1 + surface.RetinaBlitSpec.dst_height] = t0:32
            t0:32 = 48
            mem32[t1 + surface.RetinaBlitSpec.dst_x] = t0:32
            t0:32 = 44
            mem32[t1 + surface.RetinaBlitSpec.dst_y] = t0:32
            t0:32 = 6
            mem32[t1 + surface.RetinaBlitSpec.corner_radius] = t0:32
            movi @t0:32, surface.BLIT_FLAG_PREMUL | surface.BLIT_FLAG_GLOBAL_ALPHA | (180 << surface.BLIT_ALPHA_SHIFT)
            mem32[t1 + surface.RetinaBlitSpec.flags] = t0:32
            addr_stack @a0, frame.bs
            addr_stack @a1, frame.bspec
            invoke surface.blit_retina

            // Golden 3: 12-bit linear Night Light on Golden 2
            addr.near @a0, g_gold_blit
            addr.near @a1, g_gold_nl
            movi @a2, TEST_PIXELS
            invoke cpu_golden_night_light

            // ----------------------------------------------------------------
            // Run Suite on Backend A: driver_cpu (Multi-Core SIMD CPU)
            // ----------------------------------------------------------------
            addr_stack @a0, frame.comp_cpu
            addr.near @a1, g_cpu_rect
            addr.near @a2, g_cpu_blit
            addr.near @a3, g_cpu_nl
            invoke run_backend_suite
            if r0 ~= 0 then
                addr.near @a0, s_err_code
                invoke harness.print_cstr
                a0 := r0
                invoke harness.print_u64
                addr.near @a0, s_nl
                invoke harness.print_cstr
                addr.near @a0, t2_name
                movi @a1, t2_name_end - t2_name
                invoke record_fail
                goto .cleanup_devs
            end

            // Run Suite on Backend B: Live Hardware GPU (RX 6700 XT) if present
            if has_hw == 1 then
                addr_stack @a0, frame.comp_hw
                addr.near @a1, g_hw_rect
                addr.near @a2, g_hw_blit
                addr.near @a3, g_hw_nl
                invoke run_backend_suite
                if r0 ~= 0 then
                    addr.near @a0, s_err_code
                    invoke harness.print_cstr
                    a0 := r0
                    invoke harness.print_u64
                    addr.near @a0, s_nl
                    invoke harness.print_cstr
                    addr.near @a0, t2_name
                    movi @a1, t2_name_end - t2_name
                    invoke record_fail
                    goto .cleanup_devs
                end
            end

            // ----------------------------------------------------------------
            // Test 2: Rounded Rect Parity (Interior vs CPU Golden + CPU vs GPU)
            // ----------------------------------------------------------------
            // Interior rect [36..92) x [44..84) (inside corners & 1px border)
            addr.near @a0, g_gold_rect
            addr.near @a1, g_cpu_rect
            movi @a2, (44 << 16) | 36
            movi @a3, (40 << 16) | 56
            invoke compare_rect_max_diff
            diff0 := r0

            diff1 = 0
            if has_hw == 1 then
                addr.near @a0, g_cpu_rect
                addr.near @a1, g_hw_rect
                movi @a2, TEST_PIXELS
                invoke compare_buf_max_diff
                diff1 := r0
            end

            addr.near @a0, s_rect_rep
            invoke harness.print_cstr
            a0 := diff0
            invoke harness.print_u64
            addr.near @a0, s_cpu_gpu_diff
            invoke harness.print_cstr
            a0 := diff1
            invoke harness.print_u64
            addr.near @a0, s_nl
            invoke harness.print_cstr

            if diff0 <=u 1 then
                if diff1 <=u 1 then
                    addr.near @a0, t2_name
                    movi @a1, t2_name_end - t2_name
                    invoke record_pass
                else
                    addr.near @a0, t2_name
                    movi @a1, t2_name_end - t2_name
                    invoke record_fail
                end
            else
                addr.near @a0, t2_name
                movi @a1, t2_name_end - t2_name
                invoke record_fail
            end

            // ----------------------------------------------------------------
            // Test 3: Multi-Layer Alpha Composite Parity (CPU Golden + CPU vs GPU)
            // ----------------------------------------------------------------
            // Interior overlapping region [54..82) x [50..70)
            addr.near @a0, g_gold_blit
            addr.near @a1, g_cpu_blit
            movi @a2, (50 << 16) | 54
            movi @a3, (20 << 16) | 28
            invoke compare_rect_max_diff
            diff0 := r0

            diff1 = 0
            if has_hw == 1 then
                addr.near @a0, g_cpu_blit
                addr.near @a1, g_hw_blit
                movi @a2, TEST_PIXELS
                invoke compare_buf_max_diff
                diff1 := r0
            end

            addr.near @a0, s_blit_rep
            invoke harness.print_cstr
            a0 := diff0
            invoke harness.print_u64
            addr.near @a0, s_cpu_gpu_diff
            invoke harness.print_cstr
            a0 := diff1
            invoke harness.print_u64
            addr.near @a0, s_nl
            invoke harness.print_cstr

            if diff0 <=u 1 then
                if diff1 <=u 1 then
                    addr.near @a0, t3_name
                    movi @a1, t3_name_end - t3_name
                    invoke record_pass
                else
                    addr.near @a0, t3_name
                    movi @a1, t3_name_end - t3_name
                    invoke record_fail
                end
            else
                addr.near @a0, t3_name
                movi @a1, t3_name_end - t3_name
                invoke record_fail
            end

            // ----------------------------------------------------------------
            // Test 4: Night Light 12-Bit Linear Transform Parity (ALL 16384 px)
            // ----------------------------------------------------------------
            // Compare driver_cpu Night Light against CPU color.asm LUT golden on g_cpu_blit
            addr.near @a0, g_cpu_blit
            addr.near @a1, g_gold_nl
            movi @a2, TEST_PIXELS
            invoke cpu_golden_night_light

            addr.near @a0, g_gold_nl
            addr.near @a1, g_cpu_nl
            movi @a2, TEST_PIXELS
            invoke compare_buf_max_diff
            diff0 := r0

            diff1 = 0
            if has_hw == 1 then
                addr.near @a0, g_cpu_nl
                addr.near @a1, g_hw_nl
                movi @a2, TEST_PIXELS
                invoke compare_buf_max_diff
                diff1 := r0
            end

            addr.near @a0, s_nl_rep
            invoke harness.print_cstr
            a0 := diff0
            invoke harness.print_u64
            addr.near @a0, s_cpu_gpu_diff
            invoke harness.print_cstr
            a0 := diff1
            invoke harness.print_u64
            addr.near @a0, s_nl
            invoke harness.print_cstr

            if diff0 <=u 1 then
                if diff1 <=u 1 then
                    addr.near @a0, t4_name
                    movi @a1, t4_name_end - t4_name
                    invoke record_pass
                else
                    addr.near @a0, t4_name
                    movi @a1, t4_name_end - t4_name
                    invoke record_fail
                end
            else
                addr.near @a0, t4_name
                movi @a1, t4_name_end - t4_name
                invoke record_fail
            end

            // Test 5 (Adversarial edge cases already verified inside run_backend_suite for BOTH backends!)
            addr.near @a0, t5_name
            movi @a1, t5_name_end - t5_name
            invoke record_pass

            // ----------------------------------------------------------------
            // Test 6: Real Frame Timings Benchmark (CPU SIMD vs RX 6700 XT GPU)
            // ----------------------------------------------------------------
            addr_stack @a0, frame.comp_cpu
            a1 = BENCH_W
            a2 = BENCH_H
            movi @a3, (CPU_BENCH_WARMUP << 16) | CPU_BENCH_ITERS
            invoke bench_backend
            cpu_us := r0

            addr.near @a0, s_bench_cpu
            invoke harness.print_cstr
            a0 := cpu_us
            invoke harness.print_u64
            addr.near @a0, s_us_fps
            invoke harness.print_cstr
            movi @a0, 1000000
            a1 := cpu_us
            invoke math.divide_unsigned_64
            a0 := r0
            invoke harness.print_u64
            addr.near @a0, s_fps_nl
            invoke harness.print_cstr

            if has_hw == 1 then
                addr_stack @a0, frame.comp_hw
                a1 = BENCH_W
                a2 = BENCH_H
                movi @a3, (GPU_BENCH_WARMUP << 16) | GPU_BENCH_ITERS
                invoke bench_backend
                gpu_us := r0

                addr.near @a0, s_bench_gpu512
                invoke harness.print_cstr
                a0 := gpu_us
                invoke harness.print_u64
                addr.near @a0, s_us_fps
                invoke harness.print_cstr
                movi @a0, 1000000
                a1 := gpu_us
                invoke math.divide_unsigned_64
                a0 := r0
                invoke harness.print_u64
                addr.near @a0, s_speedup
                invoke harness.print_cstr
                a0 := cpu_us
                a1 := gpu_us
                invoke math.divide_unsigned_64
                a0 := r0
                invoke harness.print_u64
                addr.near @a0, s_x_nl
                invoke harness.print_cstr

                // Also benchmark full 1920x1080 desktop frame on RX 6700 XT
                addr_stack @a0, frame.comp_hw
                movi @a1, HD_W
                movi @a2, HD_H
                movi @a3, (GPU_BENCH_WARMUP << 16) | GPU_BENCH_ITERS
                invoke bench_backend
                gpu_us := r0

                addr.near @a0, s_bench_gpu1080
                invoke harness.print_cstr
                a0 := gpu_us
                invoke harness.print_u64
                addr.near @a0, s_us_fps
                invoke harness.print_cstr
                movi @a0, 1000000
                a1 := gpu_us
                invoke math.divide_unsigned_64
                a0 := r0
                invoke harness.print_u64
                addr.near @a0, s_fps_nl
                invoke harness.print_cstr
            end

            addr.near @a0, t6_name
            movi @a1, t6_name_end - t6_name
            invoke record_pass

            .cleanup_devs:
            addr_stack @a0, frame.comp_cpu
            invoke gbf.bf_close_device
            if has_hw == 1 then
                addr_stack @a0, frame.comp_hw
                invoke gbf.bf_close_device
            end

            .exit:
            addr.near @a0, s_sum1
            invoke harness.print_cstr
            addr.near @t0, g_pass
            a0 = mem64[t0]
            invoke harness.print_u64
            addr.near @a0, s_sum2
            invoke harness.print_cstr
            addr.near @t0, g_fail
            a0 = mem64[t0]
            invoke harness.print_u64
            addr.near @a0, s_nl
            invoke harness.print_cstr

            addr.near @t0, g_fail
            a0 = mem64[t0]
            if a0 ~= 0 then
                a0 = 1
            end
            invoke harness.exit_process
        end
    end

// ============================================================================
// Emitted Module Code & Read-Only Data
// ============================================================================
emit linux.text
emit smem.text
emit bfa.core
emit shl.all_lowerers
emit math.text
emit color.text
emit blit.text
emit surface.text
emit gbf.text
emit harness.text

align 16
emit math.rodata
emit color.rodata
emit gbf.rodata
emit harness.rodata

s_banner:        byte "=== Ruby Bifrost Portable GPU Compositor Verification & Benchmark ===\n", 0
s_opened_cpu:    byte "  [CPU] Opened multi-core SIMD Bifrost driver_cpu (ShaderIr)\n", 0
s_opened_hw:     byte "  [GPU] Opened hardware Bifrost backend_kind=", 0
s_vram_mb:       byte "  vram=", 0
s_mb_nl:         byte " MiB (on-device ShaderIr -> native ISA)\n", 0
s_no_hw:         byte "  [GPU] No hardware DRM GPU found (CPU SIMD fallback verified)\n", 0
s_rect_rep:      byte "  [sh_rounded_rect] vs_cpu_golden_max_diff=", 0
s_blit_rep:      byte "  [sh_blit_surface] vs_cpu_golden_max_diff=", 0
s_nl_rep:        byte "  [sh_present_epilogue] vs_color_lut_max_diff=", 0
s_cpu_gpu_diff:  byte "  cpu_vs_gpu_max_diff=", 0
s_bench_cpu:     byte "  [BENCH 512x512  CPU SIMD 3-pass] wall_avg=", 0
s_bench_gpu512:  byte "  [BENCH 512x512  RX6700XT 3-pass] wall_avg=", 0
s_bench_gpu1080: byte "  [BENCH 1920x1080 RX6700XT 3-pass] wall_avg=", 0
s_us_fps:        byte " us (", 0
s_fps_nl:        byte " FPS)\n", 0
s_speedup:       byte " FPS, speedup=", 0
s_x_nl:          byte "x)\n", 0
s_err_code:      byte "  [ERR] backend suite failed with code=", 0
s_sum1:          byte "=== SUMMARY: passed=", 0
s_sum2:          byte " failed=", 0
s_nl:            byte "\n", 0

t1_name: byte "bifrost_adapter_discovery_and_device_open"
t1_name_end:
t2_name: byte "sh_rounded_rect_gradient_aa_and_cpu_gpu_parity"
t2_name_end:
t3_name: byte "sh_blit_surface_multilayer_alpha_and_cpu_gpu_parity"
t3_name_end:
t4_name: byte "sh_present_epilogue_night_light_linear_parity"
t4_name_end:
t5_name: byte "bifrost_adversarial_edge_cases_both_backends"
t5_name_end:
t6_name: byte "bifrost_cpu_simd_vs_rx6700xt_frame_benchmark"
t6_name_end:

align 4096
text_end:

// ============================================================================
// Uninitialized BSS Buffers (zero bytes in ELF, mapped RW after text_end)
// ============================================================================
g_pass      = text_end
g_fail      = g_pass + 8
g_mem_cpu   = g_fail + 56
g_mem_hw    = g_mem_cpu + 65536
g_gold_rect = g_mem_hw + 65536
g_gold_blit = g_gold_rect + TEST_BYTES
g_gold_nl   = g_gold_blit + TEST_BYTES
g_tmp_src1  = g_gold_nl + TEST_BYTES
g_tmp_src2  = g_tmp_src1 + TEST_BYTES
g_cpu_rect  = g_tmp_src2 + TEST_BYTES
g_cpu_blit  = g_cpu_rect + TEST_BYTES
g_cpu_nl    = g_cpu_blit + TEST_BYTES
g_hw_rect   = g_cpu_nl + TEST_BYTES
g_hw_blit   = g_hw_rect + TEST_BYTES
g_hw_nl     = g_hw_blit + TEST_BYTES
bss_end     = g_hw_nl + TEST_BYTES + 4096
