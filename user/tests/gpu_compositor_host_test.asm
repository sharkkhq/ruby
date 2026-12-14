// user/tests/gpu_compositor_host_test.asm — Milestone G4 Real-Silicon Verification & 1080p/4K Benchmark
// Tests user/lib/gfx/gpu_compositor.asm on real AMD RX 6700 XT (/dev/dri/renderD128) via std/gpu/backend/amd_drm.asm.
// Compares GPU output against CPU user/lib/gfx/{surface,blur_shadow,color}.asm golden output and benchmarks
// full 4-window + wallpaper + shadows + frosted-glass Pelipper dock + Night Light frames at 1080p and 4K.

bits 64
org 0x400000

import "std/abi/elf64.asm" as elf
import "std/abi/linux.asm" as sys
import "std/abi/drm.asm" as drm
import "std/mem.asm" as mem
import "std/fmt.asm" as fmt
import "std/os/linux.asm" as linux
import "std/gfx/blit.asm" as blit
import "std/gpu/types.asm" as gt
import "std/gpu/mem.asm" as gmem
import "std/gpu/amd/pm4_regs.asm" as apm4r
import "std/gpu/amd/gfx10_regs.asm" as ag10r
import "std/gpu/amd/pm4.asm" as apm4
import "std/gpu/amd/compute.asm" as acs
import "std/gpu/amd/cmd.asm" as acmd
import "std/gpu/drm/amdgpu_rt.asm" as amdgpu
import "std/gpu/backend/amd_drm.asm" as gpu
import "user/lib/gfx/math.asm" as math
import "user/lib/gfx/color.asm" as color
import "user/lib/gfx/surface.asm" as surface
import "user/lib/gfx/blur_shadow.asm" as effects
import "user/lib/gfx/gpu_compositor.asm" as gc
import "user/tests/host_harness.asm" as harness

TEST_W      = 128
TEST_H      = 128
TEST_PIXELS = TEST_W * TEST_H
TEST_BYTES  = TEST_PIXELS * 4

GTT_SLAB_BYTES  = 16777216          // 16 MiB host-visible GTT slab (IB, pipelines, params, test buffers)
VRAM_SLAB_BYTES = 134217728         // 128 MiB device-local GDDR6 VRAM slab (1080p & 4K benchmark)
IB_BYTES        = 65536
BENCH_WARMUP    = 10
BENCH_ITERS     = 100

ehdr:
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=mem_end - text_end)

// ============================================================================
// Helpers
// ============================================================================

record_pass:
    inc qword [rel n_pass]
    jmp harness.report_pass

record_fail:
    inc qword [rel n_fail]
    jmp harness.report_fail

print_hex64:
    frame save locals(buf: u8[32]), align 16
        mov rdx, rdi
        lea rdi, [rsp + frame.buf]
        mov esi, 32
        call fmt.u64_hex
        test rdx, rdx
        jz .done
        mov rdx, rax
        lea rsi, [rsp + frame.buf]
        mov edi, sys.STDOUT
        call linux.write_all
    .done:
    end
    ret

// now_ns() -> rax = CLOCK_MONOTONIC nanoseconds
now_ns:
    frame save locals(ts: sys.Timespec), align 16
        mov edi, sys.CLOCK_MONOTONIC
        lea rsi, [rsp + frame.ts]
        call linux.clock_gettime
        mov rax, [rsp + frame.ts + sys.Timespec.tv_sec]
        imul rax, rax, 1000000000
        add rax, [rsp + frame.ts + sys.Timespec.tv_nsec]
    end
    ret

// clear_buf32(rdi=ptr, rsi=count_pixels, edx=argb32)
clear_buf32:
    test rsi, rsi
    jz .done
.lp:
    mov dword [rdi], edx
    add rdi, 4
    dec rsi
    jnz .lp
.done:
    ret

// compare_rect_max_diff(rdi=cpu_buf, rsi=gpu_buf, edx=x0, ecx=y0, r8d=w, r9d=h) -> rax = max_rgb_diff
// Assumes stride = TEST_W (128).
compare_rect_max_diff:
    push rbx
    push r12
    push r13
    push r14
    push r15
    xor r10d, r10d              // max_diff = 0
    xor r11d, r11d              // dy = 0..h-1
.ry:
    cmp r11d, r9d
    jae .done
    lea eax, [ecx + r11d]       // y = y0 + dy
    imul eax, eax, TEST_W
    add eax, edx                // row_base = y*TEST_W + x0
    xor r12d, r12d              // dx = 0..w-1
.rx:
    cmp r12d, r8d
    jae .next_y
    lea r13d, [eax + r12d]
    mov r14d, dword [rdi + r13 * 4]
    mov r15d, dword [rsi + r13 * 4]
    // Blue diff
    mov ebx, r14d
    and ebx, 0xFF
    mov ebp, r15d
    and ebp, 0xFF
    sub ebx, ebp
    jns .b_pos
    neg ebx
.b_pos:
    cmp ebx, r10d
    cmova r10d, ebx
    // Green diff
    mov ebx, r14d
    shr ebx, 8
    and ebx, 0xFF
    mov ebp, r15d
    shr ebp, 8
    and ebp, 0xFF
    sub ebx, ebp
    jns .g_pos
    neg ebx
.g_pos:
    cmp ebx, r10d
    cmova r10d, ebx
    // Red diff
    mov ebx, r14d
    shr ebx, 16
    and ebx, 0xFF
    mov ebp, r15d
    shr ebp, 16
    and ebp, 0xFF
    sub ebx, ebp
    jns .r_pos
    neg ebx
.r_pos:
    cmp ebx, r10d
    cmova r10d, ebx

    inc r12d
    jmp .rx
.next_y:
    inc r11d
    jmp .ry
.done:
    mov eax, r10d
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

// submit_and_wait() -> rax = GPU_OK / -err
submit_and_wait:
    frame save align 16
        lea rdi, [rel g_cb]
        call gpu.cmd_end
        test rax, rax
        jnz .done
        lea rdi, [rel g_dev]
        lea rsi, [rel g_cb]
        lea rdx, [rel g_fence]
        call gpu.submit
        test rax, rax
        jnz .done
        lea rdi, [rel g_dev]
        lea rsi, [rel g_fence]
        mov rdx, drm.AMDGPU_TIMEOUT_INFINITE
        call gpu.wait
        test rax, rax
        jnz .done
        lea rdi, [rel g_dev]
        lea rsi, [rel g_gtt_slab]
        xor edx, edx
        mov ecx, GTT_SLAB_BYTES
        call gpu.slab_sync_host
    .done:
    end
    ret

// ============================================================================
// Suite 0: Multi-Target AOT Fat-Emit Verification & SPIR-V Dump
// ============================================================================
test_fat_emit_and_spirv:
    frame save rbx, r12, align 16
        // Verify all 6 x 5 = 30 blobs have SIZE > 0
        mov rax, gc.rdna2_wallpaper.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna2_box_shadow.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna2_blit_surface.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna2_blur_h.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna2_blur_v_masked.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna2_present_epilogue.SIZE
        test rax, rax
        jz .fail

        mov rax, gc.rdna3_wallpaper.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna3_box_shadow.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna3_blit_surface.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna3_blur_h.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna3_blur_v_masked.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.rdna3_present_epilogue.SIZE
        test rax, rax
        jz .fail

        mov rax, gc.spirv_wallpaper.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.spirv_box_shadow.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.spirv_blit_surface.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.spirv_blur_h.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.spirv_blur_v_masked.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.spirv_present_epilogue.SIZE
        test rax, rax
        jz .fail

        mov rax, gc.xe_wallpaper.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.xe_box_shadow.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.xe_blit_surface.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.xe_blur_h.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.xe_blur_v_masked.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.xe_present_epilogue.SIZE
        test rax, rax
        jz .fail

        mov rax, gc.adreno_wallpaper.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.adreno_box_shadow.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.adreno_blit_surface.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.adreno_blur_h.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.adreno_blur_v_masked.SIZE
        test rax, rax
        jz .fail
        mov rax, gc.adreno_present_epilogue.SIZE
        test rax, rax
        jz .fail

        // Verify SPIR-V magic 0x07230203 on all 6 spirv10 blobs
        cmp dword [rel gc.spirv_wallpaper], 0x07230203
        jne .fail
        cmp dword [rel gc.spirv_box_shadow], 0x07230203
        jne .fail
        cmp dword [rel gc.spirv_blit_surface], 0x07230203
        jne .fail
        cmp dword [rel gc.spirv_blur_h], 0x07230203
        jne .fail
        cmp dword [rel gc.spirv_blur_v_masked], 0x07230203
        jne .fail
        cmp dword [rel gc.spirv_present_epilogue], 0x07230203
        jne .fail

        // Print per-target & total .rodata sizes
        lea rdi, [rel s_rodata_hdr]
        call harness.print_cstr

        mov rbx, gc.rdna2_wallpaper.SIZE + gc.rdna2_box_shadow.SIZE + gc.rdna2_blit_surface.SIZE + gc.rdna2_blur_h.SIZE + gc.rdna2_blur_v_masked.SIZE + gc.rdna2_present_epilogue.SIZE
        lea rdi, [rel s_t_rdna2]
        call harness.print_cstr
        mov rdi, rbx
        call harness.print_u64
        mov r12, rbx

        mov rbx, gc.rdna3_wallpaper.SIZE + gc.rdna3_box_shadow.SIZE + gc.rdna3_blit_surface.SIZE + gc.rdna3_blur_h.SIZE + gc.rdna3_blur_v_masked.SIZE + gc.rdna3_present_epilogue.SIZE
        lea rdi, [rel s_t_rdna3]
        call harness.print_cstr
        mov rdi, rbx
        call harness.print_u64
        add r12, rbx

        mov rbx, gc.spirv_wallpaper.SIZE + gc.spirv_box_shadow.SIZE + gc.spirv_blit_surface.SIZE + gc.spirv_blur_h.SIZE + gc.spirv_blur_v_masked.SIZE + gc.spirv_present_epilogue.SIZE
        lea rdi, [rel s_t_spirv]
        call harness.print_cstr
        mov rdi, rbx
        call harness.print_u64
        add r12, rbx

        mov rbx, gc.xe_wallpaper.SIZE + gc.xe_box_shadow.SIZE + gc.xe_blit_surface.SIZE + gc.xe_blur_h.SIZE + gc.xe_blur_v_masked.SIZE + gc.xe_present_epilogue.SIZE
        lea rdi, [rel s_t_xe]
        call harness.print_cstr
        mov rdi, rbx
        call harness.print_u64
        add r12, rbx

        mov rbx, gc.adreno_wallpaper.SIZE + gc.adreno_box_shadow.SIZE + gc.adreno_blit_surface.SIZE + gc.adreno_blur_h.SIZE + gc.adreno_blur_v_masked.SIZE + gc.adreno_present_epilogue.SIZE
        lea rdi, [rel s_t_adreno]
        call harness.print_cstr
        mov rdi, rbx
        call harness.print_u64
        add r12, rbx

        lea rdi, [rel s_t_total]
        call harness.print_cstr
        mov rdi, r12
        call harness.print_u64
        lea rdi, [rel s_nl_str]
        call harness.print_cstr

        // Dump all 6 embedded spirv10 blobs to /tmp/opencode/ for spirv-val verification
        lea rdi, [rel p_spv_wp]
        lea rsi, [rel gc.spirv_wallpaper]
        mov edx, gc.spirv_wallpaper.SIZE
        call harness.write_entire_file
        lea rdi, [rel p_spv_sh]
        lea rsi, [rel gc.spirv_box_shadow]
        mov edx, gc.spirv_box_shadow.SIZE
        call harness.write_entire_file
        lea rdi, [rel p_spv_bl]
        lea rsi, [rel gc.spirv_blit_surface]
        mov edx, gc.spirv_blit_surface.SIZE
        call harness.write_entire_file
        lea rdi, [rel p_spv_bh]
        lea rsi, [rel gc.spirv_blur_h]
        mov edx, gc.spirv_blur_h.SIZE
        call harness.write_entire_file
        lea rdi, [rel p_spv_bv]
        lea rsi, [rel gc.spirv_blur_v_masked]
        mov edx, gc.spirv_blur_v_masked.SIZE
        call harness.write_entire_file
        lea rdi, [rel p_spv_pr]
        lea rsi, [rel gc.spirv_present_epilogue]
        mov edx, gc.spirv_present_epilogue.SIZE
        call harness.write_entire_file

        lea rdi, [rel n_t0]
        mov esi, n_t0_end - n_t0
        call record_pass
        jmp .done
    .fail:
        lea rdi, [rel n_t0]
        mov esi, n_t0_end - n_t0
        call record_fail
    .done:
    end
    ret

// ============================================================================
// Pipeline Creation Helper for all 6 RDNA 2 Kernels
// ============================================================================
create_all_pipelines:
    frame save align 16
        // 1. sh_wallpaper
        lea rdi, [rel g_sh_desc]
        mov esi, gt.GpuShaderDesc.SIZE
        call mem.zero
        lea rax, [rel gc.rdna2_wallpaper]
        mov [rel g_sh_desc + gt.GpuShaderDesc.code_ptr], rax
        mov qword [rel g_sh_desc + gt.GpuShaderDesc.code_bytes], gc.rdna2_wallpaper.SIZE
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.instr_units], gc.rdna2_wallpaper.INSTRLEN
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.full_regs], gc.rdna2_wallpaper.FULLREGS
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.const_vec4s], gc.rdna2_wallpaper.CONSTVEC4S
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_x], gc.rdna2_wallpaper.LOCAL_X
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_y], gc.rdna2_wallpaper.LOCAL_Y
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_z], gc.rdna2_wallpaper.LOCAL_Z
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.num_bufs], gc.rdna2_wallpaper.NUM_BUFS
        lea rdi, [rel g_pipe_wp]
        lea rsi, [rel g_sh_desc]
        lea rdx, [rel g_gtt_arena]
        call gpu.pipeline_create
        test rax, rax
        jnz .done

        // 2. sh_box_shadow
        lea rax, [rel gc.rdna2_box_shadow]
        mov [rel g_sh_desc + gt.GpuShaderDesc.code_ptr], rax
        mov qword [rel g_sh_desc + gt.GpuShaderDesc.code_bytes], gc.rdna2_box_shadow.SIZE
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.instr_units], gc.rdna2_box_shadow.INSTRLEN
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.full_regs], gc.rdna2_box_shadow.FULLREGS
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.const_vec4s], gc.rdna2_box_shadow.CONSTVEC4S
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_x], gc.rdna2_box_shadow.LOCAL_X
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_y], gc.rdna2_box_shadow.LOCAL_Y
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_z], gc.rdna2_box_shadow.LOCAL_Z
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.num_bufs], gc.rdna2_box_shadow.NUM_BUFS
        lea rdi, [rel g_pipe_shadow]
        lea rsi, [rel g_sh_desc]
        lea rdx, [rel g_gtt_arena]
        call gpu.pipeline_create
        test rax, rax
        jnz .done

        // 3. sh_blit_surface
        lea rax, [rel gc.rdna2_blit_surface]
        mov [rel g_sh_desc + gt.GpuShaderDesc.code_ptr], rax
        mov qword [rel g_sh_desc + gt.GpuShaderDesc.code_bytes], gc.rdna2_blit_surface.SIZE
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.instr_units], gc.rdna2_blit_surface.INSTRLEN
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.full_regs], gc.rdna2_blit_surface.FULLREGS
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.const_vec4s], gc.rdna2_blit_surface.CONSTVEC4S
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_x], gc.rdna2_blit_surface.LOCAL_X
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_y], gc.rdna2_blit_surface.LOCAL_Y
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_z], gc.rdna2_blit_surface.LOCAL_Z
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.num_bufs], gc.rdna2_blit_surface.NUM_BUFS
        lea rdi, [rel g_pipe_blit]
        lea rsi, [rel g_sh_desc]
        lea rdx, [rel g_gtt_arena]
        call gpu.pipeline_create
        test rax, rax
        jnz .done

        // 4. sh_blur_h
        lea rax, [rel gc.rdna2_blur_h]
        mov [rel g_sh_desc + gt.GpuShaderDesc.code_ptr], rax
        mov qword [rel g_sh_desc + gt.GpuShaderDesc.code_bytes], gc.rdna2_blur_h.SIZE
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.instr_units], gc.rdna2_blur_h.INSTRLEN
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.full_regs], gc.rdna2_blur_h.FULLREGS
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.const_vec4s], gc.rdna2_blur_h.CONSTVEC4S
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_x], gc.rdna2_blur_h.LOCAL_X
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_y], gc.rdna2_blur_h.LOCAL_Y
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_z], gc.rdna2_blur_h.LOCAL_Z
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.num_bufs], gc.rdna2_blur_h.NUM_BUFS
        lea rdi, [rel g_pipe_blur_h]
        lea rsi, [rel g_sh_desc]
        lea rdx, [rel g_gtt_arena]
        call gpu.pipeline_create
        test rax, rax
        jnz .done

        // 5. sh_blur_v_masked
        lea rax, [rel gc.rdna2_blur_v_masked]
        mov [rel g_sh_desc + gt.GpuShaderDesc.code_ptr], rax
        mov qword [rel g_sh_desc + gt.GpuShaderDesc.code_bytes], gc.rdna2_blur_v_masked.SIZE
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.instr_units], gc.rdna2_blur_v_masked.INSTRLEN
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.full_regs], gc.rdna2_blur_v_masked.FULLREGS
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.const_vec4s], gc.rdna2_blur_v_masked.CONSTVEC4S
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_x], gc.rdna2_blur_v_masked.LOCAL_X
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_y], gc.rdna2_blur_v_masked.LOCAL_Y
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_z], gc.rdna2_blur_v_masked.LOCAL_Z
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.num_bufs], gc.rdna2_blur_v_masked.NUM_BUFS
        lea rdi, [rel g_pipe_blur_v]
        lea rsi, [rel g_sh_desc]
        lea rdx, [rel g_gtt_arena]
        call gpu.pipeline_create
        test rax, rax
        jnz .done

        // 6. sh_present_epilogue
        lea rax, [rel gc.rdna2_present_epilogue]
        mov [rel g_sh_desc + gt.GpuShaderDesc.code_ptr], rax
        mov qword [rel g_sh_desc + gt.GpuShaderDesc.code_bytes], gc.rdna2_present_epilogue.SIZE
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.instr_units], gc.rdna2_present_epilogue.INSTRLEN
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.full_regs], gc.rdna2_present_epilogue.FULLREGS
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.const_vec4s], gc.rdna2_present_epilogue.CONSTVEC4S
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_x], gc.rdna2_present_epilogue.LOCAL_X
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_y], gc.rdna2_present_epilogue.LOCAL_Y
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.local_z], gc.rdna2_present_epilogue.LOCAL_Z
        mov dword [rel g_sh_desc + gt.GpuShaderDesc.num_bufs], gc.rdna2_present_epilogue.NUM_BUFS
        lea rdi, [rel g_pipe_present]
        lea rsi, [rel g_sh_desc]
        lea rdx, [rel g_gtt_arena]
        call gpu.pipeline_create
    .done:
    end
    ret

// ============================================================================
// Suite 1: sh_wallpaper (opaque copy + 50% linear-light crossfade)
// ============================================================================
test_sh_wallpaper:
    frame save rbx, r12, r13, locals(cf: surface.CrossfadeRectSpec), align 16
        mov rbx, [rel g_buf_src0 + gt.GpuBuffer.cpu_va]   // wp
        mov r12, [rel g_buf_src1 + gt.GpuBuffer.cpu_va]   // prev_wp
        xor r13d, r13d
    .fill_lp:
        mov eax, r13d
        and eax, 127                // x
        mov ecx, r13d
        shr ecx, 7                  // y
        // wp: R=x*2, G=y*2, B=(x^y)*2
        mov edx, eax
        shl edx, 17                 // R << 16
        mov esi, ecx
        shl esi, 9                  // G << 8
        or edx, esi
        mov esi, eax
        xor esi, ecx
        shl esi, 1
        or edx, esi
        or edx, 0xFF000000
        mov dword [rbx + r13 * 4], edx
        // prev_wp: R=(127-x)*2, G=(127-y)*2, B=40
        mov edx, 127
        sub edx, eax
        shl edx, 17
        mov esi, 127
        sub esi, ecx
        shl esi, 9
        or edx, esi
        or edx, 0xFF000028
        mov dword [r12 + r13 * 4], edx
        inc r13d
        cmp r13d, TEST_PIXELS
        jb .fill_lp
        // Pixel (0,0): pure black <-> pure white -> 50% linear midpoint = 0xFFBCBCBC!
        mov dword [r12], 0xFF000000
        mov dword [rbx], 0xFFFFFFFF

        // ---- 1a. Opaque copy (fade_u8 = 255) ----
        mov rdi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov esi, TEST_PIXELS
        xor edx, edx
        call clear_buf32

        mov rdi, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov esi, 64
        call mem.zero
        mov rax, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov dword [rax + gc.WallpaperParams.rx], 0
        mov dword [rax + gc.WallpaperParams.ry], 0
        mov dword [rax + gc.WallpaperParams.rw], TEST_W
        mov dword [rax + gc.WallpaperParams.rh], TEST_H
        mov dword [rax + gc.WallpaperParams.dst_stride], TEST_W
        mov dword [rax + gc.WallpaperParams.wp_stride], TEST_W
        mov dword [rax + gc.WallpaperParams.fade_u8], 255

        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin
        lea rdi, [rel g_disp]
        mov esi, gt.GpuDispatch.SIZE
        call mem.zero
        lea rax, [rel g_pipe_wp]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_buf_src0 + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_buf_src1 + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_dst + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov rax, [rel g_buf_param + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 24], rax
        mov dword [rel g_disp + gt.GpuDispatch.grid_x], TEST_W >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_y], TEST_H >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_z], 1
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch
        call submit_and_wait
        test rax, rax
        jnz .fail

        mov rdi, [rel g_buf_src0 + gt.GpuBuffer.cpu_va]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        xor edx, edx
        xor ecx, ecx
        mov r8d, TEST_W
        mov r9d, TEST_H
        call compare_rect_max_diff
        mov [rel d_wp_copy], rax
        test rax, rax
        jnz .fail

        // ---- 1b. 50% linear-light crossfade (fade_u8 = 128) ----
        // CPU golden via surface.crossfade_xrgb_rect
        lea rdi, [rel cpu_surf]
        lea rsi, [rel cpu_dst]
        mov edx, TEST_W
        mov ecx, TEST_H
        mov r8d, TEST_W
        call blit.surface_init

        mov rax, [rel g_buf_src1 + gt.GpuBuffer.cpu_va]
        mov [rsp + frame.cf + surface.CrossfadeRectSpec.prev_pixels], rax
        mov rax, [rel g_buf_src0 + gt.GpuBuffer.cpu_va]
        mov [rsp + frame.cf + surface.CrossfadeRectSpec.next_pixels], rax
        mov dword [rsp + frame.cf + surface.CrossfadeRectSpec.src_stride_px], TEST_W
        mov dword [rsp + frame.cf + surface.CrossfadeRectSpec.x], 0
        mov dword [rsp + frame.cf + surface.CrossfadeRectSpec.y], 0
        mov dword [rsp + frame.cf + surface.CrossfadeRectSpec.width], TEST_W
        mov dword [rsp + frame.cf + surface.CrossfadeRectSpec.height], TEST_H
        mov dword [rsp + frame.cf + surface.CrossfadeRectSpec.alpha_u8], 128
        mov qword [rsp + frame.cf + surface.CrossfadeRectSpec._pad], 0
        lea rdi, [rel cpu_surf]
        lea rsi, [rsp + frame.cf]
        call surface.crossfade_xrgb_rect

        // GPU dispatch with fade_u8 = 128
        mov rax, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov dword [rax + gc.WallpaperParams.fade_u8], 128
        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch
        call submit_and_wait
        test rax, rax
        jnz .fail

        // Check midpoint pixel (0,0) == 0xFFBCBCBC (±1)
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov eax, dword [rsi]
        mov [rel d_wp_mid_px], eax
        and eax, 0xFF
        sub eax, 0xBC
        jns .mp_pos
        neg eax
    .mp_pos:
        cmp eax, 1
        ja .fail

        lea rdi, [rel cpu_dst]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        xor edx, edx
        xor ecx, ecx
        mov r8d, TEST_W
        mov r9d, TEST_H
        call compare_rect_max_diff
        mov [rel d_wp_fade], rax
        cmp rax, 2
        ja .fail

        lea rdi, [rel s_wp_info]
        call harness.print_cstr
        mov rdi, [rel d_wp_copy]
        call harness.print_u64
        lea rdi, [rel s_fade_lbl]
        call harness.print_cstr
        mov rdi, [rel d_wp_fade]
        call harness.print_u64
        lea rdi, [rel s_mid_lbl]
        call harness.print_cstr
        mov edi, [rel d_wp_mid_px]
        call print_hex64
        lea rdi, [rel s_nl_str]
        call harness.print_cstr

        lea rdi, [rel n_t1]
        mov esi, n_t1_end - n_t1
        call record_pass
        jmp .done
    .fail:
        lea rdi, [rel n_t1]
        mov esi, n_t1_end - n_t1
        call record_fail
    .done:
    end
    ret

// ============================================================================
// Suite 2: sh_box_shadow (Analytic SDF elevation shadow + translucent scrim box)
// ============================================================================
test_sh_box_shadow:
    frame save rbx, locals(sh: effects.ShadowSpec, rb: surface.RoundedBoxSpec), align 16
        // Clear CPU & GPU dst to 0xFF4080C0
        lea rdi, [rel cpu_dst]
        mov esi, TEST_PIXELS
        mov edx, 0xFF4080C0
        call clear_buf32
        mov rdi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov esi, TEST_PIXELS
        mov edx, 0xFF4080C0
        call clear_buf32

        // CPU golden: elevation shadow + translucent rounded box
        lea rdi, [rel cpu_surf]
        lea rsi, [rel cpu_dst]
        mov edx, TEST_W
        mov ecx, TEST_H
        mov r8d, TEST_W
        call blit.surface_init

        mov dword [rsp + frame.sh + effects.ShadowSpec.x], 32
        mov dword [rsp + frame.sh + effects.ShadowSpec.y], 32
        mov dword [rsp + frame.sh + effects.ShadowSpec.width], 64
        mov dword [rsp + frame.sh + effects.ShadowSpec.height], 64
        mov dword [rsp + frame.sh + effects.ShadowSpec.corner_radius], 12
        mov dword [rsp + frame.sh + effects.ShadowSpec.offset_y], 6
        mov dword [rsp + frame.sh + effects.ShadowSpec.spread], 16
        mov dword [rsp + frame.sh + effects.ShadowSpec.alpha], 96
        lea rdi, [rel cpu_surf]
        lea rsi, [rsp + frame.sh]
        call effects.draw_elevation_shadow

        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.x], 32
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.y], 32
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.width], 64
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.height], 64
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.radius_px], 12
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec._pad], 0
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.fill_top], 0xC0FFFFFF
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.fill_bottom], 0xC0FFFFFF
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.border_color], 0
        mov dword [rsp + frame.rb + surface.RoundedBoxSpec.highlight_color], 0
        lea rdi, [rel cpu_surf]
        lea rsi, [rsp + frame.rb]
        call surface.draw_rounded_box

        // GPU fused sh_box_shadow dispatch
        mov rax, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov dword [rax + gc.BoxShadowParams.rx], 0
        mov dword [rax + gc.BoxShadowParams.ry], 0
        mov dword [rax + gc.BoxShadowParams.rw], TEST_W
        mov dword [rax + gc.BoxShadowParams.rh], TEST_H
        mov dword [rax + gc.BoxShadowParams.dst_stride], TEST_W
        mov dword [rax + gc.BoxShadowParams.box_x], 32
        mov dword [rax + gc.BoxShadowParams.box_y], 32
        mov dword [rax + gc.BoxShadowParams.box_w], 64
        mov dword [rax + gc.BoxShadowParams.box_h], 64
        mov dword [rax + gc.BoxShadowParams.radius], 12
        mov dword [rax + gc.BoxShadowParams.offset_x], 0
        mov dword [rax + gc.BoxShadowParams.offset_y], 6
        mov dword [rax + gc.BoxShadowParams.spread], 16
        mov dword [rax + gc.BoxShadowParams.shadow_argb], 0x60000000
        mov dword [rax + gc.BoxShadowParams.fill_argb], 0xC0FFFFFF
        mov dword [rax + gc.BoxShadowParams.border_argb], 0

        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin
        lea rdi, [rel g_disp]
        mov esi, gt.GpuDispatch.SIZE
        call mem.zero
        lea rax, [rel g_pipe_shadow]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_buf_dst + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_buf_param + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov dword [rel g_disp + gt.GpuDispatch.grid_x], TEST_W >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_y], TEST_H >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_z], 1
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch
        call submit_and_wait
        test rax, rax
        jnz .fail

        // Check interior translucent box [38, 38, 52, 52]
        lea rdi, [rel cpu_dst]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov edx, 38
        mov ecx, 38
        mov r8d, 52
        mov r9d, 52
        call compare_rect_max_diff
        mov rbx, rax

        // Check straight-edge bottom shadow gradient [44, 98, 40, 20] (exact Euclidean distance, no integer isqrt truncation)
        lea rdi, [rel cpu_dst]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov edx, 44
        mov ecx, 98
        mov r8d, 40
        mov r9d, 20
        call compare_rect_max_diff
        cmp rax, rbx
        cmova rbx, rax

        // Check corner shadow halo [24, 98, 80, 20] (CPU integer isqrt truncates up to 0.49px -> <=3 LSB)
        lea rdi, [rel cpu_dst]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov edx, 24
        mov ecx, 98
        mov r8d, 80
        mov r9d, 20
        call compare_rect_max_diff
        cmp rax, 3
        ja .fail

        mov [rel d_shadow], rbx
        lea rdi, [rel s_sh_info]
        call harness.print_cstr
        mov rdi, rbx
        call harness.print_u64
        lea rdi, [rel s_nl_str]
        call harness.print_cstr

        cmp rbx, 2
        ja .fail
        lea rdi, [rel n_t2]
        mov esi, n_t2_end - n_t2
        call record_pass
        jmp .done
    .fail:
        lea rdi, [rel n_t2]
        mov esi, n_t2_end - n_t2
        call record_fail
    .done:
    end
    ret

// ============================================================================
// Suite 3: sh_blit_surface (1:1 premul rounded + 2x bilinear scaled Retina)
// ============================================================================
test_sh_blit_surface:
    frame save rbx, r12, r13, locals(bs: surface.RetinaBlitSpec), align 16
        // Populate 64x64 premultiplied gradient source in g_buf_src0
        mov rbx, [rel g_buf_src0 + gt.GpuBuffer.cpu_va]
        xor r12d, r12d              // y = 0..63
    .sy:
        xor r13d, r13d              // x = 0..63
    .sx:
        // Premul color with alpha = 200 (0xC8), R = (x*3*200)/255, G = (y*3*200)/255, B = 100
        mov eax, r13d
        imul eax, eax, 2
        shl eax, 16                 // R <= 126 <= 200
        mov edx, r12d
        imul edx, edx, 2
        shl edx, 8                  // G <= 126 <= 200
        or eax, edx
        or eax, 0xC8000064          // A=200, B=100
        mov edx, r12d
        shl edx, 6
        add edx, r13d
        mov dword [rbx + rdx * 4], eax
        inc r13d
        cmp r13d, 64
        jb .sx
        inc r12d
        cmp r12d, 64
        jb .sy

        // ---- 3a. 1:1 premul rounded blit with global alpha = 220 ----
        lea rdi, [rel cpu_dst]
        mov esi, TEST_PIXELS
        mov edx, 0xFF283040
        call clear_buf32
        mov rdi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov esi, TEST_PIXELS
        mov edx, 0xFF283040
        call clear_buf32

        lea rdi, [rel cpu_surf]
        lea rsi, [rel cpu_dst]
        mov edx, TEST_W
        mov ecx, TEST_H
        mov r8d, TEST_W
        call blit.surface_init

        mov [rsp + frame.bs + surface.RetinaBlitSpec.src_pixels], rbx
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.src_width], 64
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.src_height], 64
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.src_stride_px], 64
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_x], 32
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_y], 32
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_width], 64
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_height], 64
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.corner_radius], 10
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.flags], surface.BLIT_FLAG_PREMUL | surface.BLIT_FLAG_GLOBAL_ALPHA | (220 << 8)
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec._pad], 0
        lea rdi, [rel cpu_surf]
        lea rsi, [rsp + frame.bs]
        call surface.blit_retina

        mov rax, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov dword [rax + gc.BlitSurfaceParams.rx], 32
        mov dword [rax + gc.BlitSurfaceParams.ry], 32
        mov dword [rax + gc.BlitSurfaceParams.rw], 64
        mov dword [rax + gc.BlitSurfaceParams.rh], 64
        mov dword [rax + gc.BlitSurfaceParams.dst_stride], TEST_W
        mov dword [rax + gc.BlitSurfaceParams.src_w], 64
        mov dword [rax + gc.BlitSurfaceParams.src_h], 64
        mov dword [rax + gc.BlitSurfaceParams.src_stride], 64
        mov dword [rax + gc.BlitSurfaceParams.dst_x], 32
        mov dword [rax + gc.BlitSurfaceParams.dst_y], 32
        mov dword [rax + gc.BlitSurfaceParams.dst_w], 64
        mov dword [rax + gc.BlitSurfaceParams.dst_h], 64
        mov dword [rax + gc.BlitSurfaceParams.radius], 10
        mov dword [rax + gc.BlitSurfaceParams.alpha_u8], 220
        mov dword [rax + gc.BlitSurfaceParams.flags], gc.GPU_BLIT_FLAG_PREMUL

        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin
        lea rdi, [rel g_disp]
        mov esi, gt.GpuDispatch.SIZE
        call mem.zero
        lea rax, [rel g_pipe_blit]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_buf_src0 + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_buf_dst + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_param + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov dword [rel g_disp + gt.GpuDispatch.grid_x], 64 >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_y], 64 >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_z], 1
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch
        call submit_and_wait
        test rax, rax
        jnz .fail

        // Corner (32,32) outside radius=10 must stay 0xFF283040
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        cmp dword [rsi + (32 * TEST_W + 32) * 4], 0xFF283040
        jne .fail

        lea rdi, [rel cpu_dst]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov edx, 38
        mov ecx, 38
        mov r8d, 52
        mov r9d, 52
        call compare_rect_max_diff
        mov [rel d_blit_1x], rax
        cmp rax, 2
        ja .fail

        // ---- 3b. 2x bilinear scaled Retina rounded blit (64x64 -> 128x128) ----
        lea rdi, [rel cpu_dst]
        mov esi, TEST_PIXELS
        mov edx, 0xFF182028
        call clear_buf32
        mov rdi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov esi, TEST_PIXELS
        mov edx, 0xFF182028
        call clear_buf32

        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_x], 0
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_y], 0
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_width], 128
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.dst_height], 128
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.corner_radius], 16
        mov dword [rsp + frame.bs + surface.RetinaBlitSpec.flags], surface.BLIT_FLAG_PREMUL | surface.BLIT_FLAG_BILINEAR | (255 << 8)
        lea rdi, [rel cpu_surf]
        lea rsi, [rsp + frame.bs]
        call surface.blit_retina

        mov rax, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov dword [rax + gc.BlitSurfaceParams.rx], 0
        mov dword [rax + gc.BlitSurfaceParams.ry], 0
        mov dword [rax + gc.BlitSurfaceParams.rw], 128
        mov dword [rax + gc.BlitSurfaceParams.rh], 128
        mov dword [rax + gc.BlitSurfaceParams.dst_x], 0
        mov dword [rax + gc.BlitSurfaceParams.dst_y], 0
        mov dword [rax + gc.BlitSurfaceParams.dst_w], 128
        mov dword [rax + gc.BlitSurfaceParams.dst_h], 128
        mov dword [rax + gc.BlitSurfaceParams.radius], 16
        mov dword [rax + gc.BlitSurfaceParams.alpha_u8], 255
        mov dword [rax + gc.BlitSurfaceParams.flags], gc.GPU_BLIT_FLAG_PREMUL | gc.GPU_BLIT_FLAG_BILINEAR

        mov dword [rel g_disp + gt.GpuDispatch.grid_x], 128 >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_y], 128 >> 4
        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch
        call submit_and_wait
        test rax, rax
        jnz .fail

        lea rdi, [rel cpu_dst]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        mov edx, 16
        mov ecx, 16
        mov r8d, 96
        mov r9d, 96
        call compare_rect_max_diff
        mov [rel d_blit_2x], rax
        cmp rax, 2
        ja .fail

        lea rdi, [rel s_bl_info]
        call harness.print_cstr
        mov rdi, [rel d_blit_1x]
        call harness.print_u64
        lea rdi, [rel s_bl_2x_lbl]
        call harness.print_cstr
        mov rdi, [rel d_blit_2x]
        call harness.print_u64
        lea rdi, [rel s_nl_str]
        call harness.print_cstr

        lea rdi, [rel n_t3]
        mov esi, n_t3_end - n_t3
        call record_pass
        jmp .done
    .fail:
        lea rdi, [rel n_t3]
        mov esi, n_t3_end - n_t3
        call record_fail
    .done:
    end
    ret

// ============================================================================
// Suite 4: sh_blur_h + sh_blur_v_masked (radius=8, rounded-corner SDF mask)
// ============================================================================
test_sh_blur:
    frame save rbx, r12, r13, align 16
        // Fill high-contrast backdrop (left #204060, right #E0A060, center 32x32 #FFFFFF)
        mov rbx, [rel g_buf_src0 + gt.GpuBuffer.cpu_va]
        mov r12, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        lea r13, [rel cpu_dst]
        xor ecx, ecx                // y
    .by:
        xor edx, edx                // x
    .bx:
        mov eax, 0xFF204060
        cmp edx, 64
        jb .chk_imp
        mov eax, 0xFFE0A060
    .chk_imp:
        cmp edx, 48
        jb .wr_px
        cmp edx, 80
        jae .wr_px
        cmp ecx, 48
        jb .wr_px
        cmp ecx, 80
        jae .wr_px
        mov eax, 0xFFFFFFFF
    .wr_px:
        mov esi, ecx
        shl esi, 7
        add esi, edx
        mov dword [rbx + rsi * 4], eax
        mov dword [r12 + rsi * 4], eax
        mov dword [r13 + rsi * 4], eax
        inc edx
        cmp edx, TEST_W
        jb .bx
        inc ecx
        cmp ecx, TEST_H
        jb .by

        // CPU golden: effects.blur_backdrop_linear(cpu_dst, 128, 128, 128, 8, blur_scratch)
        lea rdi, [rel cpu_dst]
        mov esi, TEST_W
        mov edx, TEST_H
        mov ecx, TEST_W
        mov r8d, 8
        lea r9, [rel blur_scratch]
        call effects.blur_backdrop_linear

        // GPU 2-pass blur: sh_blur_h -> g_buf_tmp, barrier, sh_blur_v_masked -> g_buf_dst (corner_radius=16)
        mov rax, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov dword [rax + gc.BlurParams.rx], 0
        mov dword [rax + gc.BlurParams.ry], 0
        mov dword [rax + gc.BlurParams.rw], TEST_W
        mov dword [rax + gc.BlurParams.rh], TEST_H
        mov dword [rax + gc.BlurParams.src_stride], TEST_W
        mov dword [rax + gc.BlurParams.tmp_stride], TEST_W
        mov dword [rax + gc.BlurParams.radius], 8
        mov dword [rax + gc.BlurParams.corner_radius], 16

        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin

        // Pass 1: sh_blur_h
        lea rdi, [rel g_disp]
        mov esi, gt.GpuDispatch.SIZE
        call mem.zero
        lea rax, [rel g_pipe_blur_h]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_buf_src0 + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_buf_tmp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_param + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov dword [rel g_disp + gt.GpuDispatch.grid_x], TEST_W >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_y], TEST_H >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_z], 1
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        lea rdi, [rel g_cb]
        mov esi, gt.GPU_BARRIER_COMPUTE_TO_COMPUTE
        call gpu.cmd_barrier

        // Pass 2: sh_blur_v_masked
        lea rax, [rel g_pipe_blur_v]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_buf_tmp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_buf_dst + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_param + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        call submit_and_wait
        test rax, rax
        jnz .fail

        // Corner pixels outside corner_radius=16 MUST be preserved bit-exact!
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        cmp dword [rsi + 0], 0xFF204060
        jne .fail
        cmp dword [rsi + (TEST_W - 1) * 4], 0xFFE0A060
        jne .fail

        // Compare interior [20, 20, 88, 88] against CPU linear-light blur golden
        lea rdi, [rel cpu_dst]
        mov edx, 20
        mov ecx, 20
        mov r8d, 88
        mov r9d, 88
        call compare_rect_max_diff
        mov [rel d_blur], rax

        lea rdi, [rel s_blur_info]
        call harness.print_cstr
        mov rdi, [rel d_blur]
        call harness.print_u64
        lea rdi, [rel s_nl_str]
        call harness.print_cstr

        cmp qword [rel d_blur], 2
        ja .fail
        lea rdi, [rel n_t4]
        mov esi, n_t4_end - n_t4
        call record_pass
        jmp .done
    .fail:
        lea rdi, [rel n_t4]
        mov esi, n_t4_end - n_t4
        call record_fail
    .done:
    end
    ret

// ============================================================================
// Suite 5: sh_present_epilogue (Night Light 12-bit linear G/B attenuation)
// ============================================================================
test_sh_present_epilogue:
    frame save rbx, r12, r13, r14, align 16
        // Fill g_buf_src0 with full 0..255 sRGB sweep across R, G, B
        mov rbx, [rel g_buf_src0 + gt.GpuBuffer.cpu_va]
        lea r12, [rel cpu_dst]
        xor r13d, r13d
    .nl_lp:
        mov eax, r13d
        and eax, 255                // B = i & 255
        mov ecx, r13d
        shr ecx, 3
        and ecx, 255                // G
        mov edx, r13d
        shr edx, 6
        and edx, 255                // R
        mov r14d, edx
        shl r14d, 16
        mov esi, ecx
        shl esi, 8
        or r14d, esi
        or r14d, eax
        or r14d, 0xFF000000
        mov dword [rbx + r13 * 4], r14d

        // CPU golden: Night Light strength=60 -> gmul=192 (0.75), bmul=129 (0.50390625)
        // B channel
        mov edi, eax
        call color.to_linear12
        imul eax, eax, 129
        add eax, 128
        shr eax, 8
        mov edi, eax
        call color.from_linear12
        mov r14d, eax               // out_B
        // G channel
        mov eax, r13d
        shr eax, 3
        and eax, 255
        mov edi, eax
        call color.to_linear12
        imul eax, eax, 192
        add eax, 128
        shr eax, 8
        mov edi, eax
        call color.from_linear12
        shl eax, 8
        or r14d, eax
        // R channel unchanged
        mov eax, r13d
        shr eax, 6
        and eax, 255
        shl eax, 16
        or r14d, eax
        or r14d, 0xFF000000
        mov dword [r12 + r13 * 4], r14d

        inc r13d
        cmp r13d, TEST_PIXELS
        jb .nl_lp

        // GPU sh_present_epilogue: g_scale = 0.75 (0x3F400000), b_scale = 129/256 = 0.50390625 (0x3F010000)
        mov rax, [rel g_buf_param + gt.GpuBuffer.cpu_va]
        mov dword [rax + gc.PresentParams.rx], 0
        mov dword [rax + gc.PresentParams.ry], 0
        mov dword [rax + gc.PresentParams.rw], TEST_W
        mov dword [rax + gc.PresentParams.rh], TEST_H
        mov dword [rax + gc.PresentParams.comp_stride], TEST_W
        mov dword [rax + gc.PresentParams.scan_stride], TEST_W
        mov dword [rax + gc.PresentParams.g_scale_f32], 0x3F400000  // 0.75f
        mov dword [rax + gc.PresentParams.b_scale_f32], 0x3F010000  // 129.0f / 256.0f
        mov dword [rax + gc.PresentParams.night_light_on], 1

        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin
        lea rdi, [rel g_disp]
        mov esi, gt.GpuDispatch.SIZE
        call mem.zero
        lea rax, [rel g_pipe_present]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_buf_src0 + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_buf_dst + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_param + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov dword [rel g_disp + gt.GpuDispatch.grid_x], TEST_W >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_y], TEST_H >> 4
        mov dword [rel g_disp + gt.GpuDispatch.grid_z], 1
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch
        call submit_and_wait
        test rax, rax
        jnz .fail

        lea rdi, [rel cpu_dst]
        mov rsi, [rel g_buf_dst + gt.GpuBuffer.cpu_va]
        xor edx, edx
        xor ecx, ecx
        mov r8d, TEST_W
        mov r9d, TEST_H
        call compare_rect_max_diff
        mov [rel d_present], rax

        lea rdi, [rel s_nl_info]
        call harness.print_cstr
        mov rdi, [rel d_present]
        call harness.print_u64
        lea rdi, [rel s_nl_str]
        call harness.print_cstr

        cmp qword [rel d_present], 2
        ja .fail
        lea rdi, [rel n_t5]
        mov esi, n_t5_end - n_t5
        call record_pass
        jmp .done
    .fail:
        lea rdi, [rel n_t5]
        mov esi, n_t5_end - n_t5
        call record_fail
    .done:
    end
    ret

// ============================================================================
// Suite 6: Real-Silicon 1080p & 4K Multi-Window Desktop Frame Benchmark
// Records a complete Emerald frame (Wallpaper + 4 Windows w/ Shadows +
// Frosted-Glass Pelipper Dock + Night Light Epilogue) into ONE IB and runs
// 10 warmup + 100 timed iterations on RX 6700 XT GDDR6 VRAM!
// ============================================================================
// run_desktop_bench(edi=width, esi=height, rdx=label_cstr) -> rax = 0 ok / -1 fail
run_desktop_bench:
    frame save rbx, r12, r13, r14, r15, locals(fw: u32, fh: u32, lbl: u64, dock_w: u32, dock_h: u32, dock_x: u32, dock_y: u32, win_w: u32, win_h: u32, gpu_us_sum: u64, wall_t0: u64), align 16
        mov [rsp + frame.fw], edi
        mov [rsp + frame.fh], esi
        mov [rsp + frame.lbl], rdx

        // Scale window & Pelipper dock dimensions proportionally (1x at 1080p, 2x at 4K)
        mov eax, edi
        shr eax, 2                  // win_w = fw / 4 (480 at 1080p, 960 at 4K)
        mov [rsp + frame.win_w], eax
        mov eax, esi
        shr eax, 1                  // win_h = fh / 2 (540 at 1080p, 1080 at 4K)
        mov [rsp + frame.win_h], eax

        mov eax, edi
        shr eax, 1                  // dock_w = fw / 2 (960 at 1080p, 1920 at 4K)
        mov [rsp + frame.dock_w], eax
        mov ecx, edi
        sub ecx, eax
        shr ecx, 1                  // dock_x = (fw - dock_w) / 2
        mov [rsp + frame.dock_x], ecx
        mov eax, esi
        shr eax, 4                  // dock_h = fh / 16 (67 -> 68 at 1080p, 135 -> 136 at 4K)
        and eax, -4
        mov [rsp + frame.dock_h], eax
        mov ecx, esi
        sub ecx, eax
        sub ecx, 16                 // dock_y = fh - dock_h - 16
        mov [rsp + frame.dock_y], ecx

        // Populate 12 parameter slots (64B each = 768B total) in g_buf_bench_params:
        //   slot 0: wallpaper
        //   slot 1..4: window 0..3 shadows
        //   slot 5..8: window 0..3 blits
        //   slot 9: dock blur (h & v)
        //   slot 10: dock frosted tint + hairline border
        //   slot 11: present epilogue (Night Light)
        mov rdi, [rel g_buf_bench_params + gt.GpuBuffer.cpu_va]
        mov esi, 1024
        call mem.zero
        mov rbx, [rel g_buf_bench_params + gt.GpuBuffer.cpu_va]

        // Slot 0: WallpaperParams
        mov eax, [rsp + frame.fw]
        mov ecx, [rsp + frame.fh]
        mov dword [rbx + 0 + gc.WallpaperParams.rw], eax
        mov dword [rbx + 0 + gc.WallpaperParams.rh], ecx
        mov dword [rbx + 0 + gc.WallpaperParams.dst_stride], eax
        mov dword [rbx + 0 + gc.WallpaperParams.wp_stride], eax
        mov dword [rbx + 0 + gc.WallpaperParams.fade_u8], 255

        // Slots 1..4 (shadows) & Slots 5..8 (blits) for 4 cascaded Pantheon windows
        xor r12d, r12d              // widx = 0..3
    .init_wins:
        mov r13d, r12d
        imul r13d, r13d, 160
        add r13d, 80                // wx = 80 + i*160
        mov r14d, r12d
        imul r14d, r14d, 70
        add r14d, 64                // wy = 64 + i*70

        // Shadow slot (1 + i) -> offset (1 + i) * 64
        lea r15d, [r12d + 1]
        shl r15d, 6
        lea rdi, [rbx + r15]
        lea eax, [r13d - 24]
        mov [rdi + gc.BoxShadowParams.rx], eax
        lea eax, [r14d - 16]
        mov [rdi + gc.BoxShadowParams.ry], eax
        mov eax, [rsp + frame.win_w]
        add eax, 48
        mov [rdi + gc.BoxShadowParams.rw], eax
        mov eax, [rsp + frame.win_h]
        add eax, 48
        mov [rdi + gc.BoxShadowParams.rh], eax
        mov eax, [rsp + frame.fw]
        mov [rdi + gc.BoxShadowParams.dst_stride], eax
        mov [rdi + gc.BoxShadowParams.box_x], r13d
        mov [rdi + gc.BoxShadowParams.box_y], r14d
        mov eax, [rsp + frame.win_w]
        mov [rdi + gc.BoxShadowParams.box_w], eax
        mov eax, [rsp + frame.win_h]
        mov [rdi + gc.BoxShadowParams.box_h], eax
        mov dword [rdi + gc.BoxShadowParams.radius], 12
        mov dword [rdi + gc.BoxShadowParams.offset_y], 8
        mov dword [rdi + gc.BoxShadowParams.spread], 20
        mov dword [rdi + gc.BoxShadowParams.shadow_argb], 0x58000000

        // Blit slot (5 + i) -> offset (5 + i) * 64
        lea r15d, [r12d + 5]
        shl r15d, 6
        lea rdi, [rbx + r15]
        mov [rdi + gc.BlitSurfaceParams.rx], r13d
        mov [rdi + gc.BlitSurfaceParams.ry], r14d
        mov eax, [rsp + frame.win_w]
        mov [rdi + gc.BlitSurfaceParams.rw], eax
        mov [rdi + gc.BlitSurfaceParams.src_w], eax
        mov [rdi + gc.BlitSurfaceParams.src_stride], eax
        mov [rdi + gc.BlitSurfaceParams.dst_w], eax
        mov eax, [rsp + frame.win_h]
        mov [rdi + gc.BlitSurfaceParams.rh], eax
        mov [rdi + gc.BlitSurfaceParams.src_h], eax
        mov [rdi + gc.BlitSurfaceParams.dst_h], eax
        mov eax, [rsp + frame.fw]
        mov [rdi + gc.BlitSurfaceParams.dst_stride], eax
        mov [rdi + gc.BlitSurfaceParams.dst_x], r13d
        mov [rdi + gc.BlitSurfaceParams.dst_y], r14d
        mov dword [rdi + gc.BlitSurfaceParams.radius], 12
        mov dword [rdi + gc.BlitSurfaceParams.alpha_u8], 255
        mov dword [rdi + gc.BlitSurfaceParams.flags], gc.GPU_BLIT_FLAG_PREMUL

        inc r12d
        cmp r12d, 4
        jb .init_wins

        // Slot 9 (offset 576): Pelipper dock BlurParams (radius=12, corner_radius=18)
        lea rdi, [rbx + 576]
        mov eax, [rsp + frame.dock_x]
        mov [rdi + gc.BlurParams.rx], eax
        mov eax, [rsp + frame.dock_y]
        mov [rdi + gc.BlurParams.ry], eax
        mov eax, [rsp + frame.dock_w]
        mov [rdi + gc.BlurParams.rw], eax
        mov [rdi + gc.BlurParams.tmp_stride], eax
        mov eax, [rsp + frame.dock_h]
        mov [rdi + gc.BlurParams.rh], eax
        mov eax, [rsp + frame.fw]
        mov [rdi + gc.BlurParams.src_stride], eax
        mov dword [rdi + gc.BlurParams.radius], 12
        mov dword [rdi + gc.BlurParams.corner_radius], 18

        // Slot 10 (offset 640): Pelipper dock translucent glass tint + 1px hairline border
        lea rdi, [rbx + 640]
        mov eax, [rsp + frame.dock_x]
        mov [rdi + gc.BoxShadowParams.rx], eax
        mov [rdi + gc.BoxShadowParams.box_x], eax
        mov eax, [rsp + frame.dock_y]
        mov [rdi + gc.BoxShadowParams.ry], eax
        mov [rdi + gc.BoxShadowParams.box_y], eax
        mov eax, [rsp + frame.dock_w]
        mov [rdi + gc.BoxShadowParams.rw], eax
        mov [rdi + gc.BoxShadowParams.box_w], eax
        mov eax, [rsp + frame.dock_h]
        mov [rdi + gc.BoxShadowParams.rh], eax
        mov [rdi + gc.BoxShadowParams.box_h], eax
        mov eax, [rsp + frame.fw]
        mov [rdi + gc.BoxShadowParams.dst_stride], eax
        mov dword [rdi + gc.BoxShadowParams.radius], 18
        mov dword [rdi + gc.BoxShadowParams.fill_argb], 0x50FFFFFF
        mov dword [rdi + gc.BoxShadowParams.border_argb], 0x40FFFFFF

        // Slot 11 (offset 704): PresentParams (Night Light on)
        lea rdi, [rbx + 704]
        mov eax, [rsp + frame.fw]
        mov ecx, [rsp + frame.fh]
        mov [rdi + gc.PresentParams.rw], eax
        mov [rdi + gc.PresentParams.rh], ecx
        mov [rdi + gc.PresentParams.comp_stride], eax
        mov [rdi + gc.PresentParams.scan_stride], eax
        mov dword [rdi + gc.PresentParams.g_scale_f32], 0x3F400000
        mov dword [rdi + gc.PresentParams.b_scale_f32], 0x3F010000
        mov dword [rdi + gc.PresentParams.night_light_on], 1

        // Record ONE complete reusable frame IB with start/end hardware timestamps!
        lea rdi, [rel g_cb]
        lea rsi, [rel g_ib_buf]
        call gpu.cmd_begin

        // Timestamp T0
        lea rdi, [rel g_cb]
        mov rsi, [rel g_buf_ts + gt.GpuBuffer.gpu_va]
        call gpu.cmd_timestamp

        // 1. Wallpaper full-screen copy -> vram_comp
        lea rdi, [rel g_disp]
        mov esi, gt.GpuDispatch.SIZE
        call mem.zero
        lea rax, [rel g_pipe_wp]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_vram_wp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_vram_comp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov rax, [rel g_buf_bench_params + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 24], rax
        mov eax, [rsp + frame.fw]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_x], eax
        mov eax, [rsp + frame.fh]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_y], eax
        mov dword [rel g_disp + gt.GpuDispatch.grid_z], 1
        mov dword [rel g_disp + gt.GpuDispatch.flags], gt.GPU_DISPATCH_L1_ONLY
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        // 2. 4 Windows (each: elevation shadow + rounded premul surface blit)
        xor r12d, r12d
    .rec_wins:
        // Shadow
        lea rax, [rel g_pipe_shadow]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_vram_comp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        lea r15d, [r12d + 1]
        shl r15d, 6
        mov rax, [rel g_buf_bench_params + gt.GpuBuffer.gpu_va]
        add rax, r15
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov eax, [rsp + frame.win_w]
        add eax, 48 + 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_x], eax
        mov eax, [rsp + frame.win_h]
        add eax, 48 + 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_y], eax
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        // Window blit
        lea rax, [rel g_pipe_blit]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_vram_win + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_vram_comp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        lea r15d, [r12d + 5]
        shl r15d, 6
        mov rax, [rel g_buf_bench_params + gt.GpuBuffer.gpu_va]
        add rax, r15
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov eax, [rsp + frame.win_w]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_x], eax
        mov eax, [rsp + frame.win_h]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_y], eax
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        inc r12d
        cmp r12d, 4
        jb .rec_wins

        // 3. Frosted-glass Pelipper dock (blur_h -> blur_v_masked -> glass tint+border)
        lea rax, [rel g_pipe_blur_h]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_vram_comp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_vram_tmp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_bench_params + gt.GpuBuffer.gpu_va]
        add rax, 576
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov eax, [rsp + frame.dock_w]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_x], eax
        mov eax, [rsp + frame.dock_h]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_y], eax
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        lea rax, [rel g_pipe_blur_v]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_vram_tmp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_vram_comp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_bench_params + gt.GpuBuffer.gpu_va]
        add rax, 576
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        lea rax, [rel g_pipe_shadow]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_vram_comp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_buf_bench_params + gt.GpuBuffer.gpu_va]
        add rax, 640
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        // 4. Present epilogue (Night Light + streaming copy to scanout_buf)
        lea rax, [rel g_pipe_present]
        mov [rel g_disp + gt.GpuDispatch.pipeline_ptr], rax
        mov rax, [rel g_vram_comp + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 0], rax
        mov rax, [rel g_vram_scan + gt.GpuBuffer.gpu_va]
        mov [rel g_disp + gt.GpuDispatch.buf_va + 8], rax
        mov rax, [rel g_buf_bench_params + gt.GpuBuffer.gpu_va]
        add rax, 704
        mov [rel g_disp + gt.GpuDispatch.buf_va + 16], rax
        mov eax, [rsp + frame.fw]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_x], eax
        mov eax, [rsp + frame.fh]
        add eax, 15
        shr eax, 4
        mov [rel g_disp + gt.GpuDispatch.grid_y], eax
        mov dword [rel g_disp + gt.GpuDispatch.flags], gt.GPU_DISPATCH_NONE
        lea rdi, [rel g_cb]
        lea rsi, [rel g_disp]
        call gpu.cmd_dispatch

        // Timestamp T1
        lea rdi, [rel g_cb]
        mov rsi, [rel g_buf_ts + gt.GpuBuffer.gpu_va]
        add rsi, 8
        call gpu.cmd_timestamp

        lea rdi, [rel g_cb]
        call gpu.cmd_end
        test rax, rax
        jnz .fail

        // Warmup (10 iterations)
        mov r12d, BENCH_WARMUP
    .warm:
        lea rdi, [rel g_dev]
        lea rsi, [rel g_cb]
        lea rdx, [rel g_fence]
        call gpu.submit
        test rax, rax
        jnz .fail
        lea rdi, [rel g_dev]
        lea rsi, [rel g_fence]
        mov rdx, drm.AMDGPU_TIMEOUT_INFINITE
        call gpu.wait
        test rax, rax
        jnz .fail
        dec r12d
        jnz .warm

        // Timed run (100 iterations)
        mov qword [rsp + frame.gpu_us_sum], 0
        call now_ns
        mov [rsp + frame.wall_t0], rax

        mov r12d, BENCH_ITERS
        mov rbx, [rel g_buf_ts + gt.GpuBuffer.cpu_va]
        mov r13, [rel g_dev + gpu.GpuDevice.info + gt.GpuDeviceInfo.clock_freq_hz]
        test r13, r13
        jnz .freq_ok
        mov r13, 100000000          // fallback 100 MHz
    .freq_ok:
    .bench_lp:
        lea rdi, [rel g_dev]
        lea rsi, [rel g_cb]
        lea rdx, [rel g_fence]
        call gpu.submit
        test rax, rax
        jnz .fail
        lea rdi, [rel g_dev]
        lea rsi, [rel g_fence]
        mov rdx, drm.AMDGPU_TIMEOUT_INFINITE
        call gpu.wait
        test rax, rax
        jnz .fail
        // Hardware GPU delta ticks -> ns -> accumulate
        mov rax, [rbx + 8]
        sub rax, [rbx + 0]
        imul rax, rax, 1000000000
        xor edx, edx
        div r13                     // rax = gpu_ns
        add [rsp + frame.gpu_us_sum], rax
        dec r12d
        jnz .bench_lp

        call now_ns
        sub rax, [rsp + frame.wall_t0]
        // wall_avg_us = total_wall_ns / (BENCH_ITERS * 1000)
        xor edx, edx
        mov rcx, BENCH_ITERS * 1000
        div rcx
        mov r14, rax                // wall_avg_us

        // gpu_avg_us = gpu_ns_sum / (BENCH_ITERS * 1000)
        mov rax, [rsp + frame.gpu_us_sum]
        xor edx, edx
        mov rcx, BENCH_ITERS * 1000
        div rcx
        mov r15, rax                // gpu_avg_us
        test r15, r15
        jnz .fps_ok
        mov r15, 1
    .fps_ok:
        mov rax, 1000000
        xor edx, edx
        div r15
        mov r12, rax                // gpu_fps

        mov rdi, [rsp + frame.lbl]
        call harness.print_cstr
        mov rdi, r15
        call harness.print_u64
        lea rdi, [rel s_bench_fps]
        call harness.print_cstr
        mov rdi, r12
        call harness.print_u64
        lea rdi, [rel s_bench_wall]
        call harness.print_cstr
        mov rdi, r14
        call harness.print_u64
        lea rdi, [rel s_bench_end]
        call harness.print_cstr

        xor eax, eax
        jmp .done
    .fail:
        mov rax, -1
    .done:
    end
    ret

// ============================================================================
// Entry Point
// ============================================================================
_start:
    lea rdi, [rel s_banner]
    call harness.print_cstr

    // 0. Always verify all 5 AOT targets & dump SPIR-V blobs
    call test_fat_emit_and_spirv

    // 1. Open real AMD RX 6700 XT (/dev/dri/renderD128) via std/gpu/backend/amd_drm.asm
    lea rdi, [rel g_dev]
    call gpu.dev_open
    test rax, rax
    jz .gpu_opened

    lea rdi, [rel s_skip_gpu]
    call harness.print_cstr
    jmp .summary

.gpu_opened:
    lea rdi, [rel s_dev_ok]
    call harness.print_cstr
    mov edi, [rel g_dev + gpu.GpuDevice.info + gt.GpuDeviceInfo.device_id]
    call print_hex64
    lea rdi, [rel s_dev_cu]
    call harness.print_cstr
    mov edi, [rel g_dev + gpu.GpuDevice.rt + amdgpu.AmdgpuDevice.cu_count]
    call harness.print_u64
    lea rdi, [rel s_dev_clk]
    call harness.print_cstr
    mov rax, [rel g_dev + gpu.GpuDevice.info + gt.GpuDeviceInfo.clock_freq_hz]
    xor edx, edx
    mov rcx, 1000000
    div rcx
    mov rdi, rax
    call harness.print_u64
    lea rdi, [rel s_dev_mhz]
    call harness.print_cstr

    // Allocate 16 MiB GTT slab (IB, shaders, params, 128x128 test buffers)
    lea rdi, [rel g_dev]
    mov esi, GTT_SLAB_BYTES
    mov edx, gt.GPU_MEM_HOST_VISIBLE | gt.GPU_MEM_HOST_COHERENT | gt.GPU_MEM_STORAGE_BUF | gt.GPU_MEM_SHADER_CODE | gt.GPU_MEM_CMD_BUFFER
    lea rcx, [rel g_gtt_slab]
    call gpu.slab_alloc
    test rax, rax
    jnz .gpu_fatal

    lea rdi, [rel g_gtt_arena]
    lea rsi, [rel g_gtt_slab]
    call gmem.arena_init
    test rax, rax
    jnz .gpu_fatal

    // Sub-allocate IB, params, timestamps, and 128x128 test buffers
    lea rdi, [rel g_gtt_arena]
    mov esi, IB_BYTES
    mov edx, 256
    mov ecx, gt.GPU_MEM_CMD_BUFFER
    lea r8, [rel g_ib_buf]
    call gmem.arena_alloc

    lea rdi, [rel g_gtt_arena]
    mov esi, 256
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_buf_param]
    call gmem.arena_alloc

    lea rdi, [rel g_gtt_arena]
    mov esi, 4096
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_buf_bench_params]
    call gmem.arena_alloc

    lea rdi, [rel g_gtt_arena]
    mov esi, 256
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_buf_ts]
    call gmem.arena_alloc

    lea rdi, [rel g_gtt_arena]
    mov esi, TEST_BYTES
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_buf_src0]
    call gmem.arena_alloc

    lea rdi, [rel g_gtt_arena]
    mov esi, TEST_BYTES
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_buf_src1]
    call gmem.arena_alloc

    lea rdi, [rel g_gtt_arena]
    mov esi, TEST_BYTES
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_buf_tmp]
    call gmem.arena_alloc

    lea rdi, [rel g_gtt_arena]
    mov esi, TEST_BYTES
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_buf_dst]
    call gmem.arena_alloc

    // Create all 6 RDNA 2 pipelines
    call create_all_pipelines
    test rax, rax
    jnz .gpu_fatal

    // Run all 5 pixel-accuracy suites against CPU user/lib/gfx/* golden output
    call test_sh_wallpaper
    call test_sh_box_shadow
    call test_sh_blit_surface
    call test_sh_blur
    call test_sh_present_epilogue

    // Allocate 128 MiB Device-Local GDDR6 VRAM slab for 1080p & 4K benchmark
    lea rdi, [rel g_dev]
    mov esi, VRAM_SLAB_BYTES
    mov edx, gt.GPU_MEM_DEVICE_LOCAL | gt.GPU_MEM_STORAGE_BUF
    lea rcx, [rel g_vram_slab]
    call gpu.slab_alloc
    test rax, rax
    jnz .bench_fail

    lea rdi, [rel g_vram_arena]
    lea rsi, [rel g_vram_slab]
    call gmem.arena_init
    test rax, rax
    jnz .bench_fail

    // 4K full-screen buffers (3840 * 2160 * 4 = 33,177,600 B -> 34 MiB each)
    lea rdi, [rel g_vram_arena]
    mov esi, 35651584
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_vram_wp]
    call gmem.arena_alloc

    lea rdi, [rel g_vram_arena]
    mov esi, 35651584
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_vram_comp]
    call gmem.arena_alloc

    lea rdi, [rel g_vram_arena]
    mov esi, 35651584
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_vram_scan]
    call gmem.arena_alloc

    lea rdi, [rel g_vram_arena]
    mov esi, 8388608                // 8 MiB window surface (960x1080x4 = 4.1 MiB)
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_vram_win]
    call gmem.arena_alloc

    lea rdi, [rel g_vram_arena]
    mov esi, 4194304                // 4 MiB dock blur temp buffer
    mov edx, 256
    mov ecx, gt.GPU_MEM_STORAGE_BUF
    lea r8, [rel g_vram_tmp]
    call gmem.arena_alloc

    // Run 1080p & 4K benchmarks (100 warmed-up iterations each!)
    mov edi, 1920
    mov esi, 1080
    lea rdx, [rel s_bench_1080]
    call run_desktop_bench
    test rax, rax
    jnz .bench_fail

    mov edi, 3840
    mov esi, 2160
    lea rdx, [rel s_bench_4k]
    call run_desktop_bench
    test rax, rax
    jnz .bench_fail

    lea rdi, [rel n_t6]
    mov esi, n_t6_end - n_t6
    call record_pass
    jmp .cleanup_vram

.bench_fail:
    lea rdi, [rel n_t6]
    mov esi, n_t6_end - n_t6
    call record_fail

.cleanup_vram:
    lea rdi, [rel g_dev]
    lea rsi, [rel g_vram_slab]
    call gpu.slab_free
    lea rdi, [rel g_dev]
    lea rsi, [rel g_gtt_slab]
    call gpu.slab_free
    lea rdi, [rel g_dev]
    call gpu.dev_close
    jmp .summary

.gpu_fatal:
    lea rdi, [rel s_gpu_err]
    call harness.print_cstr
    inc qword [rel n_fail]

.summary:
    lea rdi, [rel s_sum1]
    call harness.print_cstr
    mov rdi, [rel n_pass]
    call harness.print_u64
    lea rdi, [rel s_sum2]
    call harness.print_cstr
    mov rdi, [rel n_fail]
    call harness.print_u64
    lea rdi, [rel s_nl_str]
    call harness.print_cstr

    mov rdi, [rel n_fail]
    test rdi, rdi
    setnz dil
    movzx edi, dil
    call harness.exit_process

// ============================================================================
// Emitted Library Regions & Read-Only Data
// ============================================================================
emit mem.text
emit fmt.text
emit linux.text
emit linux.ipc
emit blit.text
emit math.text
emit math.rodata
emit color.text
emit color.rodata
emit surface.text
emit effects.text
emit gmem.text
emit apm4.text
emit acs.text
emit acmd.core
emit acmd.compute
emit amdgpu.text
emit gpu.core
emit gpu.compute
emit harness.text
emit harness.rodata
emit gc.rodata

s_banner:      byte "=== Emerald G4 Portable GPU Compositor Verification & RX 6700 XT Benchmark ===", 10, 0
s_rodata_hdr:  byte "  [AOT .rodata] ", 0
s_t_rdna2:     byte "amd_rdna2=", 0
s_t_rdna3:     byte "B  amd_rdna3=", 0
s_t_spirv:     byte "B  spirv10=", 0
s_t_xe:        byte "B  intel_xe=", 0
s_t_adreno:    byte "B  adreno_a7xx=", 0
s_t_total:     byte "B  TOTAL=", 0
s_skip_gpu:    byte "  [SKIP] No AMD DRM render node found; skipping real-silicon tests.", 10, 0
s_dev_ok:      byte "  [GPU] Opened AMD RDNA2 device=0x", 0
s_dev_cu:      byte " CUs=", 0
s_dev_clk:     byte " ts_clk=", 0
s_dev_mhz:     byte " MHz", 10, 0
s_gpu_err:     byte "  [ERR] GPU slab/pipeline initialization failed!", 10, 0
s_wp_info:     byte "  [sh_wallpaper] copy_max_diff=", 0
s_fade_lbl:    byte "  fade50_max_diff=", 0
s_mid_lbl:     byte "  midpoint_px=0x", 0
s_sh_info:     byte "  [sh_box_shadow] interior+shadow_max_diff=", 0
s_bl_info:     byte "  [sh_blit_surface] 1x_max_diff=", 0
s_bl_2x_lbl:   byte "  2x_bilinear_max_diff=", 0
s_blur_info:   byte "  [sh_blur_h+v_masked] linear_blur_r8_max_diff=", 0
s_nl_info:     byte "  [sh_present_epilogue] night_light_max_diff=", 0
s_bench_1080:  byte "  [BENCH 1920x1080 4-win+dock+NL] GPU_avg=", 0
s_bench_4k:    byte "  [BENCH 3840x2160 4-win+dock+NL] GPU_avg=", 0
s_bench_fps:   byte " us (", 0
s_bench_wall:  byte " FPS)  wall_avg=", 0
s_bench_end:   byte " us", 10, 0
s_sum1:        byte "=== SUMMARY: passed=", 0
s_sum2:        byte " failed=", 0
s_nl_str:      byte 10, 0

p_spv_wp:      byte "/tmp/opencode/gpu_comp_wallpaper.spv", 0
p_spv_sh:      byte "/tmp/opencode/gpu_comp_box_shadow.spv", 0
p_spv_bl:      byte "/tmp/opencode/gpu_comp_blit_surface.spv", 0
p_spv_bh:      byte "/tmp/opencode/gpu_comp_blur_h.spv", 0
p_spv_bv:      byte "/tmp/opencode/gpu_comp_blur_v_masked.spv", 0
p_spv_pr:      byte "/tmp/opencode/gpu_comp_present_epilogue.spv", 0

n_t0: byte "aot_fat_emit_5_targets_30_blobs"
n_t0_end:
n_t1: byte "sh_wallpaper_copy_and_linear_crossfade"
n_t1_end:
n_t2: byte "sh_box_shadow_sdf_elevation_and_scrim"
n_t2_end:
n_t3: byte "sh_blit_surface_1x_and_2x_bilinear_rounded"
n_t3_end:
n_t4: byte "sh_blur_h_v_masked_linear_r8_and_corners"
n_t4_end:
n_t5: byte "sh_present_epilogue_night_light_linear"
n_t5_end:
n_t6: byte "rx6700xt_1080p_and_4k_desktop_benchmark"
n_t6_end:

align 4096
text_end:

// ============================================================================
// Zero-Initialized BSS (RW Segment)
// ============================================================================
region bss, nobits
n_pass:             reserve u64
n_fail:             reserve u64
d_wp_copy:          reserve u64
d_wp_fade:          reserve u64
d_wp_mid_px:        reserve u64
d_shadow:           reserve u64
d_blit_1x:          reserve u64
d_blit_2x:          reserve u64
d_blur:             reserve u64
d_present:          reserve u64

align 16
g_dev:              reserve gpu.GpuDevice
g_gtt_slab:         reserve gt.GpuSlab
g_gtt_arena:        reserve gt.GpuArena
g_vram_slab:        reserve gt.GpuSlab
g_vram_arena:       reserve gt.GpuArena
g_ib_buf:           reserve gt.GpuBuffer
g_buf_param:        reserve gt.GpuBuffer
g_buf_bench_params: reserve gt.GpuBuffer
g_buf_ts:           reserve gt.GpuBuffer
g_buf_src0:         reserve gt.GpuBuffer
g_buf_src1:         reserve gt.GpuBuffer
g_buf_tmp:          reserve gt.GpuBuffer
g_buf_dst:          reserve gt.GpuBuffer
g_vram_wp:          reserve gt.GpuBuffer
g_vram_comp:        reserve gt.GpuBuffer
g_vram_scan:        reserve gt.GpuBuffer
g_vram_win:         reserve gt.GpuBuffer
g_vram_tmp:         reserve gt.GpuBuffer

g_sh_desc:          reserve gt.GpuShaderDesc
g_pipe_wp:          reserve gt.GpuPipeline
g_pipe_shadow:      reserve gt.GpuPipeline
g_pipe_blit:        reserve gt.GpuPipeline
g_pipe_blur_h:      reserve gt.GpuPipeline
g_pipe_blur_v:      reserve gt.GpuPipeline
g_pipe_present:     reserve gt.GpuPipeline
g_cb:               reserve gt.GpuCmdBuf
g_disp:             reserve gt.GpuDispatch
g_fence:            reserve gt.GpuFence

cpu_surf:           reserve blit.BlitSurface
align 64
cpu_dst:            reserve u8[TEST_BYTES]
blur_scratch:       reserve u8[TEST_W * 4]

align 4096
mem_end:
end

emit bss
