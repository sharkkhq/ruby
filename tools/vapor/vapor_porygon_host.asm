// tools/vapor/vapor_porygon_host.asm — Standalone Cross-OS VAPOR-Porygon Deterministic Simulator Binary
// Assembles REAL UNMODIFIED `user/emerald/porygon/porygon.asm` (stripped only of EXE section attrs)
// with `-I tools/vapor/shim -I .` so 100% of Porygon's syscalls & clocks route into `sim_kernel.asm`!
// Targets: `darwin_a64`, `sysv_x64`, `aapcs64`. Zero libc, zero linker, zero Python.

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
else
    org 0x400000
    import "std/abi/elf64.asm" as elf
end

import "std/os/io.asm" as osio
import "std/os/fs.asm" as osfs
import "std/os/proc.asm" as osproc
if_abi darwin_a64
    import "std/os/darwin.asm" as ostime
else
    import "std/os/time.asm" as ostime
end
import "std/crypto/sha256.asm" as sha
import "user/emerald/porygon/state.asm" as pstate
import "user/emerald/porygon/anim.asm" as anim
import "tools/vapor/vapor_hooks.asm" as vhooks
import "tools/vapor/vapor_abi.asm" as vabi
import "tools/vapor/sim_kernel.asm" as sim
import "tools/vapor/vapor_porygon.asm" as vapor
import "build/vapor_porygon_guest.asm" as pory

// Compile-time offset proofs: zero silent drift between vapor_porygon.hydro and porygon/state.asm!
assert vapor.CS_SCANOUT_VA          == pstate.CompositorState.scanout_va
assert vapor.CS_PRESENT_SEQ         == pstate.CompositorState.present_seq
assert vapor.CS_SCREEN_W            == pstate.CompositorState.screen_w
assert vapor.CS_SCREEN_H            == pstate.CompositorState.screen_h
assert vapor.CS_SCREEN_STRIDE_BYTES == pstate.CompositorState.screen_stride_bytes
assert vapor.CS_PRESENT_IN_FLIGHT   == pstate.CompositorState.present_in_flight
assert vapor.CS_RETRY_TIMER_ARMED   == pstate.CompositorState.retry_timer_armed
assert vapor.CS_ACTIVE_WORKSPACE    == pstate.CompositorState.active_workspace
assert vapor.CS_WORKSPACE_COUNT     == pstate.CompositorState.workspace_count
assert vapor.CS_OVERVIEW_ACTIVE     == pstate.CompositorState.overview_active
assert vapor.CS_HAS_MAXIMIZED       == pstate.CompositorState.has_maximized
assert vapor.CS_NEXT_Z_ORDER        == pstate.CompositorState.next_z_order
assert vapor.CS_WORK_X              == pstate.CompositorState.work_x
assert vapor.CS_WORK_Y              == pstate.CompositorState.work_y
assert vapor.CS_WORK_W              == pstate.CompositorState.work_w
assert vapor.CS_WORK_H              == pstate.CompositorState.work_h
assert vapor.CS_FOCUSED_SLOT        == pstate.CompositorState.focused_slot
assert vapor.CS_HOVER_SLOT          == pstate.CompositorState.hover_slot
assert vapor.CS_GRAB_MODE           == pstate.CompositorState.grab_mode
assert vapor.CS_GRAB_SLOT           == pstate.CompositorState.grab_slot
assert vapor.CS_FULL_REPAINT        == pstate.CompositorState.full_repaint
assert vapor.CS_DIRTY_COUNT         == pstate.CompositorState.dirty_count
assert vapor.CS_DRAG_HANDLE         == pstate.CompositorState.drag_handle
assert vapor.CS_ANIM_ACTIVE         == pstate.CompositorState.anim_active
assert vapor.CS_ANIM_TIMER_ARMED    == pstate.CompositorState.anim_timer_armed
assert vapor.CS_OVERVIEW_ANIM_Q16   == pstate.CompositorState.overview_anim_q16
assert vapor.CS_SNAP_PREVIEW_MODE   == pstate.CompositorState.snap_preview_mode
assert vapor.CS_ALTTAB_ACTIVE       == pstate.CompositorState.alttab_active
assert vapor.CS_OVERVIEW_HOVER_SLOT == pstate.CompositorState.overview_hover_slot
assert vapor.CS_OVERVIEW_DRAG_SLOT  == pstate.CompositorState.overview_drag_slot
assert vapor.CS_RESIZE_PENDING      == pstate.CompositorState.resize_pending
assert vapor.CS_WALLPAPER_FADE_U8   == pstate.CompositorState.wallpaper_fade_u8
assert vapor.CS_PACE_TIMER_ARMED    == pstate.CompositorState.pace_timer_armed
assert vapor.CS_CAPTURE_SLOT        == pstate.CompositorState.capture_slot
assert vapor.CS_OVERVIEW_BLUR_VMO   == pstate.CompositorState.overview_blur_vmo
assert vapor.CS_OVERVIEW_BLUR_VA    == pstate.CompositorState.overview_blur_va
assert vapor.CS_OVERVIEW_BLUR_VALID == pstate.CompositorState.overview_blur_valid
assert vapor.CS_LOCKED              == pstate.CompositorState.locked
assert vapor.CS_SUPER_SOLO          == pstate.CompositorState.super_solo
assert vapor.CS_SCREENSHOT_REQ      == pstate.CompositorState.screenshot_req
assert vapor.CS_DPMS_BLANKED        == pstate.CompositorState.dpms_blanked
assert vapor.CS_OUTPUT_COUNT        == pstate.CompositorState.output_count
assert vapor.CS_REMOTE_H            == pstate.CompositorState.remote_h
assert vapor.CS_REMOTE_CREDITS      == pstate.CompositorState.remote_credits
assert vapor.CS_REMOTE_ACCUM_VALID  == pstate.CompositorState.remote_accum_valid
assert vapor.CS_REMOTE_BTN_MASK     == pstate.CompositorState.remote_btn_mask
assert vapor.CS_REMOTE_WAIT_IDLE    == pstate.CompositorState.remote_wait_idle_active

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=host_start, file_end=file_end, bss_size=bss_end - bss_start, base=ehdr, text_end=file_end, uuid0=0x6f706176, uuid1=0x79726f70, uuid2=0x006e6f67, uuid3=0x34366177)
else
    emit elf.elf64_wx_header(entry=host_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=bss_end - bss_start)
end

align 4
host_start:
if_abi darwin_a64
    mov x19, x0
    mov x20, x1
elseif_arch aarch64
    ldr x19, [sp]
    add x20, sp, 8
    mov x3, sp
    and x3, x3, ~15
    mov sp, x3
elseif_arch x86
    mov rbx, qword [rsp]
    lea r12, [rsp + 8]
    and rsp, -16
end

    // Populate PorygonPtrs struct in BSS with exact PIC addresses of real unmodified Porygon!
    do
        let p @ abi.t0, v @ abi.t1
        addr @p, pory_ptrs_buf
        addr @v, pory._start
        mem64[p + vapor.PorygonPtrs.pory_entry] = v
        addr @v, pory_bss_start
        mem64[p + vapor.PorygonPtrs.pory_bss_start] = v
        addr @v, pory_bss_end
        mem64[p + vapor.PorygonPtrs.pory_bss_end] = v
        addr @v, pstate.comp
        mem64[p + vapor.PorygonPtrs.pory_comp_ptr] = v
        addr @v, pstate.surfaces
        mem64[p + vapor.PorygonPtrs.pory_surfaces_ptr] = v
        addr @v, anim.tracks
        mem64[p + vapor.PorygonPtrs.pory_tracks_ptr] = v
        addr @v, sim.sim_dispatch_syscall
        mem64[p + vapor.PorygonPtrs.fn_syscall] = v
        addr @v, sim.sim_clock_mono
        mem64[p + vapor.PorygonPtrs.fn_clock_mono] = v
        addr @v, sim.sim_clock_rt
        mem64[p + vapor.PorygonPtrs.fn_clock_rt] = v
    end

if_arch aarch64
    mov x0, x19
    mov x1, x20
    do
        let a2 @ abi.arg2, a3 @ abi.arg3
        addr @a2, vapor_arena
        addr @a3, pory_ptrs_buf
    end
    bl vapor.run_vapor_porygon
    b vabi.proc_exit
elseif_arch x86
    mov rdi, rbx
    mov rsi, r12
    lea rdx, [rip + vapor_arena]
    lea rcx, [rip + pory_ptrs_buf]
    call vapor.run_vapor_porygon
    mov rdi, rax
    call vabi.proc_exit
end

// ============================================================================
// Emitted Code & Read-Only Data
// ============================================================================

emit osio.text
emit osfs.text
emit osproc.text
if_abi linux
    emit ostime.text
end
emit sha.text
emit vhooks.text
emit vabi.text
emit sim.text
emit vapor.text
emit pory.text

align 8
emit vapor.rodata
align 8
emit pory.rodata

if_abi darwin_a64
    align 0x4000
file_end:
else
    align 4096
text_end:
end

// ============================================================================
// Zero-Initialized BSS (0 bytes on disk; Porygon BSS isolated in [pory_bss_start..pory_bss_end))
// ============================================================================

region host_bss, nobits, align=16
    pory_ptrs_buf: reserve u8[vapor.PorygonPtrs.SIZE]
    align 16
    vapor_arena:   reserve u8[vapor.VAPOR_ARENA_BYTES]
end

bss_start:
emit vhooks.bss
emit host_bss
pory_bss_start:
emit pory.bss
pory_bss_end:
bss_end:
