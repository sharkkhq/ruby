// tools/vapor/vapor_hig_host.asm — Standalone Cross-OS VAPOR-HIG Adversarial Contract Verifier
// Links REAL unmodified `user/emerald/porygon/porygon.asm` (via `sim_kernel.asm`) AND
// REAL `user/lib/milotic/milotic.asm` + `user/lib/milotic/styles/system.css` to prove
// all 7 Executable HIG Contracts (C1–C7) from DESIGN.md.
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
import "user/lib/milotic/types.asm" as mtypes
import "user/lib/milotic/render_sink.asm" as msink
import "user/lib/milotic/uiml.asm" as muiml
import "user/lib/milotic/css.asm" as mcss
import "user/lib/milotic/layout.asm" as mlay
import "user/lib/milotic/desktop_preview.asm" as mprev
import "user/lib/milotic/render.asm" as mren
import "user/lib/milotic/milotic.asm" as milotic
import "tools/vapor/vapor_hooks.asm" as vhooks
import "tools/vapor/vapor_abi.asm" as vabi
import "tools/vapor/sim_kernel.asm" as sim
import "tools/vapor/vapor_hig.asm" as vapor
import "build/vapor_porygon_guest.asm" as pory

// Compile-time offset proofs: zero silent drift between vapor_hig.hydro and porygon/state.asm!
assert vapor.CS_SCREEN_W      == pstate.CompositorState.screen_w
assert vapor.CS_SCREEN_H      == pstate.CompositorState.screen_h
assert vapor.CS_WORK_X        == pstate.CompositorState.work_x
assert vapor.CS_WORK_Y        == pstate.CompositorState.work_y
assert vapor.CS_WORK_W        == pstate.CompositorState.work_w
assert vapor.CS_WORK_H        == pstate.CompositorState.work_h
assert vapor.CS_FOCUSED_SLOT  == pstate.CompositorState.focused_slot
assert vapor.CS_GRAB_MODE     == pstate.CompositorState.grab_mode
assert vapor.CS_LOCKED        == pstate.CompositorState.locked
assert vapor.CS_DPMS_BLANKED  == pstate.CompositorState.dpms_blanked

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=host_start, file_end=file_end, bss_size=bss_end - bss_start, base=ehdr, text_end=file_end, uuid0=0x6f706176, uuid1=0x67696872, uuid2=0x00376331, uuid3=0x34366177)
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

    // Populate HigPtrs struct in BSS with exact PIC addresses of real Porygon + embedded system.css + Milotic pool!
    do
        let p @ abi.t0, v @ abi.t1
        addr @p, hig_ptrs_buf
        addr @v, pory._start
        mem64[p + vapor.HigPtrs.pory_entry] = v
        addr @v, pory_bss_start
        mem64[p + vapor.HigPtrs.pory_bss_start] = v
        addr @v, pory_bss_end
        mem64[p + vapor.HigPtrs.pory_bss_end] = v
        addr @v, pstate.comp
        mem64[p + vapor.HigPtrs.pory_comp_ptr] = v
        addr @v, pstate.surfaces
        mem64[p + vapor.HigPtrs.pory_surfaces_ptr] = v
        addr @v, anim.tracks
        mem64[p + vapor.HigPtrs.pory_tracks_ptr] = v
        addr @v, sim.sim_dispatch_syscall
        mem64[p + vapor.HigPtrs.fn_syscall] = v
        addr @v, sim.sim_clock_mono
        mem64[p + vapor.HigPtrs.fn_clock_mono] = v
        addr @v, sim.sim_clock_rt
        mem64[p + vapor.HigPtrs.fn_clock_rt] = v
        addr @v, sys_css_start
        mem64[p + vapor.HigPtrs.sys_css_ptr] = v
        movi @v, sys_css_end - sys_css_start
        mem64[p + vapor.HigPtrs.sys_css_len] = v
        addr @v, milotic_pool_buf
        mem64[p + vapor.HigPtrs.milotic_pool_ptr] = v
    end

if_arch aarch64
    mov x0, x19
    mov x1, x20
    do
        let a2 @ abi.arg2, a3 @ abi.arg3
        addr @a2, vapor_arena
        addr @a3, hig_ptrs_buf
    end
    bl vapor.run_vapor_hig
    b vabi.proc_exit
elseif_arch x86
    mov rdi, rbx
    mov rsi, r12
    lea rdx, [rip + vapor_arena]
    lea rcx, [rip + hig_ptrs_buf]
    call vapor.run_vapor_hig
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
emit mtypes.text
emit msink.text
emit muiml.text
emit mcss.text
emit mlay.text
emit mprev.text
emit mren.text
emit milotic.text
emit vapor.text
emit pory.text

align 8
sys_css_start:
    incbin "user/lib/milotic/styles/system.css"
sys_css_end:

align 8
emit mtypes.rodata
align 8
emit msink.rodata
align 8
emit muiml.rodata
align 8
emit mcss.rodata
align 8
emit mlay.rodata
align 8
emit mprev.rodata
align 8
emit mren.rodata
align 8
emit milotic.rodata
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
    hig_ptrs_buf:     reserve u8[vapor.HigPtrs.SIZE]
    align 16
    milotic_pool_buf: reserve u8[vapor.MiloticBssPool.SIZE]
    align 16
    vapor_arena:      reserve u8[vapor.VAPOR_ARENA_BYTES]
end

bss_start:
emit vhooks.bss
emit host_bss
pory_bss_start:
emit pory.bss
pory_bss_end:
bss_end:
