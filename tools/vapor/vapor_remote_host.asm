// tools/vapor/vapor_remote_host.asm — Standalone Cross-OS VAPOR-Remote Deterministic Simulator Binary
// Assembles REAL UNMODIFIED `user/remote/remote.asm` (stripped only of `export _start`)
// with `-I tools/vapor/shim -I .` so 100% of remote.exe's syscalls route into `sim_kernel.asm`!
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
import "tools/vapor/vapor_hooks.asm" as vhooks
import "tools/vapor/vapor_abi.asm" as vabi
import "tools/vapor/sim_kernel.asm" as sim
import "tools/vapor/vapor_remote.asm" as vrem
import "build/vapor_remote_guest.asm" as rem

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=host_start, file_end=file_end, bss_size=bss_end - bss_start, base=ehdr, text_end=file_end, uuid0=0x6f706176, uuid1=0x6f6d6572, uuid2=0x00006574, uuid3=0x34366177)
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

    do
        let p @ abi.t0, v @ abi.t1
        addr @p, rem_ptrs_buf
        addr @v, rem._start
        mem64[p + vrem.RemotePtrs.remote_entry] = v
        addr @v, rem_bss_start
        mem64[p + vrem.RemotePtrs.remote_bss_start] = v
        addr @v, rem_bss_end
        mem64[p + vrem.RemotePtrs.remote_bss_end] = v
        addr @v, rem.cli_stream_h
        mem64[p + vrem.RemotePtrs.p_cli_stream_h] = v
        addr @v, rem.hs_timer_req_id
        mem64[p + vrem.RemotePtrs.p_hs_timer_req_id] = v
        addr @v, rem.scanout_vmo_h
        mem64[p + vrem.RemotePtrs.p_scanout_vmo_h] = v
        addr @v, rem.scanout_va
        mem64[p + vrem.RemotePtrs.p_scanout_va] = v
        addr @v, rem.listener_ready
        mem64[p + vrem.RemotePtrs.p_listener_ready] = v
        addr @v, rem.accept_pending
        mem64[p + vrem.RemotePtrs.p_accept_pending] = v
        addr @v, rem.accept_retry_armed
        mem64[p + vrem.RemotePtrs.p_accept_retry] = v
        addr @v, rem.cli_state
        mem64[p + vrem.RemotePtrs.p_cli_state] = v
        addr @v, rem.stream_watch_wr
        mem64[p + vrem.RemotePtrs.p_stream_watch_wr] = v
        addr @v, rem.tx_len
        mem64[p + vrem.RemotePtrs.p_tx_len] = v
        addr @v, rem.pory_unacked
        mem64[p + vrem.RemotePtrs.p_pory_unacked] = v
        addr @v, rem.ftx_active
        mem64[p + vrem.RemotePtrs.p_ftx_active] = v
        addr @v, rem.coal_valid
        mem64[p + vrem.RemotePtrs.p_coal_valid] = v
        addr @v, sim.sim_dispatch_syscall
        mem64[p + vrem.RemotePtrs.fn_syscall] = v
        addr @v, sim.sim_clock_mono
        mem64[p + vrem.RemotePtrs.fn_clock_mono] = v
        addr @v, sim.sim_clock_rt
        mem64[p + vrem.RemotePtrs.fn_clock_rt] = v
    end

if_arch aarch64
    mov x0, x19
    mov x1, x20
    do
        let a2 @ abi.arg2, a3 @ abi.arg3
        addr @a2, vapor_rem_arena
        addr @a3, rem_ptrs_buf
    end
    bl vrem.run_vapor_remote
    b vabi.proc_exit
elseif_arch x86
    mov rdi, rbx
    mov rsi, r12
    lea rdx, [rip + vapor_rem_arena]
    lea rcx, [rip + rem_ptrs_buf]
    call vrem.run_vapor_remote
    mov rdi, rax
    call vabi.proc_exit
end

// Note: remote.asm already emits sha.text, noise.text, x25519.text, fe.text, cc.text, qoi.text, lz4.text, core.text!
emit osio.text
emit osfs.text
emit osproc.text
if_abi linux
    emit ostime.text
end
emit vhooks.text
emit vabi.text
emit sim.text
emit vrem.text
emit rem.text

align 8
emit vrem.rodata

if_abi darwin_a64
    align 0x4000
file_end:
else
    align 4096
text_end:
end

region host_bss, nobits, align=16
    rem_ptrs_buf:    reserve u8[vrem.RemotePtrs.SIZE]
    align 16
    vapor_rem_arena: reserve u8[vrem.VAPOR_REMOTE_ARENA_BYTES]
end

bss_start:
emit vhooks.bss
emit host_bss
rem_bss_start:
emit rem.bss
rem_bss_end:
bss_end:
