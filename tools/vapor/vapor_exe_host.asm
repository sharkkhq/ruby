// tools/vapor/vapor_exe_host.asm — Standalone Native Host Executable Spine for VAPOR-EXE
// Assembles `vapor_exe.asm`, `sim_kernel.asm`, `vapor_exe_abi.asm`, `vapor_abi.asm`,
// `vapor/lib.asm` (`sharkkhq/vapor`), `exe/exe.asm` -> `build/vapor-exe`.
// Zero libc, zero external linker, strict W^X ELF64 host executable with ASLR-off stack pivot safety.

org 0x400000

import "std/abi/elf64.asm" as elf
import "std/os/io.asm" as osio
import "std/os/fs.asm" as osfs
import "std/os/proc.asm" as osproc
import "std/os/time.asm" as ostime
import "std/crypto/sha256.asm" as sha
import "std/hash/crc32c.asm" as crc
import "exe/exe.asm" as sgex
import "vapor/lib.asm" as vapor
import "tools/vapor/vapor_hooks.asm" as vhooks
import "tools/vapor/vapor_abi.asm" as vabi
import "tools/vapor/vapor_exe_abi.asm" as vexe_abi
import "tools/vapor/sim_kernel.asm" as sim
import "tools/vapor/vapor_exe.asm" as vexe_core

if_arch x86
    bits 64
end

assert vexe_core.VAPOR_EXE_STATE_BYTES >= vexe_core.RunnerState.SIZE

HOST_PIVOT_STACK_BYTES = 262144         // 256 KiB private mmap host stack (safe off 0x7fffffff0000!)

ehdr:
emit elf.elf64_wx_header(entry=host_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=bss_end - bss_start)

align 16
host_start:
if_arch x86
    mov rbx, qword [rsp]                // argc
    lea r12, [rsp + 8]                  // argv
    and rsp, -16

    // Pivot host RSP onto a fresh anonymous mmap stack immediately so ASLR-off / GDB
    // munmap(0x7fffffff0000) in map_syspage() NEVER overlaps the active host stack!
    mov edi, HOST_PIVOT_STACK_BYTES
    call vabi.mmap_anon
    test rax, rax
    jz .no_pivot
    add rax, HOST_PIVOT_STACK_BYTES
    and rax, -16
    mov rsp, rax
.no_pivot:

    // Populate ExeHostPtrs covering 100% of host .text [ehdr, text_end) as SUD always_allow!
    lea r10, [rip + exe_host_ptrs]
    lea r11, [rip + ehdr]
    mov qword [r10 + vexe_abi.ExeHostPtrs.host_text_start], r11
    lea rax, [rip + text_end]
    sub rax, r11
    mov qword [r10 + vexe_abi.ExeHostPtrs.host_text_len], rax
    lea rax, [rip + vexe_core.vapor_exe_on_syscall]
    mov qword [r10 + vexe_abi.ExeHostPtrs.fn_on_syscall], rax

    mov rdi, rbx                        // argc
    mov rsi, r12                        // argv
    lea rdx, [rip + vapor_exe_state]    // state_buf
    mov rcx, r10                        // ptrs
    call vexe_core.run_vapor_exe
    mov rdi, rax
    call vabi.proc_exit
elseif_arch aarch64
    mov x0, 2
    b vabi.proc_exit
end

// ============================================================================
// Emitted Host Code & Read-Only Data (100% inside [ehdr, text_end) always_allow!)
// ============================================================================

emit osio.text
emit osfs.text
emit osproc.text
emit ostime.text
emit sha.text
emit crc.text
emit sgex.text
emit vapor.text
emit vhooks.text
emit vabi.text
emit vexe_abi.text
emit sim.text
emit vexe_core.text

align 16
emit crc.rodata
align 8
emit vapor.rodata
align 8
emit vexe_core.rodata

align 4096
text_end:

// ============================================================================
// Zero-Initialized BSS (0 bytes on disk)
// ============================================================================

region host_bss, nobits, align=16
    exe_host_ptrs:   reserve u8[vexe_abi.ExeHostPtrs.SIZE]
    align 16
    vapor_exe_state: reserve u8[vexe_core.VAPOR_EXE_STATE_BYTES]
end

bss_start:
emit vhooks.bss
emit vexe_abi.bss
emit host_bss
bss_end:
