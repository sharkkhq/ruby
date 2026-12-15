// tools/vapor/swarm_host.asm — Standalone Cross-OS Multi-Core QEMU Chaos Swarm Binary (`build/vapor-swarm`)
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
import "tools/vapor/swarm_abi.asm" as sabi
import "tools/vapor/swarm_core.asm" as swarm

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=host_start, file_end=file_end, bss_size=bss_end - bss_start, base=ehdr, text_end=file_end, uuid0=0x6f706176, uuid1=0x61777372, uuid2=0x00006d72, uuid3=0x34366177)
else
    emit elf.elf64_wx_header(entry=host_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=bss_end - bss_start)
end

align 4
host_start:
if_abi darwin_a64
    // macOS ARM64 LC_MAIN entry: x0 = argc, x1 = argv, x2 = envp
    do
        let a3 @ abi.arg3
        addr @a3, swarm_arena
    end
    bl swarm.run_vapor_swarm
    b sabi.proc_exit
elseif_arch aarch64
    ldr x0, [sp]
    add x1, sp, 8
    add x2, x1, x0, lsl 3
    add x2, x2, 8
    mov x4, sp
    and x4, x4, ~15
    mov sp, x4
    do
        let a3 @ abi.arg3
        addr @a3, swarm_arena
    end
    bl swarm.run_vapor_swarm
    b sabi.proc_exit
elseif_arch x86
    mov rdi, qword [rsp]
    lea rsi, [rsp + 8]
    lea rdx, [rsi + rdi * 8 + 8]
    and rsp, -16
    lea rcx, [rip + swarm_arena]
    call swarm.run_vapor_swarm
    mov rdi, rax
    call sabi.proc_exit
end

emit osio.text
emit osfs.text
emit osproc.text
if_abi linux
    emit ostime.text
end
emit sha.text
emit sabi.text
emit swarm.text

align 8
emit swarm.rodata

if_abi darwin_a64
    align 0x4000
file_end:
else
    align 4096
text_end:
end

region host_bss, nobits, align=16
    swarm_arena: reserve u8[swarm.SWARM_ARENA_BYTES]
end

bss_start:
emit host_bss
bss_end:
