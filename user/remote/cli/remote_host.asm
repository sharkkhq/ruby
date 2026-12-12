// user/remote/cli/remote_host.asm — Standalone Cross-OS Host CLI Executable (`build/remote-tool`)
// Supports macOS Apple Silicon (`darwin_a64`), Linux x86-64 (`sysv_x64`), and Linux AArch64 (`aapcs64`).
// Zero libc, zero linker, zero Python, strict W^X ELF64 / Mach-O 64-bit, 32 MiB S_ZEROFILL BSS (0 bytes on disk).
// Reuses user/remote/rdes_proto.asm & user/remote/rdes_core.asm directly with zero protocol/crypto duplication!

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
else
    org 0x400000
    import "std/abi/elf64.asm" as elf
end

import "std/crypto/fe25519.asm" as fe
import "std/crypto/x25519.asm" as x25519
import "std/crypto/sha256.asm" as sha
import "std/crypto/chacha20_poly1305.asm" as cc
import "std/crypto/noise.asm" as noise
import "std/gfx/qoi.asm" as qoi
import "std/compress/lz4.asm" as lz4
import "kahlua/lib.asm" as kahlua
import "user/remote/rdes_proto.asm" as rdes
import "user/remote/rdes_core.asm" as core
import "user/remote/cli/host_io.asm" as io
import "user/remote/cli/cli_core.asm" as cli

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=_start, file_end=file_end, bss_size=cli.ARENA_TOTAL_BYTES, base=ehdr, text_end=file_end, uuid0=0x6f6d6572, uuid1=0x6f746574, uuid2=0x7261646c, uuid3=0x34366177)
else
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=cli.ARENA_TOTAL_BYTES)
end

align 4
_start:
if_abi darwin_a64
    // macOS ARM64 LC_MAIN entry: x0 = argc, x1 = argv (SP 16-byte aligned)
    do
        let a2 @ abi.arg2, a3 @ abi.arg3
        addr @a2, file_end
        addr @a3, cli.lua_host_dispatch
    end
    bl cli.run_cli
    b io.exit_process
elseif_arch aarch64
    // Linux AArch64 initial stack: [sp] = argc, [sp+8] = argv[0]
    ldr x0, [sp]
    add x1, sp, 8
    mov x3, sp
    and x3, x3, ~15
    mov sp, x3
    do
        let a2 @ abi.arg2, a3 @ abi.arg3
        addr @a2, text_end
        addr @a3, cli.lua_host_dispatch
    end
    bl cli.run_cli
    b io.exit_process
elseif_arch x86
    // Linux x86_64 initial stack: [rsp] = argc, [rsp+8] = argv[0]
    mov rdi, qword [rsp]
    lea rsi, [rsp + 8]
    and rsp, -16
    lea rdx, [rip + text_end]
    lea rcx, [rip + cli.lua_host_dispatch]
    call cli.run_cli
    mov rdi, rax
    call io.exit_process
end

// ============================================================================
// Emitted Freestanding RDES1 Core, Noise Crypto, QOI/LZ4, Kahlua & CLI Code
// ============================================================================

emit fe.text
emit x25519.text
emit sha.text
emit cc.text
emit noise.text
emit qoi.text
emit lz4.text
emit kahlua.text
emit core.text
emit io.text
emit cli.text

align 8
emit kahlua.rodata
align 8
emit cli.rodata

if_abi darwin_a64
    align 0x4000
file_end:
else
    align 4096
text_end:
end
