// user/drivers/audio/atomic_ops.asm — Dual-Arch Acquire/Release u32 Atomics (0 bytes emitted on import)
// Portable dual-arch (`sysv_x64` + `aapcs64`), 100% PIC, `--no-simd`, `contract`-proven.

if_arch x86
    bits 64
end

// hydro: function atomic_load_acq_u32(addr: *const u32): u32
contract atomic_load_acq_u32
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0
    stack_max 0
    stack_net 0
end

// hydro: function atomic_store_rel_u32(addr: *u32, val: u32)
contract atomic_store_rel_u32
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  none
    stack_max 0
    stack_net 0
end

region text, align=16

    // atomic_load_acq_u32(arg0=addr) -> ret0=val (acquire)
    align 4
    atomic_load_acq_u32:
if_arch x86
        mov eax, dword [rdi]
        lfence
        ret
elseif_arch aarch64
        ldar w0, [x0]
        ret
end

    // atomic_store_rel_u32(arg0=addr, arg1=val) (release)
    align 4
    atomic_store_rel_u32:
if_arch x86
        sfence
        mov dword [rdi], esi
        ret
elseif_arch aarch64
        stlr w1, [x0]
        ret
end

end
