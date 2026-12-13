// src/l1_hal/uaccess.asm — L1 HAL: audited user-memory copies & static sorted ExFixupTable[]
// Spec: docs/spec/03-memory-and-vmm.md §5, 08-kyogre-toolchain-and-gaps.md §1

import "l0/errors.asm" as err
import "l0/types.asm" as typ
import "l0/trap_types.asm" as tt

USER_READ_END = 0x0000800000000000

region bss, nobits, align=8
    uaccess_smap_en:  reserve u8            // 1 iff x86_64 CR4.SMAP is enabled (0 on non-SMAP CPUs & aarch64)
end

region text
    // uaccess_set_smap(arg0=enabled) — cache CR4.SMAP status once at boot to avoid per-copy `mov rcx, cr4`
    align 4
    contract uaccess_set_smap
        inputs    abi.arg0
        outputs   none
        clobbers  abi.t0
        stack_max 0
        stack_net 0
    end
    uaccess_set_smap:
        do
            let en @ abi.arg0, t0 @ abi.t0
            addr @t0, uaccess_smap_en
            mem8[t0] = en
            ret
        end

    // copy_from_user(arg0=dst, arg1=uaddr, arg2=len) -> ret0=OK(0) or ERR_FAULT(-17)
    align 4
    contract copy_from_user
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.t0, flags
        stack_max 0
        stack_net 0
    end
    copy_from_user:
        do
            let dst @ abi.arg0, uaddr @ abi.arg1, len @ abi.arg2
            let end_u @ abi.arg3, r0 @ abi.ret0, lim @ abi.t0

            movi @lim, typ.USER_NULL_GUARD_END
            if uaddr <u lim then
                r0 = err.ERR_FAULT
                ret
            end
            end_u = uaddr
            end_u += len
            if end_u <u uaddr then
                r0 = err.ERR_FAULT
                ret
            end
            movi @lim, USER_READ_END
            if end_u >u lim then
                r0 = err.ERR_FAULT
                ret
            end
            if len == 0 then
                r0 = err.OK
                ret
            end
            if_arch x86
                lfence
            elseif_arch aarch64
                csdb
            end
            tail_invoke uaccess_cfu_raw
        end

    // copy_to_user(arg0=uaddr, arg1=src, arg2=len) -> ret0=OK(0) or ERR_FAULT(-17)
    align 4
    contract copy_to_user
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.t0, flags
        stack_max 0
        stack_net 0
    end
    copy_to_user:
        do
            let uaddr @ abi.arg0, src @ abi.arg1, len @ abi.arg2
            let end_u @ abi.arg3, r0 @ abi.ret0, lim @ abi.t0

            movi @lim, typ.USER_NULL_GUARD_END
            if uaddr <u lim then
                r0 = err.ERR_FAULT
                ret
            end
            end_u = uaddr
            end_u += len
            if end_u <u uaddr then
                r0 = err.ERR_FAULT
                ret
            end
            movi @lim, typ.USER_SPACE_END
            if end_u >u lim then
                r0 = err.ERR_FAULT
                ret
            end
            if len == 0 then
                r0 = err.OK
                ret
            end
            if_arch x86
                lfence
            elseif_arch aarch64
                csdb
            end
            tail_invoke uaccess_ctu_raw
        end

    // ---- Audited Hardware User-Access Leaves (exact faulting PCs registered in ExFixupTable[]) ----
    align 4
    contract uaccess_cfu_raw
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, flags
        stack_max 0
        stack_net 0
    end
    uaccess_cfu_raw:
if_arch x86
        lea rcx, [rel uaccess_smap_en]
        movzx ecx, byte [rcx]
        test ecx, ecx
        jz .cfu_no_stac
        stac
    .cfu_no_stac:
        cmp rdx, 8
        jb uaccess_cfu_tail
    uaccess_cfu_load8:
        mov rax, qword [rsi]
        mov qword [rdi], rax
        add rsi, 8
        add rdi, 8
        sub rdx, 8
        cmp rdx, 8
        jae uaccess_cfu_load8
    uaccess_cfu_tail:
        test rdx, rdx
        jz uaccess_cfu_done
    uaccess_cfu_load:
        mov al, byte [rsi]
        mov byte [rdi], al
        inc rsi
        inc rdi
        dec rdx
        jnz uaccess_cfu_load
    uaccess_cfu_done:
        test ecx, ecx
        jz .cfu_no_clac
        clac
    .cfu_no_clac:
        xor eax, eax
        ret
    uaccess_cfu_fixup:
        lea rcx, [rel uaccess_smap_en]
        movzx ecx, byte [rcx]
        test ecx, ecx
        jz .cfu_fix_no_clac
        clac
    .cfu_fix_no_clac:
        test rdx, rdx
        jz .cfu_fix_done
        xor eax, eax
    .cfu_zero_tail:
        mov byte [rdi], al
        inc rdi
        dec rdx
        jnz .cfu_zero_tail
    .cfu_fix_done:
        mov rax, err.ERR_FAULT
        ret
elseif_arch aarch64
        cmp x2, 8
        b.lo uaccess_cfu_tail
    uaccess_cfu_load8:
        ldtr x3, [x1]
        str x3, [x0], 8
        add x1, x1, 8
        sub x2, x2, 8
        cmp x2, 8
        b.hs uaccess_cfu_load8
    uaccess_cfu_tail:
        cbz x2, uaccess_cfu_done
    uaccess_cfu_load:
        ldtrb w3, [x1]
        strb w3, [x0], 1
        add x1, x1, 1
        subs x2, x2, 1
        b.ne uaccess_cfu_load
    uaccess_cfu_done:
        mov x0, 0
        ret
    uaccess_cfu_fixup:
        cbz x2, .a64_cfu_z_done
    .a64_cfu_zero_tail:
        strb wzr, [x0], 1
        subs x2, x2, 1
        b.ne .a64_cfu_zero_tail
    .a64_cfu_z_done:
        mov x0, err.ERR_FAULT
        ret
end

    align 4
    contract uaccess_ctu_raw
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, flags
        stack_max 0
        stack_net 0
    end
    uaccess_ctu_raw:
if_arch x86
        lea rcx, [rel uaccess_smap_en]
        movzx ecx, byte [rcx]
        test ecx, ecx
        jz .ctu_no_stac
        stac
    .ctu_no_stac:
        cmp rdx, 8
        jb uaccess_ctu_tail
    uaccess_ctu_loop8:
        mov rax, qword [rsi]
    uaccess_ctu_store8:
        mov qword [rdi], rax
        add rsi, 8
        add rdi, 8
        sub rdx, 8
        cmp rdx, 8
        jae uaccess_ctu_loop8
    uaccess_ctu_tail:
        test rdx, rdx
        jz uaccess_ctu_done
    uaccess_ctu_loop:
        mov al, byte [rsi]
    uaccess_ctu_store:
        mov byte [rdi], al
        inc rsi
        inc rdi
        dec rdx
        jnz uaccess_ctu_loop
    uaccess_ctu_done:
        test ecx, ecx
        jz .ctu_no_clac
        clac
    .ctu_no_clac:
        xor eax, eax
        ret
    uaccess_ctu_fixup:
        lea rcx, [rel uaccess_smap_en]
        movzx ecx, byte [rcx]
        test ecx, ecx
        jz .ctu_fix_no_clac
        clac
    .ctu_fix_no_clac:
        mov rax, err.ERR_FAULT
        ret
elseif_arch aarch64
        cmp x2, 8
        b.lo uaccess_ctu_tail
    uaccess_ctu_loop8:
        ldr x3, [x1], 8
    uaccess_ctu_store8:
        sttr x3, [x0]
        add x0, x0, 8
        sub x2, x2, 8
        cmp x2, 8
        b.hs uaccess_ctu_loop8
    uaccess_ctu_tail:
        cbz x2, uaccess_ctu_done
    uaccess_ctu_loop:
        ldrb w3, [x1], 1
    uaccess_ctu_store:
        sttrb w3, [x0]
        add x0, x0, 1
        subs x2, x2, 1
        b.ne uaccess_ctu_loop
    uaccess_ctu_done:
        mov x0, 0
        ret
    uaccess_ctu_fixup:
        mov x0, err.ERR_FAULT
        ret
end

    // uaccess_probe_read64(arg0=va) -> ret0=OK(0) if mapped readable, ERR_FAULT(-17) if faulted
    align 4
    contract uaccess_probe_read64
        inputs    abi.arg0
        outputs   abi.ret0
        clobbers  abi.ret0, flags
        stack_max 0
        stack_net 0
    end
    uaccess_probe_read64:
if_arch x86
    uaccess_probe_load:
        mov rax, qword [rdi]
        xor eax, eax
        ret
    uaccess_probe_fixup:
        mov rax, err.ERR_FAULT
        ret
elseif_arch aarch64
    uaccess_probe_load:
        ldr x0, [x0]
        mov x0, 0
        ret
    uaccess_probe_fixup:
        mov x0, err.ERR_FAULT
        ret
end

    // uaccess_read_u32(arg0=user_va) -> (ret0=val_u32, ret1=OK(0) or ERR_FAULT)
    // Single atomic 32-bit user load protected by ExFixupTable[] (for futex compare-and-park).
    align 4
    contract uaccess_read_u32
        inputs    abi.arg0
        outputs   abi.ret0, abi.ret1
        clobbers  abi.arg0, abi.ret0, abi.ret1, abi.t0, flags
        stack_max 0
        stack_net 0
    end
    uaccess_read_u32:
if_arch x86
        test rdi, 3
        jnz uaccess_ru32_inval
        cmp rdi, typ.USER_NULL_GUARD_END
        jb uaccess_ru32_fault
        mov r10, typ.USER_SPACE_END
        cmp rdi, r10
        jae uaccess_ru32_fault
        lfence
        lea r10, [rel uaccess_smap_en]
        movzx r10d, byte [r10]
        test r10d, r10d
        jz .ru32_no_stac
        stac
    .ru32_no_stac:
    uaccess_ru32_load:
        mov eax, dword [rdi]
        test r10d, r10d
        jz .ru32_no_clac
        clac
    .ru32_no_clac:
        xor edx, edx
        ret
    uaccess_ru32_fixup:
        lea r10, [rel uaccess_smap_en]
        movzx r10d, byte [r10]
        test r10d, r10d
        jz uaccess_ru32_fault
        clac
    uaccess_ru32_fault:
        xor eax, eax
        mov rdx, err.ERR_FAULT
        ret
    uaccess_ru32_inval:
        xor eax, eax
        mov rdx, err.ERR_INVAL
        ret
elseif_arch aarch64
        tst x0, 3
        b.ne uaccess_ru32_inval
        mov x9, typ.USER_NULL_GUARD_END
        cmp x0, x9
        b.lo uaccess_ru32_fault
        mov x9, 0x00007fffffffffff
        and x9, x9, -65536
        cmp x0, x9
        b.hs uaccess_ru32_fault
        csdb
    uaccess_ru32_load:
        ldtr w0, [x0]
        mov x1, 0
        ret
    uaccess_ru32_fixup:
    uaccess_ru32_fault:
        mov x0, 0
        mov x1, err.ERR_FAULT
        ret
    uaccess_ru32_inval:
        mov x0, 0
        mov x1, err.ERR_INVAL
        ret
end

    // uaccess_fixup_info() -> (ret0=&ExFixupTable, ret1=EX_FIXUP_COUNT)
    align 4
    contract uaccess_fixup_info
        inputs    none
        outputs   abi.ret0, abi.ret1
        clobbers  abi.ret0, abi.ret1
        stack_max 0
        stack_net 0
    end
    uaccess_fixup_info:
        do
            let r0 @ abi.ret0, r1 @ abi.ret1
            addr @r0, ExFixupTable
            r1 = EX_FIXUP_COUNT
            ret
        end
end

// ---- Static Sorted ExFixupTable[] in immutable .rodata (zero linker-section magic) ----
EX_FIXUP_COUNT = 6

region rodata
    align 8
ExFixupTable:
    qword uaccess_cfu_load8,  uaccess_cfu_fixup
    qword uaccess_cfu_load,   uaccess_cfu_fixup
    qword uaccess_ctu_store8, uaccess_ctu_fixup
    qword uaccess_ctu_store,  uaccess_ctu_fixup
    qword uaccess_probe_load, uaccess_probe_fixup
    qword uaccess_ru32_load,  uaccess_ru32_fixup

assert uaccess_cfu_load > uaccess_cfu_load8
assert uaccess_ctu_store8 > uaccess_cfu_load
assert uaccess_ctu_store > uaccess_ctu_store8
assert uaccess_probe_load > uaccess_ctu_store
assert uaccess_ru32_load > uaccess_probe_load
assert ($ - ExFixupTable) == EX_FIXUP_COUNT * tt.ExFixupEntry.SIZE
end
