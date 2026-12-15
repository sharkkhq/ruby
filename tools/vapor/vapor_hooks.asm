// tools/vapor/vapor_hooks.asm — Zero-Byte-On-Import Syscall Hook Bridge for VAPOR-Emerald DST
// Shared between `tools/vapor/shim/user/lib/system_calls.asm` (guest side) and `tools/vapor/sim_kernel.hydro` (host side).
// 100% PIC, supports `darwin_a64`, `sysv_x64`, `aapcs64`.

if_arch x86
    bits 64
end

struct SyscallFrame, layout=c
    sys_num: u64    // +0x00
    a0:      u64    // +0x08
    a1:      u64    // +0x10
    a2:      u64    // +0x18
    a3:      u64    // +0x20
    a4:      u64    // +0x28
    a5:      u64    // +0x30 (used by 6-arg SYS_VM_MAP)
    ret0:    u64    // +0x38
    ret1:    u64    // +0x40
    pad0:    u64    // +0x48
end
assert SyscallFrame.SIZE == 80

// hydro: function set_hooks(sim_ctx: u64, fn_syscall: u64, fn_clock_mono: u64, fn_clock_rt: u64)
contract set_hooks
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   none
    clobbers  abi.t0, flags
    stack_max 0
    stack_net 0
end

contract call_syscall_hook
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 4096
    stack_net 0
end

contract call_clock_mono_hook
    inputs    none
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract call_clock_rt_hook
    inputs    none
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

region bss, nobits, align=16
    g_sim_ctx:       reserve u64[1]
    g_fn_syscall:    reserve u64[1]
    g_fn_clock_mono: reserve u64[1]
    g_fn_clock_rt:   reserve u64[1]
end

region text, align=16

    // set_hooks(a0=sim_ctx, a1=fn_syscall, a2=fn_clock_mono, a3=fn_clock_rt)
    align 4
    set_hooks:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0
            addr @t0, g_sim_ctx
            mem64[t0] = a0
            addr @t0, g_fn_syscall
            mem64[t0] = a1
            addr @t0, g_fn_clock_mono
            mem64[t0] = a2
            addr @t0, g_fn_clock_rt
            mem64[t0] = a3
            ret
        end

    // call_syscall_hook(a0=frame_ptr) -> invokes fn_syscall(sim_ctx, frame_ptr)
    align 4
    call_syscall_hook:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                a1 := a0
                addr @t0, g_sim_ctx
                a0 = mem64[t0]
                addr @t0, g_fn_syscall
                t1 = mem64[t0]
                if t1 ~= 0 then
                    if_arch x86
                        call r11
                    elseif_arch aarch64
                        blr x10
                    end
                end
            end
            ret
        end

    // call_clock_mono_hook() -> (ret0=ns, ret1=1) via fn_clock_mono(sim_ctx)
    align 4
    call_clock_mono_hook:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, g_sim_ctx
                a0 = mem64[t0]
                addr @t0, g_fn_clock_mono
                t1 = mem64[t0]
                if t1 ~= 0 then
                    if_arch x86
                        call r11
                    elseif_arch aarch64
                        blr x10
                    end
                else
                    r0 = 0
                end
                r1 = 1
            end
            ret
        end

    // call_clock_rt_hook() -> (ret0=unix_ns, ret1=0) via fn_clock_rt(sim_ctx)
    align 4
    call_clock_rt_hook:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, g_sim_ctx
                a0 = mem64[t0]
                addr @t0, g_fn_clock_rt
                t1 = mem64[t0]
                if t1 ~= 0 then
                    if_arch x86
                        call r11
                    elseif_arch aarch64
                        blr x10
                    end
                else
                    r0 = 0
                end
                r1 = 0
            end
            ret
        end

end
