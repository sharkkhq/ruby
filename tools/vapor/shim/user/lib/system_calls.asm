// tools/vapor/shim/user/lib/system_calls.asm — Drop-In Virtual-Kernel Syscall Shim for VAPOR-Emerald DST
// Placed ahead of repo root via `-I tools/vapor/shim -I .` so unmodified `porygon.asm` and `remote.asm`
// route 100% of syscalls & clock reads into our deterministic virtual kernel (zero production-code changes!).

import "l0/types.asm" as typ
import "l0/syscalls.asm" as sc
import "l0/syspage.asm" as spg
import "l0/errors.asm" as err
import "tools/vapor/vapor_hooks.asm" as vhooks

if_arch x86
    bits 64
end

contract u_syscall5
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 4224
    stack_net 0
end

contract u_sys_vm_map
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 4224
    stack_net 0
end

contract u_clock_realtime
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 1152
    stack_net 0
end

// hydro: function u_cpu_count(): u32
contract u_cpu_count
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

if_arch x86
    contract u_clock_monotonic
        outputs   abi.ret0, abi.ret1
        clobbers  rax, rcx, rdx, rsi, rdi, r8, r9, r10, r11, flags
        stack_max 1152
        stack_net 0
    end
elseif_arch aarch64
    contract u_clock_monotonic
        outputs   abi.ret0, abi.ret1
        clobbers  x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, flags
        stack_max 1216
        stack_net 0
    end
end

region text, align=16

    // u_syscall5(arg0=sys_num, arg1=a0, arg2=a1, arg3=a2, arg4=a3, arg5=a4) -> (ret0=val, ret1=err)
    align 4
    u_syscall5:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, locals(sf: u8[vhooks.SyscallFrame.SIZE]), align 16
                addr_stack @t0, frame.sf
                mem64[t0 + vhooks.SyscallFrame.sys_num] = a0
                mem64[t0 + vhooks.SyscallFrame.a0] = a1
                mem64[t0 + vhooks.SyscallFrame.a1] = a2
                mem64[t0 + vhooks.SyscallFrame.a2] = a3
                mem64[t0 + vhooks.SyscallFrame.a3] = a4
                mem64[t0 + vhooks.SyscallFrame.a4] = a5
                a0 = 0
                mem64[t0 + vhooks.SyscallFrame.a5] = a0
                mem64[t0 + vhooks.SyscallFrame.ret0] = a0
                mem64[t0 + vhooks.SyscallFrame.ret1] = a0
                a0 := t0
                invoke vhooks.call_syscall_hook
                addr_stack @t0, frame.sf
                r0 = mem64[t0 + vhooks.SyscallFrame.ret0]
                r1 = mem64[t0 + vhooks.SyscallFrame.ret1]
            end
            ret
        end

    // u_sys_vm_map(arg0=space_h, arg1=hint, arg2=vmo_h, arg3=off, arg4=len, arg5=prot|(flags<<32)) -> (ret0=va, ret1=err)
    align 4
    u_sys_vm_map:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, locals(sf: u8[vhooks.SyscallFrame.SIZE]), align 16
                addr_stack @t0, frame.sf
                t1 = sc.SYS_VM_MAP
                mem64[t0 + vhooks.SyscallFrame.sys_num] = t1
                mem64[t0 + vhooks.SyscallFrame.a0] = a0
                mem64[t0 + vhooks.SyscallFrame.a1] = a1
                mem64[t0 + vhooks.SyscallFrame.a2] = a2
                mem64[t0 + vhooks.SyscallFrame.a3] = a3
                mem64[t0 + vhooks.SyscallFrame.a4] = a4
                mem64[t0 + vhooks.SyscallFrame.a5] = a5
                t1 = 0
                mem64[t0 + vhooks.SyscallFrame.ret0] = t1
                mem64[t0 + vhooks.SyscallFrame.ret1] = t1
                a0 := t0
                invoke vhooks.call_syscall_hook
                addr_stack @t0, frame.sf
                r0 = mem64[t0 + vhooks.SyscallFrame.ret0]
                r1 = mem64[t0 + vhooks.SyscallFrame.ret1]
            end
            ret
        end

    // u_clock_realtime() -> (ret0=unix_ns_utc, ret1=err)
    align 4
    u_clock_realtime:
        do
            frame save abi.lr, align 16
                invoke vhooks.call_clock_rt_hook
            end
            ret
        end

    // u_clock_monotonic() -> (ret0=ns, ret1=1)
    // Preserves x13..x17 on AArch64 to honor exact user/lib/system_calls.asm contract!
    align 4
    u_clock_monotonic:
if_arch aarch64
        stp x29, x30, [sp, -64]!
        stp x13, x14, [sp, 16]
        stp x15, x16, [sp, 32]
        str x17, [sp, 48]
        bl vhooks.call_clock_mono_hook
        ldr x17, [sp, 48]
        ldp x15, x16, [sp, 32]
        ldp x13, x14, [sp, 16]
        ldp x29, x30, [sp], 64
        ret
else
        do
            frame save abi.lr, align 16
                invoke vhooks.call_clock_mono_hook
            end
            ret
        end
end

    // u_cpu_count() -> ret0=1 (deterministic single-core VAPOR host stub; NEVER dereferences SYSPAGE_VA!)
    align 4
    u_cpu_count:
        do
            let r0 @ abi.ret0
            r0 = 1
            ret
        end

end
