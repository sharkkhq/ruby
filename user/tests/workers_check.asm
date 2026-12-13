// user/tests/workers_check.asm — Dual-Arch Verification & Contract-Check Binary for user/lib/workers.asm
// Exercises u_cpu_count, workers.init, workers.worker_count, workers.parallel_for, workers.submit, and workers.shutdown.

import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "user/lib/system_calls.asm" as usys
import "user/lib/workers.asm" as workers

if_arch x86
    bits 64
end

export _start

ITEM_COUNT = 1024

contract pfor_cb
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract submit_cb
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

region bss, write, nobits, align=16
    test_pool:  reserve u8[workers.WorkerPool.SIZE]
    items_buf:  reserve u8[ITEM_COUNT * 4]
    submit_val: reserve u8[8]
end

region text, exec, align=16

    // pfor_cb(start, end, worker_id, user_ctx=items_buf) -> ret0=0
    align 4
    pfor_cb:
        do
            let i @ abi.arg0, end_i @ abi.arg1, wid @ abi.arg2, buf @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            t1 := wid
            t1 += 1
            while i <u end_i do
                t0 := i
                t0 <<= 2
                t0 += buf
                mem32[t0] = t1:32
                i += 1
            end
            r0 = 0
            ret
        end

    // submit_cb(user_ctx=&submit_val, tag, worker_id, notify_chan_h) -> ret0=tag
    align 4
    submit_cb:
        do
            let ptr @ abi.arg0, tag_v @ abi.arg1
            let r0 @ abi.ret0

            mem64[ptr] = tag_v
            r0 := tag_v
            ret
        end

    align 4
    _start:
        do
            let i @ abi.s0, buf @ abi.s1, status @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            status = 0

            // 1. Check u_cpu_count() >= 1
            invoke usys.u_cpu_count
            if r0 == 0 then
                status = 1
                goto .exit_proc
            end

            // 2. Auto-sized pool init (0 -> max(0, cpus - 1))
            addr @a0, test_pool
            a1 = 0
            invoke workers.init
            if r0 ~= err.OK then
                status = 2
                goto .exit_proc
            end

            addr @a0, test_pool
            invoke workers.worker_count

            // 3. parallel_for across 1024 items
            addr @a0, test_pool
            a1 = ITEM_COUNT
            addr @a2, pfor_cb
            addr @a3, items_buf
            invoke workers.parallel_for

            // Verify every item in [0..1024) was written non-zero
            addr @buf, items_buf
            i = 0
            while i <u ITEM_COUNT do
                t0 := i
                t0 <<= 2
                t0 += buf
                a0:32 = mem32[t0]
                if a0:32 == 0 then
                    status = 3
                    goto .shutdown_and_exit
                end
                i += 1
            end

            // 4. Async submit
            addr @a0, test_pool
            addr @a1, submit_cb
            addr @a2, submit_val
            a3 = 0
            a4 = 42
            invoke workers.submit
            if r0 ~= 1 then
                status = 4
            end

        .shutdown_and_exit:
            addr @a0, test_pool
            invoke workers.shutdown

        .exit_proc:
            a0 = sc.SYS_PROC_EXIT
            a1 := status
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            ret
        end

    emit usys.text
    emit workers.text
end
