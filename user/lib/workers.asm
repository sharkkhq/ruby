// user/lib/workers.asm — Dual-Arch Uncapped Zero-Ceremony Workers Runtime (0 bytes emitted on import)
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, `--no-simd`, `contract`-proven, ARMv8.0-only atomics.
//
// Namespace-local plain-English API (`import "user/lib/workers.asm" as workers`):
//   Callers emitting `workers.text` must also emit `usys.text`.
//   workers.WorkerPool (struct, 64 B)
//   workers.WorkerTask (struct, 48 B)
//   workers.SyncBarrier (struct, 8 B)
//   workers.SubmitNotify (struct, 16 B)
//   workers.init(pool, num_workers) -> 0 ok / <0 err
//   workers.parallel_for(pool, total_items, fn_ptr, user_ctx)
//   workers.submit(pool, fn_ptr, user_ctx, notify_chan_h, tag) -> 1 ok / 0 queue_full
//   workers.worker_count(pool) -> active worker count (0 = single-core inline mode)
//   workers.shutdown(pool)

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/ipc_types.asm" as ipc
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "user/lib/system_calls.asm" as usys

if_arch x86
    bits 64
end

// ---- Pre-Wired Self Capability Handles ----
HANDLE_SELF_PROC     = (1 << 16) | 0
HANDLE_SELF_SPACE    = (1 << 16) | 1
HANDLE_SELF_JOB      = (1 << 16) | 2

// ---- Pool Geometry Constants ----
WORKER_STACK_BYTES   = 65536                    // 64 KiB per worker stack inside the single arena VmObj
MIN_RING_CAP         = 64                       // minimum power-of-2 MPMC task ring capacity
SPIN_ITERS           = 200                      // brief adaptive spin before parking in SYS_FUTEX_WAIT
FUTEX_WAKE_ALL       = 0x7fffffff
MAX_WORKERS_OVERFLOW = 0x0fffffff               // arithmetic overflow guard only (268M workers)

// ---- Caller-Allocated Worker Pool Handle (64 bytes, 1 cache line) ----
struct WorkerPool, layout=c
    arena_vmo:     u64                          // +0x00  single backing RW VmObj handle (0 in single-core mode)
    arena_va:      u64                          // +0x08  mapped RW VA: [WorkerTask[ring_cap] | num_workers * 64 KiB stacks]
    arena_bytes:   u64                          // +0x10  page-aligned total byte size of arena
    num_workers:   u32                          // +0x18  active worker thread count (0 = inline single-core mode)
    ring_cap:      u32                          // +0x1C  power-of-2 task ring capacity (>= 64)
    ring_mask:     u32                          // +0x20  ring_cap - 1
    shutdown_flag: u32                          // +0x24  0 = running, 1 = shutting down (atomic)
    alive_count:   u32                          // +0x28  live worker thread count (futex word for shutdown)
    wake_seq:      u32                          // +0x2C  monotonic wake generation (futex word for idle workers)
    lock_u32:      u32                          // +0x30  TTAS spinlock guarding ring head/tail & slot copy
    head:          u32                          // +0x34  producer monotonic index
    tail:          u32                          // +0x38  consumer monotonic index
    _pad:          u32                          // +0x3C  reserved (0)
end
assert WorkerPool.SIZE == 64
assert WorkerPool.ALIGN == 8
assert WorkerPool.shutdown_flag == 0x24
assert WorkerPool.alive_count == 0x28
assert WorkerPool.wake_seq == 0x2c
assert WorkerPool.lock_u32 == 0x30

// ---- Unified MPMC Task Descriptor (48 bytes) ----
struct WorkerTask, layout=c
    fn_ptr:   u64                               // +0x00  callback function pointer
    arg0:     u64                               // +0x08  parallel_for: start; submit: user_ctx
    arg1:     u64                               // +0x10  parallel_for: end;   submit: tag
    arg2:     u64                               // +0x18  reserved (worker delivers worker_id in arg2)
    arg3:     u64                               // +0x20  parallel_for: user_ctx; submit: notify_chan_h
    done_ptr: u64                               // +0x28  parallel_for: &SyncBarrier; submit: 0
end
assert WorkerTask.SIZE == 48
assert WorkerTask.ALIGN == 8

// ---- Stack-Local Barrier for parallel_for (8 bytes, 4-byte aligned) ----
struct SyncBarrier, layout=c
    remaining:  u32                             // +0x00  atomic countdown of remaining chunks + caller sentinel
    done_futex: u32                             // +0x04  0 while waiting, 1 once remaining hits 0
end
assert SyncBarrier.SIZE == 8
assert SyncBarrier.ALIGN == 4

// ---- Async Submit Completion Message (16 bytes, sent over notify_chan_h) ----
struct SubmitNotify, layout=c
    tag:    u64                                 // +0x00  caller-supplied tag
    status: u64                                 // +0x08  callback ret0
end
assert SubmitNotify.SIZE == 16
assert SubmitNotify.ALIGN == 8

// ---- Verified Task Callback Contract ----
// parallel_for: fn(start: u64, end: u64, worker_id: u64, user_ctx: u64)
// submit:       fn(user_ctx: u64, tag: u64, worker_id: u64, notify_chan_h: u64) -> status: u64
contract worker_task_fn
    callback
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 8192
    stack_net 0
end

// ---- Machine-Checked Public Contracts & Hydro FFI Signatures ----

// hydro: function init(pool: *WorkerPool, num_workers: u32): i64
contract init
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function parallel_for(pool: *WorkerPool, total_items: u64, fn_ptr: u64, user_ctx: u64)
contract parallel_for
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    clobbers  abi.volatile_gp, flags
    stack_max 8448
    stack_net 0
end

// hydro: function submit(pool: *WorkerPool, fn_ptr: u64, user_ctx: u64, notify_chan_h: u64, tag: u64): u32
contract submit
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 8448
    stack_net 0
end

// hydro: function worker_count(pool: *WorkerPool): u32
contract worker_count
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, flags
    stack_max 0
    stack_net 0
end

// hydro: function shutdown(pool: *WorkerPool)
contract shutdown
    inputs    abi.arg0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// ---- Internal Helper Contracts ----

contract ring_lock
    inputs    abi.arg0
    clobbers  abi.ret0, abi.arg2, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract ring_unlock
    inputs    abi.arg0
    clobbers  abi.t0
    stack_max 0
    stack_net 0
end

contract atomic_inc_u32
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract atomic_dec_u32
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract atomic_load_u32
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0
    stack_max 0
    stack_net 0
end

contract atomic_store_u32
    inputs    abi.arg0, abi.arg1
    clobbers  none
    stack_max 0
    stack_net 0
end

contract ring_push_task
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 128
    stack_net 0
end

contract ring_pop_task
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 64
    stack_net 0
end

contract send_submit_notify
    inputs    abi.arg0, abi.arg1, abi.arg2
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract worker_loop
    inputs    abi.arg0, abi.arg1
    clobbers  abi.volatile_gp, flags
    stack_max 8448
    stack_net 0
end

if_arch x86
    contract worker_entry_trampoline
        inputs    rdi
        outputs   none
        clobbers  rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15, flags
        stack_max 8512
        stack_net 0
        naked
        noreturn
    end
elseif_arch aarch64
    contract worker_entry_trampoline
        inputs    x0
        outputs   none
        clobbers  x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x19, x20, x29, x30, flags
        stack_max 8512
        stack_net 0
        naked
        noreturn
    end
end

region text, align=16

    // =========================================================================
    // Low-Level Dual-Arch Atomics & TTAS Spinlock (Baseline ARMv8.0 on AArch64)
    // =========================================================================

    // ring_lock(arg0=pool_ptr)
    align 4
    ring_lock:
if_arch x86
    .x64_lk_retry:
        mov eax, dword [rdi + WorkerPool.lock_u32]
        test eax, eax
        jz .x64_lk_try
        pause
        jmp .x64_lk_retry
    .x64_lk_try:
        mov r10d, 1
        lock cmpxchg dword [rdi + WorkerPool.lock_u32], r10d
        jnz .x64_lk_retry
        ret
elseif_arch aarch64
        add x9, x0, WorkerPool.lock_u32
    .a64_lk_retry:
        ldaxr w10, [x9]
        cbnz w10, .a64_lk_spin
        mov w2, 1
        stlxr w10, w2, [x9]
        cbnz w10, .a64_lk_retry
        ret
    .a64_lk_spin:
        yield
        b .a64_lk_retry
end

    // ring_unlock(arg0=pool_ptr)
    align 4
    ring_unlock:
if_arch x86
        mov dword [rdi + WorkerPool.lock_u32], 0
        ret
elseif_arch aarch64
        add x9, x0, WorkerPool.lock_u32
        stlr wzr, [x9]
        ret
end

    // atomic_inc_u32(arg0=addr) -> ret0=new_val (u32 zero-extended)
    align 4
    atomic_inc_u32:
if_arch x86
        mov eax, 1
        lock xadd dword [rdi], eax
        add eax, 1
        ret
elseif_arch aarch64
        mov x9, x0
    .a64_inc_retry:
        ldaxr w0, [x9]
        add w0, w0, 1
        stlxr w10, w0, [x9]
        cbnz w10, .a64_inc_retry
        ret
end

    // atomic_dec_u32(arg0=addr) -> ret0=new_val (u32 zero-extended)
    align 4
    atomic_dec_u32:
if_arch x86
        mov eax, -1
        lock xadd dword [rdi], eax
        sub eax, 1
        ret
elseif_arch aarch64
        mov x9, x0
    .a64_dec_retry:
        ldaxr w0, [x9]
        sub w0, w0, 1
        stlxr w10, w0, [x9]
        cbnz w10, .a64_dec_retry
        ret
end

    // atomic_load_u32(arg0=addr) -> ret0=val (acquire)
    align 4
    atomic_load_u32:
if_arch x86
        mov eax, dword [rdi]
        ret
elseif_arch aarch64
        ldar w0, [x0]
        ret
end

    // atomic_store_u32(arg0=addr, arg1=val) (release)
    align 4
    atomic_store_u32:
if_arch x86
        mov dword [rdi], esi
        ret
elseif_arch aarch64
        stlr w1, [x0]
        ret
end

    // =========================================================================
    // MPMC Task Ring Push / Pop & Optional Async Channel Notify
    // =========================================================================

    // ring_push_task(arg0=pool, arg1=fn_ptr, arg2=t_arg0, arg3=t_arg1, arg4=t_arg3, arg5=done_ptr) -> ret0 (1 ok, 0 full)
    align 4
    ring_push_task:
        do
            let pool @ abi.s0, fn_p @ abi.s1, ta0 @ abi.s2, ta1 @ abi.s3, ta3 @ abi.s4, done_p @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                pool := a0
                fn_p := a1
                ta0 := a2
                ta1 := a3
                ta3 := a4
                done_p := a5

                a0 := pool
                invoke ring_lock

                t0:32 = mem32[pool + WorkerPool.head]
                t1:32 = mem32[pool + WorkerPool.tail]
                a1:32 = t0:32
                a1:32 -= t1:32
                a2:32 = mem32[pool + WorkerPool.ring_cap]
                if a1:32 >=u a2:32 then
                    a0 := pool
                    invoke ring_unlock
                    r0 = 0
                    goto .push_done
                end

                // slot_off = ((head & ring_mask) * 3) << 4  (48 bytes per WorkerTask)
                a1:32 = mem32[pool + WorkerPool.ring_mask]
                a1:32 &= t0:32
                a2 := a1
                a2 <<= 1
                a1 += a2
                a1 <<= 4
                a2 = mem64[pool + WorkerPool.arena_va]
                a1 += a2

                mem64[a1 + WorkerTask.fn_ptr] = fn_p
                mem64[a1 + WorkerTask.arg0] = ta0
                mem64[a1 + WorkerTask.arg1] = ta1
                a2 = 0
                mem64[a1 + WorkerTask.arg2] = a2
                mem64[a1 + WorkerTask.arg3] = ta3
                mem64[a1 + WorkerTask.done_ptr] = done_p

                t0:32 += 1
                mem32[pool + WorkerPool.head] = t0:32

                a0 := pool
                invoke ring_unlock
                r0 = 1
            .push_done:
            end
            ret
        end

    // ring_pop_task(arg0=pool, arg1=out_task_ptr) -> ret0 (1 got, 0 empty)
    align 4
    ring_pop_task:
        do
            let pool @ abi.s0, out_p @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, align 16
                pool := a0
                out_p := a1

                a0 := pool
                invoke ring_lock

                t0:32 = mem32[pool + WorkerPool.head]
                t1:32 = mem32[pool + WorkerPool.tail]
                if t0:32 == t1:32 then
                    a0 := pool
                    invoke ring_unlock
                    r0 = 0
                    goto .pop_done
                end

                // slot_off = ((tail & ring_mask) * 3) << 4  (48 bytes per WorkerTask)
                a1:32 = mem32[pool + WorkerPool.ring_mask]
                a1:32 &= t1:32
                a2 := a1
                a2 <<= 1
                a1 += a2
                a1 <<= 4
                a2 = mem64[pool + WorkerPool.arena_va]
                a1 += a2

                t0 = mem64[a1 + WorkerTask.fn_ptr]
                mem64[out_p + WorkerTask.fn_ptr] = t0
                t0 = mem64[a1 + WorkerTask.arg0]
                mem64[out_p + WorkerTask.arg0] = t0
                t0 = mem64[a1 + WorkerTask.arg1]
                mem64[out_p + WorkerTask.arg1] = t0
                t0 = mem64[a1 + WorkerTask.arg2]
                mem64[out_p + WorkerTask.arg2] = t0
                t0 = mem64[a1 + WorkerTask.arg3]
                mem64[out_p + WorkerTask.arg3] = t0
                t0 = mem64[a1 + WorkerTask.done_ptr]
                mem64[out_p + WorkerTask.done_ptr] = t0

                t1:32 += 1
                mem32[pool + WorkerPool.tail] = t1:32

                a0 := pool
                invoke ring_unlock
                r0 = 1
            .pop_done:
            end
            ret
        end

    // send_submit_notify(arg0=notify_chan_h, arg1=tag, arg2=status)
    align 4
    send_submit_notify:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, locals(msg: u8[SubmitNotify.SIZE], desc: u8[ipc.ChanMsgDesc.SIZE]), align 16
                addr_stack @t0, frame.msg
                mem64[t0 + SubmitNotify.tag] = a1
                mem64[t0 + SubmitNotify.status] = a2

                addr_stack @t1, frame.desc
                mem64[t1 + ipc.ChanMsgDesc.bytes_ptr] = t0
                a3 = 0
                mem64[t1 + ipc.ChanMsgDesc.handles_ptr] = a3
                a4 = SubmitNotify.SIZE
                mem32[t1 + ipc.ChanMsgDesc.bytes_len] = a4:32
                mem32[t1 + ipc.ChanMsgDesc.handles_len] = a3:32
                mem32[t1 + ipc.ChanMsgDesc.flags] = a3:32
                mem32[t1 + ipc.ChanMsgDesc.pad] = a3:32

                a1 := a0
                a0 = sc.SYS_CHAN_SEND
                a2 := t1
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // =========================================================================
    // Worker Main Loop & Stack-Free Shutdown Exit Trampoline
    // =========================================================================

    // worker_loop(arg0=pool, arg1=worker_idx)
    align 4
    worker_loop:
        do
            let pool @ abi.s0, wid @ abi.s1, seq @ abi.s2, done_p @ abi.s3, ta1 @ abi.s4, ta3 @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(task: u8[WorkerTask.SIZE]), align 16
                pool := a0
                wid := a1

            .w_loop:
                // 1. Sample wake_seq BEFORE checking ring & shutdown_flag (zero missed wakeups!)
                a0 := pool
                a0 += WorkerPool.wake_seq
                invoke atomic_load_u32
                seq := r0

                // 2. Try popping a task from the MPMC ring
                a0 := pool
                addr_stack @a1, frame.task
                invoke ring_pop_task
                if r0 ~= 0 then
                    addr_stack @t0, frame.task
                    done_p = mem64[t0 + WorkerTask.done_ptr]
                    ta1 = mem64[t0 + WorkerTask.arg1]
                    ta3 = mem64[t0 + WorkerTask.arg3]

                    a0 = mem64[t0 + WorkerTask.arg0]
                    a1 := ta1
                    a2 := wid
                    a3 := ta3
                    t0 = mem64[t0 + WorkerTask.fn_ptr]
if_arch x86
                    call @t0 // advise:contract worker_task_fn
elseif_arch aarch64
                    blr @t0 // advise:contract worker_task_fn
end

                    if done_p ~= 0 then
                        // parallel_for task: decrement SyncBarrier.remaining; last finisher wakes caller!
                        a0 := done_p
                        invoke atomic_dec_u32
                        if r0 == 0 then
                            a0 := done_p
                            a0 += SyncBarrier.done_futex
                            a1 = 1
                            invoke atomic_store_u32

                            a0 = sc.SYS_FUTEX_WAKE
                            a1 := done_p
                            a1 += SyncBarrier.done_futex
                            a2 = 1
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                    elseif ta3 ~= 0 then
                        // submit task with notify_chan_h: send { tag, status } completion message
                        a2 := r0
                        a0 := ta3
                        a1 := ta1
                        invoke send_submit_notify
                    end
                    goto .w_loop
                end

                // 3. Check shutdown_flag after ring is observed empty
                a0 := pool
                a0 += WorkerPool.shutdown_flag
                invoke atomic_load_u32
                if r0 ~= 0 then
                    goto .w_exit
                end

                // 4. Park in kernel futex (0% idle CPU!) until wake_seq advances
                a0 = sc.SYS_FUTEX_WAIT
                a1 := pool
                a1 += WorkerPool.wake_seq
                a2 := seq
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                goto .w_loop

            .w_exit:
            end
            ret
        end

    // worker_entry_trampoline — OS thread entry point (naked; entered directly from kernel enter_user_first)
    // Entry state:
    //   x86_64:  rdi = pool_ptr, rsp % 16 == 0, [rsp] = worker_idx
    //   aarch64: x0  = pool_ptr, sp  % 16 == 0, [sp]  = worker_idx
    // CRITICAL INVARIANT: ZERO calls and ZERO stack reads/writes after decrementing pool.alive_count!
    align 16
    worker_entry_trampoline:
if_arch x86
        mov rbx, rdi                            // callee-saved pool_ptr across worker_loop
        mov rsi, qword [rsp]                    // arg1 = worker_idx (pre-populated above initial rsp)
        // RSP % 16 == 0 here -> `call` pushes 8B return address, giving callee RSP % 16 == 8 (SysV ABI!)
        call worker_loop

        // Stack-free exit epilogue: shutdown() may unmap our stack the instant alive_count hits 0!
        lock dec dword [rbx + WorkerPool.alive_count]
        jnz .x64_thread_exit

        lea rdi, [rbx + WorkerPool.alive_count]
        mov esi, 1
        xor edx, edx
        xor r10d, r10d
        xor r8d, r8d
        xor r9d, r9d
        mov eax, sc.SYS_FUTEX_WAKE
        syscall

    .x64_thread_exit:
        xor edi, edi
        xor esi, esi
        xor edx, edx
        xor r10d, r10d
        xor r8d, r8d
        xor r9d, r9d
        mov eax, sc.SYS_THREAD_EXIT
        syscall

    .x64_dead:
        pause
        jmp .x64_dead

elseif_arch aarch64
        mov x19, x0                             // callee-saved pool_ptr across worker_loop
        ldr x1, [sp]                            // arg1 = worker_idx (pre-populated above initial sp)
        bl worker_loop

        // Stack-free exit epilogue: baseline ARMv8.0 ldaxr/stlxr + raw svc 0 (ZERO stack touches!)
        add x20, x19, WorkerPool.alive_count
    .a64_dec_alive:
        ldaxr w9, [x20]
        sub w9, w9, 1
        stlxr w10, w9, [x20]
        cbnz w10, .a64_dec_alive
        cbnz w9, .a64_thread_exit

        mov x0, x20
        mov x1, 1
        mov x2, 0
        mov x3, 0
        mov x4, 0
        mov x5, 0
        mov x8, sc.SYS_FUTEX_WAKE
        svc 0

    .a64_thread_exit:
        mov x0, 0
        mov x1, 0
        mov x2, 0
        mov x3, 0
        mov x4, 0
        mov x5, 0
        mov x8, sc.SYS_THREAD_EXIT
        svc 0

    .a64_dead:
        yield
        b .a64_dead
end

    // =========================================================================
    // Public Workers API
    // =========================================================================

    // workers.worker_count(arg0=pool) -> ret0 (active worker thread count; 0 = inline single-core mode)
    align 4
    worker_count:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0
            if a0 == 0 then
                r0 = 0
                ret
            end
            r0:32 = mem32[a0 + WorkerPool.num_workers]
            ret
        end

    // workers.shutdown(arg0=pool)
    // Signals all workers to exit, waits via futex until alive_count == 0, unmaps & closes arena_vmo, zeroes pool.
    align 4
    shutdown:
        do
            let pool @ abi.s0, cur @ abi.s1, va @ abi.s2, bytes @ abi.s3, vmo @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            if a0 == 0 then
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                pool := a0

                vmo = mem64[pool + WorkerPool.arena_vmo]
                va = mem64[pool + WorkerPool.arena_va]
                bytes = mem64[pool + WorkerPool.arena_bytes]

                a0 := pool
                a0 += WorkerPool.alive_count
                invoke atomic_load_u32
                if r0 ~= 0 then
                    // Set shutdown_flag = 1 (release), bump wake_seq, wake ALL parked workers
                    a0 := pool
                    a0 += WorkerPool.shutdown_flag
                    a1 = 1
                    invoke atomic_store_u32

                    a0 := pool
                    a0 += WorkerPool.wake_seq
                    invoke atomic_inc_u32

                    a0 = sc.SYS_FUTEX_WAKE
                    a1 := pool
                    a1 += WorkerPool.wake_seq
                    movi @a2, FUTEX_WAKE_ALL
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    // Wait until every worker has decremented alive_count to 0
                .wait_alive:
                    a0 := pool
                    a0 += WorkerPool.alive_count
                    invoke atomic_load_u32
                    if r0 ~= 0 then
                        cur := r0
                        a0 = sc.SYS_FUTEX_WAIT
                        a1 := pool
                        a1 += WorkerPool.alive_count
                        a2 := cur
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        goto .wait_alive
                    end
                end

                // Safe to unmap and close the single arena VmObj now that alive_count == 0
                if va ~= 0 then
                    if bytes ~= 0 then
                        a0 = sc.SYS_VM_UNMAP
                        movi @a1, HANDLE_SELF_SPACE
                        a2 := va
                        a3 := bytes
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end

                if vmo ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                // Zero the 64-byte WorkerPool handle
                t0 = 0
                mem64[pool + 0] = t0
                mem64[pool + 8] = t0
                mem64[pool + 16] = t0
                mem64[pool + 24] = t0
                mem64[pool + 32] = t0
                mem64[pool + 40] = t0
                mem64[pool + 48] = t0
                mem64[pool + 56] = t0
            end
            ret
        end

    // workers.init(arg0=pool, arg1=num_workers) -> ret0 (0 ok, <0 err)
    // num_workers == 0 auto-sizes to max(0, u_cpu_count() - 1).
    // Single-core mode (num_workers == 0 after auto-size): 0 VmObjs, 0 threads, 0 syscalls!
    align 4
    init:
        do
            let pool @ abi.s0, nwrk @ abi.s1, rcap @ abi.s2, ring_b @ abi.s3, arena_b @ abi.s4, idx @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(vmo_h: u64, arena_va: u64, err_s: u64), align 16
                pool := a0
                nwrk:32 = a1:32

                // Zero WorkerPool handle upfront
                t0 = 0
                mem64[pool + 0] = t0
                mem64[pool + 8] = t0
                mem64[pool + 16] = t0
                mem64[pool + 24] = t0
                mem64[pool + 32] = t0
                mem64[pool + 40] = t0
                mem64[pool + 48] = t0
                mem64[pool + 56] = t0

                // Auto-size when num_workers == 0: max(0, u_cpu_count() - 1)
                if nwrk == 0 then
                    invoke usys.u_cpu_count
                    if r0 <=u 1 then
                        // Single-core zero-overhead mode: 0 VmObjs, 0 threads, 0 syscalls!
                        r0 = err.OK
                        goto .init_done
                    end
                    nwrk := r0
                    nwrk -= 1
                end

                movi @t0, MAX_WORKERS_OVERFLOW
                if nwrk >u t0 then
                    r0 = err.ERR_RANGE
                    goto .init_done
                end

                // ring_cap = max(64, next_pow2(num_workers * 8))
                t0 := nwrk
                t0 <<= 3
                rcap = MIN_RING_CAP
                while rcap <u t0 do
                    rcap <<= 1
                end

                // ring_bytes = page_align_up(ring_cap * 48)
                ring_b := rcap
                t0 := rcap
                t0 <<= 1
                ring_b += t0
                ring_b <<= 4
                ring_b += 4095
                movi @t0, typ.PAGE_MASK
                ring_b &= t0

                // arena_bytes = ring_bytes + num_workers * 64 KiB
                arena_b := nwrk
                arena_b <<= 16
                arena_b += ring_b

                // Allocate ONE single RW VmObj for [TaskRing | WorkerStacks]
                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, HANDLE_SELF_JOB
                a2 := arena_b
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .init_done
                end
                mem64[stack + frame.vmo_h] = r0

                movi @a0, HANDLE_SELF_SPACE
                a1 = 0
                a2 = mem64[stack + frame.vmo_h]
                a3 = 0
                a4 := arena_b
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    mem64[stack + frame.err_s] = r1
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 = mem64[stack + frame.vmo_h]
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 = mem64[stack + frame.err_s]
                    goto .init_done
                end
                mem64[stack + frame.arena_va] = r0

                // Populate WorkerPool metadata before spawning workers
                t0 = mem64[stack + frame.vmo_h]
                mem64[pool + WorkerPool.arena_vmo] = t0
                mem64[pool + WorkerPool.arena_va] = r0
                mem64[pool + WorkerPool.arena_bytes] = arena_b
                mem32[pool + WorkerPool.num_workers] = nwrk:32
                mem32[pool + WorkerPool.ring_cap] = rcap:32
                t0 := rcap
                t0 -= 1
                mem32[pool + WorkerPool.ring_mask] = t0:32

                // Spawn num_workers OS threads (worker_idx = 1..num_workers)
                idx = 0
                while idx <u nwrk do
                    // Pre-increment alive_count BEFORE SYS_THREAD_CREATE (prevents shutdown race!)
                    a0 := pool
                    a0 += WorkerPool.alive_count
                    invoke atomic_inc_u32

                    // stack_top = arena_va + ring_bytes + (idx + 1) * 64 KiB - 16 (16-byte aligned!)
                    t0 := idx
                    t0 += 1
                    t1 := t0                    // t1 = worker_idx (1..num_workers)
                    t0 <<= 16
                    t0 += ring_b
                    a3 = mem64[stack + frame.arena_va]
                    t0 += a3
                    t0 -= 16

                    // Stash worker_idx at [stack_top + 0] for portable x86_64/aarch64 entry read
                    mem64[t0] = t1

                    a0 = sc.SYS_THREAD_CREATE
                    movi @a1, HANDLE_SELF_PROC
                    addr @a2, worker_entry_trampoline
                    a3 := t0                    // stack_top_16b_aligned
                    a4 := pool                  // user_arg0 = pool_ptr
                    a5 := t1                    // user_tls  = worker_idx
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        mem64[stack + frame.err_s] = r1
                        // Roll back pre-incremented alive_count for the failed thread
                        a0 := pool
                        a0 += WorkerPool.alive_count
                        invoke atomic_dec_u32
                        // Cleanly shut down all already-spawned workers and unmap/close arena_vmo
                        a0 := pool
                        invoke shutdown
                        r0 = mem64[stack + frame.err_s]
                        goto .init_done
                    end

                    idx += 1
                end

                r0 = err.OK
            .init_done:
            end
            ret
        end

    // workers.parallel_for(arg0=pool, arg1=total_items, arg2=fn_ptr, arg3=user_ctx)
    // Splits [0..total_items) across caller (worker_id=0) + pool workers (worker_id=1..num_workers).
    // Single-core / 1-item fast path: 0 syscalls, direct inline invocation!
    align 4
    parallel_for:
        do
            let pool @ abi.s0, tot @ abi.s1, fn_p @ abi.s2, uctx @ abi.s3, cursor @ abi.s4, k @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            if a1 == 0 then
                ret
            end
            if a2 == 0 then
                ret
            end

            // Fast check for inline single-core / single-item path (0 syscalls!)
            if a0 == 0 then
                goto .pf_inline
            end
            t0:32 = mem32[a0 + WorkerPool.num_workers]
            if t0:32 == 0 then
                goto .pf_inline
            end
            if a1 == 1 then
            .pf_inline:
                frame save abi.lr, align 16
                    t0 := a2                    // fn_ptr
                    a0 = 0                      // start = 0
                    // a1 already holds total_items (end)
                    a2 = 0                      // worker_id = 0
                    // a3 already holds user_ctx
if_arch x86
                    call @t0 // advise:contract worker_task_fn
elseif_arch aarch64
                    blr @t0 // advise:contract worker_task_fn
end
                end
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(bar: u8[SyncBarrier.SIZE], nchunks: u64, base: u64, rem: u64, chunk0_end: u64, pushed: u64), align 16
                pool := a0
                tot := a1
                fn_p := a2
                uctx := a3

                // N = min(pool.num_workers + 1, total_items)
                t0:32 = mem32[pool + WorkerPool.num_workers]
                t0 += 1
                if tot <u t0 then
                    t0 := tot
                end
                mem64[stack + frame.nchunks] = t0

                // base = total_items / N, rem = total_items % N
if_arch x86
                mov rax, @tot
                xor edx, edx
                div @t0
                mov @t1, rax
                mov @a0, rdx
elseif_arch aarch64
                udiv @t1, @tot, @t0
                msub @a0, @t1, @t0, @tot
end
                mem64[stack + frame.base] = t1
                mem64[stack + frame.rem] = a0

                // chunk0_end = base + (1 if rem > 0 else 0)
                cursor := t1
                if a0 ~= 0 then
                    cursor += 1
                end
                mem64[stack + frame.chunk0_end] = cursor

                // Initialize stack-local SyncBarrier: remaining = N (N-1 worker chunks + 1 caller sentinel!)
                addr_stack @t1, frame.bar
                mem32[t1 + SyncBarrier.remaining] = t0:32
                a0 = 0
                mem32[t1 + SyncBarrier.done_futex] = a0:32
                mem64[stack + frame.pushed] = a0

                // Enqueue chunks 1..N-1 for workers (fallback to inline if ring is temporarily saturated!)
                k = 1
            .pf_chunk_loop:
                t0 = mem64[stack + frame.nchunks]
                if k >=u t0 then
                    goto .pf_chunks_done
                end
                    t0 = mem64[stack + frame.base]
                    t1 = mem64[stack + frame.rem]
                    if k <u t1 then
                        t0 += 1
                    end
                    // chunk = [cursor, cursor + t0)
                    t0 += cursor

                    a0 := pool
                    a1 := fn_p
                    a2 := cursor                // start
                    a3 := t0                    // end
                    a4 := uctx                  // user_ctx
                    addr_stack @a5, frame.bar   // done_ptr = &local_barrier
                    cursor := t0                // advance cursor to next chunk start
                    invoke ring_push_task
                    if r0 ~= 0 then
                        t0 = mem64[stack + frame.pushed]
                        t0 += 1
                        mem64[stack + frame.pushed] = t0
                    else
                        // Ring temporarily full: run chunk inline on caller & decrement remaining
                        a1 := cursor
                        t0 = mem64[stack + frame.base]
                        t1 = mem64[stack + frame.rem]
                        if k <u t1 then
                            t0 += 1
                        end
                        a0 := cursor
                        a0 -= t0                // start
                        a2 = 0                  // worker_id = 0
                        a3 := uctx
                        t0 := fn_p
if_arch x86
                        call @t0 // advise:contract worker_task_fn
elseif_arch aarch64
                        blr @t0 // advise:contract worker_task_fn
end
                        addr_stack @a0, frame.bar
                        invoke atomic_dec_u32
                    end

                    k += 1
                goto .pf_chunk_loop
            .pf_chunks_done:

                // Wake workers once for all pushed chunks
                t0 = mem64[stack + frame.pushed]
                if t0 ~= 0 then
                    a0 := pool
                    a0 += WorkerPool.wake_seq
                    invoke atomic_inc_u32

                    a0 = sc.SYS_FUTEX_WAKE
                    a1 := pool
                    a1 += WorkerPool.wake_seq
                    a2 = mem64[stack + frame.pushed]
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                // Execute chunk 0 ([0, chunk0_end)) on caller thread (worker_id = 0)
                a0 = 0
                a1 = mem64[stack + frame.chunk0_end]
                a2 = 0
                a3 := uctx
                t0 := fn_p
if_arch x86
                call @t0 // advise:contract worker_task_fn
elseif_arch aarch64
                blr @t0 // advise:contract worker_task_fn
end

                // Release caller's +1 sentinel on SyncBarrier.remaining
                addr_stack @a0, frame.bar
                invoke atomic_dec_u32
                if r0 == 0 then
                    // All workers already completed before caller finished chunk 0 -> 0 wait syscalls!
                    goto .pf_done
                end

                // Brief adaptive spin on done_futex (guarantees last worker has finished writing done_futex=1!)
                k = 0
                while k <u SPIN_ITERS do
                    addr_stack @a0, frame.bar
                    a0 += SyncBarrier.done_futex
                    invoke atomic_load_u32
                    if r0 ~= 0 then
                        goto .pf_done
                    end
if_arch x86
                    pause
elseif_arch aarch64
                    yield
end
                    k += 1
                end

                // Park in kernel futex until done_futex becomes 1
            .pf_wait_futex:
                addr_stack @a0, frame.bar
                a0 += SyncBarrier.done_futex
                invoke atomic_load_u32
                if r0 == 0 then
                    a0 = sc.SYS_FUTEX_WAIT
                    addr_stack @a1, frame.bar
                    a1 += SyncBarrier.done_futex
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    goto .pf_wait_futex
                end

            .pf_done:
            end
            ret
        end

    // workers.submit(arg0=pool, arg1=fn_ptr, arg2=user_ctx, arg3=notify_chan_h, arg4=tag) -> ret0 (1 ok, 0 queue_full)
    // Single-core mode: executes fn_ptr(user_ctx, tag, 0, notify_chan_h) inline and sends optional notify.
    align 4
    submit:
        do
            let pool @ abi.s0, fn_p @ abi.s1, uctx @ abi.s2, nch @ abi.s3, tag_v @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            if a1 == 0 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                pool := a0
                fn_p := a1
                uctx := a2
                nch := a3
                tag_v := a4

                if pool == 0 then
                    goto .sub_inline
                end
                t0:32 = mem32[pool + WorkerPool.num_workers]
                if t0:32 == 0 then
                .sub_inline:
                    a0 := uctx
                    a1 := tag_v
                    a2 = 0                      // worker_id = 0
                    a3 := nch
                    t0 := fn_p
if_arch x86
                    call @t0 // advise:contract worker_task_fn
elseif_arch aarch64
                    blr @t0 // advise:contract worker_task_fn
end
                    if nch ~= 0 then
                        a2 := r0
                        a0 := nch
                        a1 := tag_v
                        invoke send_submit_notify
                    end
                    r0 = 1
                    goto .sub_done
                end

                // Enqueue async task (done_ptr = 0)
                a0 := pool
                a1 := fn_p
                a2 := uctx
                a3 := tag_v
                a4 := nch
                a5 = 0
                invoke ring_push_task
                if r0 == 0 then
                    r0 = 0
                    goto .sub_done
                end

                a0 := pool
                a0 += WorkerPool.wake_seq
                invoke atomic_inc_u32

                a0 = sc.SYS_FUTEX_WAKE
                a1 := pool
                a1 += WorkerPool.wake_seq
                a2 = 1
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5

                r0 = 1
            .sub_done:
            end
            ret
        end

end
