// tools/vapor/vapor_abi.asm — Cross-OS Cooperative Coroutines, 16 KiB-Safe mmap/mprotect,
// Multi-Core Process Pool Helpers & SHA-256 for VAPOR-Emerald DST
// Targets: `darwin_a64`, `sysv_x64`, `aapcs64`. Zero libc, zero linker, 0 bytes on import.

if_abi darwin_a64
    import "std/abi/darwin.asm" as dsys
    import "std/os/darwin.asm" as ostime
    OS_AT_FDCWD   = dsys.AT_FDCWD
    OS_O_WRCREAT  = dsys.O_WRCREAT
    OS_EINTR      = dsys.EINTR
else
    import "std/abi/linux.asm" as lsys
    import "std/os/time.asm" as ostime
    OS_AT_FDCWD   = lsys.AT_FDCWD
    OS_O_WRCREAT  = lsys.O_WRCREAT
    OS_EINTR      = lsys.EINTR
end
import "std/os/io.asm" as osio
import "std/os/fs.asm" as osfs
import "std/os/proc.asm" as osproc
import "std/crypto/sha256.asm" as sha

if_arch x86
    bits 64
end

CORO_CTX_SIZE = 256

// ---- Hydro Host FFI Contracts ----

// hydro: function coro_init(ctx: *u8, stack_top: u64, entry_fn: u64, arg0: u64)
contract coro_init
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

// hydro: function coro_switch(from_ctx: *u8, to_ctx: *u8)
contract coro_switch
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

// hydro: function mmap_anon(size: u64): u64
contract mmap_anon
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function mprotect_pages(addr: u64, size: u64, prot: u32): i64
contract mprotect_pages
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function munmap_pages(addr: u64, size: u64): i64
contract munmap_pages
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function write_stdout(ptr: *const u8, len: u64)
contract write_stdout
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function write_stderr(ptr: *const u8, len: u64)
contract write_stderr
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function mkdir_one(path_cstr: *const u8): i64
contract mkdir_one
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function write_file_atomic(tmp_cstr: *const u8, dst_cstr: *const u8, ptr: *const u8, len: u64): i64
contract write_file_atomic
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function file_exists(path_cstr: *const u8): bool
contract file_exists
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function clock_mono_ns(): u64
contract clock_mono_ns
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function sha256(data: *const u8, len: u64, out32: *u8)
contract sha256
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 768
    stack_net 0
end

// hydro: function pipe_open(fds_out: *i32): i64
contract pipe_open
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function proc_fork(): i64
contract proc_fork
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function proc_waitpid(pid: i64, status_out: *i32, options: i32): i64
contract proc_waitpid
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function fd_read_all(fd: i32, dst: *u8, len: u64): i64
contract fd_read_all
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function fd_write_all(fd: i32, src: *const u8, len: u64): i64
contract fd_write_all
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function fd_close(fd: i32)
contract fd_close
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function proc_exit(code: i64)
contract proc_exit
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 0
    noreturn
end

region text, align=16

    // ========================================================================
    // Cooperative Coroutine Switcher (16B SP aligned, Darwin x18-safe, d8..d15 preserved)
    // ========================================================================

if_arch aarch64
    align 4
    coro_trampoline:
        mov x0, x20             // arg0
        blr x19                 // entry_fn(arg0)
        // Guest entry returned unexpectedly -> exit cleanly with code 97
        mov x0, 97
        b proc_exit

    // coro_init(x0=ctx, x1=stack_top, x2=entry_fn, x3=arg0)
    align 4
    coro_init:
        and x1, x1, ~15         // 16-byte align stack_top
        str x2, [x0, 0]         // saved x19 = entry_fn
        str x3, [x0, 8]         // saved x20 = arg0
        str xzr, [x0, 80]       // saved x29 (fp) = 0
        adr x9, coro_trampoline
        str x9, [x0, 88]        // saved x30 (lr) = coro_trampoline
        str x1, [x0, 96]        // saved sp = stack_top
        ret

    // coro_switch(x0=from_ctx, x1=to_ctx)
    // Never touches x18 (Darwin platform register)!
    align 4
    coro_switch:
        stp x19, x20, [x0, 0]
        stp x21, x22, [x0, 16]
        stp x23, x24, [x0, 32]
        stp x25, x26, [x0, 48]
        stp x27, x28, [x0, 64]
        stp x29, x30, [x0, 80]
        mov x9, sp
        str x9, [x0, 96]
        stp d8,  d9,  [x0, 104]
        stp d10, d11, [x0, 120]
        stp d12, d13, [x0, 136]
        stp d14, d15, [x0, 152]

        ldp x19, x20, [x1, 0]
        ldp x21, x22, [x1, 16]
        ldp x23, x24, [x1, 32]
        ldp x25, x26, [x1, 48]
        ldp x27, x28, [x1, 64]
        ldp x29, x30, [x1, 80]
        ldr x9, [x1, 96]
        mov sp, x9
        ldp d8,  d9,  [x1, 104]
        ldp d10, d11, [x1, 120]
        ldp d12, d13, [x1, 136]
        ldp d14, d15, [x1, 152]
        ret
elseif_arch x86
    align 4
    coro_trampoline:
        mov rdi, r12            // arg0
        call rbx                // entry_fn(arg0) (rsp is 16B aligned before call!)
        mov rdi, 97
        jmp proc_exit

    // coro_init(rdi=ctx, rsi=stack_top, rdx=entry_fn, rcx=arg0)
    align 4
    coro_init:
        and rsi, -16            // 16-byte align stack_top
        mov qword [rdi + 0], rdx    // rbx = entry_fn
        mov qword [rdi + 8], 0      // rbp = 0
        mov qword [rdi + 16], rcx   // r12 = arg0
        mov qword [rdi + 24], 0     // r13 = 0
        mov qword [rdi + 32], 0     // r14 = 0
        mov qword [rdi + 40], 0     // r15 = 0
        mov qword [rdi + 48], rsi   // rsp = stack_top (16B aligned at trampoline entry!)
        lea rax, [rip + coro_trampoline]
        mov qword [rdi + 56], rax   // rip = coro_trampoline
        ret

    // coro_switch(rdi=from_ctx, rsi=to_ctx)
    align 4
    coro_switch:
        mov qword [rdi + 0], rbx
        mov qword [rdi + 8], rbp
        mov qword [rdi + 16], r12
        mov qword [rdi + 24], r13
        mov qword [rdi + 32], r14
        mov qword [rdi + 40], r15
        lea rax, [rsp + 8]          // caller's rsp after ret
        mov qword [rdi + 48], rax
        mov rax, qword [rsp]        // return rip
        mov qword [rdi + 56], rax

        mov rbx, qword [rsi + 0]
        mov rbp, qword [rsi + 8]
        mov r12, qword [rsi + 16]
        mov r13, qword [rsi + 24]
        mov r14, qword [rsi + 32]
        mov r15, qword [rsi + 40]
        mov rsp, qword [rsi + 48]
        jmp qword [rsi + 56]
end

    // ========================================================================
    // 16 KiB-Safe Anonymous Host mmap / mprotect / munmap
    // ========================================================================

    // mmap_anon(size: u64) -> addr (or 0 on failure)
    align 4
    mmap_anon:
        if_abi darwin_a64
            mov x1, x0                      // len
            mov x0, 0                       // addr = NULL
            mov x2, dsys.PROT_READ | dsys.PROT_WRITE
            mov x3, dsys.MAP_PRIV_ANON
            mov x4, -1                      // fd = -1
            mov x5, 0                       // offset = 0
            mov x16, dsys.SYS_MMAP
            svc 0x80
            b.cc .mm_ok
            mov x0, 0
        .mm_ok:
            ret
        elseif_arch aarch64
            mov x1, x0
            mov x0, 0
            mov x2, lsys.PROT_READ | lsys.PROT_WRITE
            mov x3, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS
            mov x4, -1
            mov x5, 0
            mov x8, lsys.SYS_MMAP
            svc 0
            cmp x0, -4096
            b.ls .mm_ok_l64
            mov x0, 0
        .mm_ok_l64:
            ret
        elseif_arch x86
            mov rsi, rdi
            xor edi, edi
            mov edx, lsys.PROT_READ | lsys.PROT_WRITE
            mov r10d, lsys.MAP_PRIVATE | lsys.MAP_ANONYMOUS
            mov r8, -1
            xor r9d, r9d
            mov eax, lsys.SYS_MMAP
            syscall
            cmp rax, -4096
            jbe .mm_ok_x64
            xor eax, eax
        .mm_ok_x64:
            ret
        end

    // mprotect_pages(addr, size, prot) -> 0 on ok, -errno on error
    align 4
    mprotect_pages:
        if_abi darwin_a64
            mov x16, dsys.SYS_MPROTECT
            svc 0x80
            b.cc .mp_ok
            neg x0, x0
        .mp_ok:
            ret
        elseif_arch aarch64
            mov x8, lsys.SYS_MPROTECT
            svc 0
            ret
        elseif_arch x86
            mov eax, lsys.SYS_MPROTECT
            syscall
            ret
        end

    // munmap_pages(addr, size) -> 0 on ok, -errno on error
    align 4
    munmap_pages:
        if_abi darwin_a64
            mov x16, dsys.SYS_MUNMAP
            svc 0x80
            b.cc .mu_ok
            neg x0, x0
        .mu_ok:
            ret
        elseif_arch aarch64
            mov x8, lsys.SYS_MUNMAP
            svc 0
            ret
        elseif_arch x86
            mov eax, lsys.SYS_MUNMAP
            syscall
            ret
        end

    // ========================================================================
    // Host I/O, Atomic Ledger File Write, Clock, SHA-256 & Process Pool Helpers
    // ========================================================================

    align 4
    write_stdout:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            frame save abi.lr, align 16
                a2 := a1
                a1 := a0
                a0 = osio.STDOUT_FD
                invoke osio.write_all
            end
            ret
        end

    align 4
    write_stderr:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            frame save abi.lr, align 16
                a2 := a1
                a1 := a0
                a0 = osio.STDERR_FD
                invoke osio.write_all
            end
            ret
        end

    align 4
    mkdir_one:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1
            frame save abi.lr, align 16
                a1 = 0x1ED
                invoke osfs.mkdir
            end
            ret
        end

    // write_file_atomic(tmp_cstr, dst_cstr, ptr, len) -> 0 ok, -1 err
    align 4
    write_file_atomic:
        do
            let tmp_p @ abi.s0, dst_p @ abi.s1, buf_p @ abi.s2, len_v @ abi.s3, fd @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                tmp_p := a0
                dst_p := a1
                buf_p := a2
                len_v := a3

                // Open tmp file O_WRONLY | O_CREAT | O_TRUNC (0644)
                a0 = OS_AT_FDCWD
                a1 := tmp_p
                a2 = OS_O_WRCREAT
                a3 = 0x1A4
                invoke osfs.openat
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                fd := r0

                a0 := fd
                a1 := buf_p
                a2 := len_v
                invoke osio.write_all
                if r0 <s 0 then
                    a0 := fd
                    invoke fd_close
                    r0 = -1
                    goto .done
                end

                a0 := fd
                invoke osfs.flush
                a0 := fd
                invoke fd_close

                a0 := tmp_p
                a1 := dst_p
                invoke osfs.rename
                if r0 <s 0 then
                    r0 = -1
                else
                    r0 = 0
                end
            .done:
            end
            ret
        end

    align 4
    file_exists:
        do
            let r0 @ abi.ret0
            frame save abi.lr, align 16
                invoke osfs.exists
            end
            ret
        end

    align 4
    clock_mono_ns:
        do
            frame save abi.lr, align 16
                invoke ostime.clock_monotonic_ns
            end
            ret
        end

    align 4
    sha256:
        do
            frame save abi.lr, align 16
                invoke sha.hash
            end
            ret
        end

    align 4
    pipe_open:
        do
            frame save abi.lr, align 16
                invoke osproc.pipe_create
            end
            ret
        end

    align 4
    proc_fork:
        do
            frame save abi.lr, align 16
                invoke osproc.fork
            end
            ret
        end

    align 4
    proc_waitpid:
        do
            let a3 @ abi.arg3
            frame save abi.lr, align 16
                a3 = 0
                invoke osproc.wait4
            end
            ret
        end

    align 4
    fd_read_all:
        do
            let fd @ abi.s0, cur @ abi.s1, rem @ abi.s2, tot @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                cur := a1
                rem := a2
                tot = 0
                while rem >u 0 do
                    a0 := fd
                    a1 := cur
                    a2 := rem
                    invoke osio.read
                    if r0 >s 0 then
                        cur += r0
                        rem -= r0
                        tot += r0
                    elseif r0 == 0 then
                        goto .done
                    else
                        movi @t0, -OS_EINTR
                        if r0 == t0 then
                            goto .cont
                        end
                        tot = -1
                        goto .done
                    end
                .cont:
                end
            .done:
                r0 := tot
            end
            ret
        end

    align 4
    fd_write_all:
        do
            frame save abi.lr, align 16
                invoke osio.write_all
            end
            ret
        end

    align 4
    fd_close:
        if_abi darwin_a64
            mov x16, dsys.SYS_CLOSE
            svc 0x80
            ret
        elseif_arch aarch64
            mov x8, lsys.SYS_CLOSE
            svc 0
            ret
        elseif_arch x86
            mov eax, lsys.SYS_CLOSE
            syscall
            ret
        end

    align 4
    proc_exit:
        do
            invoke osproc.exit
        end

end
