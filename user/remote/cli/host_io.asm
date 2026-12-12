// user/remote/cli/host_io.asm — Cross-OS Zero-Libc TCP, File, Clock, Sleep & CSPRNG Adapter
// Targets: `darwin_a64` (macOS Apple Silicon), `sysv_x64` (Linux x86-64), `aapcs64` (Linux AArch64).
// 0 bytes emitted on import, 100% PIC, pure integer (--no-simd), zero libc, zero linker.
// Directly callable from Hydro via `import "user/remote/cli/host_io.asm" as io`.

if_abi darwin_a64
    import "std/abi/darwin.asm" as dsys
else
    import "std/abi/linux.asm" as sys
end
import "std/crypto/sha256.asm" as sha

if_arch x86
    bits 64
end

if_abi darwin_a64
    OS_EINTR       = dsys.EINTR
    OS_EIO         = dsys.EIO
    AT_FDCWD       = dsys.AT_FDCWD
    OS_O_RDONLY    = dsys.O_RDONLY
    OS_O_WRCREAT   = dsys.O_WRCREAT
    DARWIN_IPPROTO_TCP = 6
    DARWIN_TCP_NODELAY = 1
    DARWIN_SO_NOSIGPIPE = 0x1022
else
    OS_EINTR       = sys.EINTR
    OS_EIO         = sys.EIO
    AT_FDCWD       = sys.AT_FDCWD
    OS_O_RDONLY    = sys.O_RDONLY
    OS_O_WRCREAT   = sys.O_WRCREAT
end

// ============================================================================
// Machine-Checked Contracts & Hydro Signatures
// ============================================================================

// hydro: function tcp_connect_ipv4(ipv4_be: u32, port_host: u16): i64
contract tcp_connect_ipv4
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function tcp_send_all(fd: i32, ptr: *const u8, len: u64): i64
contract tcp_send_all
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function tcp_recv_exact(fd: i32, ptr: *u8, len: u64): i64
contract tcp_recv_exact
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function tcp_close(fd: i32)
contract tcp_close
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 32
    stack_net 0
end

// hydro: function write_stdout(ptr: *const u8, len: u64)
contract write_stdout
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function write_stderr(ptr: *const u8, len: u64)
contract write_stderr
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 96
    stack_net 0
end

// hydro: function write_entire_file(path_cstr: *const u8, ptr: *const u8, len: u64): i64
contract write_entire_file
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function read_entire_file(path_cstr: *const u8, dst: *u8, cap: u64): i64
contract read_entire_file
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

// hydro: function random_bytes(dst: *u8, len: u64): i64
contract random_bytes
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function clock_monotonic_ms(): u64
contract clock_monotonic_ms
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

// hydro: function sleep_ms(ms: u32)
contract sleep_ms
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract write_fd_all
    inputs    abi.arg0, abi.arg1, abi.arg2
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

contract exit_process
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 0
    noreturn
end

// ============================================================================
// Implementation (region text, 0 bytes emitted on import)
// ============================================================================

region text, align=16

    // ---- Internal: write_fd_all(fd, ptr, len) -> bytes_written or -errno ----
    align 4
    write_fd_all:
        do
            let fd @ abi.s0, cur @ abi.s1, rem @ abi.s2, tot @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                cur := a1
                rem := a2
                tot := a2
                while rem ~= 0 do
                    a0 := fd
                    a1 := cur
                    a2 := rem
                    if_abi darwin_a64
                        mov x16, dsys.SYS_WRITE
                        svc 0x80
                        b.cc .wfa_ok
                        neg x0, x0
                    .wfa_ok:
                    elseif_arch aarch64
                        mov x8, sys.SYS_WRITE
                        svc 0
                    elseif_arch x86
                        mov eax, sys.SYS_WRITE
                        syscall
                    end
                    if r0 >s 0 then
                        cur += r0
                        rem -= r0
                    elseif r0 == 0 then
                        r0 = -OS_EIO
                        goto .done
                    else
                        t0 = -OS_EINTR
                        if r0 ~= t0 then
                            goto .done
                        end
                    end
                end
                r0 := tot
            .done:
            end
            ret
        end

    // ---- tcp_connect_ipv4(ipv4_be: u32, port_host: u16) -> fd >= 0 or -errno ----
    align 4
    tcp_connect_ipv4:
        if_abi darwin_a64
            frame save x19, x20, x21, locals(sa: dsys.SockAddrIn, one: u32), align 16
                mov w19, w0                     // ipv4_be (network order)
                mov w20, w1                     // port_host

                mov x0, dsys.AF_INET
                mov x1, dsys.SOCK_STREAM
                mov x2, 0
                mov x16, dsys.SYS_SOCKET
                svc 0x80
                b.cs .tc_err
                mov x21, x0                     // fd

                // SO_NOSIGPIPE = 1 so broken peer returns EPIPE instead of SIGPIPE
                mov w9, 1
                str w9, [sp, frame.one]
                mov x0, x21
                mov x1, dsys.SOL_SOCKET
                mov x2, DARWIN_SO_NOSIGPIPE
                add x3, sp, frame.one
                mov x4, 4
                mov x16, dsys.SYS_SETSOCKOPT
                svc 0x80

                // TCP_NODELAY = 1
                mov x0, x21
                mov x1, DARWIN_IPPROTO_TCP
                mov x2, DARWIN_TCP_NODELAY
                add x3, sp, frame.one
                mov x4, 4
                mov x16, dsys.SYS_SETSOCKOPT
                svc 0x80

                // Build Darwin SockAddrIn
                str xzr, [sp, frame.sa + 0]
                str xzr, [sp, frame.sa + 8]
                mov w9, dsys.SockAddrIn.SIZE
                strb w9, [sp, frame.sa + dsys.SockAddrIn.sin_len]
                mov w9, dsys.AF_INET
                strb w9, [sp, frame.sa + dsys.SockAddrIn.sin_family]
                rev16 w9, w20
                strh w9, [sp, frame.sa + dsys.SockAddrIn.sin_port]
                str w19, [sp, frame.sa + dsys.SockAddrIn.sin_addr]

            .tc_retry:
                mov x0, x21
                add x1, sp, frame.sa
                mov x2, dsys.SockAddrIn.SIZE
                mov x16, dsys.SYS_CONNECT
                svc 0x80
                b.cs .tc_chk
                mov x0, x21
                b .tc_done
            .tc_chk:
                cmp x0, dsys.EINTR
                b.eq .tc_retry
                neg x19, x0
                mov x0, x21
                mov x16, dsys.SYS_CLOSE
                svc 0x80
                mov x0, x19
                b .tc_done
            .tc_err:
                neg x0, x0
            .tc_done:
            end
            ret
        else
            do
                let ip @ abi.s0, port @ abi.s1, fd @ abi.s2
                let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
                let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

                frame save abi.s0, abi.s1, abi.s2, locals(sa: sys.SockAddrIn, one: u32), align 16
                    ip:32 = a0:32
                    port:32 = a1:32

                    a0 = sys.AF_INET
                    movi @a1, sys.SOCK_STREAM | sys.SOCK_CLOEXEC
                    a2 = 0
                    sys_trap sys.SYS_SOCKET
                    if r0 <s 0 then
                        goto .done
                    end
                    fd := r0

                    t0 = 0
                    mem64[stack + frame.sa + 0] = t0
                    mem64[stack + frame.sa + 8] = t0
                    t0 = sys.AF_INET
                    mem16[stack + frame.sa + sys.SockAddrIn.sin_family] = t0:32
                    t0 := port
                    t0 &= 0xFF
                    t0 <<= 8
                    t1 := port
                    t1 >>= 8
                    t1 &= 0xFF
                    t0 |= t1
                    mem16[stack + frame.sa + sys.SockAddrIn.sin_port] = t0:32
                    mem32[stack + frame.sa + sys.SockAddrIn.sin_addr] = ip:32

                    repeat
                        a0 := fd
                        addr_stack @a1, frame.sa
                        a2 = sys.SockAddrIn.SIZE
                        sys_trap sys.SYS_CONNECT
                        t0 = -sys.EINTR
                    until r0 ~= t0
                    if r0 <s 0 then
                        ip := r0
                        a0 := fd
                        sys_trap sys.SYS_CLOSE
                        r0 := ip
                        goto .done
                    end

                    // TCP_NODELAY = 1
                    t0 = 1
                    mem32[stack + frame.one] = t0:32
                    a0 := fd
                    a1 = sys.IPPROTO_TCP
                    a2 = sys.TCP_NODELAY
                    addr_stack @a3, frame.one
                    a4 = 4
                    if_arch x86
                        mov r10, @a3
                        mov eax, sys.SYS_SETSOCKOPT
                        syscall
                    elseif_arch aarch64
                        mov x8, sys.SYS_SETSOCKOPT
                        svc 0
                    end
                    r0 := fd
                .done:
                end
                ret
            end
        end

    // ---- tcp_send_all(fd: i32, ptr: *const u8, len: u64) -> total_sent or -errno ----
    align 4
    tcp_send_all:
        do
            let fd @ abi.s0, cur @ abi.s1, rem @ abi.s2, tot @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                cur := a1
                rem := a2
                tot := a2
                while rem ~= 0 do
                    a0 := fd
                    a1 := cur
                    a2 := rem
                    a4 = 0
                    a5 = 0
                    if_abi darwin_a64
                        mov x3, 0
                        mov x16, dsys.SYS_SENDTO
                        svc 0x80
                        b.cc .tsa_ok
                        neg x0, x0
                    .tsa_ok:
                    elseif_arch aarch64
                        movi @a3, sys.MSG_NOSIGNAL
                        mov x8, sys.SYS_SENDTO
                        svc 0
                    elseif_arch x86
                        mov r10d, sys.MSG_NOSIGNAL
                        mov eax, sys.SYS_SENDTO
                        syscall
                    end
                    if r0 >s 0 then
                        cur += r0
                        rem -= r0
                    elseif r0 == 0 then
                        r0 = -OS_EIO
                        goto .done
                    else
                        t0 = -OS_EINTR
                        if r0 ~= t0 then
                            goto .done
                        end
                    end
                end
                r0 := tot
            .done:
            end
            ret
        end

    // ---- tcp_recv_exact(fd: i32, ptr: *u8, len: u64) -> len on exact success, 0 on EOF, <0 on error ----
    align 4
    tcp_recv_exact:
        do
            let fd @ abi.s0, cur @ abi.s1, rem @ abi.s2, tot @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.s0, abi.s1, abi.s2, abi.s3, align 16
                fd := a0
                cur := a1
                rem := a2
                tot := a2
                while rem ~= 0 do
                    a0 := fd
                    a1 := cur
                    a2 := rem
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    if_abi darwin_a64
                        mov x16, dsys.SYS_RECVFROM
                        svc 0x80
                        b.cc .tre_ok
                        neg x0, x0
                    .tre_ok:
                    elseif_arch aarch64
                        mov x8, sys.SYS_RECVFROM
                        svc 0
                    elseif_arch x86
                        mov r10, @a3
                        mov eax, sys.SYS_RECVFROM
                        syscall
                    end
                    if r0 >s 0 then
                        cur += r0
                        rem -= r0
                    elseif r0 == 0 then
                        r0 = 0
                        goto .done
                    else
                        t0 = -OS_EINTR
                        if r0 ~= t0 then
                            goto .done
                        end
                    end
                end
                r0 := tot
            .done:
            end
            ret
        end

    // ---- tcp_close(fd: i32) ----
    align 4
    tcp_close:
        do
            let a0 @ abi.arg0
            if a0 >=s 0 then
                if_abi darwin_a64
                    mov x16, dsys.SYS_CLOSE
                    svc 0x80
                elseif_arch aarch64
                    mov x8, sys.SYS_CLOSE
                    svc 0
                elseif_arch x86
                    mov eax, sys.SYS_CLOSE
                    syscall
                end
            end
            ret
        end

    // ---- write_stdout(ptr, len) ----
    align 4
    write_stdout:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            frame save abi.lr, align 16
                a2 := a1
                a1 := a0
                a0 = 1
                invoke write_fd_all
            end
            ret
        end

    // ---- write_stderr(ptr, len) ----
    align 4
    write_stderr:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            frame save abi.lr, align 16
                a2 := a1
                a1 := a0
                a0 = 2
                invoke write_fd_all
            end
            ret
        end

    // ---- write_entire_file(path_cstr, ptr, len) -> bytes_written or -1 ----
    align 4
    write_entire_file:
        do
            let fd @ abi.s0, buf @ abi.s1, len @ abi.s2, res @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                buf := a1
                len := a2
                a1 := a0
                a0 = AT_FDCWD
                movi @a2, OS_O_WRCREAT
                a3 = 0x1A4 // 0644
                if_abi darwin_a64
                    mov x16, dsys.SYS_OPENAT
                    svc 0x80
                    b.cc .wef_open_ok
                    neg x0, x0
                .wef_open_ok:
                elseif_arch aarch64
                    mov x8, sys.SYS_OPENAT
                    svc 0
                elseif_arch x86
                    mov r10, @a3
                    mov eax, sys.SYS_OPENAT
                    syscall
                end
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                fd := r0

                a0 := fd
                a1 := buf
                a2 := len
                invoke write_fd_all
                res := r0

                a0 := fd
                invoke tcp_close

                if res <s 0 then
                    r0 = -1
                else
                    r0 := res
                end
            .done:
            end
            ret
        end

    // ---- read_entire_file(path_cstr, dst, cap) -> bytes_read or -1 ----
    align 4
    read_entire_file:
        do
            let fd @ abi.s0, dst @ abi.s1, cap @ abi.s2, tot @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                dst := a1
                cap := a2
                a1 := a0
                a0 = AT_FDCWD
                a2 = OS_O_RDONLY
                a3 = 0
                if_abi darwin_a64
                    mov x16, dsys.SYS_OPENAT
                    svc 0x80
                    b.cc .ref_open_ok
                    neg x0, x0
                .ref_open_ok:
                elseif_arch aarch64
                    mov x8, sys.SYS_OPENAT
                    svc 0
                elseif_arch x86
                    mov r10, @a3
                    mov eax, sys.SYS_OPENAT
                    syscall
                end
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                fd := r0
                tot = 0

                while tot <u cap do
                    a0 := fd
                    a1 := dst
                    a1 += tot
                    a2 := cap
                    a2 -= tot
                    if_abi darwin_a64
                        mov x16, dsys.SYS_READ
                        svc 0x80
                        b.cc .ref_rd_ok
                        neg x0, x0
                    .ref_rd_ok:
                    elseif_arch aarch64
                        mov x8, sys.SYS_READ
                        svc 0
                    elseif_arch x86
                        mov eax, sys.SYS_READ
                        syscall
                    end
                    if r0 >s 0 then
                        tot += r0
                    elseif r0 == 0 then
                        goto .close_ok
                    else
                        t0 = -OS_EINTR
                        if r0 ~= t0 then
                            a0 := fd
                            invoke tcp_close
                            r0 = -1
                            goto .done
                        end
                    end
                end
            .close_ok:
                a0 := fd
                invoke tcp_close
                r0 := tot
            .done:
            end
            ret
        end

    // ---- random_bytes(dst, len) -> bytes_filled or -1 ----
    align 4
    random_bytes:
        if_abi darwin_a64
            frame save x19, x20, x21, x22, align 16
                mov x19, x0
                mov x20, x1
                mov x21, x1
            .rb_lp:
                cbz x20, .rb_ok
                mov x22, 256
                cmp x20, x22
                csel x22, x20, x22, lo
                mov x0, x19
                mov x1, x22
                mov x16, dsys.SYS_GETENTROPY
                svc 0x80
                b.cs .rb_err
                add x19, x19, x22
                sub x20, x20, x22
                b .rb_lp
            .rb_ok:
                mov x0, x21
                b .rb_done
            .rb_err:
                mov x0, -1
            .rb_done:
            end
            ret
        else
            do
                let cur @ abi.s0, rem @ abi.s1, tot @ abi.s2
                let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
                let r0 @ abi.ret0, t0 @ abi.t0

                frame save abi.s0, abi.s1, abi.s2, align 16
                    cur := a0
                    rem := a1
                    tot := a1
                    while rem ~= 0 do
                        a0 := cur
                        a1 := rem
                        a2 = 0
                        sys_trap sys.SYS_GETRANDOM
                        if r0 >s 0 then
                            cur += r0
                            rem -= r0
                        elseif r0 == 0 then
                            r0 = -1
                            goto .done
                        else
                            t0 = -sys.EINTR
                            if r0 ~= t0 then
                                r0 = -1
                                goto .done
                            end
                        end
                    end
                    r0 := tot
                .done:
                end
                ret
            end
        end

    // ---- clock_monotonic_ms() -> u64 milliseconds ----
    align 4
    clock_monotonic_ms:
        if_abi darwin_a64
            mrs x0, cntvct_el0
            mrs x2, cntfrq_el0
            cbz x2, .cms_zero
            udiv x1, x0, x2                     // whole seconds
            msub x3, x1, x2, x0                 // remainder ticks
            mov x9, 1000
            mul x1, x1, x9                      // sec * 1000
            mul x3, x3, x9                      // rem * 1000
            udiv x3, x3, x2                     // (rem * 1000) / freq
            add x0, x1, x3
            ret
        .cms_zero:
            mov x0, 0
            ret
        else
            do
                let a0 @ abi.arg0, a1 @ abi.arg1
                let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

                frame locals(ts_sec: u64, ts_nsec: u64), align 16
                    a0 = sys.CLOCK_MONOTONIC
                    addr_stack @a1, frame.ts_sec
                    sys_trap sys.SYS_CLOCK_GETTIME
                    if r0 <s 0 then
                        r0 = 0
                    else
                        t0 = mem64[stack + frame.ts_sec]
                        movi @t1, 1000
                        t0 *= t1
                        r0 = mem64[stack + frame.ts_nsec]
                        movi @t1, 1000000
                        if_arch x86
                            xor edx, edx
                            div @t1
                        elseif_arch aarch64
                            udiv @r0, @r0, @t1
                        end
                        r0 += t0
                    end
                end
                ret
            end
        end

    // ---- sleep_ms(ms: u32) ----
    align 4
    sleep_ms:
        if_abi darwin_a64
            cbz w0, .slp_ret
            frame save x19, locals(ts: dsys.Timespec, ev: dsys.Kevent), align 16
                mov w19, w0
                mov x16, dsys.SYS_KQUEUE
                svc 0x80
                b.cs .slp_done
                mov x9, x0                      // kq fd

                mov x10, 1000
                udiv x11, x19, x10              // tv_sec = ms / 1000
                msub x12, x11, x10, x19         // rem_ms = ms % 1000
                movi x13, 1000000
                mul x12, x12, x13               // tv_nsec
                str x11, [sp, frame.ts + dsys.Timespec.tv_sec]
                str x12, [sp, frame.ts + dsys.Timespec.tv_nsec]

                mov x19, x9                     // save kq fd
                mov x0, x19
                mov x1, 0                       // changelist = NULL
                mov x2, 0                       // nchanges = 0
                add x3, sp, frame.ev            // eventlist
                mov x4, 1                       // nevents = 1
                add x5, sp, frame.ts            // timeout
                mov x16, dsys.SYS_KEVENT
                svc 0x80

                mov x0, x19
                mov x16, dsys.SYS_CLOSE
                svc 0x80
            .slp_done:
            end
        .slp_ret:
            ret
        else
            do
                let a0 @ abi.arg0, a1 @ abi.arg1
                let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

                if a0:32 == 0 then
                    ret
                end
                frame locals(ts_sec: u64, ts_nsec: u64), align 16
                    r0:32 = a0:32
                    movi @t0, 1000
                    t1 := r0
                    if_arch x86
                        xor edx, edx
                        div @t0
                    elseif_arch aarch64
                        udiv @r0, @r0, @t0
                    end
                    mem64[stack + frame.ts_sec] = r0
                    r0 *= t0
                    t1 -= r0                    // rem_ms = ms % 1000
                    movi @t0, 1000000
                    t1 *= t0
                    mem64[stack + frame.ts_nsec] = t1

                    addr_stack @a0, frame.ts_sec
                    a1 = 0
                    sys_trap sys.SYS_NANOSLEEP
                end
                ret
            end
        end

    // ---- sha256(data: *const u8, len: u64, out32: *u8) ----
    align 4
    sha256:
        do
            frame save abi.lr, align 16
                invoke sha.hash
            end
            ret
        end

    // ---- exit_process(code: i64) ----
    align 4
    exit_process:
        do
            if_abi darwin_a64
                mov x16, dsys.SYS_EXIT
                svc 0x80
            elseif_arch aarch64
                mov x8, sys.SYS_EXIT_GROUP
                svc 0
            elseif_arch x86
                mov eax, sys.SYS_EXIT_GROUP
                syscall
            end
        end

end
