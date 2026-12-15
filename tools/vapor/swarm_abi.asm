// tools/vapor/swarm_abi.asm — Cross-OS Process-Group Supervisor, APFS CoW clonefile & File I/O Helpers
// Targets: `darwin_a64`, `sysv_x64`, `aapcs64`. Zero libc, zero Python, 0 bytes on import.

if_abi darwin_a64
    import "std/abi/darwin.asm" as dsys
    import "std/os/darwin.asm" as ostime
    SYS_SETPGID_OS    = 82
    SYS_POLL_OS       = 230
    SYS_CLONEFILEAT   = 462
    OS_AT_FDCWD       = dsys.AT_FDCWD
    OS_O_WRCREAT      = dsys.O_WRCREAT
    OS_O_RDONLY       = 0
else
    import "std/abi/linux.asm" as lsys
    import "std/os/time.asm" as ostime
    if_arch aarch64
        SYS_SETPGID_OS = 154
    elseif_arch x86
        SYS_SETPGID_OS = 109
    end
    OS_AT_FDCWD       = lsys.AT_FDCWD
    OS_O_WRCREAT      = lsys.O_WRCREAT
    OS_O_RDONLY       = 0
end
import "std/os/io.asm" as osio
import "std/os/fs.asm" as osfs
import "std/os/proc.asm" as osproc
import "std/crypto/sha256.asm" as sha

if_arch x86
    bits 64
end

// ---- Hydro FFI Contracts ----

// hydro: function spawn_pgrp(argv: **const u8, envp: **const u8, log_path: *const u8): i64
contract spawn_pgrp
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

// hydro: function kill_pgrp(pid: i64, sig: i32): i64
contract kill_pgrp
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

// hydro: function wait_pid(pid: i64, out_status: *i32, nohang: i32): i64
contract wait_pid
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

// hydro: function sleep_ms(ms: u64)
contract sleep_ms
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

// hydro: function clone_disk(src: *const u8, dst: *const u8): i64
contract clone_disk
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 16480
    stack_net 0
end

// hydro: function read_file_head(path: *const u8, dst: *u8, cap: u64): i64
contract read_file_head
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

// hydro: function unlink_file(path: *const u8)
contract unlink_file
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

// hydro: function mkdir_one(path: *const u8): i64
contract mkdir_one
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

// hydro: function file_exists(path: *const u8): bool
contract file_exists
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

// hydro: function write_file_atomic(tmp_path: *const u8, dst_path: *const u8, ptr: *const u8, len: u64): i64
contract write_file_atomic
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

// hydro: function clock_mono_ns(): u64
contract clock_mono_ns
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

// hydro: function sha256(data: *const u8, len: u64, out32: *u8)
contract sha256
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 640
    stack_net 0
end

// hydro: function write_stdout(ptr: *const u8, len: u64)
contract write_stdout
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

// hydro: function write_stderr(ptr: *const u8, len: u64)
contract write_stderr
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

// hydro: function proc_exit(code: i64)
contract proc_exit
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    noreturn
end

// hydro: function host_is_darwin(): u64
contract host_is_darwin
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

// hydro: function host_is_x86_64(): u64
contract host_is_x86_64
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

// hydro: function host_can_kvm(): u64
contract host_can_kvm
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

region text, align=16

    // raw_fork() -> child=0, parent=pid, err=-1
    align 4
    raw_fork:
        if_abi darwin_a64
            mov x16, dsys.SYS_FORK
            svc 0x80
            b.cs .df_err
            cmp x1, 0
            b.eq .df_par
            mov x0, 0
            ret
        .df_par:
            ret
        .df_err:
            mov x0, -1
            ret
        elseif_arch aarch64
            mov x0, 17
            mov x1, 0
            mov x2, 0
            mov x3, 0
            mov x4, 0
            mov x8, 220
            svc 0
            ret
        elseif_arch x86
            mov eax, 57
            syscall
            ret
        end

    // raw_setpgid(pid, pgid)
    align 4
    raw_setpgid:
        if_abi darwin_a64
            mov x16, SYS_SETPGID_OS
            svc 0x80
            ret
        elseif_arch aarch64
            mov x8, SYS_SETPGID_OS
            svc 0
            ret
        elseif_arch x86
            mov eax, SYS_SETPGID_OS
            syscall
            ret
        end

    // raw_dup2(oldfd, newfd)
    align 4
    raw_dup2:
        if_abi darwin_a64
            mov x16, dsys.SYS_DUP2
            svc 0x80
            ret
        elseif_arch aarch64
            mov x2, 0
            mov x8, 24          // SYS_DUP3
            svc 0
            ret
        elseif_arch x86
            mov eax, 33         // SYS_DUP2
            syscall
            ret
        end

    // raw_close(fd)
    align 4
    raw_close:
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

    // raw_execve(path, argv, envp)
    align 4
    raw_execve:
        if_abi darwin_a64
            mov x16, dsys.SYS_EXECVE
            svc 0x80
            ret
        elseif_arch aarch64
            mov x8, lsys.SYS_EXECVE
            svc 0
            ret
        elseif_arch x86
            mov eax, lsys.SYS_EXECVE
            syscall
            ret
        end

    // spawn_pgrp(argv, envp, log_path) -> child_pid (or -1)
    align 4
    spawn_pgrp:
        do
            let argv_p @ abi.s0, envp_p @ abi.s1, log_p @ abi.s2, fd @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                argv_p := a0
                envp_p := a1
                log_p := a2
                invoke raw_fork
                if r0 ~= 0 then
                    // Parent (pid > 0 or -1): also set child pgid best-effort to avoid race
                    if r0 >s 0 then
                        fd := r0
                        a0 := fd
                        a1 := fd
                        invoke raw_setpgid
                        r0 := fd
                    end
                    goto .done
                end

                // Child: enter own process group (zero-orphan guarantee!)
                a0 = 0
                a1 = 0
                invoke raw_setpgid

                // Redirect stdout + stderr to log_path if provided
                if log_p ~= 0 then
                    a0 = OS_AT_FDCWD
                    a1 := log_p
                    a2 = OS_O_WRCREAT
                    a3 = 0x1A4
                    invoke osfs.openat
                    if r0 >=s 0 then
                        fd := r0
                        a0 := fd
                        a1 = 1
                        invoke raw_dup2
                        a0 := fd
                        a1 = 2
                        invoke raw_dup2
                        if fd >s 2 then
                            a0 := fd
                            invoke raw_close
                        end
                    end
                end

                a0 = mem64[argv_p]
                a1 := argv_p
                a2 := envp_p
                invoke raw_execve

                // execve failed -> exit 127 immediately
                a0 = 127
                invoke osproc.exit
            .done:
            end
            ret
        end

    // kill_pgrp(pid, sig) -> sends signal to entire process group (-pid)
    align 4
    kill_pgrp:
        if_abi darwin_a64
            neg x0, x0
            mov x16, dsys.SYS_KILL
            svc 0x80
            b.cs .kp_err
            ret
        .kp_err:
            mov x0, -1
            ret
        elseif_arch aarch64
            neg x0, x0
            mov x8, lsys.SYS_KILL
            svc 0
            ret
        elseif_arch x86
            neg rdi
            mov eax, lsys.SYS_KILL
            syscall
            ret
        end

    // wait_pid(pid, out_status, nohang) -> ret_pid (0 if still running when nohang=1)
    align 4
    wait_pid:
        if_abi darwin_a64
            mov x3, 0
            mov x16, dsys.SYS_WAIT4
            svc 0x80
            b.cs .wp_err
            ret
        .wp_err:
            mov x0, -1
            ret
        elseif_arch aarch64
            mov x3, 0
            mov x8, lsys.SYS_WAIT4
            svc 0
            ret
        elseif_arch x86
            xor r10d, r10d
            mov eax, lsys.SYS_WAIT4
            syscall
            ret
        end

    // sleep_ms(ms)
    align 4
    sleep_ms:
        if_abi darwin_a64
            mov x2, x0
            mov x0, 0
            mov x1, 0
            mov x16, SYS_POLL_OS
            svc 0x80
            ret
        elseif_arch aarch64
            sub sp, sp, 32
            mov x1, 1000
            udiv x2, x0, x1
            msub x3, x2, x1, x0
            movz x4, 0x4240
            movk x4, 0x000F, lsl 16
            mul x3, x3, x4
            str x2, [sp]
            str x3, [sp, 8]
            mov x0, sp
            mov x1, 0
            mov x8, lsys.SYS_NANOSLEEP
            svc 0
            add sp, sp, 32
            ret
        elseif_arch x86
            sub rsp, 32
            mov rax, rdi
            xor edx, edx
            mov rcx, 1000
            div rcx
            imul rdx, rdx, 1000000
            mov [rsp], rax
            mov [rsp + 8], rdx
            mov rdi, rsp
            xor esi, esi
            mov eax, lsys.SYS_NANOSLEEP
            syscall
            add rsp, 32
            ret
        end

    align 4
    unlink_file:
        if_abi darwin_a64
            mov x16, dsys.SYS_UNLINK
            svc 0x80
            ret
        elseif_arch aarch64
            mov x1, x0
            mov x0, -100
            mov x2, 0
            mov x8, lsys.SYS_UNLINKAT
            svc 0
            ret
        elseif_arch x86
            mov rsi, rdi
            mov rdi, -100
            xor edx, edx
            mov eax, lsys.SYS_UNLINKAT
            syscall
            ret
        end

    // clone_disk(src, dst) -> 0 ok, -1 err (APFS instant CoW clonefile on macOS, byte-copy fallback on Linux)
    align 4
    clone_disk:
        if_abi darwin_a64
            stp x29, x30, [sp, -32]!
            stp x19, x20, [sp, 16]
            mov x19, x0
            mov x20, x1
            mov x0, x20
            bl unlink_file
            // clonefileat(AT_FDCWD, src, AT_FDCWD, dst, 0)
            mov x0, dsys.AT_FDCWD
            mov x1, x19
            mov x2, dsys.AT_FDCWD
            mov x3, x20
            mov x4, 0
            mov x16, SYS_CLONEFILEAT
            svc 0x80
            b.cs .cd_copy_fallback
            mov x0, 0
            ldp x19, x20, [sp, 16]
            ldp x29, x30, [sp], 32
            ret
        .cd_copy_fallback:
            mov x0, x19
            mov x1, x20
            ldp x19, x20, [sp, 16]
            ldp x29, x30, [sp], 32
            b copy_file_raw
        else
            if_arch x86
                jmp copy_file_raw
            else
                b copy_file_raw
            end
        end

    // copy_file_raw(src, dst) -> 0 ok, -1 err
    align 4
    copy_file_raw:
        do
            let src_p @ abi.s0, dst_p @ abi.s1, sfd @ abi.s2, dfd @ abi.s3, n @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(buf: u8[2048]), align 16
                src_p := a0
                dst_p := a1
                a0 := dst_p
                invoke unlink_file

                a0 = OS_AT_FDCWD
                a1 := src_p
                a2 = OS_O_RDONLY
                a3 = 0
                invoke osfs.openat
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                sfd := r0

                a0 = OS_AT_FDCWD
                a1 := dst_p
                a2 = OS_O_WRCREAT
                a3 = 0x1A4
                invoke osfs.openat
                if r0 <s 0 then
                    a0 := sfd
                    invoke raw_close
                    r0 = -1
                    goto .done
                end
                dfd := r0

            .copy_loop:
                a0 := sfd
                addr_stack @a1, frame.buf
                movi @a2, 2048
                invoke osio.read
                if r0 <=s 0 then
                    goto .copy_done
                end
                n := r0
                a0 := dfd
                addr_stack @a1, frame.buf
                a2 := n
                invoke osio.write_all
                if r0 <s 0 then
                    a0 := sfd
                    invoke raw_close
                    a0 := dfd
                    invoke raw_close
                    r0 = -1
                    goto .done
                end
                goto .copy_loop
            .copy_done:
                a0 := sfd
                invoke raw_close
                a0 := dfd
                invoke raw_close
                r0 = 0
            .done:
            end
            ret
        end

    // read_file_head(path, dst, cap) -> bytes read (or -1)
    align 4
    read_file_head:
        do
            let dst_p @ abi.s0, cap_v @ abi.s1, fd @ abi.s2, tot @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                dst_p := a1
                cap_v := a2
                a1 := a0
                a0 = OS_AT_FDCWD
                a2 = OS_O_RDONLY
                a3 = 0
                invoke osfs.openat
                if r0 <s 0 then
                    r0 = -1
                    goto .done
                end
                fd := r0
                tot = 0
                while tot <u cap_v do
                    a0 := fd
                    a1 := dst_p
                    a1 += tot
                    a2 := cap_v
                    a2 -= tot
                    invoke osio.read
                    if r0 <=s 0 then
                        break
                    end
                    tot += r0
                end
                a0 := fd
                invoke raw_close
                r0 := tot
            .done:
            end
            ret
        end

    align 4
    mkdir_one:
        do
            let a1 @ abi.arg1
            frame save abi.lr, align 16
                a1 = 0x1ED
                invoke osfs.mkdir
            end
            ret
        end

    align 4
    file_exists:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0
            frame save abi.lr, align 16
                a1 := a0
                a0 = OS_AT_FDCWD
                a2 = 0
                a3 = 0
                invoke osfs.openat
                if r0 >=s 0 then
                    a0 := r0
                    invoke raw_close
                    r0 = 1
                else
                    r0 = 0
                end
            end
            ret
        end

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
                    invoke raw_close
                    r0 = -1
                    goto .done
                end
                a0 := fd
                invoke raw_close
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
    proc_exit:
        do
            invoke osproc.exit
        end

    align 4
    host_is_darwin:
        if_abi darwin_a64
            do
                let r0 @ abi.ret0
                r0 = 1
                ret
            end
        else
            do
                let r0 @ abi.ret0
                r0 = 0
                ret
            end
        end

    align 4
    host_is_x86_64:
        if_arch x86
            do
                let r0 @ abi.ret0
                r0 = 1
                ret
            end
        else
            do
                let r0 @ abi.ret0
                r0 = 0
                ret
            end
        end

    align 4
    host_can_kvm:
        if_abi darwin_a64
            do
                let r0 @ abi.ret0
                r0 = 0
                ret
            end
        else
            do
                let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
                let r0 @ abi.ret0
                frame save abi.lr, align 16
                    a0 = OS_AT_FDCWD
                    addr @a1, dev_kvm_path
                    a2 = 2
                    a3 = 0
                    invoke osfs.openat
                    if r0 >=s 0 then
                        a0 := r0
                        invoke osfs.close
                        r0 = 1
                    else
                        r0 = 0
                    end
                end
                ret
            end
        end

    align 4
    dev_kvm_path:
        byte "/dev/kvm", 0

end
