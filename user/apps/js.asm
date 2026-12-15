// user/apps/js.asm — Ruby Standalone Isolated Espresso ECMAScript REPL (GEX_KIND_USER, 100% PIC, Dual-Arch)
// Strictly confined child pane application:
//   - Uses ONLY Slots 0..2 (Self Proc/VmSpace/Job), Slot 4 (H_PANE_CONSOLE), Slot 5 (H_PANE_CTL).
//   - Allocates private 1 MiB VmObj RW initial heap + dynamic VmObj page growth hooks (uncapped).
//   - Single Port (capacity 16): binds H_PANE_CONSOLE (key=1) and H_PANE_CTL (key=2).

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/ipc_types.asm" as ipc
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "user/lib/system_calls.asm" as usys
import "user/lib/helpers.asm" as uuser
import "user/lib/console.asm" as ucon
import "user/lib/console_messages.asm" as pcon
import "espresso/lib.asm" as espresso

if_arch x86
    bits 64
end

export _start

KEY_CONSOLE = 1
KEY_CTL     = 2

HEAP_BYTES  = 1048576
LINE_CAP    = 1023
FMT_CAP     = 4096
EVAL_FUEL   = 2000000

region rodata, alloc, align=8
    msg_banner:   byte "Ruby Espresso JS (type 'exit' or Ctrl-D to quit)\njs> ", 0
    msg_prompt:   byte "js> ", 0
    msg_bye:      byte "[js] bye\n", 0
    msg_fuel:     byte "[js] script ran too long and was stopped\n", 0
    msg_err_pre:  byte "[js error] ", 0
    msg_init_err: byte "[js] failed to start\n", 0
    msg_bs:       byte 8, 32, 8, 0
    msg_nl:       byte "\n", 0
    msg_ctrl_c:   byte "^C\n", 0
    emit espresso.rodata
end

region bss, write, nobits, align=16
    port_h:      reserve u64
    line_len:    reserve u64
    last_was_cr: reserve u64
    rng_buf:     reserve u64
    ev_buf:      reserve u8[8 * ipc.PortEvent.SIZE]
    rx_chunk:    reserve u8[64]
    chan_desc:   reserve u8[ipc.ChanMsgDesc.SIZE]
    con_ctrl_rx: reserve u8[pcon.ConCtrlFrame.SIZE]
    rx_handles:  reserve u64[8]
    echo_byte:   reserve u8[8]
    line_buf:    reserve u8[1024]
    fmt_buf:     reserve u8[FMT_CAP]
    js_vm:       reserve u8[espresso.ESPRESSO_VM_SIZE]
end

region text, exec, align=16

    // ---- Host OS Callbacks (Espresso OS-agnostic core <-> Ruby Ring-3/EL0 syscalls) ----

    // host_alloc_pages(ctx=arg0, nbytes=arg1) -> ptr (or 0 on OOM)
    align 4
    host_alloc_pages:
        do
            let nbytes @ abi.s0, vmo_h @ abi.s1, mapped @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                nbytes := a1
                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, pcon.H_SLOT_SELF_JOB
                a2 := nbytes
                a3 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = 0
                    goto .done
                end
                vmo_h := r0

                movi @a0, pcon.H_SLOT_SELF_SPACE
                a1 = 0
                a2 := vmo_h
                a3 = 0
                a4 := nbytes
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_h
                    a2 = 0
                    invoke usys.u_syscall5
                    r0 = 0
                    goto .done
                end
                mapped := r0

                // Close VmObj handle; mapping retains kernel reference
                a0 = sc.SYS_HANDLE_CLOSE
                a1 := vmo_h
                a2 = 0
                invoke usys.u_syscall5
                r0 := mapped
            .done:
            end
            ret
        end

    // host_free_pages(ctx=arg0, ptr=arg1, nbytes=arg2)
    align 4
    host_free_pages:
        do
            let ptr @ abi.s0, nbytes @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            frame save abi.lr, abi.s0, abi.s1, align 16
                ptr := a1
                nbytes := a2
                a0 = sc.SYS_VM_UNMAP
                movi @a1, pcon.H_SLOT_SELF_SPACE
                a2 := ptr
                a3 := nbytes
                invoke usys.u_syscall5
            end
            ret
        end

    // host_write_console(ctx=arg0, ptr=arg1, len=arg2)
    align 4
    host_write_console:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            frame save abi.lr, align 16
                a0 := a1
                a1 := a2
                invoke ucon.con_write_all
            end
            ret
        end

    // host_now_ms(ctx=arg0) -> Unix epoch milliseconds (UTC)
    align 4
    host_now_ms:
        do
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, align 16
                invoke usys.u_clock_realtime
                if r1 ~= err.OK then
                    r0 = 0
                else
                    movi @t0, 1000000
                    if_arch x86
                        xor edx, edx
                        div @t0
                    elseif_arch aarch64
                        udiv @r0, @r0, @t0
                    end
                end
            end
            ret
        end

    // host_mono_ns(ctx=arg0) -> monotonic nanoseconds (zero-syscall RubySysPage SeqLock)
    align 4
    host_mono_ns:
        do
            frame save abi.lr, align 16
                invoke usys.u_clock_monotonic
            end
            ret
        end

    // host_random_u64(ctx=arg0) -> 64-bit CSPRNG integer
    align 4
    host_random_u64:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, align 16
                a0 = sc.SYS_GETRANDOM
                addr @a1, rng_buf
                a2 = 8
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                addr @t0, rng_buf
                r0 = mem64[t0]
            end
            ret
        end

    // ---- REPL Helpers ----

    // bye_and_exit() — prints "[js] bye\n" and calls SYS_PROC_EXIT(0)
    align 4
    bye_and_exit:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1
            frame save abi.lr, align 16
                addr @a0, msg_bye
                invoke ucon.con_write_cstr
                a0 = sc.SYS_PROC_EXIT
                a1 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // submit_line() — checks "exit" or evaluates line_buf[0..line_len) via Espresso VM
    align 4
    submit_line:
        do
            let llen @ abi.s0, eval_val @ abi.s1, eval_rc @ abi.s2, fmt_n @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                addr @t0, line_len
                llen = mem64[t0]
                t1 = 0
                mem64[t0] = t1

                if llen == 0 then
                    goto .prompt
                end

                // Check exact "exit" command
                if llen == 4 then
                    addr @t0, line_buf
                    t1 = mem8[t0 + 0]
                    if t1 == 'e' then
                        t1 = mem8[t0 + 1]
                        if t1 == 'x' then
                            t1 = mem8[t0 + 2]
                            if t1 == 'i' then
                                t1 = mem8[t0 + 3]
                                if t1 == 't' then
                                    invoke bye_and_exit
                                end
                            end
                        end
                    end
                end

                // Set per-line instruction fuel budget (2,000,000 opcodes)
                addr @a0, js_vm
                movi @a1, EVAL_FUEL
                invoke espresso.espresso_set_fuel

                // Evaluate line via Espresso ECMAScript VM (sloppy script mode)
                addr @a0, js_vm
                addr @a1, line_buf
                a2 := llen
                a3 = 0
                a4 = 0
                invoke espresso.espresso_eval
                eval_val := r0
                eval_rc  := r1

                if eval_rc == espresso.ESPRESSO_STATUS_FUEL then
                    addr @a0, msg_fuel
                    invoke ucon.con_write_cstr
                    goto .prompt
                end

                if eval_rc ~= espresso.ESPRESSO_STATUS_OK then
                    addr @a0, msg_err_pre
                    invoke ucon.con_write_cstr
                    addr @a0, js_vm
                    addr @a1, fmt_buf
                    movi @a2, FMT_CAP
                    invoke espresso.espresso_format_exception
                    fmt_n := r0
                    if fmt_n ~= 0 then
                        addr @a0, fmt_buf
                        a1 := fmt_n
                        invoke ucon.con_write_all
                    end
                    addr @a0, msg_nl
                    invoke ucon.con_write_cstr
                    goto .prompt
                end

                // Print non-undefined completion value (REPL feedback)
                movi @t0, espresso.ESPRESSO_VAL_UNDEFINED
                if eval_val ~= t0 then
                    addr @a0, js_vm
                    a1 := eval_val
                    addr @a2, fmt_buf
                    movi @a3, FMT_CAP
                    invoke espresso.espresso_format_value
                    fmt_n := r0
                    if fmt_n ~= 0 then
                        addr @a0, fmt_buf
                        a1 := fmt_n
                        invoke ucon.con_write_all
                        addr @a0, msg_nl
                        invoke ucon.con_write_cstr
                    end
                end

            .prompt:
                addr @a0, msg_prompt
                invoke ucon.con_write_cstr
            end
            ret
        end

    // handle_console_byte(arg0=cbyte)
    align 4
    handle_console_byte:
        do
            let cbyte @ abi.s0, llen @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                cbyte = a0

                // Ctrl-D (0x04) -> clean exit
                if cbyte == 4 then
                    invoke bye_and_exit
                end

                // CR (\r) -> submit line, suppress immediate trailing LF
                if cbyte == 13 then
                    addr @t0, last_was_cr
                    t1 = 1
                    mem64[t0] = t1
                    addr @a0, msg_nl
                    invoke ucon.con_write_cstr
                    invoke submit_line
                    goto .done
                end

                // LF (\n) -> ignore if immediately following CR, else submit line
                if cbyte == 10 then
                    addr @t0, last_was_cr
                    t1 = mem64[t0]
                    if t1 ~= 0 then
                        t1 = 0
                        mem64[t0] = t1
                        goto .done
                    end
                    addr @a0, msg_nl
                    invoke ucon.con_write_cstr
                    invoke submit_line
                    goto .done
                end

                // Any non-CR/LF byte clears CR coalescing state
                addr @t0, last_was_cr
                t1 = 0
                mem64[t0] = t1

                // Ctrl-C (0x03) -> cancel current line
                if cbyte == 3 then
                    addr @t0, line_len
                    t1 = 0
                    mem64[t0] = t1
                    addr @a0, msg_ctrl_c
                    invoke ucon.con_write_cstr
                    addr @a0, msg_prompt
                    invoke ucon.con_write_cstr
                    goto .done
                end

                // Backspace (0x08) or DEL (0x7f)
                if cbyte == 8 then
                    goto .do_bs
                end
                if cbyte == 127 then
                    goto .do_bs
                end

                // Printable ASCII (32..126) or Tab (9)
                if cbyte == 9 then
                    goto .do_char
                end
                if cbyte <u 32 then
                    goto .done
                end
                if cbyte >=u 127 then
                    goto .done
                end

            .do_char:
                addr @t0, line_len
                llen = mem64[t0]
                if llen <u LINE_CAP then
                    addr @t1, line_buf
                    mem8[t1 + llen] = cbyte
                    llen += 1
                    mem64[t0] = llen
                    addr @a0, echo_byte
                    mem8[a0] = cbyte
                    a1 = 1
                    invoke ucon.con_write_all
                end
                goto .done

            .do_bs:
                addr @t0, line_len
                llen = mem64[t0]
                if llen ~= 0 then
                    llen -= 1
                    mem64[t0] = llen
                    addr @a0, msg_bs
                    invoke ucon.con_write_cstr
                end

            .done:
            end
            ret
        end

    // drain_console() — drains H_PANE_CONSOLE non-blockingly; exits on EOF / peer close
    align 4
    drain_console:
        do
            let nread @ abi.s0, idx @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
            .loop:
                a0 = sc.SYS_STREAM_READ
                movi @a1, pcon.H_PANE_CONSOLE
                addr @a2, rx_chunk
                a3 = 64
                invoke usys.u_syscall5
                t0 = err.ERR_AGAIN
                if r1 == t0 then
                    goto .done
                end
                if r1 ~= err.OK then
                    invoke bye_and_exit
                end
                if r0 == 0 then
                    invoke bye_and_exit
                end
                nread = r0
                idx = 0
                while idx <u nread do
                    addr @t0, rx_chunk
                    a0 = mem8[t0 + idx]
                    invoke handle_console_byte
                    idx += 1
                end
                goto .loop
            .done:
            end
            ret
        end

    // drain_ctl() — drains 16-byte ConCtrlFrame messages from H_PANE_CTL
    align 4
    drain_ctl:
        do
            let nbytes @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
            .loop:
                addr @t0, chan_desc
                addr @t1, con_ctrl_rx
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr]   = t1
                t1 = pcon.ConCtrlFrame.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len]   = t1:32
                addr @t1, rx_handles
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                t1 = 8
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags]       = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad]         = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, pcon.H_PANE_CTL
                addr @a2, chan_desc
                invoke usys.u_syscall5
                t0 = err.ERR_AGAIN
                if r1 == t0 then
                    goto .done
                end
                if r1 ~= err.OK then
                    invoke bye_and_exit
                end

                nbytes:32 := r0:32
                a1 = r0
                a1 >>= 32
                if a1 ~= 0 then
                    addr @a0, rx_handles
                    invoke ucon.close_rx_handles
                end

                if nbytes >=u pcon.ConCtrlFrame.SIZE then
                    addr @t0, con_ctrl_rx
                    t1:32 = mem32[t0 + pcon.ConCtrlFrame.kind]
                    if t1 == pcon.CON_OP_CANCEL then
                        invoke bye_and_exit
                    elseif t1 == pcon.CON_OP_HANGUP then
                        invoke bye_and_exit
                    end
                end
                goto .loop
            .done:
            end
            ret
        end

    // Entry point
    align 4
    _start:
        do
            let drained @ abi.s0, i @ abi.s1, ev_ptr @ abi.s2, key @ abi.s3, ev_closed @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            // 1. Allocate private 1 MiB VmObj initial heap and map RW into self VmSpace
            a0 = 0
            movi @a1, HEAP_BYTES
            invoke host_alloc_pages
            if r0 == 0 then
                goto .init_fail
            end

            // 2. Initialize isolated Espresso ECMAScript VM (a1 := r0 BEFORE addr @a0!)
            a1 := r0
            addr @a0, js_vm
            movi @a2, HEAP_BYTES
            invoke espresso.espresso_init
            if r0 ~= espresso.ESPRESSO_STATUS_OK then
                goto .init_fail
            end

            // Wire Ruby OS host callbacks (dynamic VmObj page growth, console stdout, RTC clock, CSPRNG)
            addr @a0, js_vm
            addr @a1, host_alloc_pages
            addr @a2, host_free_pages
            invoke espresso.espresso_set_page_hooks

            addr @a0, js_vm
            addr @a1, host_write_console
            invoke espresso.espresso_set_write_hook

            addr @a0, js_vm
            addr @a1, host_now_ms
            invoke espresso.espresso_set_time_hook

            addr @a0, js_vm
            addr @a1, host_mono_ns
            invoke espresso.espresso_set_mono_clock_hook

            addr @a0, js_vm
            addr @a1, host_random_u64
            invoke espresso.espresso_set_random_hook

            // 3. Create single Port (capacity 16)
            a0 = sc.SYS_PORT_CREATE
            movi @a1, pcon.H_SLOT_SELF_JOB
            a2 = 16
            a3 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                goto .init_fail
            end
            addr @t0, port_h
            mem64[t0] = r0

            // 4. Bind H_PANE_CONSOLE (SIG_READABLE | SIG_PEER_CLOSED, key=1)
            a0 = sc.SYS_PORT_BIND
            addr @t0, port_h
            a1 = mem64[t0]
            movi @a2, pcon.H_PANE_CONSOLE
            a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
            a4 = KEY_CONSOLE
            a5 = 0
            invoke usys.u_syscall5

            // 5. Bind H_PANE_CTL (SIG_READABLE | SIG_PEER_CLOSED, key=2)
            a0 = sc.SYS_PORT_BIND
            addr @t0, port_h
            a1 = mem64[t0]
            movi @a2, pcon.H_PANE_CTL
            a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
            a4 = KEY_CTL
            a5 = 0
            invoke usys.u_syscall5

            // 6. Startup banner & prompt
            addr @a0, msg_banner
            invoke ucon.con_write_cstr

            // 7. Initial drain of any already-queued input/control messages
            invoke drain_console
            invoke drain_ctl

            // 8. Single-Port Event Loop
        .event_loop:
            a0 = sc.SYS_PORT_WAIT
            addr @t0, port_h
            a1 = mem64[t0]
            addr @a2, ev_buf
            a3 = 8
            a4 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                goto .event_loop
            end
            drained = r0
            i = 0
            while i <u drained do
                ev_ptr = i
                ev_ptr <<= 6
                addr @t0, ev_buf
                ev_ptr += t0
                key = mem64[ev_ptr + ipc.PortEvent.user_key]

                // Detect peer-closed via either SIG_PEER_CLOSED in result0 or EV_F_PEER_CLOSED in flags
                ev_closed = 0
                t0 = mem64[ev_ptr + ipc.PortEvent.result0]
                t0 &= ipc.SIG_PEER_CLOSED
                if t0 ~= 0 then
                    ev_closed = 1
                end
                t0 = mem16[ev_ptr + ipc.PortEvent.flags]
                t0 &= ipc.EV_F_PEER_CLOSED
                if t0 ~= 0 then
                    ev_closed = 1
                end

                if key == KEY_CONSOLE then
                    invoke drain_console
                    if ev_closed ~= 0 then
                        invoke bye_and_exit
                    end
                elseif key == KEY_CTL then
                    invoke drain_ctl
                    if ev_closed ~= 0 then
                        invoke bye_and_exit
                    end
                end
                i += 1
            end
            goto .event_loop

        .init_fail:
            addr @a0, msg_init_err
            invoke ucon.con_write_cstr
            a0 = sc.SYS_PROC_EXIT
            a1 = 1
            invoke usys.u_syscall5
        end

    emit uuser.text
    emit ucon.text
    emit espresso.text
end
