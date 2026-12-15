// user/tests/udp_loopback_test.asm — Standalone Dual-Arch EXE1 Userspace UDP Loopback Echo & Ring Burst Test
// Pre-wired handles:
//   Slot 0 = Self Proc, Slot 1 = Self VmSpace, Slot 2 = Owning Job,
//   Slot 3 = H_NETD_CTL (OBJ_CHANNEL_END to network.exe),
//   Slot 4 = optional console/log OBJ_BYTE_STREAM (probed via SYS_HANDLE_INSPECT)
//
// Proves end-to-end against live network.exe (x86_64 + aarch64):
//   1. Control-channel BIND + SENDTO + RECVFROM loopback echo with 1400 B (>= 1200 B MTU) payload
//      verifying exact source (127.0.0.1, port) and byte-for-byte payload match in both directions
//   2. Non-blocking RECVFROM (NETD_UDP_FLAG_NONBLOCK) on empty socket returns ERR_AGAIN
//   3. Per-client lock-free shared VmObj datagram ring (NETD_UDP_FLAG_RING + RING_ATTACHED):
//      sends 64 x 1280 B burst via TX ring + NETD_OP_UDP_KICK, drains all 64 from RX ring,
//      verifies sequence numbers, checksums, and 0 drops, then cleanly closes both sockets & exits 0!

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/ipc_types.asm" as ipc
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "user/lib/system_calls.asm" as usys
import "user/lib/network_messages.asm" as pnet

if_arch x86
    bits 64
end

export _start

H_SELF_PROC  = (1 << 16) | 0
H_SELF_SPACE = (1 << 16) | 1
H_SELF_JOB   = (1 << 16) | 2
H_NETD_CTL   = (1 << 16) | 3
H_OPT_LOG    = (1 << 16) | 4

KEY_NETD_CTL = 1
ECHO_PAY_LEN = 1400
RING_PAY_LEN = 1280
RING_BATCH   = 32
RING_BATCHES = 2                            // 2 * 32 = 64 datagrams burst

MSG_PASS_LEN = 81
MSG_FAIL_LEN = 30

region rodata, alloc, align=8
    msg_pass: byte "[UDP_LOOPBACK_TEST] PASS (1400B echo + NONBLOCK ERR_AGAIN + 64x1280B ring burst)\n"
    msg_fail: byte "[UDP_LOOPBACK_TEST] FAIL step="
end

region bss, write, nobits, align=16
    port_h:       reserve u64
    log_h:        reserve u64
    req_seq:      reserve u32
    pad0:         reserve u32
    ev_buf:       reserve u8[ipc.PortEvent.SIZE]
    chan_desc:    reserve u8[ipc.ChanMsgDesc.SIZE]
    tx_buf:       reserve u8[2048]
    rx_buf:       reserve u8[2048]
    rx_hnds:      reserve u64[8]
    echo_pay:     reserve u8[1472]
    ring_h:       reserve u64
    ring_va:      reserve u64
    sock_a:       reserve u32
    port_a:       reserve u32
    sock_b:       reserve u32
    port_b:       reserve u32
    tx_wr:        reserve u32
    rx_rd:        reserve u32
    fail_buf:     reserve u8[8]
end

region text, exec, align=16
    // log_write(arg0=ptr, arg1=len) — best-effort write to optional Slot 4 log ByteStream
    align 4
    log_write:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0
            frame save abi.lr, align 16
                addr @t0, log_h
                t0 = mem64[t0]
                if t0 ~= 0 then
                    a2 := a0
                    a3 := a1
                    a0 = sc.SYS_STREAM_WRITE
                    a1 := t0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            end
            ret
        end

    // fail_exit(arg0=step_code 1..99)
    align 4
    fail_exit:
        do
            let code_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                code_s := a0
                addr @a0, msg_fail
                a1 = MSG_FAIL_LEN
                invoke log_write

                addr @a0, fail_buf
                t0 := code_s
                t1 = 0
                while t0 >=u 10 do
                    t0 -= 10
                    t1 += 1
                end
                t1 += '0'
                mem8[a0 + 0] = t1
                t0 += '0'
                mem8[a0 + 1] = t0
                t0 = 10
                mem8[a0 + 2] = t0
                a1 = 3
                invoke log_write

                a0 = sc.SYS_PROC_EXIT
                a1 := code_s
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // fill_req_hdr(arg0=op, arg1=port, arg2=flags, arg3=ipv4_be, arg4=arg0) -> ret0=req_id
    align 4
    fill_req_hdr:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            addr @t0, tx_buf
            movi @t1, pnet.NETD_PROTO_MAGIC
            mem32[t0 + pnet.NetReqHdr.magic] = t1:32
            t1 = pnet.NETD_PROTO_VERSION
            mem16[t0 + pnet.NetReqHdr.version] = t1
            mem16[t0 + pnet.NetReqHdr.op] = a0
            mem16[t0 + pnet.NetReqHdr.port] = a1
            mem16[t0 + pnet.NetReqHdr.flags] = a2
            mem32[t0 + pnet.NetReqHdr.ipv4_be] = a3:32
            mem32[t0 + pnet.NetReqHdr.arg0] = a4:32

            addr @t1, req_seq
            r0:32 = mem32[t1]
            r0 += 1
            mem32[t1] = r0:32
            mem32[t0 + pnet.NetReqHdr.req_id] = r0:32
            ret
        end

    // netd_rpc(arg0=tx_len, arg1=expected_op, arg2=expected_req_id) -> (ret0=rx_bytes, ret1=rx_hcnt)
    // Sends tx_buf[0..tx_len) on H_NETD_CTL and waits for matching NetRespHdr in rx_buf / rx_hnds.
    align 4
    netd_rpc:
        do
            let tlen @ abi.s0, eop @ abi.s1, erid @ abi.s2, rbytes @ abi.s3, rhcnt @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                tlen := a0
                eop := a1
                erid := a2

            .rpc_send:
                addr @a2, chan_desc
                addr @t0, tx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 = 0
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = tlen:32
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_NETD_CTL
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    t0 = err.ERR_AGAIN
                    if r1 == t0 then
                        a0 = sc.SYS_PORT_WAIT
                        addr @t0, port_h
                        a1 = mem64[t0]
                        addr @a2, ev_buf
                        a3 = 1
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        goto .rpc_send
                    end
                    a0 = 90
                    invoke fail_exit
                end

            .rpc_recv:
                addr @a2, chan_desc
                addr @t0, rx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                addr @t0, rx_hnds
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t0
                movi @t1, 2048
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 8
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_NETD_CTL
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    t0 = err.ERR_AGAIN
                    if r1 == t0 then
                        a0 = sc.SYS_PORT_WAIT
                        addr @t0, port_h
                        a1 = mem64[t0]
                        addr @a2, ev_buf
                        a3 = 1
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        goto .rpc_recv
                    end
                    a0 = 91
                    invoke fail_exit
                end

                rbytes := r0
                movi @t0, 0xffffffff
                rbytes &= t0
                rhcnt := r0
                rhcnt >>= 32

                if rbytes <u pnet.NetRespHdr.SIZE then
                    a0 = 92
                    invoke fail_exit
                end
                addr @t0, rx_buf
                t1:32 = mem32[t0 + pnet.NetRespHdr.magic]
                movi @a0, pnet.NETD_PROTO_MAGIC
                if t1:32 ~= a0:32 then
                    a0 = 93
                    invoke fail_exit
                end
                t1 = mem16[t0 + pnet.NetRespHdr.version]
                if t1 ~= pnet.NETD_PROTO_VERSION then
                    a0 = 94
                    invoke fail_exit
                end
                t1 = mem16[t0 + pnet.NetRespHdr.op]
                if t1 ~= eop then
                    a0 = 95
                    invoke fail_exit
                end
                t1:32 = mem32[t0 + pnet.NetRespHdr.req_id]
                if t1:32 ~= erid:32 then
                    a0 = 96
                    invoke fail_exit
                end

                r0 := rbytes
                r1 := rhcnt
            end
            ret
        end

    // resp_status_i64() -> ret0=sign-extended NetRespHdr.status from rx_buf
    align 4
    resp_status_i64:
        do
            let r0 @ abi.ret0, t0 @ abi.t0
            addr @t0, rx_buf
            r0:32 = mem32[t0 + pnet.NetRespHdr.status]
            r0 <<= 32
            if_arch x86
                sar @r0, 32
            elseif_arch aarch64
                asr @r0, @r0, 32
            end
            ret
        end

    // compute_pattern_byte(arg0=seq, arg1=idx) -> ret0=((seq * 13 + idx * 29 + 7) & 0xFF)
    align 4
    compute_pattern_byte:
        do
            let s @ abi.arg0, i @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0
            r0 := s
            t0 = 13
            r0 *= t0
            t0 := i
            i = 29
            t0 *= i
            r0 += t0
            r0 += 7
            r0 &= 0xff
            ret
        end

_start:
    do
        let idx @ abi.s0, seq @ abi.s1, batch @ abi.s2, sptr @ abi.s3, csum @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        // 0. Probe optional Slot 4 log ByteStream & create Port bound to Slot 3 H_NETD_CTL
        a0 = sc.SYS_HANDLE_INSPECT
        movi @a1, H_OPT_LOG
        a2 = 0
        a3 = 0
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5
        if r1 == err.OK then
            t0 := r0
            t0 &= 0xffff
            if t0 == typ.OBJ_BYTE_STREAM then
                addr @t0, log_h
                movi @t1, H_OPT_LOG
                mem64[t0] = t1
            end
        end

        a0 = sc.SYS_PORT_CREATE
        movi @a1, H_SELF_JOB
        a2 = 8
        a3 = 0
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5
        if r1 ~= err.OK then
            a0 = 1
            invoke fail_exit
        end
        addr @t0, port_h
        mem64[t0] = r0

        a1 := r0
        a0 = sc.SYS_PORT_BIND
        movi @a2, H_NETD_CTL
        a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
        a4 = KEY_NETD_CTL
        a5 = 0
        invoke usys.u_syscall5
        if r1 ~= err.OK then
            a0 = 2
            invoke fail_exit
        end

        // =====================================================================
        // TEST 1: Control-Channel 1400 B MTU Loopback Echo (A -> B -> A)
        // =====================================================================

        // 1a. Bind Socket A on 127.0.0.1:0 (control-channel mode)
        a0 = pnet.NETD_OP_UDP_BIND
        a1 = 0
        a2 = 0
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        a4 = 0
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_BIND
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 3
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        a0 := t1
        movi @a1, 0xffffffff
        a0 &= a1
        t1 >>= 32
        if a0 == 0 then
            a0 = 4
            invoke fail_exit
        end
        if t1 == 0 then
            a0 = 4
            invoke fail_exit
        end
        addr @t0, sock_a
        mem32[t0] = a0:32
        addr @t0, port_a
        mem32[t0] = t1:32

        // 1b. Bind Socket B on 127.0.0.1:0 (control-channel mode)
        a0 = pnet.NETD_OP_UDP_BIND
        a1 = 0
        a2 = 0
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        a4 = 0
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_BIND
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 5
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        a0 := t1
        movi @a1, 0xffffffff
        a0 &= a1
        t1 >>= 32
        if a0 == 0 then
            a0 = 6
            invoke fail_exit
        end
        addr @t0, port_a
        a2:32 = mem32[t0]
        if t1:32 == a2:32 then
            a0 = 6
            invoke fail_exit
        end
        addr @t0, sock_b
        mem32[t0] = a0:32
        addr @t0, port_b
        mem32[t0] = t1:32

        // 1c. Build deterministic 1400 B MTU payload
        idx = 0
        movi @seq, ECHO_PAY_LEN
        while idx <u seq do
            a0 = 1
            a1 := idx
            invoke compute_pattern_byte
            addr @t0, echo_pay
            mem8[t0 + idx] = r0
            idx += 1
        end

        // 1d. SENDTO(A -> 127.0.0.1:port_b, 1400 B)
        a0 = pnet.NETD_OP_UDP_SENDTO
        addr @t0, port_b
        a1:32 = mem32[t0]
        a2 = 0
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        seq := r0
        addr @a0, tx_buf
        a0 += pnet.NetReqHdr.SIZE
        addr @a1, echo_pay
        movi @a2, ECHO_PAY_LEN
        invoke mem.copy

        movi @a0, pnet.NetReqHdr.SIZE + ECHO_PAY_LEN
        a1 = pnet.NETD_OP_UDP_SENDTO
        a2 := seq
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 7
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        movi @a0, ECHO_PAY_LEN
        if t1 ~= a0 then
            a0 = 8
            invoke fail_exit
        end

        // 1e. RECVFROM(B) -> verify exact 1400 B payload & src=(127.0.0.1, port_a)
        a0 = pnet.NETD_OP_UDP_RECVFROM
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_b
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_RECVFROM
        invoke netd_rpc
        movi @t0, pnet.NetRespHdr.SIZE + ECHO_PAY_LEN
        if r0 ~= t0 then
            a0 = 9
            invoke fail_exit
        end
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 10
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        a0 := t1
        movi @a1, 0xffffffff
        a0 &= a1
        movi @a2, pnet.NETD_UDP_LOOPBACK_IP
        if a0:32 ~= a2:32 then
            a0 = 11
            invoke fail_exit
        end
        t1 >>= 32
        addr @t0, port_a
        a2:32 = mem32[t0]
        if t1:32 ~= a2:32 then
            a0 = 12
            invoke fail_exit
        end
        idx = 0
        movi @seq, ECHO_PAY_LEN
        while idx <u seq do
            addr @t0, rx_buf
            t0 += pnet.NetRespHdr.SIZE
            a0 = mem8[t0 + idx]
            addr @t1, echo_pay
            a1 = mem8[t1 + idx]
            if a0 ~= a1 then
                a0 = 13
                invoke fail_exit
            end
            idx += 1
        end

        // 1f. Echo back: SENDTO(B -> 127.0.0.1:port_a, 1400 B) + RECVFROM(A)
        a0 = pnet.NETD_OP_UDP_SENDTO
        addr @t0, port_a
        a1:32 = mem32[t0]
        a2 = 0
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        addr @t0, sock_b
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        seq := r0
        addr @a0, tx_buf
        a0 += pnet.NetReqHdr.SIZE
        addr @a1, rx_buf
        a1 += pnet.NetRespHdr.SIZE
        movi @a2, ECHO_PAY_LEN
        invoke mem.copy

        movi @a0, pnet.NetReqHdr.SIZE + ECHO_PAY_LEN
        a1 = pnet.NETD_OP_UDP_SENDTO
        a2 := seq
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 14
            invoke fail_exit
        end

        a0 = pnet.NETD_OP_UDP_RECVFROM
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_RECVFROM
        invoke netd_rpc
        movi @t0, pnet.NetRespHdr.SIZE + ECHO_PAY_LEN
        if r0 ~= t0 then
            a0 = 15
            invoke fail_exit
        end
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 16
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        t1 >>= 32
        addr @t0, port_b
        a2:32 = mem32[t0]
        if t1:32 ~= a2:32 then
            a0 = 17
            invoke fail_exit
        end
        idx = 0
        movi @seq, ECHO_PAY_LEN
        while idx <u seq do
            addr @t0, rx_buf
            t0 += pnet.NetRespHdr.SIZE
            a0 = mem8[t0 + idx]
            addr @t1, echo_pay
            a1 = mem8[t1 + idx]
            if a0 ~= a1 then
                a0 = 18
                invoke fail_exit
            end
            idx += 1
        end

        // =====================================================================
        // TEST 2: Non-Blocking RECVFROM on Empty Socket -> ERR_AGAIN
        // =====================================================================
        a0 = pnet.NETD_OP_UDP_RECVFROM
        a1 = 0
        a2 = pnet.NETD_UDP_FLAG_NONBLOCK
        a3 = 0
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_RECVFROM
        invoke netd_rpc
        invoke resp_status_i64
        t0 = err.ERR_AGAIN
        if r0 ~= t0 then
            a0 = 20
            invoke fail_exit
        end

        // Close control-channel sockets A and B
        a0 = pnet.NETD_OP_UDP_CLOSE
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_CLOSE
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 21
            invoke fail_exit
        end

        a0 = pnet.NETD_OP_UDP_CLOSE
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_b
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_CLOSE
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 22
            invoke fail_exit
        end

        // =====================================================================
        // TEST 3: Lock-Free Shared VmObj Datagram Ring 64 x 1280 B Burst (A -> B)
        // =====================================================================

        // 3a. Bind Ring Socket A with NETD_UDP_FLAG_RING -> receives RW VmObj handle
        a0 = pnet.NETD_OP_UDP_BIND
        a1 = 0
        a2 = pnet.NETD_UDP_FLAG_RING
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        a4 = 0
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_BIND
        invoke netd_rpc
        if r1 ~= 1 then
            a0 = 30
            invoke fail_exit
        end
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 31
            invoke fail_exit
        end
        addr @t0, rx_hnds
        a2 = mem64[t0 + 0]
        if a2 == 0 then
            a0 = 32
            invoke fail_exit
        end
        addr @t0, ring_h
        mem64[t0] = a2

        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        a0 := t1
        movi @a1, 0xffffffff
        a0 &= a1
        t1 >>= 32
        addr @t0, sock_a
        mem32[t0] = a0:32
        addr @t0, port_a
        mem32[t0] = t1:32

        // Map shared datagram ring RW
        movi @a0, H_SELF_SPACE
        a1 = 0
        addr @t0, ring_h
        a2 = mem64[t0]
        a3 = 0
        movi @a4, pnet.NETD_UDP_RING_VMO_SIZE
        a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
        invoke usys.u_sys_vm_map
        if r1 ~= err.OK then
            a0 = 33
            invoke fail_exit
        end
        sptr := r0
        addr @t0, ring_va
        mem64[t0] = sptr

        // Validate NetUdpRingHdr metadata
        t1:32 = mem32[sptr + pnet.NetUdpRingHdr.magic]
        movi @a0, pnet.NETD_UDP_RING_MAGIC
        if t1:32 ~= a0:32 then
            a0 = 34
            invoke fail_exit
        end
        t1:32 = mem32[sptr + pnet.NetUdpRingHdr.version]
        if t1:32 ~= pnet.NETD_UDP_RING_VERSION then
            a0 = 35
            invoke fail_exit
        end
        t1:32 = mem32[sptr + pnet.NetUdpRingHdr.tx_cap]
        if t1:32 ~= RING_BATCH then
            a0 = 36
            invoke fail_exit
        end
        t1:32 = mem32[sptr + pnet.NetUdpRingHdr.rx_cap]
        if t1:32 ~= RING_BATCH then
            a0 = 37
            invoke fail_exit
        end

        // 3b. Bind Ring Socket B with NETD_UDP_FLAG_RING_ATTACHED (0 handles moved, shares same ring!)
        a0 = pnet.NETD_OP_UDP_BIND
        a1 = 0
        a2 = pnet.NETD_UDP_FLAG_RING_ATTACHED
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        a4 = 0
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_BIND
        invoke netd_rpc
        if r1 ~= 0 then
            a0 = 38
            invoke fail_exit
        end
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 39
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        a0 := t1
        movi @a1, 0xffffffff
        a0 &= a1
        t1 >>= 32
        addr @t0, sock_b
        mem32[t0] = a0:32
        addr @t0, port_b
        mem32[t0] = t1:32

        // 3c. Send 2 batches x 32 = 64 datagrams of 1280 B each via TX ring + KICK, drain & verify all 64 on RX ring!
        t0 = 0
        addr @t1, tx_wr
        mem32[t1] = t0:32
        addr @t1, rx_rd
        mem32[t1] = t0:32
        seq = 0
        batch = 0

    .ring_batch_loop:
        if batch >=u RING_BATCHES then
            goto .ring_done
        end

        // Produce 32 TX ring slots (seq .. seq+31)
        idx = 0
    .ring_tx_loop:
        if idx >=u RING_BATCH then
            goto .ring_kick
        end

        addr @t0, tx_wr
        sptr:32 = mem32[t0]
        sptr &= (RING_BATCH - 1)
        movi @t1, pnet.NETD_UDP_RING_SLOT_STRIDE
        sptr *= t1
        movi @t1, pnet.NETD_UDP_RING_TX_OFF
        sptr += t1
        addr @t1, ring_va
        t1 = mem64[t1]
        sptr += t1

        addr @t0, sock_a
        t1:32 = mem32[t0]
        mem32[sptr + pnet.NetUdpRingSlot.sock_id] = t1:32
        movi @t1, pnet.NETD_UDP_LOOPBACK_IP
        mem32[sptr + pnet.NetUdpRingSlot.peer_ip_be] = t1:32
        addr @t0, port_b
        t1:32 = mem32[t0]
        mem16[sptr + pnet.NetUdpRingSlot.peer_port] = t1
        movi @t1, RING_PAY_LEN
        mem16[sptr + pnet.NetUdpRingSlot.pay_len] = t1
        t1 = 0
        mem32[sptr + pnet.NetUdpRingSlot.flags] = t1:32

        // Payload: [0..4)=seq, [4..8)=checksum, [8..1280)=pattern
        mem32[sptr + pnet.NetUdpRingSlot.payload + 0] = seq:32
        csum = 0
        a2 = 8
        movi @a3, RING_PAY_LEN
        while a2 <u a3 do
            a0 := seq
            a1 := a2
            invoke compute_pattern_byte
            t0 := sptr
            t0 += pnet.NetUdpRingSlot.payload
            mem8[t0 + a2] = r0
            csum += r0
            a2 += 1
        end
        mem32[sptr + pnet.NetUdpRingSlot.payload + 4] = csum:32

        addr @t0, tx_wr
        t1:32 = mem32[t0]
        t1 += 1
        mem32[t0] = t1:32
        seq += 1
        idx += 1
        goto .ring_tx_loop

    .ring_kick:
        // Publish tx_write_idx with release barrier & issue NETD_OP_UDP_KICK
        if_arch x86
            sfence
        elseif_arch aarch64
            dmb ish
        end
        addr @t0, tx_wr
        t1:32 = mem32[t0]
        addr @t0, ring_va
        a0 = mem64[t0]
        mem32[a0 + pnet.NetUdpRingHdr.tx_write_idx] = t1:32

        a0 = pnet.NETD_OP_UDP_KICK
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_KICK
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 40
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
        if t1 ~= RING_BATCH then
            a0 = 41
            invoke fail_exit
        end

        // Acquire barrier & verify 32 RX datagrams arrived with 0 drops
        addr @t0, ring_va
        a0 = mem64[t0]
        t1:32 = mem32[a0 + pnet.NetUdpRingHdr.rx_write_idx]
        if_arch x86
            lfence
        elseif_arch aarch64
            dmb ishld
        end
        addr @t0, rx_rd
        a1:32 = mem32[t0]
        t1 -= a1
        movi @a2, 0xffffffff
        t1 &= a2
        if t1 ~= RING_BATCH then
            a0 = 42
            invoke fail_exit
        end
        t1:32 = mem32[a0 + pnet.NetUdpRingHdr.tx_drops]
        if t1:32 ~= 0 then
            a0 = 43
            invoke fail_exit
        end
        t1:32 = mem32[a0 + pnet.NetUdpRingHdr.rx_drops]
        if t1:32 ~= 0 then
            a0 = 44
            invoke fail_exit
        end

        // Drain & verify all 32 RX ring slots (expected seq = batch*32 + idx)
        idx = 0
    .ring_rx_loop:
        if idx >=u RING_BATCH then
            goto .ring_rx_publish
        end

        addr @t0, rx_rd
        sptr:32 = mem32[t0]
        sptr &= (RING_BATCH - 1)
        movi @t1, pnet.NETD_UDP_RING_SLOT_STRIDE
        sptr *= t1
        movi @t1, pnet.NETD_UDP_RING_RX_OFF
        sptr += t1
        addr @t1, ring_va
        t1 = mem64[t1]
        sptr += t1

        // Verify slot header: sock_id==sock_b, peer_ip==127.0.0.1, peer_port==port_a, pay_len==1280
        t0:32 = mem32[sptr + pnet.NetUdpRingSlot.sock_id]
        addr @t1, sock_b
        a0:32 = mem32[t1]
        if t0:32 ~= a0:32 then
            a0 = 45
            invoke fail_exit
        end
        t0:32 = mem32[sptr + pnet.NetUdpRingSlot.peer_ip_be]
        movi @a0, pnet.NETD_UDP_LOOPBACK_IP
        if t0:32 ~= a0:32 then
            a0 = 46
            invoke fail_exit
        end
        t0 = mem16[sptr + pnet.NetUdpRingSlot.peer_port]
        addr @t1, port_a
        a0:32 = mem32[t1]
        if t0:32 ~= a0:32 then
            a0 = 47
            invoke fail_exit
        end
        t0 = mem16[sptr + pnet.NetUdpRingSlot.pay_len]
        movi @a0, RING_PAY_LEN
        if t0 ~= a0 then
            a0 = 48
            invoke fail_exit
        end

        // Verify sequence number & payload checksum
        a4 := batch
        t0 = RING_BATCH
        a4 *= t0
        a4 += idx                               // expected_seq
        t0:32 = mem32[sptr + pnet.NetUdpRingSlot.payload + 0]
        if t0:32 ~= a4:32 then
            a0 = 49
            invoke fail_exit
        end

        csum = 0
        a2 = 8
        movi @a3, RING_PAY_LEN
        while a2 <u a3 do
            t0 := sptr
            t0 += pnet.NetUdpRingSlot.payload
            t1 = mem8[t0 + a2]
            csum += t1
            a2 += 1
        end
        t0:32 = mem32[sptr + pnet.NetUdpRingSlot.payload + 4]
        if t0:32 ~= csum:32 then
            a0 = 50
            invoke fail_exit
        end

        addr @t0, rx_rd
        t1:32 = mem32[t0]
        t1 += 1
        mem32[t0] = t1:32
        idx += 1
        goto .ring_rx_loop

    .ring_rx_publish:
        if_arch x86
            sfence
        elseif_arch aarch64
            dmb ish
        end
        addr @t0, rx_rd
        t1:32 = mem32[t0]
        addr @t0, ring_va
        a0 = mem64[t0]
        mem32[a0 + pnet.NetUdpRingHdr.rx_read_idx] = t1:32

        batch += 1
        goto .ring_batch_loop

    .ring_done:
        // Unmap & close shared ring VmObj, then cleanly close both ring sockets
        a0 = sc.SYS_VM_UNMAP
        movi @a1, H_SELF_SPACE
        addr @t0, ring_va
        a2 = mem64[t0]
        movi @a3, pnet.NETD_UDP_RING_VMO_SIZE
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5

        a0 = sc.SYS_HANDLE_CLOSE
        addr @t0, ring_h
        a1 = mem64[t0]
        a2 = 0
        a3 = 0
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5

        a0 = pnet.NETD_OP_UDP_CLOSE
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_CLOSE
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 51
            invoke fail_exit
        end

        a0 = pnet.NETD_OP_UDP_CLOSE
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_b
        a4:32 = mem32[t0]
        invoke fill_req_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_CLOSE
        invoke netd_rpc
        invoke resp_status_i64
        if r0 ~= err.OK then
            a0 = 52
            invoke fail_exit
        end

        addr @a0, msg_pass
        a1 = MSG_PASS_LEN
        invoke log_write

        a0 = sc.SYS_PROC_EXIT
        a1 = 0
        a2 = 0
        a3 = 0
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5
    end

emit mem.text
emit usys.text
end
