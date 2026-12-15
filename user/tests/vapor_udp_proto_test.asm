// user/tests/vapor_udp_proto_test.asm — Standalone Dual-Arch EXE1 Reliable UDP + Storage Crash-Recovery Test
// Pre-wired handles:
//   Slot 0 = Self Proc, Slot 1 = Self VmSpace, Slot 2 = Owning Job,
//   Slot 3 = H_NETD_CTL (OBJ_CHANNEL_END to netd / vapor-exe virtual UDP fabric),
//   Slot 4 = optional H_OPT_LOG (OBJ_BYTE_STREAM),
//   Slot 5 = optional H_SIM_STORAGE (OBJ_CHANNEL_END to vapor-exe crashable virtual storage)
//
// Proves end-to-end deterministic resilience under heavy VAPOR fault injection
// (--scenario vapor/examples/sandstorm_recovery.toml or --drop-pct 25 --reorder-pct 30 --dup-pct 20 --latency-ms 10 --clock-skew-ms 50 --crash-at-write 2):
//   1. Pipelined reliable UDP (24 sequenced 64B messages, window=4) across 2 sockets using
//      SYS_CLOCK_MONOTONIC / SYS_PORT_TIMER / SYS_PORT_WAIT — survives drops, reordering,
//      duplication, latency, and clock skew cleanly; fails nonzero if delivery stalls (e.g. 100% drop).
//   2. Optional Slot 5 crash-consistency check: durable PUT+SYNC survives power-loss crash while
//      unflushed PUT is cleanly lost and subsequently recovered with PUT+SYNC+GET verification.

import "l0/types.asm" as typ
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

H_SELF_PROC     = (1 << 16) | 0
H_SELF_SPACE    = (1 << 16) | 1
H_SELF_JOB      = (1 << 16) | 2
H_NETD_CTL      = (1 << 16) | 3
H_OPT_LOG       = (1 << 16) | 4
H_SIM_STORAGE   = (1 << 16) | 5

KEY_NETD_CTL    = 1
KEY_STORAGE     = 2
KEY_RETRY_TIMER = 10

RUDP_MAGIC      = 0x50445552                // "RUDP"
RUDP_KIND_DATA  = 1
RUDP_KIND_ACK   = 2
RUDP_PKT_BYTES  = 64
TOTAL_MSGS      = 24
ALL_MASK        = 0x00FFFFFF                // bits 0..23
WINDOW_SIZE     = 4
RETRY_NS        = 15000000                  // 15 ms virtual retransmit tick
MAX_ROUNDS      = 240

// Virtual Storage Wire Protocol (Slot 5 H_SIM_STORAGE)
VSTOR_MAGIC     = 0x52545356                // "VSTR"
VSTOR_OP_PUT    = 1
VSTOR_OP_GET    = 2
VSTOR_OP_SYNC   = 3
VSTOR_OP_CRASH  = 4
VSTOR_REQ_SIZE  = 16
VSTOR_RESP_SIZE = 24
STOR_VAL_LEN    = 16

MSG_PASS_LEN    = 75
MSG_FAIL_LEN    = 33

region rodata, alloc, align=8
    msg_pass:     byte "[VAPOR_UDP_PROTO_TEST] PASS (24-msg reliable UDP + storage crash-recovery)\n"
    msg_fail:     byte "[VAPOR_UDP_PROTO_TEST] FAIL step="
    val_durable:  byte "vapor-durablev1", 0
    val_unflush:  byte "vapor-unflushed", 0
    val_recover:  byte "vapor-recovered", 0
end

region bss, write, nobits, align=16
    port_h:       reserve u64
    log_h:        reserve u64
    stor_h:       reserve u64
    req_seq:      reserve u32
    stor_seq:     reserve u32
    prev_mono_ns: reserve u64
    ev_buf:       reserve u8[ipc.PortEvent.SIZE]
    chan_desc:    reserve u8[ipc.ChanMsgDesc.SIZE]
    tx_buf:       reserve u8[512]
    rx_buf:       reserve u8[512]
    rx_hnds:      reserve u64[8]
    pkt_buf:      reserve u8[RUDP_PKT_BYTES]
    sock_a:       reserve u32
    port_a:       reserve u32
    sock_b:       reserve u32
    port_b:       reserve u32
    rx_mask:      reserve u32
    ack_mask:     reserve u32
    fail_buf:     reserve u8[8]
end

region text, exec, align=16

    // log_write(arg0=ptr, arg1=len)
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

    // fill_netd_hdr(arg0=op, arg1=port, arg2=flags, arg3=ipv4_be, arg4=arg0) -> ret0=req_id
    align 4
    fill_netd_hdr:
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

    // chan_rpc(arg0=chan_h, arg1=tx_len) -> ret0=rx_bytes
    align 4
    chan_rpc:
        do
            let ch_h @ abi.s0, tlen @ abi.s1, rbytes @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                ch_h := a0
                tlen := a1

            .cr_send:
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
                a1 := ch_h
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
                        goto .cr_send
                    end
                    a0 = 90
                    invoke fail_exit
                end

            .cr_recv:
                addr @a2, chan_desc
                addr @t0, rx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                addr @t0, rx_hnds
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t0
                movi @t1, 512
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 8
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                a1 := ch_h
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
                        goto .cr_recv
                    end
                    a0 = 91
                    invoke fail_exit
                end

                rbytes := r0
                movi @t0, 0xffffffff
                rbytes &= t0
                r0 := rbytes
            end
            ret
        end

    // netd_rpc(arg0=tx_len, arg1=expected_op, arg2=expected_req_id) -> ret0=rx_bytes
    align 4
    netd_rpc:
        do
            let eop @ abi.s0, erid @ abi.s1, rbytes @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                eop := a1
                erid := a2
                a1 := a0
                movi @a0, H_NETD_CTL
                invoke chan_rpc
                rbytes := r0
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
                t1 = mem16[t0 + pnet.NetRespHdr.op]
                if t1 ~= eop then
                    a0 = 94
                    invoke fail_exit
                end
                t1:32 = mem32[t0 + pnet.NetRespHdr.req_id]
                if t1:32 ~= erid:32 then
                    a0 = 95
                    invoke fail_exit
                end
                r0 := rbytes
            end
            ret
        end

    // rx_status_i64() -> ret0 = sign-extended i32 status at rx_buf+0x0C (same offset in NetRespHdr & VstorRespHdr!)
    align 4
    rx_status_i64:
        do
            let r0 @ abi.ret0, t0 @ abi.t0
            addr @t0, rx_buf
            r0:32 = mem32[t0 + 12]
            r0 <<= 32
            if_arch x86
                sar @r0, 32
            elseif_arch aarch64
                asr @r0, @r0, 32
            end
            ret
        end

    // rudp_pattern_byte(arg0=seq, arg1=idx) -> ret0 = ((seq * 17 + idx * 29 + 11) & 0xFF)
    align 4
    rudp_pattern_byte:
        do
            let s @ abi.arg0, i @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0
            r0 := s
            t0 = 17
            r0 *= t0
            t0 := i
            i = 29
            t0 *= i
            r0 += t0
            r0 += 11
            r0 &= 0xff
            ret
        end

    // build_rudp_pkt(arg0=kind, arg1=seq) -> fills pkt_buf[0..64) with magic, kind, seq, checksum, payload
    align 4
    build_rudp_pkt:
        do
            let kind_s @ abi.s0, seq_s @ abi.s1, idx @ abi.s2, csum @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                kind_s := a0
                seq_s := a1
                addr @t0, pkt_buf
                movi @t1, RUDP_MAGIC
                mem32[t0 + 0] = t1:32
                mem32[t0 + 4] = kind_s:32
                mem32[t0 + 8] = seq_s:32

                // checksum = seq*31 + kind*7 + sum(payload[0..48))
                csum := seq_s
                t1 = 31
                csum *= t1
                t0 := kind_s
                t1 = 7
                t0 *= t1
                csum += t0

                idx = 0
                while idx <u 48 do
                    a0 := seq_s
                    a1 := idx
                    invoke rudp_pattern_byte
                    addr @t0, pkt_buf
                    t0 += 16
                    mem8[t0 + idx] = r0
                    csum += r0
                    idx += 1
                end
                addr @t0, pkt_buf
                mem32[t0 + 12] = csum:32
            end
            ret
        end

    // verify_rudp_pkt(arg0=pkt_ptr, arg1=expected_kind) -> (ret0=1_ok/0_bad, ret1=seq)
    align 4
    verify_rudp_pkt:
        do
            let ptr @ abi.s0, ekind @ abi.s1, seq_s @ abi.s2, idx @ abi.s3, csum @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                ptr := a0
                ekind := a1

                t0:32 = mem32[ptr + 0]
                movi @t1, RUDP_MAGIC
                if t0:32 ~= t1:32 then
                    r0 = 0
                    r1 = 0
                    goto .vp_done
                end
                t0:32 = mem32[ptr + 4]
                if t0:32 ~= ekind:32 then
                    r0 = 0
                    r1 = 0
                    goto .vp_done
                end
                seq_s:32 = mem32[ptr + 8]
                if seq_s >=u TOTAL_MSGS then
                    r0 = 0
                    r1 = 0
                    goto .vp_done
                end

                csum := seq_s
                t1 = 31
                csum *= t1
                t0 := ekind
                t1 = 7
                t0 *= t1
                csum += t0

                idx = 0
                while idx <u 48 do
                    a0 := seq_s
                    a1 := idx
                    invoke rudp_pattern_byte
                    t0 := ptr
                    t0 += 16
                    t1 = mem8[t0 + idx]
                    if t1 ~= r0 then
                        r0 = 0
                        r1 = 0
                        goto .vp_done
                    end
                    csum += t1
                    idx += 1
                end
                t0:32 = mem32[ptr + 12]
                if t0:32 ~= csum:32 then
                    r0 = 0
                    r1 = 0
                    goto .vp_done
                end
                r0 = 1
                r1 := seq_s
            .vp_done:
            end
            ret
        end

    // vstor_rpc(arg0=op, arg1=key_id, arg2=val_ptr_or_0, arg3=val_len) -> ret0=rx_bytes
    align 4
    vstor_rpc:
        do
            let op_s @ abi.s0, rid_s @ abi.s1, vlen_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                op_s := a0
                vlen_s := a3

                addr @t0, tx_buf
                movi @t1, VSTOR_MAGIC
                mem32[t0 + 0] = t1:32
                mem16[t0 + 4] = a0
                t1 = 0
                mem16[t0 + 6] = t1
                mem32[t0 + 12] = a1:32

                addr @t1, stor_seq
                rid_s:32 = mem32[t1]
                rid_s += 1
                mem32[t1] = rid_s:32
                mem32[t0 + 8] = rid_s:32

                if vlen_s >u 0 then
                    a0 := t0
                    a0 += VSTOR_REQ_SIZE
                    a1 := a2
                    a2 := vlen_s
                    invoke mem.copy
                end

                addr @t0, stor_h
                a0 = mem64[t0]
                a1 = VSTOR_REQ_SIZE
                a1 += vlen_s
                invoke chan_rpc

                if r0 <u VSTOR_RESP_SIZE then
                    a0 = 60
                    invoke fail_exit
                end
                addr @t0, rx_buf
                t1:32 = mem32[t0 + 0]
                movi @a0, VSTOR_MAGIC
                if t1:32 ~= a0:32 then
                    a0 = 61
                    invoke fail_exit
                end
                t1 = mem16[t0 + 4]
                if t1 ~= op_s then
                    a0 = 61
                    invoke fail_exit
                end
                t1:32 = mem32[t0 + 8]
                if t1:32 ~= rid_s:32 then
                    a0 = 61
                    invoke fail_exit
                end
            end
            ret
        end

    // bit_mask_u32(arg0=bit_idx 0..31) -> ret0 = (1 << bit_idx)
    align 4
    bit_mask_u32:
        if_arch x86
            mov ecx, edi
            mov eax, 1
            shl eax, cl
            ret
        elseif_arch aarch64
            mov w9, 1
            lsl w0, w9, w0
            ret
        end

    // verify_rx_bytes(arg0=expected_ptr, arg1=len) -> ret0=1_eq/0_diff (compares rx_buf+24[0..len))
    align 4
    verify_rx_bytes:
        do
            let exp @ abi.arg0, len @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1, a2 @ abi.arg2
            a2 = 0
            while a2 <u len do
                addr @t0, rx_buf
                t0 += VSTOR_RESP_SIZE
                t0 = mem8[t0 + a2]
                t1 = mem8[exp + a2]
                if t0 ~= t1 then
                    r0 = 0
                    ret
                end
                a2 += 1
            end
            r0 = 1
            ret
        end

_start:
    do
        let round @ abi.s0, seq @ abi.s1, sent_win @ abi.s2, tmp_s @ abi.s3, bit_s @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        // 0a. Probe optional Slot 4 log ByteStream & Slot 5 virtual storage ChannelEnd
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

        a0 = sc.SYS_HANDLE_INSPECT
        movi @a1, H_SIM_STORAGE
        a2 = 0
        a3 = 0
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5
        if r1 == err.OK then
            t0 := r0
            t0 &= 0xffff
            if t0 == typ.OBJ_CHANNEL_END then
                addr @t0, stor_h
                movi @t1, H_SIM_STORAGE
                mem64[t0] = t1
            end
        end

        // 0b. Create Port & bind H_NETD_CTL (+ optional H_SIM_STORAGE)
        a0 = sc.SYS_PORT_CREATE
        movi @a1, H_SELF_JOB
        a2 = 16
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

        addr @t0, stor_h
        t1 = mem64[t0]
        if t1 ~= 0 then
            a0 = sc.SYS_PORT_BIND
            addr @t0, port_h
            a1 = mem64[t0]
            a2 := t1
            a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
            a4 = KEY_STORAGE
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                a0 = 3
                invoke fail_exit
            end
        end

        // =====================================================================
        // PHASE 1: NETD_OP_STATUS + Bind 2 UDP Sockets + Reliable Pipelined UDP
        // =====================================================================

        a0 = pnet.NETD_OP_STATUS
        a1 = 0
        a2 = 0
        a3 = 0
        a4 = 0
        invoke fill_netd_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_STATUS
        invoke netd_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 4
            invoke fail_exit
        end
        addr @t0, rx_buf
        t1 = mem8[t0 + pnet.NetRespHdr.SIZE + pnet.NetStatusPayload.link_up]
        if t1 ~= 1 then
            a0 = 5
            invoke fail_exit
        end

        // Bind Socket A on 127.0.0.1:0
        a0 = pnet.NETD_OP_UDP_BIND
        a1 = 0
        a2 = 0
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        a4 = 0
        invoke fill_netd_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_BIND
        invoke netd_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 6
            invoke fail_exit
        end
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

        // Bind Socket B on 127.0.0.1:0
        a0 = pnet.NETD_OP_UDP_BIND
        a1 = 0
        a2 = 0
        movi @a3, pnet.NETD_UDP_LOOPBACK_IP
        a4 = 0
        invoke fill_netd_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_BIND
        invoke netd_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 7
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

        // Initialize bitmaps & monotonic clock tracker
        t0 = 0
        addr @t1, rx_mask
        mem32[t1] = t0:32
        addr @t1, ack_mask
        mem32[t1] = t0:32
        invoke usys.u_clock_monotonic
        addr @t0, prev_mono_ns
        mem64[t0] = r0

        round = 0
    .proto_loop:
        if round >=u MAX_ROUNDS then
            a0 = 40
            invoke fail_exit
        end

        // 1. Transmit up to WINDOW_SIZE=4 unacked DATA packets from Socket A -> Socket B
        sent_win = 0
        seq = 0
        while seq <u TOTAL_MSGS do
            if sent_win >=u WINDOW_SIZE then
                break
            end
            a0 := seq
            invoke bit_mask_u32
            bit_s := r0
            addr @t0, ack_mask
            t1:32 = mem32[t0]
            t1 &= bit_s
            if t1 == 0 then
                a0 = RUDP_KIND_DATA
                a1 := seq
                invoke build_rudp_pkt

                a0 = pnet.NETD_OP_UDP_SENDTO
                addr @t0, port_b
                a1:32 = mem32[t0]
                a2 = 0
                movi @a3, pnet.NETD_UDP_LOOPBACK_IP
                addr @t0, sock_a
                a4:32 = mem32[t0]
                invoke fill_netd_hdr
                tmp_s := r0

                addr @a0, tx_buf
                a0 += pnet.NetReqHdr.SIZE
                addr @a1, pkt_buf
                a2 = RUDP_PKT_BYTES
                invoke mem.copy

                a0 = pnet.NetReqHdr.SIZE + RUDP_PKT_BYTES
                a1 = pnet.NETD_OP_UDP_SENDTO
                a2 := tmp_s
                invoke netd_rpc
                invoke rx_status_i64
                if r0 ~= err.OK then
                    a0 = 10
                    invoke fail_exit
                end
                sent_win += 1
            end
            seq += 1
        end

        // 2. Drain Socket B (Server): receive DATA non-blocking, mark rx_mask, reply ACK!
    .drain_b:
        a0 = pnet.NETD_OP_UDP_RECVFROM
        a1 = 0
        a2 = pnet.NETD_UDP_FLAG_NONBLOCK
        a3 = 0
        addr @t0, sock_b
        a4:32 = mem32[t0]
        invoke fill_netd_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_RECVFROM
        invoke netd_rpc
        tmp_s := r0
        invoke rx_status_i64
        t0 = err.ERR_AGAIN
        if r0 == t0 then
            goto .drain_a
        end
        if r0 ~= err.OK then
            a0 = 11
            invoke fail_exit
        end
        if tmp_s ~= pnet.NetRespHdr.SIZE + RUDP_PKT_BYTES then
            a0 = 12
            invoke fail_exit
        end

        // Verify DATA packet & checksum
        addr @a0, rx_buf
        a0 += pnet.NetRespHdr.SIZE
        a1 = RUDP_KIND_DATA
        invoke verify_rudp_pkt
        if r0 ~= 1 then
            a0 = 13
            invoke fail_exit
        end
        seq := r1

        // Mark rx_mask |= (1 << seq) (idempotent on duplicates & out-of-order!)
        a0 := seq
        invoke bit_mask_u32
        bit_s := r0
        addr @t0, rx_mask
        t1:32 = mem32[t0]
        t1 |= bit_s
        mem32[t0] = t1:32

        // Extract src (ip, port) from rx_buf.aux0 & echo ACK back!
        addr @t0, rx_buf
        tmp_s = mem64[t0 + pnet.NetRespHdr.aux0]

        a0 = RUDP_KIND_ACK
        a1 := seq
        invoke build_rudp_pkt

        a0 = pnet.NETD_OP_UDP_SENDTO
        a1 := tmp_s
        a1 >>= 32                               // src_port
        a2 = 0
        a3 := tmp_s                             // src_ip_be (low 32 bits)
        addr @t0, sock_b
        a4:32 = mem32[t0]
        invoke fill_netd_hdr
        tmp_s := r0

        addr @a0, tx_buf
        a0 += pnet.NetReqHdr.SIZE
        addr @a1, pkt_buf
        a2 = RUDP_PKT_BYTES
        invoke mem.copy

        a0 = pnet.NetReqHdr.SIZE + RUDP_PKT_BYTES
        a1 = pnet.NETD_OP_UDP_SENDTO
        a2 := tmp_s
        invoke netd_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 14
            invoke fail_exit
        end
        goto .drain_b

        // 3. Drain Socket A (Client): receive ACK non-blocking, mark ack_mask!
    .drain_a:
        a0 = pnet.NETD_OP_UDP_RECVFROM
        a1 = 0
        a2 = pnet.NETD_UDP_FLAG_NONBLOCK
        a3 = 0
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_netd_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_RECVFROM
        invoke netd_rpc
        tmp_s := r0
        invoke rx_status_i64
        t0 = err.ERR_AGAIN
        if r0 == t0 then
            goto .check_done
        end
        if r0 ~= err.OK then
            a0 = 15
            invoke fail_exit
        end
        if tmp_s ~= pnet.NetRespHdr.SIZE + RUDP_PKT_BYTES then
            a0 = 16
            invoke fail_exit
        end
        addr @a0, rx_buf
        a0 += pnet.NetRespHdr.SIZE
        a1 = RUDP_KIND_ACK
        invoke verify_rudp_pkt
        if r0 ~= 1 then
            a0 = 17
            invoke fail_exit
        end
        seq := r1
        a0 := seq
        invoke bit_mask_u32
        bit_s := r0
        addr @t0, ack_mask
        t1:32 = mem32[t0]
        t1 |= bit_s
        mem32[t0] = t1:32
        goto .drain_a

    .check_done:
        movi @t1, ALL_MASK
        addr @t0, rx_mask
        a0:32 = mem32[t0]
        addr @t0, ack_mask
        a1:32 = mem32[t0]
        if a0:32 == t1:32 then
            if a1:32 == t1:32 then
                goto .proto_ok
            end
        end

        // 4. Arm deterministic 15 ms retry timer & wait via SYS_PORT_WAIT!
        invoke usys.u_clock_monotonic
        addr @t0, prev_mono_ns
        t1 = mem64[t0]
        if r0 <u t1 then
            a0 = 18                             // monotonic clock went backward!
            invoke fail_exit
        end
        mem64[t0] = r0

        a2 := r0
        movi @t0, RETRY_NS
        a2 += t0                                // deadline = now + 15ms
        a0 = sc.SYS_PORT_TIMER
        addr @t0, port_h
        a1 = mem64[t0]
        a3 = KEY_RETRY_TIMER
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5
        if r1 ~= err.OK then
            a0 = 19
            invoke fail_exit
        end

    .wait_timer:
        a0 = sc.SYS_PORT_WAIT
        addr @t0, port_h
        a1 = mem64[t0]
        addr @a2, ev_buf
        a3 = 1
        a4 = 0
        a5 = 0
        invoke usys.u_syscall5
        if r1 ~= err.OK then
            a0 = 20
            invoke fail_exit
        end
        addr @t0, ev_buf
        t1 = mem16[t0 + ipc.PortEvent.kind]
        if t1 ~= ipc.PORT_EV_TIMER then
            goto .wait_timer
        end

        round += 1
        goto .proto_loop

    .proto_ok:
        // Close sockets A and B cleanly
        a0 = pnet.NETD_OP_UDP_CLOSE
        a1 = 0
        a2 = 0
        a3 = 0
        addr @t0, sock_a
        a4:32 = mem32[t0]
        invoke fill_netd_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_CLOSE
        invoke netd_rpc
        invoke rx_status_i64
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
        invoke fill_netd_hdr
        a2 := r0
        a0 = pnet.NetReqHdr.SIZE
        a1 = pnet.NETD_OP_UDP_CLOSE
        invoke netd_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 22
            invoke fail_exit
        end

        // =====================================================================
        // PHASE 2: Optional Slot 5 Virtual Storage Crash-Recovery Verification
        // =====================================================================
        addr @t0, stor_h
        t1 = mem64[t0]
        if t1 == 0 then
            goto .all_pass
        end

        // 2a. Write key=1 ("vapor-durablev1") & SYNC to durable snapshot
        a0 = VSTOR_OP_PUT
        a1 = 1
        addr @a2, val_durable
        a3 = STOR_VAL_LEN
        invoke vstor_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 62
            invoke fail_exit
        end

        a0 = VSTOR_OP_SYNC
        a1 = 0
        a2 = 0
        a3 = 0
        invoke vstor_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 63
            invoke fail_exit
        end

        // 2b. Write key=2 ("vapor-unflushed") WITHOUT SYNC, then trigger/observe crash!
        a0 = VSTOR_OP_PUT
        a1 = 2
        addr @a2, val_unflush
        a3 = STOR_VAL_LEN
        invoke vstor_rpc
        invoke rx_status_i64
        if r0 == err.OK then
            // No --crash-at-write 2 fired -> invoke explicit VSTOR_OP_CRASH to verify rollback!
            a0 = VSTOR_OP_CRASH
            a1 = 0
            a2 = 0
            a3 = 0
            invoke vstor_rpc
            invoke rx_status_i64
            if r0 ~= err.OK then
                a0 = 64
                invoke fail_exit
            end
        else
            t0 = err.ERR_IO
            if r0 ~= t0 then
                a0 = 65
                invoke fail_exit
            end
        end

        // 2c. Post-crash verification: key=1 MUST survive intact, key=2 MUST be ERR_NOT_FOUND!
        a0 = VSTOR_OP_GET
        a1 = 1
        a2 = 0
        a3 = 0
        invoke vstor_rpc
        if r0 ~= VSTOR_RESP_SIZE + STOR_VAL_LEN then
            a0 = 66
            invoke fail_exit
        end
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 67
            invoke fail_exit
        end
        addr @a0, val_durable
        a1 = STOR_VAL_LEN
        invoke verify_rx_bytes
        if r0 ~= 1 then
            a0 = 68
            invoke fail_exit
        end

        a0 = VSTOR_OP_GET
        a1 = 2
        a2 = 0
        a3 = 0
        invoke vstor_rpc
        invoke rx_status_i64
        t0 = err.ERR_NOT_FOUND
        if r0 ~= t0 then
            a0 = 69
            invoke fail_exit
        end

        // 2d. Recovery replay: rewrite key=2 ("vapor-recovered"), SYNC, and verify GET!
        a0 = VSTOR_OP_PUT
        a1 = 2
        addr @a2, val_recover
        a3 = STOR_VAL_LEN
        invoke vstor_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            t0 = err.ERR_IO
            if r0 ~= t0 then
                a0 = 70
                invoke fail_exit
            end
            // Retry once if --crash-at-write 3 fired
            a0 = VSTOR_OP_PUT
            a1 = 2
            addr @a2, val_recover
            a3 = STOR_VAL_LEN
            invoke vstor_rpc
            invoke rx_status_i64
            if r0 ~= err.OK then
                a0 = 70
                invoke fail_exit
            end
        end

        a0 = VSTOR_OP_SYNC
        a1 = 0
        a2 = 0
        a3 = 0
        invoke vstor_rpc
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 71
            invoke fail_exit
        end

        a0 = VSTOR_OP_GET
        a1 = 2
        a2 = 0
        a3 = 0
        invoke vstor_rpc
        if r0 ~= VSTOR_RESP_SIZE + STOR_VAL_LEN then
            a0 = 72
            invoke fail_exit
        end
        invoke rx_status_i64
        if r0 ~= err.OK then
            a0 = 73
            invoke fail_exit
        end
        addr @a0, val_recover
        a1 = STOR_VAL_LEN
        invoke verify_rx_bytes
        if r0 ~= 1 then
            a0 = 74
            invoke fail_exit
        end

    .all_pass:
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
