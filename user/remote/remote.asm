// user/remote/remote.asm — Isolated Dual-Arch RDES1 Remote Desktop & Control Service (remote.exe)
// Pure portable dual-arch Kyogre assembly (sysv_x64 + aapcs64), 0 RWX, 0% idle CPU, zero heap.
//
// Strict Least-Privilege Handle Slot Contract (granted by emerald.exe):
//   Slot 0 = Self Proc, Slot 1 = Self VmSpace, Slot 2 = Owning Job,
//   Slot 3 = H_REMOTE_PORY (OBJ_CHANNEL_END to porygon.exe),
//   Slot 4 = H_REMOTE_NET  (CLI_FLAG_CAN_LISTEN OBJ_CHANNEL_END to network.exe),
//   Slot 5 = H_REMOTE_CFG  (sealed RO VmObj containing proto.RemoteConfigVmo).

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/ipc_types.asm" as ipc
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "std/crypto/fe25519.asm" as fe
import "std/crypto/x25519.asm" as x25519
import "std/crypto/sha256.asm" as sha
import "std/crypto/chacha20_poly1305.asm" as cc
import "std/crypto/noise.asm" as noise
import "std/gfx/qoi.asm" as qoi
import "std/compress/lz4.asm" as lz4
import "user/lib/system_calls.asm" as usys
import "user/lib/network_messages.asm" as pnet
import "user/lib/emerald/protocol.asm" as proto
import "user/remote/rdes_proto.asm" as rdes
import "user/remote/rdes_core.asm" as core

export _start

// ---- Deterministic Capability Handle Slots ----
H_SELF_PROC         = (1 << 16) | 0
H_SELF_SPACE        = (1 << 16) | 1
H_SELF_JOB          = (1 << 16) | 2
H_REMOTE_PORY       = (1 << 16) | 3
H_REMOTE_NET        = (1 << 16) | 4
H_REMOTE_CFG        = (1 << 16) | 5

// ---- Port Event Keys ----
KEY_PORYGON         = 10
KEY_NET             = 20
KEY_STREAM          = 30
KEY_HS_TIMER        = 40
KEY_ACCEPT_RETRY    = 41
KEY_PORY_ACK_RETRY  = 42

// ---- Client Connection State Machine ----
CLI_ST_NONE         = 0
CLI_ST_HS_HDR       = 1
CLI_ST_HS_MSG1      = 2
CLI_ST_HS_XX_LEN    = 3
CLI_ST_HS_XX_MSG3   = 4
CLI_ST_AUTH_LEN     = 5
CLI_ST_AUTH_BODY    = 6

// ---- Fixed Buffer Capacities (Zero Heap, Fits 32 MiB Job Quota) ----
TX_RING_CAP         = 1048576               // 1 MiB non-blocking stream TX ring (tile-paced backpressure)
TX_FRAME_LOW_WATER  = 262144                // 256 KiB low-water threshold for pumping tiles (>= 512 KiB ctrl headroom)
TILE_RGBA_CAP       = 262144                // 256x256 * 4
TILE_ENC_CAP        = 266240                // 16B RdesTileHdr + 256 KiB + headroom
MAX_SCANOUT_BYTES   = 67108864              // 64 MiB safety ceiling
HS_TIMEOUT_NS       = 3000000000            // 3s handshake deadline

// ============================================================================
// Contracts (Machine-Checked on sysv_x64 + aapcs64)
// ============================================================================

contract send_pory_bytes
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

contract send_pory_header
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 160
    stack_net 0
end

contract send_netd_req
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract post_net_accept
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract cancel_hs_timer
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

contract stream_update_bind
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract pory_ack_one
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 320
    stack_net 0
end

contract flush_pory_acks
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract flush_tx
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 4608
    stack_net 0
end

contract queue_tx
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract disconnect_client
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract send_sealed_frame
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 2048
    stack_net 0
end

contract send_server_hello
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 2176
    stack_net 0
end

contract coalesce_damage
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 448
    stack_net 0
end

contract start_frame_tx
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 2816
    stack_net 0
end

contract drive_frame_tx
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 4096
    stack_net 0
end

contract complete_auth_handshake
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 4608
    stack_net 0
end

contract dispatch_client_frame
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 4608
    stack_net 0
end

contract handle_stream_readable
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 5120
    stack_net 0
end

contract handle_net_messages
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract handle_porygon_messages
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 4608
    stack_net 0
end

contract _start
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 6144
    stack_net 0
end

// ============================================================================
// Implementation
// ============================================================================

region text, align=16

    // send_pory_bytes(a0=ptr, a1=len) -> ret0=err_code
    align 4
    send_pory_bytes:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, locals(desc: u8[ipc.ChanMsgDesc.SIZE]), align 16
                addr_stack @t0, frame.desc
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = a0
                a0 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = a1:32
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = a0:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = a0:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = a0:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_REMOTE_PORY
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                r0 := r1
            end
            ret
        end

    // send_pory_header(a0=kind, a1=serial, a2=aux) -> ret0=err_code
    align 4
    send_pory_header:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, locals(hdr: u8[proto.Header.SIZE]), align 16
                addr_stack @t0, frame.hdr
                mem16[t0 + proto.Header.kind] = a0
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.Header.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem32[t0 + proto.Header.serial] = a1:32
                mem32[t0 + proto.Header.aux] = a2:32

                addr_stack @a0, frame.hdr
                a1 = proto.Header.SIZE
                invoke send_pory_bytes
            end
            ret
        end

    // send_netd_req(a0=op, a1=port, a2=arg0) -> ret0=req_id (0 on fail)
    align 4
    send_netd_req:
        do
            let rid @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, locals(req: u8[pnet.NetReqHdr.SIZE], desc: u8[ipc.ChanMsgDesc.SIZE]), align 16
                addr @t0, net_req_seq
                rid:32 = mem32[t0]
                rid += 1
                if rid == 0 then
                    rid = 1
                end
                mem32[t0] = rid:32

                addr_stack @t0, frame.req
                movi @t1, pnet.NETD_PROTO_MAGIC
                mem32[t0 + pnet.NetReqHdr.magic] = t1:32
                t1 = pnet.NETD_PROTO_VERSION
                mem16[t0 + pnet.NetReqHdr.version] = t1
                mem16[t0 + pnet.NetReqHdr.op] = a0
                mem32[t0 + pnet.NetReqHdr.req_id] = rid:32
                mem16[t0 + pnet.NetReqHdr.port] = a1
                t1 = 0
                mem16[t0 + pnet.NetReqHdr.flags] = t1
                mem32[t0 + pnet.NetReqHdr.ipv4_be] = t1:32
                mem32[t0 + pnet.NetReqHdr.arg0] = a2:32

                addr_stack @t1, frame.desc
                mem64[t1 + ipc.ChanMsgDesc.bytes_ptr] = t0
                a0 = 0
                mem64[t1 + ipc.ChanMsgDesc.handles_ptr] = a0
                a0 = pnet.NetReqHdr.SIZE
                mem32[t1 + ipc.ChanMsgDesc.bytes_len] = a0:32
                a0 = 0
                mem32[t1 + ipc.ChanMsgDesc.handles_len] = a0:32
                mem32[t1 + ipc.ChanMsgDesc.flags] = a0:32
                mem32[t1 + ipc.ChanMsgDesc.pad] = a0:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_REMOTE_NET
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    r0 := rid
                else
                    r0 = 0
                end
            end
            ret
        end

    // post_net_accept() — posts NETD_OP_ACCEPT when listener is active and no client/accept is pending;
    // arms one-shot 16 ms KEY_ACCEPT_RETRY timer if H_REMOTE_NET transiently returns ERR_AGAIN (0% idle CPU).
    align 4
    post_net_accept:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, listener_ready
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    goto .done
                end
                addr @t0, accept_pending
                t1:32 = mem32[t0]
                if t1:32 ~= 0 then
                    goto .done
                end
                addr @t0, cli_stream_h
                t1 = mem64[t0]
                if t1 ~= 0 then
                    goto .done
                end

                a0 = pnet.NETD_OP_ACCEPT
                a1 = 0
                addr @t0, listener_idx
                a2:32 = mem32[t0]
                invoke send_netd_req
                if r0 ~= 0 then
                    addr @t0, accept_pending
                    t1 = 1
                    mem32[t0] = t1:32
                    addr @t0, accept_retry_armed
                    t1 = 0
                    mem32[t0] = t1:32
                else
                    addr @t0, accept_retry_armed
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        invoke usys.u_clock_monotonic
                        movi @t1, 16000000
                        a2 := r0
                        a2 += t1
                        a0 = sc.SYS_PORT_TIMER
                        addr @t0, port_h
                        a1 = mem64[t0]
                        movi @a3, KEY_ACCEPT_RETRY
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 == err.OK then
                            addr @t0, accept_retry_armed
                            t1 = 1
                            mem32[t0] = t1:32
                        end
                    end
                end
            .done:
            end
            ret
        end

    // cancel_hs_timer() — cancels active 3s handshake timer if armed
    align 4
    cancel_hs_timer:
        do
            let rid @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                addr @t0, hs_timer_req_id
                rid = mem64[t0]
                if rid ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    a0 = sc.SYS_PORT_CANCEL
                    addr @t0, port_h
                    a1 = mem64[t0]
                    a2 := rid
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            end
            ret
        end

    // stream_update_bind(a0=want_wr: 0|1) — toggles SIG_WRITABLE on cli_stream_h only when state changes
    align 4
    stream_update_bind:
        do
            let want @ abi.s0, sh @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                want := a0
                addr @t0, cli_stream_h
                sh = mem64[t0]
                if sh == 0 then
                    goto .done
                end
                addr @t0, stream_watch_wr
                t1:32 = mem32[t0]
                if t1:32 == want:32 then
                    goto .done
                end
                mem32[t0] = want:32

                // Unbind then rebind with updated signal mask
                a0 = sc.SYS_PORT_BIND
                addr @t0, port_h
                a1 = mem64[t0]
                a2 := sh
                a3 = 0
                movi @a4, KEY_STREAM
                a5 = ipc.PORT_BIND_UNBIND
                invoke usys.u_syscall5

                a0 = sc.SYS_PORT_BIND
                addr @t0, port_h
                a1 = mem64[t0]
                a2 := sh
                if want ~= 0 then
                    a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                else
                    a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                end
                movi @a4, KEY_STREAM
                a5 = 0
                invoke usys.u_syscall5
            .done:
            end
            ret
        end

    // flush_pory_acks() — retries deferred REMOTE_FRAME_ACKs after transient ERR_AGAIN (100% credit conservation, 0% idle CPU)
    align 4
    flush_pory_acks:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
            .loop:
                addr @t0, pory_ack_pending
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    goto .done
                end
                addr @t0, pory_ack_seq
                a1:32 = mem32[t0]
                a0 = proto.REMOTE_FRAME_ACK
                a2 = 0
                invoke send_pory_header
                if r0 == err.OK then
                    addr @t0, pory_ack_pending
                    t1:32 = mem32[t0]
                    if t1:32 >u 0 then
                        t1 -= 1
                        mem32[t0] = t1:32
                    end
                    addr @t0, pory_unacked
                    t1:32 = mem32[t0]
                    if t1:32 >u 0 then
                        t1 -= 1
                        mem32[t0] = t1:32
                    end
                    goto .loop
                end
                // Channel still backpressured: arm one-shot 16 ms KEY_PORY_ACK_RETRY timer if not armed
                addr @t0, pory_ack_retry_armed
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    invoke usys.u_clock_monotonic
                    movi @t1, 16000000
                    a2 := r0
                    a2 += t1
                    a0 = sc.SYS_PORT_TIMER
                    addr @t0, port_h
                    a1 = mem64[t0]
                    movi @a3, KEY_PORY_ACK_RETRY
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        addr @t0, pory_ack_retry_armed
                        t1 = 1
                        mem32[t0] = t1:32
                    end
                end
            .done:
            end
            ret
        end

    // pory_ack_one(a0=seq) — reliably sends REMOTE_FRAME_ACK to Porygon (retries via one-shot timer on ERR_AGAIN!)
    align 4
    pory_ack_one:
        do
            let a0 @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, pory_ack_seq
                mem32[t0] = a0:32
                addr @t0, pory_ack_pending
                t1:32 = mem32[t0]
                t1 += 1
                mem32[t0] = t1:32
                invoke flush_pory_acks
            end
            ret
        end

    // flush_tx() — drains pending TX ring into cli_stream_h, then resumes tile-paced frame TX if below low-water
    align 4
    flush_tx:
        do
            let sh @ abi.s0, head @ abi.s1, rem @ abi.s2, chunk @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                addr @t0, cli_stream_h
                sh = mem64[t0]
                if sh == 0 then
                    goto .done
                end
            .loop:
                addr @t0, tx_len
                rem:32 = mem32[t0]
                if rem == 0 then
                    goto .after_drain
                end
                addr @t0, tx_head
                head:32 = mem32[t0]
                movi @t1, TX_RING_CAP
                chunk := t1
                chunk -= head
                if rem <u chunk then
                    chunk := rem
                end

                a0 = sc.SYS_STREAM_WRITE
                a1 := sh
                addr @a2, tx_ring_buf
                a2 += head
                a3 := chunk
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    if r0 == 0 then
                        goto .after_drain
                    end
                    head += r0
                    movi @t1, TX_RING_CAP
                    if head >=u t1 then
                        head -= t1
                    end
                    rem -= r0
                    addr @t0, tx_head
                    mem32[t0] = head:32
                    addr @t0, tx_len
                    mem32[t0] = rem:32
                    goto .loop
                end
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    goto .after_drain
                end
                // Fatal stream error -> disconnect
                invoke disconnect_client
                goto .done

            .after_drain:
                // Resume incremental tile TX / promote coalesced frame if below low-water
                addr @t0, cli_state
                t1:32 = mem32[t0]
                if t1:32 >=u CLI_ST_AUTH_LEN then
                    addr @t0, tx_len
                    t1:32 = mem32[t0]
                    movi @a0, TX_FRAME_LOW_WATER
                    if t1:32 <=u a0:32 then
                        invoke drive_frame_tx
                    end
                end
                // Keep SIG_WRITABLE armed iff tx_len > 0 (0% idle CPU when empty!)
                addr @t0, cli_stream_h
                t1 = mem64[t0]
                if t1 ~= 0 then
                    addr @t0, tx_len
                    t1:32 = mem32[t0]
                    if t1:32 ~= 0 then
                        a0 = 1
                    else
                        a0 = 0
                    end
                    invoke stream_update_bind
                end
            .done:
            end
            ret
        end

    // queue_tx(a0=ptr, a1=len) -> ret0=1 on success, 0 on overflow/fatal error
    align 4
    queue_tx:
        do
            let src @ abi.s0, len @ abi.s1, sh @ abi.s2, tail @ abi.s3, cur @ abi.s4, part1 @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                src := a0
                len := a1
                if len == 0 then
                    r0 = 1
                    goto .done
                end
                addr @t0, cli_stream_h
                sh = mem64[t0]
                if sh == 0 then
                    r0 = 0
                    goto .done
                end

                // Fast path: if ring is empty, attempt direct SYS_STREAM_WRITE first
                addr @t0, tx_len
                cur:32 = mem32[t0]
                if cur == 0 then
                .direct_loop:
                    if len == 0 then
                        r0 = 1
                        goto .done
                    end
                    a0 = sc.SYS_STREAM_WRITE
                    a1 := sh
                    a2 := src
                    a3 := len
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        if r0 == 0 then
                            goto .enqueue
                        end
                        src += r0
                        len -= r0
                        goto .direct_loop
                    end
                    movi @t0, err.ERR_AGAIN
                    if r1 ~= t0 then
                        r0 = 0
                        goto .done
                    end
                end

            .enqueue:
                // Buffer remaining bytes into TX ring (512 KiB)
                addr @t0, tx_len
                cur:32 = mem32[t0]
                movi @t1, TX_RING_CAP
                t1 -= cur
                if len >u t1 then
                    r0 = 0
                    goto .done
                end

                addr @t0, tx_tail
                tail:32 = mem32[t0]
                movi @part1, TX_RING_CAP
                part1 -= tail
                if len <=u part1 then
                    addr @a0, tx_ring_buf
                    a0 += tail
                    a1 := src
                    a2 := len
                    invoke mem.copy
                    tail += len
                    movi @t1, TX_RING_CAP
                    if tail >=u t1 then
                        tail -= t1
                    end
                else
                    // Two-part wrap copy (preserve part1 in callee-saved s5 across mem.copy!)
                    addr @a0, tx_ring_buf
                    a0 += tail
                    a1 := src
                    a2 := part1
                    invoke mem.copy
                    src += part1
                    len -= part1
                    addr @a0, tx_ring_buf
                    a1 := src
                    a2 := len
                    invoke mem.copy
                    tail := len
                    len += part1
                end

                cur += len
                addr @t0, tx_tail
                mem32[t0] = tail:32
                addr @t0, tx_len
                mem32[t0] = cur:32
                a0 = 1
                invoke stream_update_bind
                r0 = 1
            .done:
            end
            ret
        end

    // disconnect_client() — tears down client stream, scrubs session crypto, releases held buttons, re-accepts
    align 4
    disconnect_client:
        do
            let sh @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, locals(rel_msg: u8[proto.RemoteInputMsg.SIZE]), align 16
                invoke cancel_hs_timer

                addr @t0, cli_stream_h
                sh = mem64[t0]
                if sh ~= 0 then
                    t1 = 0
                    mem64[t0] = t1

                    a0 = sc.SYS_PORT_BIND
                    addr @t0, port_h
                    a1 = mem64[t0]
                    a2 := sh
                    a3 = 0
                    movi @a4, KEY_STREAM
                    a5 = ipc.PORT_BIND_UNBIND
                    invoke usys.u_syscall5

                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := sh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                // Scrub session crypto state & reset RX/TX state
                addr @a0, tx_cipher
                a1 = noise.NoiseCipher.SIZE
                invoke mem.zero
                addr @a0, rx_cipher
                a1 = noise.NoiseCipher.SIZE
                invoke mem.zero
                addr @a0, noise_st
                a1 = noise.NoiseState.SIZE
                invoke mem.zero
                addr @a0, eph_sk
                a1 = 32
                invoke mem.zero

                t1 = 0
                addr @t0, cli_state
                mem32[t0] = t1:32
                addr @t0, rx_have
                mem32[t0] = t1:32
                addr @t0, rx_need
                mem32[t0] = t1:32
                addr @t0, tx_head
                mem32[t0] = t1:32
                addr @t0, tx_tail
                mem32[t0] = t1:32
                addr @t0, tx_len
                mem32[t0] = t1:32
                addr @t0, stream_watch_wr
                mem32[t0] = t1:32
                addr @t0, cli_credits
                mem32[t0] = t1:32
                addr @t0, ftx_active
                mem32[t0] = t1:32
                addr @t0, ftx_sub_active
                mem32[t0] = t1:32
                addr @t0, coal_valid
                mem32[t0] = t1:32
                addr @t0, coal_has_rect
                mem32[t0] = t1:32

                // Restore exact un-ACKed Porygon credits (accounting for any already-queued pory_ack_pending!)
            .ack_drain:
                addr @t0, pory_unacked
                a0:32 = mem32[t0]
                addr @t0, pory_ack_pending
                t1:32 = mem32[t0]
                if a0:32 >u t1:32 then
                    addr @t0, last_frame_seq
                    a0:32 = mem32[t0]
                    invoke pory_ack_one
                    goto .ack_drain
                end

                // Send REMOTE_INJECT_INPUT(REMOTE_IN_RELEASE_ALL) to Porygon (zero stuck buttons!)
                addr_stack @a0, frame.rel_msg
                a1 = proto.RemoteInputMsg.SIZE
                invoke mem.zero
                addr_stack @t0, frame.rel_msg
                t1 = proto.REMOTE_INJECT_INPUT
                mem16[t0 + proto.Header.kind] = t1
                t1 = proto.RemoteInputMsg.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = proto.REMOTE_IN_RELEASE_ALL
                mem8[t0 + proto.RemoteInputMsg.kind] = t1
                addr_stack @a0, frame.rel_msg
                a1 = proto.RemoteInputMsg.SIZE
                invoke send_pory_bytes

                // Ready for next client connection
                invoke post_net_accept
            end
            ret
        end

    // send_sealed_frame(a0=opcode, a1=flags, a2=seq, a3=payload_ptr, a4=payload_len) -> ret0=1|0
    align 4
    send_sealed_frame:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, locals(args: u8[core.SealFrameArgs.SIZE]), align 16
                addr_stack @t0, frame.args
                mem64[t0 + core.SealFrameArgs.payload] = a3
                addr @t1, pt_buf
                mem64[t0 + core.SealFrameArgs.pt_scratch] = t1
                addr @t1, tx_rec_buf
                mem64[t0 + core.SealFrameArgs.out_record] = t1
                mem32[t0 + core.SealFrameArgs.payload_len] = a4:32
                movi @t1, rdes.RDES_MAX_CIPHER_LEN + 4
                mem32[t0 + core.SealFrameArgs.out_cap] = t1:32
                mem8[t0 + core.SealFrameArgs.opcode] = a0
                mem8[t0 + core.SealFrameArgs.flags] = a1
                mem16[t0 + core.SealFrameArgs.seq] = a2
                t1 = 0
                mem32[t0 + core.SealFrameArgs.pad0] = t1:32

                addr @a0, tx_cipher
                addr_stack @a1, frame.args
                invoke core.seal_frame
                if r0 == 0 then
                    r0 = 0
                    goto .done
                end

                a1 := r0
                addr @a0, tx_rec_buf
                invoke queue_tx
            .done:
            end
            ret
        end

    // send_server_hello() -> ret0=1|0
    align 4
    send_server_hello:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, locals(sh: u8[rdes.RdesServerHello.SIZE]), align 16
                addr_stack @t0, frame.sh
                addr @a0, scanout_w
                t1:32 = mem32[a0]
                mem32[t0 + rdes.RdesServerHello.width] = t1:32
                addr @a0, scanout_h
                t1:32 = mem32[a0]
                mem32[t0 + rdes.RdesServerHello.height] = t1:32
                addr @a0, scanout_scale_q16
                t1:32 = mem32[a0]
                mem32[t0 + rdes.RdesServerHello.scale_q16] = t1:32
                addr @a0, cfg_copy
                t1:32 = mem32[a0 + proto.RemoteConfigVmo.cap_mask]
                mem32[t0 + rdes.RdesServerHello.granted_caps] = t1:32
                addr @a0, dev_mode
                t1:32 = mem32[a0]
                mem32[t0 + rdes.RdesServerHello.session_flags] = t1:32
                addr @a0, scanout_gen
                t1:32 = mem32[a0]
                mem32[t0 + rdes.RdesServerHello.scanout_gen] = t1:32

                a0 = rdes.RDES_OP_SERVER_HELLO
                a1 = 0
                a2 = 0
                addr_stack @a3, frame.sh
                a4 = rdes.RdesServerHello.SIZE
                invoke send_sealed_frame
            end
            ret
        end

    // coalesce_damage(a0=frame_seq, a1=dmg_flags, a2=cursor_packed, a3=rects_ptr, a4=rect_count)
    // Unions incoming damage rects into coal_*; if superseding an already-coalesced frame, ACKs old frame to Porygon.
    align 4
    coalesce_damage:
        do
            let fseq @ abi.s0, dflg @ abi.s1, cpack @ abi.s2, rects @ abi.s3, rcnt @ abi.s4, ridx @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(sw: u64, sh: u64), align 16
                fseq := a0
                dflg := a1
                cpack := a2
                rects := a3
                rcnt := a4

                addr @t0, scanout_w
                t1:32 = mem32[t0]
                mem64[stack + frame.sw] = t1
                addr @t0, scanout_h
                t1:32 = mem32[t0]
                mem64[stack + frame.sh] = t1

                addr @t0, coal_valid
                t1:32 = mem32[t0]
                if t1:32 ~= 0 then
                    // Superseding an already-coalesced frame -> ACK superseded frame to preserve Porygon 2-credit invariant!
                    addr @t0, coal_seq
                    a0:32 = mem32[t0]
                    invoke pory_ack_one
                else
                    t1 = 1
                    mem32[t0] = t1:32
                    t1 = 0
                    addr @t0, coal_has_rect
                    mem32[t0] = t1:32
                    addr @t0, coal_flags
                    mem32[t0] = t1:32
                end

                addr @t0, coal_seq
                mem32[t0] = fseq:32
                addr @t0, coal_flags
                t1:32 = mem32[t0]
                t1 |= dflg
                mem32[t0] = t1:32
                addr @t0, coal_cursor_packed
                mem64[t0] = cpack

                // Full-frame flag collapses bbox to entire scanout
                t0 := dflg
                t0 &= proto.REMOTE_DMG_FULL_FRAME
                if t0 ~= 0 then
                    t1 = 1
                    addr @t0, coal_has_rect
                    mem32[t0] = t1:32
                    t1 = 0
                    addr @t0, coal_x0
                    mem32[t0] = t1:32
                    addr @t0, coal_y0
                    mem32[t0] = t1:32
                    t1 = mem64[stack + frame.sw]
                    addr @t0, coal_x1
                    mem32[t0] = t1:32
                    t1 = mem64[stack + frame.sh]
                    addr @t0, coal_y1
                    mem32[t0] = t1:32
                    goto .done
                end

                // Union each incoming clamped DamageRect into coal_x0..y1
                ridx = 0
                while ridx <u rcnt do
                    t0 := ridx
                    t0 <<= 4
                    t0 += rects
                    a0:32 = mem32[t0 + proto.DamageRect.x]
                    a1:32 = mem32[t0 + proto.DamageRect.y]
                    a2:32 = mem32[t0 + proto.DamageRect.width]
                    a3:32 = mem32[t0 + proto.DamageRect.height]

                    t0 = mem64[stack + frame.sw]
                    t1 = mem64[stack + frame.sh]
                    if a0 <u t0 then
                        if a1 <u t1 then
                            if a2 ~= 0 then
                                if a3 ~= 0 then
                                    a4 := t0
                                    a4 -= a0
                                    if a2 >u a4 then
                                        a2 := a4
                                    end
                                    a4 := t1
                                    a4 -= a1
                                    if a3 >u a4 then
                                        a3 := a4
                                    end
                                    a2 += a0        // x1
                                    a3 += a1        // y1

                                    addr @t0, coal_has_rect
                                    t1:32 = mem32[t0]
                                    if t1:32 == 0 then
                                        t1 = 1
                                        mem32[t0] = t1:32
                                        addr @t0, coal_x0
                                        mem32[t0] = a0:32
                                        addr @t0, coal_y0
                                        mem32[t0] = a1:32
                                        addr @t0, coal_x1
                                        mem32[t0] = a2:32
                                        addr @t0, coal_y1
                                        mem32[t0] = a3:32
                                    else
                                        addr @t0, coal_x0
                                        t1:32 = mem32[t0]
                                        if a0 <u t1 then
                                            mem32[t0] = a0:32
                                        end
                                        addr @t0, coal_y0
                                        t1:32 = mem32[t0]
                                        if a1 <u t1 then
                                            mem32[t0] = a1:32
                                        end
                                        addr @t0, coal_x1
                                        t1:32 = mem32[t0]
                                        if a2 >u t1 then
                                            mem32[t0] = a2:32
                                        end
                                        addr @t0, coal_y1
                                        t1:32 = mem32[t0]
                                        if a3 >u t1 then
                                            mem32[t0] = a3:32
                                        end
                                    end
                                end
                            end
                        end
                    end
                    ridx += 1
                end
            .done:
            end
            ret
        end

    // start_frame_tx(a0=frame_seq, a1=dmg_flags, a2=cursor_packed, a3=rects_ptr, a4=rect_count) -> ret0=1|0
    // Sends RDES_OP_FRAME_BEGIN and initializes incremental tile-paced TX state (ftx_*).
    align 4
    start_frame_tx:
        do
            let fseq @ abi.s0, rects @ abi.s1, rcnt @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(fbeg: u8[rdes.RdesFrameBegin.SIZE], sw: u64, sh: u64), align 16
                fseq := a0
                rects := a3
                rcnt := a4
                if rcnt >u 16 then
                    rcnt = 16
                end

                addr @t0, scanout_w
                t1:32 = mem32[t0]
                mem64[stack + frame.sw] = t1
                addr @t0, scanout_h
                t1:32 = mem32[t0]
                mem64[stack + frame.sh] = t1

                // Populate RdesFrameBegin (28B)
                addr_stack @t0, frame.fbeg
                mem32[t0 + rdes.RdesFrameBegin.frame_seq] = fseq:32
                addr @a0, scanout_gen
                t1:32 = mem32[a0]
                mem32[t0 + rdes.RdesFrameBegin.scanout_gen] = t1:32
                t1 = mem64[stack + frame.sw]
                mem32[t0 + rdes.RdesFrameBegin.width] = t1:32
                t1 = mem64[stack + frame.sh]
                mem32[t0 + rdes.RdesFrameBegin.height] = t1:32
                mem16[t0 + rdes.RdesFrameBegin.cursor_x_pt] = a2
                t1 := a2
                t1 >>= 16
                mem16[t0 + rdes.RdesFrameBegin.cursor_y_pt] = t1
                t1 := a2
                t1 >>= 32
                mem16[t0 + rdes.RdesFrameBegin.cursor_kind] = t1
                mem32[t0 + rdes.RdesFrameBegin.flags] = a1:32

                // Copy rects into static ftx_rects[0..rcnt) so incremental pump survives return
                if rcnt >u 0 then
                    addr @a0, ftx_rects
                    a1 := rects
                    a2 := rcnt
                    a2 <<= 4
                    invoke mem.copy
                end

                // Count total <=256x256 subtiles
                addr @a0, ftx_rects
                a1 := rcnt
                a2 = mem64[stack + frame.sw]
                a3 = mem64[stack + frame.sh]
                invoke core.count_subtiles_for_rects
                addr_stack @t0, frame.fbeg
                mem16[t0 + rdes.RdesFrameBegin.tile_count] = r0

                // Send RDES_OP_FRAME_BEGIN
                a0 = rdes.RDES_OP_FRAME_BEGIN
                a1 = 0
                a2 = 0
                addr_stack @a3, frame.fbeg
                a4 = rdes.RdesFrameBegin.SIZE
                invoke send_sealed_frame
                if r0 == 0 then
                    invoke disconnect_client
                    r0 = 0
                    goto .done
                end

                // Initialize incremental tile-TX cursor
                t1 = 1
                addr @t0, ftx_active
                mem32[t0] = t1:32
                addr @t0, ftx_seq
                mem32[t0] = fseq:32
                addr @t0, ftx_rect_cnt
                mem32[t0] = rcnt:32
                t1 = 0
                addr @t0, ftx_rect_idx
                mem32[t0] = t1:32
                addr @t0, ftx_sub_active
                mem32[t0] = t1:32
                r0 = 1
            .done:
            end
            ret
        end

    // drive_frame_tx() — tile-paced non-blocking frame transmitter & coalesced-frame promoter.
    // Encodes & queues <=256x256 tiles ONLY while tx_len <= TX_FRAME_LOW_WATER (leaving >=512 KiB headroom for control RPCs).
    // Yields to Port loop with SIG_WRITABLE armed under congestion (0% idle CPU, zero TX ring overflow).
    align 4
    drive_frame_tx:
        do
            let sub_x @ abi.s0, sub_y @ abi.s1, tw @ abi.s2, th @ abi.s3, ridx @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(fend: u8[rdes.RdesFrameEnd.SIZE], srect: u8[proto.DamageRect.SIZE], crect: u8[proto.DamageRect.SIZE], codec_b: u8[8]), align 16
            .outer:
                addr @t0, cli_stream_h
                t1 = mem64[t0]
                if t1 == 0 then
                    goto .done
                end
                addr @t0, cli_state
                t1:32 = mem32[t0]
                if t1:32 <u CLI_ST_AUTH_LEN then
                    goto .done
                end
                addr @t0, scanout_va
                t1 = mem64[t0]
                if t1 == 0 then
                    goto .done
                end

                // Check TX backpressure low-water mark BEFORE encoding next tile or promoting coalesced frame
                addr @t0, tx_len
                t1:32 = mem32[t0]
                movi @a0, TX_FRAME_LOW_WATER
                if t1:32 >u a0:32 then
                    a0 = 1
                    invoke stream_update_bind
                    goto .done
                end

                addr @t0, ftx_active
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    // Promote coalesced frame if pending and client credit available
                    addr @t0, coal_valid
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        goto .done
                    end
                    addr @t0, cli_credits
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        goto .done
                    end
                    t1 -= 1
                    mem32[t0] = t1:32

                    t1 = 0
                    addr @t0, coal_valid
                    mem32[t0] = t1:32

                    addr @t0, coal_has_rect
                    t1:32 = mem32[t0]
                    a4 = 0
                    if t1:32 ~= 0 then
                        addr @t0, coal_x0
                        a0:32 = mem32[t0]
                        addr @t0, coal_y0
                        a1:32 = mem32[t0]
                        addr @t0, coal_x1
                        a2:32 = mem32[t0]
                        addr @t0, coal_y1
                        a3:32 = mem32[t0]
                        if a2 >u a0 then
                            if a3 >u a1 then
                                a2 -= a0
                                a3 -= a1
                                addr_stack @t0, frame.crect
                                mem32[t0 + proto.DamageRect.x] = a0:32
                                mem32[t0 + proto.DamageRect.y] = a1:32
                                mem32[t0 + proto.DamageRect.width] = a2:32
                                mem32[t0 + proto.DamageRect.height] = a3:32
                                a4 = 1
                            end
                        end
                    end

                    addr @t0, coal_seq
                    a0:32 = mem32[t0]
                    addr @t0, coal_flags
                    a1:32 = mem32[t0]
                    addr @t0, coal_cursor_packed
                    a2 = mem64[t0]
                    addr_stack @a3, frame.crect
                    invoke start_frame_tx
                    if r0 == 0 then
                        goto .done
                    end
                    goto .outer
                end

                // ftx_active == 1: locate next valid subtile (advancing ftx_rect_idx if needed)
            .find_tile:
                addr @t0, ftx_sub_active
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    addr @t0, ftx_rect_idx
                    ridx:32 = mem32[t0]
                    addr @t0, ftx_rect_cnt
                    t1:32 = mem32[t0]
                    if ridx >=u t1 then
                        // All rects complete -> send RDES_OP_FRAME_END and clear ftx_active
                        addr @t0, ftx_seq
                        t1:32 = mem32[t0]
                        addr_stack @t0, frame.fend
                        mem32[t0 + rdes.RdesFrameEnd.frame_seq] = t1:32
                        t1 = 0
                        addr @t0, ftx_active
                        mem32[t0] = t1:32
                        a0 = rdes.RDES_OP_FRAME_END
                        a1 = 0
                        a2 = 0
                        addr_stack @a3, frame.fend
                        a4 = rdes.RdesFrameEnd.SIZE
                        invoke send_sealed_frame
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end
                        goto .outer
                    end

                    // Load ftx_rects[ridx], clamp to scanout_w x scanout_h
                    t0 := ridx
                    t0 <<= 4
                    addr @t1, ftx_rects
                    t0 += t1
                    a0:32 = mem32[t0 + proto.DamageRect.x]
                    a1:32 = mem32[t0 + proto.DamageRect.y]
                    a2:32 = mem32[t0 + proto.DamageRect.width]
                    a3:32 = mem32[t0 + proto.DamageRect.height]

                    ridx += 1
                    addr @t0, ftx_rect_idx
                    mem32[t0] = ridx:32

                    addr @t0, scanout_w
                    a4:32 = mem32[t0]
                    addr @t0, scanout_h
                    a5:32 = mem32[t0]
                    if a0 >=u a4 then
                        goto .find_tile
                    end
                    if a1 >=u a5 then
                        goto .find_tile
                    end
                    if a2 == 0 then
                        goto .find_tile
                    end
                    if a3 == 0 then
                        goto .find_tile
                    end
                    a4 -= a0
                    if a2 >u a4 then
                        a2 := a4
                    end
                    a5 -= a1
                    if a3 >u a5 then
                        a3 := a5
                    end

                    addr @t0, ftx_rx0
                    mem32[t0] = a0:32
                    addr @t0, ftx_ry0
                    mem32[t0] = a1:32
                    addr @t0, ftx_sub_x
                    mem32[t0] = a0:32
                    addr @t0, ftx_sub_y
                    mem32[t0] = a1:32
                    a2 += a0
                    a3 += a1
                    addr @t0, ftx_rx1
                    mem32[t0] = a2:32
                    addr @t0, ftx_ry1
                    mem32[t0] = a3:32
                    t1 = 1
                    addr @t0, ftx_sub_active
                    mem32[t0] = t1:32
                end

                // Encode & queue ONE <=256x256 tile at (ftx_sub_x, ftx_sub_y)
                addr @t0, ftx_sub_x
                sub_x:32 = mem32[t0]
                addr @t0, ftx_sub_y
                sub_y:32 = mem32[t0]
                addr @t0, ftx_rx1
                tw:32 = mem32[t0]
                tw -= sub_x
                if tw >u rdes.RDES_TILE_MAX_DIM then
                    tw = rdes.RDES_TILE_MAX_DIM
                end
                addr @t0, ftx_ry1
                th:32 = mem32[t0]
                th -= sub_y
                if th >u rdes.RDES_TILE_MAX_DIM then
                    th = rdes.RDES_TILE_MAX_DIM
                end

                addr_stack @t1, frame.srect
                mem32[t1 + proto.DamageRect.x] = sub_x:32
                mem32[t1 + proto.DamageRect.y] = sub_y:32
                mem32[t1 + proto.DamageRect.width] = tw:32
                mem32[t1 + proto.DamageRect.height] = th:32

                // Swizzle XRGB8888 scanout tile -> contiguous RGBA8
                addr @t0, scanout_va
                a0 = mem64[t0]
                addr @t0, scanout_stride
                a1:32 = mem32[t0]
                addr_stack @a2, frame.srect
                addr @a3, tile_rgba_buf
                invoke core.swizzle_bgrx_tile_to_rgba

                // Encode tile (QOI preferred, RAW_RGBA fallback) into tile_enc_buf + 16
                addr @a0, tile_rgba_buf
                a1 := tw
                a2 := th
                addr @a3, tile_enc_buf
                a3 += rdes.RdesTileHdr.SIZE
                movi @a4, TILE_ENC_CAP - rdes.RdesTileHdr.SIZE
                addr_stack @a5, frame.codec_b
                invoke core.encode_tile
                if r0 == 0 then
                    invoke disconnect_client
                    goto .done
                end

                // Fill 16B RdesTileHdr at tile_enc_buf[0..15]
                addr @t0, tile_enc_buf
                mem16[t0 + rdes.RdesTileHdr.x] = sub_x
                mem16[t0 + rdes.RdesTileHdr.y] = sub_y
                mem16[t0 + rdes.RdesTileHdr.w] = tw
                mem16[t0 + rdes.RdesTileHdr.h] = th
                addr_stack @a1, frame.codec_b
                t1 = mem8[a1]
                mem8[t0 + rdes.RdesTileHdr.codec] = t1
                t1 = 0
                mem8[t0 + rdes.RdesTileHdr.pad0] = t1
                mem16[t0 + rdes.RdesTileHdr.pad1] = t1
                mem32[t0 + rdes.RdesTileHdr.data_len] = r0:32

                // Advance tile cursor BEFORE sending (so state stays consistent)
                sub_x += tw
                addr @t0, ftx_rx1
                t1:32 = mem32[t0]
                if sub_x <u t1 then
                    addr @t0, ftx_sub_x
                    mem32[t0] = sub_x:32
                else
                    addr @t0, ftx_rx0
                    t1:32 = mem32[t0]
                    addr @t0, ftx_sub_x
                    mem32[t0] = t1:32
                    sub_y += th
                    addr @t0, ftx_ry1
                    t1:32 = mem32[t0]
                    if sub_y <u t1 then
                        addr @t0, ftx_sub_y
                        mem32[t0] = sub_y:32
                    else
                        t1 = 0
                        addr @t0, ftx_sub_active
                        mem32[t0] = t1:32
                    end
                end

                a4 := r0
                a4 += rdes.RdesTileHdr.SIZE
                a0 = rdes.RDES_OP_FRAME_TILE
                a1 = 0
                a2 = 0
                addr @a3, tile_enc_buf
                invoke send_sealed_frame
                if r0 == 0 then
                    invoke disconnect_client
                    goto .done
                end
                goto .outer
            .done:
            end
            ret
        end

    // complete_auth_handshake() — finalizes auth state, sends SERVER_HELLO + initial full-screen frame
    align 4
    complete_auth_handshake:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, locals(frect: u8[proto.DamageRect.SIZE]), align 16
                invoke cancel_hs_timer

                addr @t0, cli_state
                t1 = CLI_ST_AUTH_LEN
                mem32[t0] = t1:32
                addr @t0, rx_have
                t1 = 0
                mem32[t0] = t1:32
                addr @t0, rx_need
                t1 = 4
                mem32[t0] = t1:32
                addr @t0, cli_credits
                t1 = rdes.RDES_FRAME_CREDITS
                mem32[t0] = t1:32
                t1 = 0
                addr @t0, ftx_active
                mem32[t0] = t1:32
                addr @t0, ftx_sub_active
                mem32[t0] = t1:32
                addr @t0, coal_valid
                mem32[t0] = t1:32
                addr @t0, coal_has_rect
                mem32[t0] = t1:32

                invoke send_server_hello
                if r0 == 0 then
                    invoke disconnect_client
                    goto .done
                end

                // Send initial full-screen frame immediately if scanout is mapped
                addr @t0, scanout_va
                t1 = mem64[t0]
                if t1 ~= 0 then
                    addr_stack @t0, frame.frect
                    t1 = 0
                    mem32[t0 + proto.DamageRect.x] = t1:32
                    mem32[t0 + proto.DamageRect.y] = t1:32
                    addr @a0, scanout_w
                    t1:32 = mem32[a0]
                    mem32[t0 + proto.DamageRect.width] = t1:32
                    addr @a0, scanout_h
                    t1:32 = mem32[a0]
                    mem32[t0 + proto.DamageRect.height] = t1:32

                    addr @t0, cli_credits
                    t1:32 = mem32[t0]
                    if t1:32 >u 0 then
                        t1 -= 1
                        mem32[t0] = t1:32
                    end

                    addr @t0, last_frame_seq
                    a0:32 = mem32[t0]
                    a1 = proto.REMOTE_DMG_FULL_FRAME
                    a2 = 0
                    addr_stack @a3, frame.frect
                    a4 = 1
                    invoke start_frame_tx
                    if r0 ~= 0 then
                        invoke drive_frame_tx
                    end
                end
            .done:
            end
            ret
        end

    // dispatch_client_frame(a0=hdr_ptr, a1=pay_ptr, a2=pay_len)
    align 4
    dispatch_client_frame:
        do
            let op @ abi.s0, seq @ abi.s1, pay @ abi.s2, plen @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(in_msg: u8[proto.RemoteInputMsg.SIZE], hit_req: u8[proto.RemoteHitTestReq.SIZE], wi_resp: u8[rdes.RdesWaitIdleResp.SIZE]), align 16
                op = mem8[a0 + rdes.RdesFrameHdr.opcode]
                seq = mem16[a0 + rdes.RdesFrameHdr.seq]
                pay := a1
                plen := a2

                match op
                when rdes.RDES_OP_FRAME_ACK then
                    addr @t0, cli_credits
                    t1:32 = mem32[t0]
                    if t1:32 <u rdes.RDES_FRAME_CREDITS then
                        t1 += 1
                        mem32[t0] = t1:32
                    end
                    a0 = 0
                    if plen >=u rdes.RdesFrameAck.SIZE then
                        a0:32 = mem32[pay + rdes.RdesFrameAck.frame_seq]
                    end
                    // Forward ACK to Porygon iff a Porygon damage frame is actually un-ACKed (and not already queued in pory_ack_pending)
                    addr @t0, pory_unacked
                    a1:32 = mem32[t0]
                    addr @t0, pory_ack_pending
                    t1:32 = mem32[t0]
                    if a1:32 >u t1:32 then
                        invoke pory_ack_one
                    end
                    // Promote any coalesced pending frame now that client credit was returned
                    invoke drive_frame_tx

                when rdes.RDES_OP_INPUT then
                    if plen >=u rdes.RdesInputPayload.SIZE then
                        addr_stack @t0, frame.in_msg
                        t1 = proto.REMOTE_INJECT_INPUT
                        mem16[t0 + proto.Header.kind] = t1
                        t1 = 0
                        mem16[t0 + proto.Header.flags] = t1
                        t1 = proto.RemoteInputMsg.SIZE
                        mem32[t0 + proto.Header.size] = t1:32
                        mem32[t0 + proto.Header.serial] = seq:32
                        t1 = 0
                        mem32[t0 + proto.Header.aux] = t1:32
                        // 1:1 16-byte copy from RdesInputPayload to RemoteInputMsg + 16
                        t1 = mem64[pay + 0]
                        mem64[t0 + 16] = t1
                        t1 = mem64[pay + 8]
                        mem64[t0 + 24] = t1
                        addr_stack @a0, frame.in_msg
                        a1 = proto.RemoteInputMsg.SIZE
                        invoke send_pory_bytes
                    end

                when rdes.RDES_OP_SNAP_REQ then
                    a0 = proto.REMOTE_STATE_SNAPSHOT_REQ
                    a1 := seq
                    a2 = 0
                    invoke send_pory_header

                when rdes.RDES_OP_HIT_REQ then
                    if plen >=u rdes.RdesHitReq.SIZE then
                        addr_stack @t0, frame.hit_req
                        t1 = proto.REMOTE_HIT_TEST_REQ
                        mem16[t0 + proto.Header.kind] = t1
                        t1 = 0
                        mem16[t0 + proto.Header.flags] = t1
                        t1 = proto.RemoteHitTestReq.SIZE
                        mem32[t0 + proto.Header.size] = t1:32
                        mem32[t0 + proto.Header.serial] = seq:32
                        t1 = 0
                        mem32[t0 + proto.Header.aux] = t1:32
                        t1:32 = mem32[pay + rdes.RdesHitReq.x_pt]
                        mem32[t0 + proto.RemoteHitTestReq.x_pt] = t1:32
                        t1:32 = mem32[pay + rdes.RdesHitReq.y_pt]
                        mem32[t0 + proto.RemoteHitTestReq.y_pt] = t1:32
                        addr_stack @a0, frame.hit_req
                        a1 = proto.RemoteHitTestReq.SIZE
                        invoke send_pory_bytes
                    end

                when rdes.RDES_OP_CLIP_SET then
                    movi @t1, ipc.CHAN_MAX_MSG_BYTES - proto.Header.SIZE
                    if plen >u t1 then
                        plen := t1
                    end
                    addr @t0, pory_tx_buf
                    t1 = proto.REMOTE_CLIPBOARD_SET
                    mem16[t0 + proto.Header.kind] = t1
                    t1 = 0
                    mem16[t0 + proto.Header.flags] = t1
                    t1 := plen
                    t1 += proto.Header.SIZE
                    mem32[t0 + proto.Header.size] = t1:32
                    mem32[t0 + proto.Header.serial] = seq:32
                    mem32[t0 + proto.Header.aux] = plen:32
                    if plen ~= 0 then
                        a0 := t0
                        a0 += proto.Header.SIZE
                        a1 := pay
                        a2 := plen
                        invoke mem.copy
                    end
                    addr @a0, pory_tx_buf
                    a1 := plen
                    a1 += proto.Header.SIZE
                    invoke send_pory_bytes

                when rdes.RDES_OP_CLIP_GET then
                    a0 = proto.REMOTE_CLIPBOARD_GET
                    a1 := seq
                    a2 = 0
                    invoke send_pory_header

                when rdes.RDES_OP_WAIT_IDLE then
                    addr @t0, pending_wait_idle_seq
                    mem32[t0] = seq:32
                    a2 = 0
                    if plen >=u rdes.RdesWaitIdleReq.SIZE then
                        a2:32 = mem32[pay + rdes.RdesWaitIdleReq.timeout_ms]
                    end
                    a0 = proto.REMOTE_WAIT_IDLE_REQ
                    a1 := seq
                    invoke send_pory_header

                when rdes.RDES_OP_PING then
                    addr_stack @t0, frame.wi_resp
                    t1 = 1
                    mem32[t0 + rdes.RdesWaitIdleResp.idle] = t1:32
                    addr @a0, last_frame_seq
                    t1:32 = mem32[a0]
                    mem32[t0 + rdes.RdesWaitIdleResp.frame_seq] = t1:32
                    a0 = rdes.RDES_OP_WAIT_IDLE_R
                    a1 = 0
                    a2 := seq
                    addr_stack @a3, frame.wi_resp
                    a4 = rdes.RdesWaitIdleResp.SIZE
                    invoke send_sealed_frame
                    if r0 == 0 then
                        invoke disconnect_client
                    end
                end
            end
            ret
        end

    // handle_stream_readable() — drains available bytes from cli_stream_h through handshake & AEAD session
    align 4
    handle_stream_readable:
        do
            let sh @ abi.s0, st @ abi.s1, have @ abi.s2, need @ abi.s3, mlen @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(peer_pk: u8[32], fhdr: u8[rdes.RdesFrameHdr.SIZE], mp: u8[noise.MessageParams.SIZE]), align 16
            .read_loop:
                addr @t0, cli_stream_h
                sh = mem64[t0]
                if sh == 0 then
                    goto .done
                end
                addr @t0, cli_state
                st:32 = mem32[t0]
                if st == CLI_ST_NONE then
                    goto .done
                end
                addr @t0, rx_have
                have:32 = mem32[t0]
                addr @t0, rx_need
                need:32 = mem32[t0]

                if have <u need then
                    a0 = sc.SYS_STREAM_READ
                    a1 := sh
                    addr @a2, rx_buf
                    a2 += have
                    a3 := need
                    a3 -= have
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end
                        have += r0
                        addr @t0, rx_have
                        mem32[t0] = have:32
                        if have <u need then
                            goto .read_loop
                        end
                    else
                        movi @t0, err.ERR_AGAIN
                        if r1 == t0 then
                            goto .done
                        end
                        invoke disconnect_client
                        goto .done
                    end
                end

                // Complete record/message in rx_buf[0..need)
                match st
                when CLI_ST_HS_HDR then
                    addr @t0, rx_buf
                    t1:32 = mem32[t0 + rdes.RdesHelloHdr.magic_lo]
                    movi @a0, rdes.RDES_MAGIC_LO
                    if t1:32 ~= a0:32 then
                        invoke disconnect_client
                        goto .done
                    end
                    t1:32 = mem32[t0 + rdes.RdesHelloHdr.magic_hi]
                    movi @a0, rdes.RDES_MAGIC_HI
                    if t1:32 ~= a0:32 then
                        invoke disconnect_client
                        goto .done
                    end
                    a0 = mem8[t0 + rdes.RdesHelloHdr.mode]
                    mlen = mem16[t0 + rdes.RdesHelloHdr.msg_len]
                    if mlen <u 32 then
                        invoke disconnect_client
                        goto .done
                    end
                    if mlen >u 1024 then
                        invoke disconnect_client
                        goto .done
                    end
                    if a0 == rdes.RDES_MODE_IK then
                        addr @t0, hs_mode
                        mem32[t0] = a0:32
                    elseif a0 == rdes.RDES_MODE_XX then
                        addr @t0, cfg_copy
                        t1:32 = mem32[t0 + proto.RemoteConfigVmo.flags]
                        t1 &= proto.REMOTE_CFG_PAIRING_ACTIVE
                        if t1 == 0 then
                            invoke disconnect_client
                            goto .done
                        end
                        addr @t0, hs_mode
                        mem32[t0] = a0:32
                    else
                        invoke disconnect_client
                        goto .done
                    end
                    addr @t0, cli_state
                    t1 = CLI_ST_HS_MSG1
                    mem32[t0] = t1:32
                    addr @t0, rx_have
                    t1 = 0
                    mem32[t0] = t1:32
                    addr @t0, rx_need
                    mem32[t0] = mlen:32
                    goto .read_loop

                when CLI_ST_HS_MSG1 then
                    // Fresh 32B ephemeral key via SYS_GETRANDOM (fail-closed!)
                    a0 = sc.SYS_GETRANDOM
                    addr @a1, eph_sk
                    a2 = 32
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        invoke disconnect_client
                        goto .done
                    end
                    if r0 ~= 32 then
                        invoke disconnect_client
                        goto .done
                    end

                    addr @t0, hs_mode
                    t1:32 = mem32[t0]
                    if t1:32 == rdes.RDES_MODE_IK then
                        addr @a0, noise_st
                        addr @a1, host_sk
                        addr @a2, eph_sk
                        invoke core.init_noise_server_ik
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        addr_stack @a1, frame.mp
                        addr @t0, rx_buf
                        mem64[a1 + noise.MessageParams.src] = t0
                        mem64[a1 + noise.MessageParams.src_len] = need
                        addr @t0, pt_buf
                        mem64[a1 + noise.MessageParams.dst] = t0
                        movi @t0, rdes.RDES_MAX_PLAIN_LEN
                        mem64[a1 + noise.MessageParams.dst_cap] = t0
                        addr @a0, noise_st
                        invoke noise.read_message
                        if r1 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        // Authenticate peer static key (constant-time, fail-closed!)
                        addr @a0, noise_st
                        addr_stack @a1, frame.peer_pk
                        invoke noise.remote_static
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        addr_stack @a0, frame.peer_pk
                        addr @t0, dev_mode
                        a1:32 = mem32[t0]
                        addr @a2, dev_cli_pk
                        addr @a3, cfg_copy
                        a4:32 = mem32[a3 + proto.RemoteConfigVmo.paired_count]
                        a3 += proto.RemoteConfigVmo.paired_keys
                        invoke core.verify_peer_key_allowed
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        // Write IK msg2 -> [msg2_len: u16 LE][msg2]
                        addr_stack @a1, frame.mp
                        addr @t0, pt_buf
                        mem64[a1 + noise.MessageParams.src] = t0
                        t0 = 0
                        mem64[a1 + noise.MessageParams.src_len] = t0
                        addr @t0, tx_rec_buf
                        t0 += 2
                        mem64[a1 + noise.MessageParams.dst] = t0
                        t0 = 256
                        mem64[a1 + noise.MessageParams.dst_cap] = t0
                        addr @a0, noise_st
                        invoke noise.write_message
                        if r1 == 0 then
                            invoke disconnect_client
                            goto .done
                        end
                        mlen := r0
                        addr @t0, tx_rec_buf
                        mem16[t0] = mlen
                        a0 := t0
                        a1 := mlen
                        a1 += 2
                        invoke queue_tx
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        // Split transport keys (noise.asm split handles responder direction internally: tx=c2, rx=c1!)
                        addr @a0, noise_st
                        addr @a1, tx_cipher
                        addr @a2, rx_cipher
                        invoke noise.split
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        // Scrub ephemeral private key
                        addr @a0, eph_sk
                        a1 = 32
                        invoke mem.zero

                        invoke complete_auth_handshake
                        goto .read_loop
                    else
                        // Noise_XX msg1 -> msg2 (pairing mode)
                        addr @a0, noise_st
                        a1 = noise.NOISE_RESPONDER
                        addr @a2, host_sk
                        addr @a3, eph_sk
                        invoke core.init_noise_xx
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        addr_stack @a1, frame.mp
                        addr @t0, rx_buf
                        mem64[a1 + noise.MessageParams.src] = t0
                        mem64[a1 + noise.MessageParams.src_len] = need
                        addr @t0, pt_buf
                        mem64[a1 + noise.MessageParams.dst] = t0
                        movi @t0, rdes.RDES_MAX_PLAIN_LEN
                        mem64[a1 + noise.MessageParams.dst_cap] = t0
                        addr @a0, noise_st
                        invoke noise.read_message
                        if r1 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        addr_stack @a1, frame.mp
                        addr @t0, pt_buf
                        mem64[a1 + noise.MessageParams.src] = t0
                        t0 = 0
                        mem64[a1 + noise.MessageParams.src_len] = t0
                        addr @t0, tx_rec_buf
                        t0 += 2
                        mem64[a1 + noise.MessageParams.dst] = t0
                        t0 = 256
                        mem64[a1 + noise.MessageParams.dst_cap] = t0
                        addr @a0, noise_st
                        invoke noise.write_message
                        if r1 == 0 then
                            invoke disconnect_client
                            goto .done
                        end
                        mlen := r0
                        addr @t0, tx_rec_buf
                        mem16[t0] = mlen
                        a0 := t0
                        a1 := mlen
                        a1 += 2
                        invoke queue_tx
                        if r0 == 0 then
                            invoke disconnect_client
                            goto .done
                        end

                        addr @t0, cli_state
                        t1 = CLI_ST_HS_XX_LEN
                        mem32[t0] = t1:32
                        addr @t0, rx_have
                        t1 = 0
                        mem32[t0] = t1:32
                        addr @t0, rx_need
                        t1 = 2
                        mem32[t0] = t1:32
                        goto .read_loop
                    end

                when CLI_ST_HS_XX_LEN then
                    addr @t0, rx_buf
                    mlen = mem16[t0]
                    if mlen <u 64 then
                        invoke disconnect_client
                        goto .done
                    end
                    if mlen >u 1024 then
                        invoke disconnect_client
                        goto .done
                    end
                    addr @t0, cli_state
                    t1 = CLI_ST_HS_XX_MSG3
                    mem32[t0] = t1:32
                    addr @t0, rx_have
                    t1 = 0
                    mem32[t0] = t1:32
                    addr @t0, rx_need
                    mem32[t0] = mlen:32
                    goto .read_loop

                when CLI_ST_HS_XX_MSG3 then
                    addr_stack @a1, frame.mp
                    addr @t0, rx_buf
                    mem64[a1 + noise.MessageParams.src] = t0
                    mem64[a1 + noise.MessageParams.src_len] = need
                    addr @t0, pt_buf
                    mem64[a1 + noise.MessageParams.dst] = t0
                    movi @t0, rdes.RDES_MAX_PLAIN_LEN
                    mem64[a1 + noise.MessageParams.dst_cap] = t0
                    addr @a0, noise_st
                    invoke noise.read_message
                    if r1 == 0 then
                        invoke disconnect_client
                        goto .done
                    end
                    addr @a0, noise_st
                    addr @a1, tx_cipher
                    addr @a2, rx_cipher
                    invoke noise.split
                    if r0 == 0 then
                        invoke disconnect_client
                        goto .done
                    end
                    addr @a0, eph_sk
                    a1 = 32
                    invoke mem.zero
                    invoke complete_auth_handshake
                    goto .read_loop

                when CLI_ST_AUTH_LEN then
                    addr @t0, rx_buf
                    mlen:32 = mem32[t0]
                    if mlen <u 20 then
                        invoke disconnect_client
                        goto .done
                    end
                    movi @t1, rdes.RDES_MAX_CIPHER_LEN
                    if mlen >u t1 then
                        invoke disconnect_client
                        goto .done
                    end
                    addr @t0, cli_state
                    t1 = CLI_ST_AUTH_BODY
                    mem32[t0] = t1:32
                    addr @t0, rx_have
                    t1 = 0
                    mem32[t0] = t1:32
                    addr @t0, rx_need
                    mem32[t0] = mlen:32
                    goto .read_loop

                when CLI_ST_AUTH_BODY then
                    addr @a0, rx_cipher
                    addr @a1, rx_buf
                    a2 := need
                    addr @a3, pt_buf
                    movi @a4, rdes.RDES_MAX_PLAIN_LEN
                    addr_stack @a5, frame.fhdr
                    invoke core.open_frame
                    if r0 <s 0 then
                        invoke disconnect_client
                        goto .done
                    end
                    mlen := r0

                    // Reset for next AEAD record before dispatching
                    addr @t0, cli_state
                    t1 = CLI_ST_AUTH_LEN
                    mem32[t0] = t1:32
                    addr @t0, rx_have
                    t1 = 0
                    mem32[t0] = t1:32
                    addr @t0, rx_need
                    t1 = 4
                    mem32[t0] = t1:32

                    addr_stack @a0, frame.fhdr
                    addr @a1, pt_buf
                    a1 += rdes.RdesFrameHdr.SIZE
                    a2 := mlen
                    invoke dispatch_client_frame
                    goto .read_loop
                end
            .done:
            end
            ret
        end

    // handle_net_messages() -> ret0=1 if peer closed (exit), 0 otherwise
    align 4
    handle_net_messages:
        do
            let rxh @ abi.s0, op @ abi.s1, st @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(desc: u8[ipc.ChanMsgDesc.SIZE], resp: u8[64], hbuf: u64[2]), align 16
            .loop:
                rxh = 0
                mem64[stack + frame.hbuf + 0] = rxh
                mem64[stack + frame.hbuf + 8] = rxh

                addr_stack @t0, frame.desc
                addr_stack @t1, frame.resp
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr_stack @t1, frame.hbuf
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                t1 = 64
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 2
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_REMOTE_NET
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    movi @t0, err.ERR_PEER_CLOSED
                    if r1 == t0 then
                        r0 = 1
                        goto .done
                    end
                    r0 = 0
                    goto .done
                end

                rxh = mem64[stack + frame.hbuf + 0]
                if r0 <u pnet.NetRespHdr.SIZE then
                    goto .drop_h
                end

                addr_stack @t0, frame.resp
                t1:32 = mem32[t0 + pnet.NetRespHdr.magic]
                movi @a0, pnet.NETD_PROTO_MAGIC
                if t1:32 ~= a0:32 then
                    goto .drop_h
                end

                op = mem16[t0 + pnet.NetRespHdr.op]
                st = smem32[t0 + pnet.NetRespHdr.status]

                if op == pnet.NETD_OP_LISTEN then
                    if st == err.OK then
                        t1 = mem64[t0 + pnet.NetRespHdr.aux0]
                        addr @a0, listener_idx
                        mem32[a0] = t1:32
                        addr @a0, listener_ready
                        t1 = 1
                        mem32[a0] = t1:32
                        invoke post_net_accept
                    end
                elseif op == pnet.NETD_OP_ACCEPT then
                    addr @a0, accept_pending
                    t1 = 0
                    mem32[a0] = t1:32

                    if st == err.OK then
                        if rxh ~= 0 then
                            addr @t0, cli_stream_h
                            t1 = mem64[t0]
                            if t1 == 0 then
                                // Adopt new client ByteStream
                                mem64[t0] = rxh
                                rxh = 0

                                addr @t0, cli_state
                                t1 = CLI_ST_HS_HDR
                                mem32[t0] = t1:32
                                addr @t0, rx_have
                                t1 = 0
                                mem32[t0] = t1:32
                                addr @t0, rx_need
                                t1 = rdes.RdesHelloHdr.SIZE
                                mem32[t0] = t1:32
                                addr @t0, tx_head
                                t1 = 0
                                mem32[t0] = t1:32
                                addr @t0, tx_tail
                                mem32[t0] = t1:32
                                addr @t0, tx_len
                                mem32[t0] = t1:32
                                addr @t0, stream_watch_wr
                                mem32[t0] = t1:32

                                // Bind client stream for READABLE | PEER_CLOSED
                                a0 = sc.SYS_PORT_BIND
                                addr @t0, port_h
                                a1 = mem64[t0]
                                addr @t0, cli_stream_h
                                a2 = mem64[t0]
                                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                                movi @a4, KEY_STREAM
                                a5 = 0
                                invoke usys.u_syscall5

                                // Arm 3s handshake timer
                                invoke usys.u_clock_monotonic
                                movi @t1, HS_TIMEOUT_NS
                                r0 += t1
                                a2 := r0
                                a0 = sc.SYS_PORT_TIMER
                                addr @t0, port_h
                                a1 = mem64[t0]
                                movi @a3, KEY_HS_TIMER
                                a4 = 0
                                a5 = 0
                                invoke usys.u_syscall5
                                if r1 == err.OK then
                                    addr @t0, hs_timer_req_id
                                    mem64[t0] = r0
                                end
                            end
                        end
                    else
                        // Re-post accept on transient error
                        invoke post_net_accept
                    end
                end

            .drop_h:
                if rxh ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rxh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                goto .loop
            .done:
            end
            ret
        end

    // handle_porygon_messages() -> ret0=1 if peer closed (exit), 0 otherwise
    align 4
    handle_porygon_messages:
        do
            let blen @ abi.s0, kind @ abi.s1, rxh @ abi.s2, mlen @ abi.s3, seq @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(desc: u8[ipc.ChanMsgDesc.SIZE], hbuf: u64[2], wi_resp: u8[rdes.RdesWaitIdleResp.SIZE], fend: u8[rdes.RdesFrameEnd.SIZE]), align 16
            .loop:
                rxh = 0
                mem64[stack + frame.hbuf + 0] = rxh
                mem64[stack + frame.hbuf + 8] = rxh

                addr_stack @t0, frame.desc
                addr @t1, pory_rx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                addr_stack @t1, frame.hbuf
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 2
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_REMOTE_PORY
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    movi @t0, err.ERR_PEER_CLOSED
                    if r1 == t0 then
                        r0 = 1
                        goto .done
                    end
                    r0 = 0
                    goto .done
                end

                blen := r0
                rxh = mem64[stack + frame.hbuf + 0]
                if blen <u proto.Header.SIZE then
                    goto .drop_h
                end

                addr @t0, pory_rx_buf
                kind = mem16[t0 + proto.Header.kind]

                match kind
                when proto.REMOTE_SCANOUT_ATTACH then
                    if blen <u proto.RemoteScanoutAttach.SIZE then
                        goto .drop_h
                    end
                    if rxh == 0 then
                        goto .drop_h
                    end
                    a0:32 = mem32[t0 + proto.RemoteScanoutAttach.width]
                    a1:32 = mem32[t0 + proto.RemoteScanoutAttach.height]
                    a2:32 = mem32[t0 + proto.RemoteScanoutAttach.stride_bytes]
                    if a0 == 0 then
                        goto .drop_h
                    end
                    if a1 == 0 then
                        goto .drop_h
                    end
                    t1 := a0
                    t1 <<= 2
                    if a2 <u t1 then
                        goto .drop_h
                    end
                    mlen := a2
                    mlen *= a1
                    movi @t1, MAX_SCANOUT_BYTES
                    if mlen == 0 then
                        goto .drop_h
                    end
                    if mlen >u t1 then
                        goto .drop_h
                    end
                    // Page-align mapping size
                    mlen += typ.PAGE_OFFSET_MASK
                    movi @t1, typ.PAGE_MASK
                    mlen &= t1

                    // If a tile-paced frame is mid-flight against old scanout_va, close it cleanly BEFORE unmapping!
                    addr @t0, ftx_active
                    t1:32 = mem32[t0]
                    if t1:32 ~= 0 then
                        t1 = 0
                        mem32[t0] = t1:32
                        addr @t0, ftx_sub_active
                        mem32[t0] = t1:32
                        addr @t0, cli_state
                        t1:32 = mem32[t0]
                        if t1:32 >=u CLI_ST_AUTH_LEN then
                            addr @t0, ftx_seq
                            t1:32 = mem32[t0]
                            addr_stack @t0, frame.fend
                            mem32[t0 + rdes.RdesFrameEnd.frame_seq] = t1:32
                            a0 = rdes.RDES_OP_FRAME_END
                            a1 = 0
                            a2 = 0
                            addr_stack @a3, frame.fend
                            a4 = rdes.RdesFrameEnd.SIZE
                            invoke send_sealed_frame
                            if r0 == 0 then
                                invoke disconnect_client
                            end
                        end
                    end

                    // Unmap & close previous scanout VmObj if mapped
                    addr @t0, scanout_va
                    a2 = mem64[t0]
                    if a2 ~= 0 then
                        t1 = 0
                        mem64[t0] = t1
                        a0 = sc.SYS_VM_UNMAP
                        movi @a1, H_SELF_SPACE
                        addr @t0, scanout_map_len
                        a3 = mem64[t0]
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    addr @t0, scanout_vmo_h
                    a1 = mem64[t0]
                    if a1 ~= 0 then
                        t1 = 0
                        mem64[t0] = t1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end

                    // Map new attenuated RO scanout VmObj
                    movi @a0, H_SELF_SPACE
                    a1 = 0
                    a2 := rxh
                    a3 = 0
                    a4 := mlen
                    a5 = mm.VM_PROT_READ
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        goto .drop_h
                    end

                    addr @t0, scanout_va
                    mem64[t0] = r0
                    addr @t0, scanout_vmo_h
                    mem64[t0] = rxh
                    rxh = 0
                    addr @t0, scanout_map_len
                    mem64[t0] = mlen

                    addr @t0, pory_rx_buf
                    t1:32 = mem32[t0 + proto.RemoteScanoutAttach.width]
                    addr @a0, scanout_w
                    mem32[a0] = t1:32
                    t1:32 = mem32[t0 + proto.RemoteScanoutAttach.height]
                    addr @a0, scanout_h
                    mem32[a0] = t1:32
                    t1:32 = mem32[t0 + proto.RemoteScanoutAttach.stride_bytes]
                    addr @a0, scanout_stride
                    mem32[a0] = t1:32
                    t1:32 = mem32[t0 + proto.RemoteScanoutAttach.scale_q16]
                    addr @a0, scanout_scale_q16
                    mem32[a0] = t1:32
                    t1:32 = mem32[t0 + proto.Header.serial]
                    addr @a0, scanout_gen
                    mem32[a0] = t1:32

                    // Notify authenticated client of updated scanout geometry
                    addr @t0, cli_state
                    t1:32 = mem32[t0]
                    if t1:32 >=u CLI_ST_AUTH_LEN then
                        invoke send_server_hello
                        if r0 == 0 then
                            invoke disconnect_client
                        end
                    end

                    // If a coalesced frame was pending against old geometry, upgrade it to full-frame on new geometry
                    addr @t0, coal_valid
                    t1:32 = mem32[t0]
                    if t1:32 ~= 0 then
                        t1 = 1
                        addr @t0, coal_has_rect
                        mem32[t0] = t1:32
                        t1 = 0
                        addr @t0, coal_x0
                        mem32[t0] = t1:32
                        addr @t0, coal_y0
                        mem32[t0] = t1:32
                        addr @t0, scanout_w
                        t1:32 = mem32[t0]
                        addr @t0, coal_x1
                        mem32[t0] = t1:32
                        addr @t0, scanout_h
                        t1:32 = mem32[t0]
                        addr @t0, coal_y1
                        mem32[t0] = t1:32
                        addr @t0, coal_flags
                        t1:32 = mem32[t0]
                        t1 |= proto.REMOTE_DMG_FULL_FRAME
                        mem32[t0] = t1:32
                        // Immediately promote upgraded coalesced frame if credits & TX headroom allow (prevents idle stall!)
                        invoke drive_frame_tx
                    end

                when proto.REMOTE_FRAME_DAMAGE then
                    if blen <u proto.RemoteFrameDamage.SIZE then
                        goto .drop_h
                    end
                    seq:32 = mem32[t0 + proto.Header.serial]
                    addr @a0, last_frame_seq
                    mem32[a0] = seq:32

                    // Track exact un-ACKed Porygon frames (credit conservation)
                    addr @a0, pory_unacked
                    t1:32 = mem32[a0]
                    t1 += 1
                    mem32[a0] = t1:32

                    // If no authenticated client or no scanout mapped, immediately ACK Porygon so it stays clean
                    addr @a0, cli_state
                    t1:32 = mem32[a0]
                    if t1:32 <u CLI_ST_AUTH_LEN then
                        a0 := seq
                        invoke pory_ack_one
                        goto .drop_h
                    end
                    addr @a0, scanout_va
                    t1 = mem64[a0]
                    if t1 == 0 then
                        a0 := seq
                        invoke pory_ack_one
                        goto .drop_h
                    end

                    // Validate rect_count against received message byte length
                    addr @t0, pory_rx_buf
                    a4 = mem16[t0 + proto.RemoteFrameDamage.rect_count]
                    if a4 >u 16 then
                        a4 = 16
                    end
                    t1 := blen
                    t1 -= proto.RemoteFrameDamage.SIZE
                    t1 >>= 4
                    if a4 >u t1 then
                        a4 := t1
                    end

                    // Pack cursor_x_pt | (cursor_y_pt << 16) | (cursor_kind << 32) into a2
                    a2 = mem16[t0 + proto.RemoteFrameDamage.cursor_kind]
                    a2 <<= 16
                    t1 = mem16[t0 + proto.RemoteFrameDamage.cursor_y_pt]
                    a2 |= t1
                    a2 <<= 16
                    t1 = mem16[t0 + proto.RemoteFrameDamage.cursor_x_pt]
                    a2 |= t1

                    a0 := seq
                    a1:32 = mem32[t0 + proto.RemoteFrameDamage.flags]
                    a3 := t0
                    a3 += proto.RemoteFrameDamage.SIZE

                    // Fast path: start streaming immediately iff idle, no pending coalesce, credits > 0, and tx_len <= low-water.
                    // Otherwise coalesce (superseding any earlier coalesced frame & ACKing it cleanly).
                    addr @t0, ftx_active
                    t1:32 = mem32[t0]
                    if t1:32 ~= 0 then
                        invoke coalesce_damage
                        invoke drive_frame_tx
                        goto .drop_h
                    end
                    addr @t0, coal_valid
                    t1:32 = mem32[t0]
                    if t1:32 ~= 0 then
                        invoke coalesce_damage
                        invoke drive_frame_tx
                        goto .drop_h
                    end
                    addr @t0, cli_credits
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        invoke coalesce_damage
                        goto .drop_h
                    end
                    addr @t0, tx_len
                    t1:32 = mem32[t0]
                    movi @t0, TX_FRAME_LOW_WATER
                    if t1:32 >u t0:32 then
                        invoke coalesce_damage
                        invoke drive_frame_tx
                        goto .drop_h
                    end

                    addr @t0, cli_credits
                    t1:32 = mem32[t0]
                    t1 -= 1
                    mem32[t0] = t1:32
                    invoke start_frame_tx
                    if r0 ~= 0 then
                        invoke drive_frame_tx
                    end

                when proto.REMOTE_STATE_SNAPSHOT_RESP then
                    addr @a0, cli_state
                    t1:32 = mem32[a0]
                    if t1:32 >=u CLI_ST_AUTH_LEN then
                        seq:32 = mem32[t0 + proto.Header.serial]
                        a0 = rdes.RDES_OP_SNAP_RESP
                        a1 = 0
                        a2 := seq
                        a3 := t0
                        a4 := blen
                        invoke send_sealed_frame
                        if r0 == 0 then
                            invoke disconnect_client
                        end
                    end

                when proto.REMOTE_HIT_TEST_RESP then
                    addr @a0, cli_state
                    t1:32 = mem32[a0]
                    if t1:32 >=u CLI_ST_AUTH_LEN then
                        seq:32 = mem32[t0 + proto.Header.serial]
                        a0 = rdes.RDES_OP_HIT_RESP
                        a1 = 0
                        a2 := seq
                        a3 := t0
                        a4 := blen
                        invoke send_sealed_frame
                        if r0 == 0 then
                            invoke disconnect_client
                        end
                    end

                when proto.REMOTE_CLIPBOARD_DATA then
                    addr @a0, cli_state
                    t1:32 = mem32[a0]
                    if t1:32 >=u CLI_ST_AUTH_LEN then
                        seq:32 = mem32[t0 + proto.Header.serial]
                        a4 := blen
                        a4 -= proto.Header.SIZE
                        t1:32 = mem32[t0 + proto.Header.aux]
                        if t1 <u a4 then
                            a4 := t1
                        end
                        a0 = rdes.RDES_OP_CLIP_PUSH
                        a1 = 0
                        a2 := seq
                        a3 := t0
                        a3 += proto.Header.SIZE
                        invoke send_sealed_frame
                        if r0 == 0 then
                            invoke disconnect_client
                        end
                    end

                when proto.REMOTE_WAIT_IDLE_RESP then
                    addr @a0, cli_state
                    t1:32 = mem32[a0]
                    if t1:32 >=u CLI_ST_AUTH_LEN then
                        addr_stack @a3, frame.wi_resp
                        t1:32 = mem32[t0 + proto.Header.aux]
                        mem32[a3 + rdes.RdesWaitIdleResp.idle] = t1:32
                        t1:32 = mem32[t0 + proto.Header.serial]
                        mem32[a3 + rdes.RdesWaitIdleResp.frame_seq] = t1:32
                        addr @a0, pending_wait_idle_seq
                        a2:32 = mem32[a0]
                        a0 = rdes.RDES_OP_WAIT_IDLE_R
                        a1 = 0
                        a4 = rdes.RdesWaitIdleResp.SIZE
                        invoke send_sealed_frame
                        if r0 == 0 then
                            invoke disconnect_client
                        end
                    end
                end

            .drop_h:
                if rxh ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rxh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                goto .loop
            .done:
            end
            ret
        end

    // ========================================================================
    // Entrypoint (_start)
    // ========================================================================

    align 4
    _start:
        do
            let cfg_va @ abi.s0, lport @ abi.s1, exit_code @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(ev: u8[ipc.PortEvent.SIZE], tmp_sk: u8[32]), align 16
                exit_code = 1

                // 1. Map Slot 5 (HANDLE_REMOTE_CFG) RO and validate RemoteConfigVmo
                movi @a0, H_SELF_SPACE
                a1 = 0
                movi @a2, H_REMOTE_CFG
                a3 = 0
                movi @a4, typ.PAGE_SIZE
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .exit_now
                end
                cfg_va := r0

                t0:32 = mem32[cfg_va + proto.RemoteConfigVmo.magic]
                movi @t1, proto.REMOTE_CFG_MAGIC
                if t0:32 ~= t1:32 then
                    goto .unmap_cfg_exit
                end
                t0:32 = mem32[cfg_va + proto.RemoteConfigVmo.version]
                if t0:32 ~= proto.REMOTE_CFG_VERSION then
                    goto .unmap_cfg_exit
                end

                // Snapshot RemoteConfigVmo into BSS
                addr @a0, cfg_copy
                a1 := cfg_va
                a2 = proto.RemoteConfigVmo.SIZE
                invoke mem.copy

                // Unmap & close Slot 5 config VmObj cleanly
                a0 = sc.SYS_VM_UNMAP
                movi @a1, H_SELF_SPACE
                a2 := cfg_va
                movi @a3, typ.PAGE_SIZE
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                cfg_va = 0

                a0 = sc.SYS_HANDLE_CLOSE
                movi @a1, H_REMOTE_CFG
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5

                // If neither enabled nor dev_mode, exit cleanly (0)
                addr @t0, cfg_copy
                t1:32 = mem32[t0 + proto.RemoteConfigVmo.flags]
                a0 := t1
                a0 &= proto.REMOTE_CFG_ENABLED | proto.REMOTE_CFG_DEV_MODE
                if a0 == 0 then
                    exit_code = 0
                    goto .exit_now
                end

                // Record dev_mode flag (0 or 1)
                a0 := t1
                a0 &= proto.REMOTE_CFG_DEV_MODE
                if a0 ~= 0 then
                    a0 = 1
                end
                addr @t0, dev_mode
                mem32[t0] = a0:32

                // 2. Derive host X25519 private key (dev_mode deterministic OR cfg/CSPRNG)
                if a0 ~= 0 then
                    addr @a0, host_sk
                    movi @a1, rdes.RDES_DEV_SRV_KEY_SEED
                    invoke core.fill_dev_key

                    addr_stack @a0, frame.tmp_sk
                    movi @a1, rdes.RDES_DEV_CLI_KEY_SEED
                    invoke core.fill_dev_key

                    addr @a0, dev_cli_pk
                    addr_stack @a1, frame.tmp_sk
                    invoke x25519.pubkey

                    addr_stack @a0, frame.tmp_sk
                    a1 = 32
                    invoke mem.zero
                else
                    // Check if cfg_copy.host_sk is non-zero
                    addr @t0, cfg_copy
                    t0 += proto.RemoteConfigVmo.host_sk
                    a0 = mem64[t0 + 0]
                    t1 = mem64[t0 + 8]
                    a0 |= t1
                    t1 = mem64[t0 + 16]
                    a0 |= t1
                    t1 = mem64[t0 + 24]
                    a0 |= t1
                    if a0 ~= 0 then
                        addr @a0, host_sk
                        a1 := t0
                        a2 = 32
                        invoke mem.copy
                    else
                        a0 = sc.SYS_GETRANDOM
                        addr @a1, host_sk
                        a2 = 32
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 ~= err.OK then
                            goto .exit_now
                        end
                        if r0 ~= 32 then
                            goto .exit_now
                        end
                    end
                end

                // Listen port (default 7070)
                addr @t0, cfg_copy
                lport = mem16[t0 + proto.RemoteConfigVmo.port]
                if lport == 0 then
                    movi @lport, rdes.RDES_DEFAULT_PORT
                end

                // 3. Create single Port & bind Slot 3 (Porygon) + Slot 4 (network.exe)
                a0 = sc.SYS_PORT_CREATE
                movi @a1, H_SELF_JOB
                a2 = 32
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .exit_now
                end
                addr @t0, port_h
                mem64[t0] = r0

                a1 := r0
                a0 = sc.SYS_PORT_BIND
                movi @a2, H_REMOTE_PORY
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                movi @a4, KEY_PORYGON
                a5 = 0
                invoke usys.u_syscall5

                a0 = sc.SYS_PORT_BIND
                addr @t0, port_h
                a1 = mem64[t0]
                movi @a2, H_REMOTE_NET
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                movi @a4, KEY_NET
                a5 = 0
                invoke usys.u_syscall5

                // 4. Send NETD_OP_LISTEN(port, backlog=4) -> handle_net_messages will immediately post NETD_OP_ACCEPT
                a0 = pnet.NETD_OP_LISTEN
                a1 := lport
                a2 = 4
                invoke send_netd_req

                // 5. Send REMOTE_HELLO(cap_mask) to Porygon to receive REMOTE_SCANOUT_ATTACH
                a0 = proto.REMOTE_HELLO
                a1 = 1
                addr @t0, cfg_copy
                a2:32 = mem32[t0 + proto.RemoteConfigVmo.cap_mask]
                invoke send_pory_header

                // 6. Main 0%-idle-CPU Port Event Loop
                exit_code = 0
            .event_loop:
                a0 = sc.SYS_PORT_WAIT
                addr @t0, port_h
                a1 = mem64[t0]
                addr_stack @a2, frame.ev
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .event_loop
                end
                if r0 == 0 then
                    goto .event_loop
                end

                addr_stack @t0, frame.ev
                t1 = mem64[t0 + ipc.PortEvent.user_key]

                if t1 == KEY_PORYGON then
                    invoke handle_porygon_messages
                    if r0 ~= 0 then
                        goto .exit_now
                    end
                    addr_stack @t0, frame.ev
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 &= ipc.SIG_PEER_CLOSED
                    if t1 ~= 0 then
                        goto .exit_now
                    end
                elseif t1 == KEY_NET then
                    invoke handle_net_messages
                    if r0 ~= 0 then
                        goto .exit_now
                    end
                    addr_stack @t0, frame.ev
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 &= ipc.SIG_PEER_CLOSED
                    if t1 ~= 0 then
                        goto .exit_now
                    end
                elseif t1 == KEY_STREAM then
                    addr_stack @t0, frame.ev
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    a0 := t1
                    a0 &= ipc.SIG_WRITABLE
                    if a0 ~= 0 then
                        invoke flush_tx
                    end
                    addr_stack @t0, frame.ev
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    a0 := t1
                    a0 &= ipc.SIG_READABLE
                    if a0 ~= 0 then
                        invoke handle_stream_readable
                    end
                    addr_stack @t0, frame.ev
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    a0 := t1
                    a0 &= ipc.SIG_PEER_CLOSED
                    if a0 ~= 0 then
                        addr @t0, cli_stream_h
                        t1 = mem64[t0]
                        if t1 ~= 0 then
                            invoke disconnect_client
                        end
                    end
                elseif t1 == KEY_HS_TIMER then
                    addr_stack @t0, frame.ev
                    a0 = smem32[t0 + ipc.PortEvent.status]
                    if a0 == err.OK then
                        a1 = mem64[t0 + ipc.PortEvent.req_id]
                        addr @t0, hs_timer_req_id
                        t1 = mem64[t0]
                        if a1 == t1 then
                            t1 = 0
                            mem64[t0] = t1
                            addr @t0, cli_state
                            t1:32 = mem32[t0]
                            if t1:32 >=u CLI_ST_HS_HDR then
                                if t1:32 <u CLI_ST_AUTH_LEN then
                                    invoke disconnect_client
                                end
                            end
                        end
                    end
                elseif t1 == KEY_ACCEPT_RETRY then
                    addr @t0, accept_retry_armed
                    t1 = 0
                    mem32[t0] = t1:32
                    invoke post_net_accept
                elseif t1 == KEY_PORY_ACK_RETRY then
                    addr @t0, pory_ack_retry_armed
                    t1 = 0
                    mem32[t0] = t1:32
                    invoke flush_pory_acks
                end
                goto .event_loop

            .unmap_cfg_exit:
                if cfg_va ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := cfg_va
                    movi @a3, typ.PAGE_SIZE
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            .exit_now:
                a0 = sc.SYS_PROC_EXIT
                a1 := exit_code
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    emit mem.text
    emit usys.text
    emit fe.text
    emit x25519.text
    emit sha.text
    emit cc.text
    emit noise.text
    emit qoi.text
    emit lz4.text
    emit core.text

end

// ============================================================================
// Fixed BSS Arena (Zero Heap Allocations)
// ============================================================================

region bss, nobits, align=16
    port_h:                reserve u64[1]
    cli_stream_h:          reserve u64[1]
    hs_timer_req_id:       reserve u64[1]
    scanout_vmo_h:         reserve u64[1]
    scanout_va:            reserve u64[1]
    scanout_map_len:       reserve u64[1]

    net_req_seq:           reserve u32[1]
    listener_idx:          reserve u32[1]
    listener_ready:        reserve u32[1]
    accept_pending:        reserve u32[1]
    accept_retry_armed:    reserve u32[1]
    dev_mode:              reserve u32[1]
    cli_state:             reserve u32[1]
    hs_mode:               reserve u32[1]
    cli_credits:           reserve u32[1]
    stream_watch_wr:       reserve u32[1]
    rx_have:               reserve u32[1]
    rx_need:               reserve u32[1]
    tx_head:               reserve u32[1]
    tx_tail:               reserve u32[1]
    tx_len:                reserve u32[1]
    scanout_w:             reserve u32[1]
    scanout_h:             reserve u32[1]
    scanout_stride:        reserve u32[1]
    scanout_scale_q16:     reserve u32[1]
    scanout_gen:           reserve u32[1]
    last_frame_seq:        reserve u32[1]
    pending_wait_idle_seq: reserve u32[1]
    pory_unacked:          reserve u32[1]
    pory_ack_pending:      reserve u32[1]
    pory_ack_seq:          reserve u32[1]
    pory_ack_retry_armed:  reserve u32[1]

    // Incremental tile-paced TX cursor & superseded-frame coalescer (zero heap)
    ftx_active:            reserve u32[1]
    ftx_seq:               reserve u32[1]
    ftx_rect_cnt:          reserve u32[1]
    ftx_rect_idx:          reserve u32[1]
    ftx_sub_active:        reserve u32[1]
    ftx_rx0:               reserve u32[1]
    ftx_ry0:               reserve u32[1]
    ftx_rx1:               reserve u32[1]
    ftx_ry1:               reserve u32[1]
    ftx_sub_x:             reserve u32[1]
    ftx_sub_y:             reserve u32[1]

    coal_valid:            reserve u32[1]
    coal_has_rect:         reserve u32[1]
    coal_seq:              reserve u32[1]
    coal_flags:            reserve u32[1]
    coal_x0:               reserve u32[1]
    coal_y0:               reserve u32[1]
    coal_x1:               reserve u32[1]
    coal_y1:               reserve u32[1]
    align 8
    coal_cursor_packed:    reserve u64[1]

    align 16
    ftx_rects:             reserve u8[16 * proto.DamageRect.SIZE]

    align 16
    cfg_copy:              reserve u8[proto.RemoteConfigVmo.SIZE]
    host_sk:               reserve u8[32]
    dev_cli_pk:            reserve u8[32]
    eph_sk:                reserve u8[32]

    align 16
    noise_st:              reserve u8[noise.NoiseState.SIZE]
    tx_cipher:             reserve u8[noise.NoiseCipher.SIZE]
    rx_cipher:             reserve u8[noise.NoiseCipher.SIZE]

    align 16
    pory_rx_buf:           reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    pory_tx_buf:           reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    rx_buf:                reserve u8[rdes.RDES_MAX_CIPHER_LEN]
    pt_buf:                reserve u8[rdes.RDES_MAX_PLAIN_LEN]
    tx_rec_buf:            reserve u8[rdes.RDES_MAX_CIPHER_LEN + 4]
    tx_ring_buf:           reserve u8[TX_RING_CAP]
    tile_rgba_buf:         reserve u8[TILE_RGBA_CAP]
    tile_enc_buf:          reserve u8[TILE_ENC_CAP]
end
