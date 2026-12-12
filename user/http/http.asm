// user/http/http.asm — Ruby Shared HTTPS/1.1 & HTTP/1.1 Client Service (GEX_KIND_USER, 100% PIC)
// Pure portable dual-arch Kyogre assembly (sysv_x64 + aapcs64), 0% idle CPU single-Port loop.
//
// Handle Slot Contract:
//   Slot 0 = Self Proc, Slot 1 = Self VmSpace, Slot 2 = Owning Job,
//   Slot 3 = H_HTTP_NET   (OBJ_CHANNEL_END to network.exe, escrowed Slot 7 H_NETD_CTL2),
//   Slot 4 = H_HTTP_CTL   (OBJ_CHANNEL_END broker channel from emerald.exe, privileged CAN_MINT),
//   Slot 5 = H_HTTP_ROOTS (optional sealed RO VmObj "RPKI" WebPKI CA pack; falls back to tls_roots.asm).

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "user/lib/system_calls.asm" as usys
import "user/lib/network_messages.asm" as pnet
import "user/lib/http_messages.asm" as phttp
import "user/lib/tls_stream.asm" as tlss
import "user/lib/tls_roots.asm" as tlsr
import "user/http/http_core.asm" as core

export _start

// ---- Deterministic Capability Handle Slots ----
H_SELF_PROC          = (1 << 16) | 0
H_SELF_SPACE         = (1 << 16) | 1
H_SELF_JOB           = (1 << 16) | 2
H_HTTP_NET           = (1 << 16) | 3
H_HTTP_CTL           = (1 << 16) | 4
H_HTTP_ROOTS         = (1 << 16) | 5

// ---- Service Capacities & Port Event Keys ----
MAX_HTTP_CLIENTS     = 16
MAX_HTTP_CONNS       = 4
MAX_CONNS_PER_CLIENT = 2

KEY_NET              = 100
KEY_TIMER            = 500
KEY_CLI_BASE         = 600                  // 600..615
KEY_CONN_BASE        = 700                  // 700..703

// ---- Client Slot Flags ----
CLI_FLAG_ACTIVE      = 1 << 0
CLI_FLAG_ALLOW_LAN   = 1 << 1
CLI_FLAG_CAN_MINT    = 1 << 2

// ---- Connection States ----
CONN_ST_FREE         = 0
CONN_ST_WAIT_TIME    = 1
CONN_ST_DNS          = 2
CONN_ST_CONNECT      = 3
CONN_ST_TLS_HS       = 4
CONN_ST_SEND         = 5
CONN_ST_RECV         = 6

// ---- SNTP Wall-Clock Sync States ----
SNTP_ST_IDLE         = 0
SNTP_ST_DNS          = 1
SNTP_ST_QUERY        = 2

// ---- Timing & Buffer Limits ----
MIN_VALID_UNIX_SEC   = 1735689600           // 2025-01-01T00:00:00Z
NS_PER_MS            = 1000000
NS_PER_SEC           = 1000000000
SNTP_TIMEOUT_MS      = 10000
MAX_RPKI_PACK_BYTES  = 1048576              // 1 MiB ceiling for RPKI CA pack VmObj
REQ_HDR_BUF_CAP      = 2048
REQ_INLINE_CAP       = 4096
RESP_INLINE_CAP      = 3072
IO_SCRATCH_CAP       = 4096

// ---- Per-Connection Control Block (layout=c, naturally aligned) ----
struct HttpConn, layout=c
    state:            u32                   // +0x00  CONN_ST_*
    owner_cli:        u32                   // +0x04  0..MAX_HTTP_CLIENTS-1
    req_id:           u32                   // +0x08  client correlation ID
    net_req_id:       u32                   // +0x0C  active network.exe req_id (DNS/CONNECT)
    resolved_ip:      u32                   // +0x10  target IPv4 NBO
    method:           u32                   // +0x14  HTTP_METHOD_*
    max_body:         u32                   // +0x18  clamped <= HTTP_MAX_BODY_BYTES
    req_hdr_len:      u32                   // +0x1C  formatted HTTP request header bytes
    req_hdr_sent:     u32                   // +0x20  bytes of req_hdr_buf written
    req_body_len:     u32                   // +0x24  request body byte length
    req_body_sent:    u32                   // +0x28  bytes of request body written
    resp_body_len:    u32                   // +0x2C  decoded response body bytes stored
    resp_vmo_sz:      u32                   // +0x30  page-aligned response VmObj size (0 if inline)
    req_vmo_sz:       u32                   // +0x34  page-aligned request VmObj size (0 if inline)
    stream_h:         u64                   // +0x38  TCP ByteStream handle
    req_vmo_h:        u64                   // +0x40  optional moved RO request body VmObj
    req_vmo_va:       u64                   // +0x48  mapped RO VA of req_vmo_h
    resp_vmo_h:       u64                   // +0x50  optional response body VmObj (sealed RO on finish)
    resp_vmo_va:      u64                   // +0x58  mapped RW VA of resp_vmo_h
    deadline_ns:      u64                   // +0x60  monotonic timeout deadline
    url:              core.ParsedUrl        // +0x68  784 B
    parser:           core.HttpRespParser   // +0x378 2624 B
    req_hdr_buf:      u8[REQ_HDR_BUF_CAP]   // +0xDB8 2048 B
    req_inline_body:  u8[REQ_INLINE_CAP]    // +0x15B8 4096 B
    resp_inline_body: u8[RESP_INLINE_CAP]   // +0x25B8 3072 B
end
assert HttpConn.SIZE == 12728

// ============================================================================
// Function Contracts (Machine-Checked on sysv_x64 + aapcs64)
// ============================================================================

contract conn_ptr
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract tls_ptr
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract probe_roots_vmo
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

contract get_unix_now
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 48
    stack_net 0
end

contract cancel_active_timer
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

contract rearm_nearest_timer
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract send_netd_hdr
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 80
    stack_net 0
end

contract send_netd_dns_name
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract send_netd_cancel
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract maybe_start_sntp
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract send_client_resp
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

contract conn_cleanup
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract conn_fail
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract conn_complete
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 320
    stack_net 0
end

contract conn_begin_resolve
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 384
    stack_net 0
end

contract conn_begin_connect
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 320
    stack_net 0
end

contract conn_start_tls
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 2240
    stack_net 0
end

contract conn_flush_tls_tx
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract conn_pump_send
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1664
    stack_net 0
end

contract conn_promote_resp_vmo
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 80
    stack_net 0
end

contract conn_feed_response
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract conn_pump_io
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 7808
    stack_net 0
end

contract client_close
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract handle_client_msg
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract handle_net_msg
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 8192
    stack_net 0
end

contract handle_timer_event
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 320
    stack_net 0
end

// ============================================================================
// Read-Only Data
// ============================================================================
region rodata, alloc, align=16
    sntp_host: byte "time.cloudflare.com"
    SNTP_HOST_LEN = 19

    emit tlss.rodata
    emit tlsr.rodata
    emit core.rodata
end

// ============================================================================
// BSS (Zero-Initialized Mutable Service State)
// ============================================================================
region bss, write, nobits, align=16
    port_h:              reserve u64[1]
    active_timer_req_id: reserve u64[1]
    net_req_seq:         reserve u32[1]
    sntp_state:          reserve u32[1]
    sntp_req_id:         reserve u32[1]
    sntp_valid:          reserve u32[1]
    sntp_base_sec:       reserve u64[1]
    sntp_mono_ns:        reserve u64[1]
    sntp_deadline_ns:    reserve u64[1]

    // WebPKI root CA pack (from optional Slot 5 VmObj; 0 -> fallback tls_roots.asm)
    rpki_va:             reserve u64[1]
    rpki_len:            reserve u64[1]
    fallback_root_ptrs:  reserve u64[16]
    fallback_root_lens:  reserve u64[16]

    // Multi-client table (slot 0 = H_HTTP_CTL broker; slots 1..15 = minted clients)
    cli_handles:         reserve u64[MAX_HTTP_CLIENTS]
    cli_flags:           reserve u8[MAX_HTTP_CLIENTS]

    // Concurrent HTTP/HTTPS connection slots
    conns:               reserve u8[MAX_HTTP_CONNS * HttpConn.SIZE]
    conn_tls:            reserve u8[MAX_HTTP_CONNS * tlss.TlsStream.SIZE]

    // Shared single-threaded IPC & I/O scratch buffers
    ev_buf:              reserve u8[ipc.PortEvent.SIZE]
    chan_desc:           reserve u8[ipc.ChanMsgDesc.SIZE]
    chan_grants:         reserve u8[st.HandleGrant.SIZE * 2]
    chan_rx_handles:     reserve u64[8]
    chan_ends:           reserve u64[2]
    cli_rx_buf:          reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    cli_tx_buf:          reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    net_tx_buf:          reserve u8[512]
    net_rx_buf:          reserve u8[256]
    io_scratch:          reserve u8[IO_SCRATCH_CAP]
    seed32_buf:          reserve u8[32]
    fmt_args:            reserve u8[core.HttpReqFmtArgs.SIZE]
    written_tmp:         reserve u32[2]
end

// ============================================================================
// Executable Code
// ============================================================================
region text, exec, align=16

    // conn_ptr(arg0=idx) -> ret0 = &conns[idx]
    align 4
    conn_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            r0 := idx
            movi @t1, HttpConn.SIZE
            r0 *= t1
            addr @t0, conns
            r0 += t0
            ret
        end

    // tls_ptr(arg0=idx) -> ret0 = &conn_tls[idx]
    align 4
    tls_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            r0 := idx
            movi @t1, tlss.TlsStream.SIZE
            r0 *= t1
            addr @t0, conn_tls
            r0 += t0
            ret
        end

    // probe_roots_vmo() — probes optional Slot 5 H_HTTP_ROOTS ("RPKI" v1 RO VmObj)
    align 4
    probe_roots_vmo:
        do
            let pva @ abi.s0, total @ abi.s1, alen @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                pva = 0
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_HTTP_ROOTS
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .done
                end
                t0 := r0
                t0 &= 0xFFFF
                if t0 ~= typ.OBJ_VMOBJ then
                    goto .done
                end

                // Map first 4 KiB RO to inspect RpkiHeader
                movi @a0, H_SELF_SPACE
                a1 = 0
                movi @a2, H_HTTP_ROOTS
                a3 = 0
                movi @a4, typ.PAGE_SIZE
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .done
                end
                pva := r0

                t0:32 = mem32[pva + tlss.RpkiHeader.magic]
                movi @t1, tlss.RPKI_MAGIC
                if t0:32 ~= t1:32 then
                    goto .unmap_probe
                end
                t0:32 = mem32[pva + tlss.RpkiHeader.version]
                if t0:32 ~= tlss.RPKI_VERSION then
                    goto .unmap_probe
                end
                t0:32 = mem32[pva + tlss.RpkiHeader.count]
                if t0:32 == 0 then
                    goto .unmap_probe
                end
                if t0:32 >u tlss.TLS_STREAM_MAX_ROOTS then
                    goto .unmap_probe
                end
                total:32 = mem32[pva + tlss.RpkiHeader.total_bytes]
                if total <u tlss.RPKI_HDR_SIZE then
                    goto .unmap_probe
                end
                movi @t1, MAX_RPKI_PACK_BYTES
                if total >u t1 then
                    goto .unmap_probe
                end

                // If fits in first 4 KiB page, keep probe mapping directly
                movi @t1, typ.PAGE_SIZE
                if total <=u t1 then
                    addr @t0, rpki_va
                    mem64[t0] = pva
                    addr @t0, rpki_len
                    mem64[t0] = total
                    goto .done
                end

                // Unmap 4 KiB probe & remap full page-aligned pack RO
                a0 = sc.SYS_VM_UNMAP
                movi @a1, H_SELF_SPACE
                a2 := pva
                movi @a3, typ.PAGE_SIZE
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                pva = 0

                alen := total
                alen += typ.PAGE_OFFSET_MASK
                movi @t1, typ.PAGE_MASK
                alen &= t1

                movi @a0, H_SELF_SPACE
                a1 = 0
                movi @a2, H_HTTP_ROOTS
                a3 = 0
                a4 := alen
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 == err.OK then
                    addr @t0, rpki_va
                    mem64[t0] = r0
                    addr @t0, rpki_len
                    mem64[t0] = total
                end
                goto .done

            .unmap_probe:
                if pva ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := pva
                    movi @a3, typ.PAGE_SIZE
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            .done:
            end
            ret
        end

    // get_unix_now() -> ret0 = authoritative Unix epoch seconds (>= 2025-01-01) or 0 if unavailable
    align 4
    get_unix_now:
        do
            let sec @ abi.s0
            let a0 @ abi.arg0, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                invoke usys.u_clock_realtime
                if r1 == err.OK then
                    a0 := r0
                    invoke core.ns_to_sec
                    sec := r0
                    movi @t1, MIN_VALID_UNIX_SEC
                    if sec >=u t1 then
                        r0 := sec
                        goto .done
                    end
                end

                addr @t0, sntp_valid
                t1:32 = mem32[t0]
                if t1:32 ~= 0 then
                    invoke usys.u_clock_monotonic
                    addr @t0, sntp_mono_ns
                    t1 = mem64[t0]
                    if r0 >u t1 then
                        a0 := r0
                        a0 -= t1
                        invoke core.ns_to_sec
                    else
                        r0 = 0
                    end
                    addr @t0, sntp_base_sec
                    t1 = mem64[t0]
                    r0 += t1
                    goto .done
                end

                r0 = 0
            .done:
            end
            ret
        end

    // cancel_active_timer()
    align 4
    cancel_active_timer:
        do
            let rid @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                addr @t0, active_timer_req_id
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

    // rearm_nearest_timer() — arms KEY_TIMER only when >=1 conn or SNTP is active (0% idle CPU!)
    align 4
    rearm_nearest_timer:
        do
            let best @ abi.s0, idx @ abi.s1, cp @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                invoke cancel_active_timer
                best = 0

                // Check SNTP deadline if active
                addr @t0, sntp_state
                t1:32 = mem32[t0]
                if t1:32 ~= SNTP_ST_IDLE then
                    addr @t0, sntp_deadline_ns
                    best = mem64[t0]
                end

                // Check active connection deadlines
                idx = 0
                while idx <u MAX_HTTP_CONNS do
                    a0 := idx
                    invoke conn_ptr
                    cp := r0
                    t1:32 = mem32[cp + HttpConn.state]
                    if t1:32 ~= CONN_ST_FREE then
                        t0 = mem64[cp + HttpConn.deadline_ns]
                        if t0 ~= 0 then
                            if best == 0 then
                                best := t0
                            elseif t0 <u best then
                                best := t0
                            end
                        end
                    end
                    idx += 1
                end

                if best ~= 0 then
                    a0 = sc.SYS_PORT_TIMER
                    addr @t0, port_h
                    a1 = mem64[t0]
                    a2 := best
                    movi @a3, KEY_TIMER
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        addr @t0, active_timer_req_id
                        mem64[t0] = r0
                    end
                end
            end
            ret
        end

    // send_netd_hdr(a0=op, a1=port, a2=ipv4_be, a3=arg0, a4=pay_ptr, a5=pay_len) -> ret0 = req_id (0 on fail)
    align 4
    send_netd_hdr:
        do
            let rid @ abi.s0, plen @ abi.s1, pptr @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                pptr := a4
                plen := a5

                addr @t0, net_req_seq
                rid:32 = mem32[t0]
                rid += 1
                if rid == 0 then
                    rid = 1
                end
                mem32[t0] = rid:32

                addr @t0, net_tx_buf
                movi @t1, pnet.NETD_PROTO_MAGIC
                mem32[t0 + pnet.NetReqHdr.magic] = t1:32
                t1 = pnet.NETD_PROTO_VERSION
                mem16[t0 + pnet.NetReqHdr.version] = t1
                mem16[t0 + pnet.NetReqHdr.op] = a0
                mem32[t0 + pnet.NetReqHdr.req_id] = rid:32
                mem16[t0 + pnet.NetReqHdr.port] = a1
                t1 = 0
                mem16[t0 + pnet.NetReqHdr.flags] = t1
                mem32[t0 + pnet.NetReqHdr.ipv4_be] = a2:32
                mem32[t0 + pnet.NetReqHdr.arg0] = a3:32

                if plen >u 0 then
                    if pptr ~= 0 then
                        if plen >u 256 then
                            r0 = 0
                            goto .done
                        end
                        addr @a0, net_tx_buf
                        a0 += pnet.NetReqHdr.SIZE
                        a1 := pptr
                        a2 := plen
                        invoke mem.copy
                    end
                end

                addr @t0, chan_desc
                addr @t1, net_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 := plen
                t1 += pnet.NetReqHdr.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 0
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_HTTP_NET
                addr @a2, chan_desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = 0
                    goto .done
                end
                r0 := rid
            .done:
            end
            ret
        end

    // send_netd_dns_name(a0=name_ptr, a1=name_len) -> ret0 = req_id (0 on fail)
    align 4
    send_netd_dns_name:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            frame save abi.lr, align 16
                a4 := a0
                a5 := a1
                a0 = pnet.NETD_OP_DNS_A
                a1 = 0
                a2 = 0
                a3 = 0
                invoke send_netd_hdr
            end
            ret
        end

    // send_netd_cancel(a0=target_net_req_id)
    align 4
    send_netd_cancel:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            frame save abi.lr, align 16
                if a0 ~= 0 then
                    a3 := a0
                    a0 = pnet.NETD_OP_CANCEL
                    a1 = 0
                    a2 = 0
                    a4 = 0
                    a5 = 0
                    invoke send_netd_hdr
                end
            end
            ret
        end

    // maybe_start_sntp() — kicks off one-shot DNS("time.cloudflare.com") -> SNTP if idle
    align 4
    maybe_start_sntp:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, sntp_valid
                t1:32 = mem32[t0]
                if t1:32 ~= 0 then
                    goto .done
                end
                addr @t0, sntp_state
                t1:32 = mem32[t0]
                if t1:32 ~= SNTP_ST_IDLE then
                    goto .done
                end

                addr @a0, sntp_host
                a1 = SNTP_HOST_LEN
                invoke send_netd_dns_name
                if r0 ~= 0 then
                    addr @t0, sntp_req_id
                    mem32[t0] = r0:32
                    t1 = SNTP_ST_DNS
                    addr @t0, sntp_state
                    mem32[t0] = t1:32
                    invoke usys.u_clock_monotonic
                    movi @t1, SNTP_TIMEOUT_MS * NS_PER_MS
                    r0 += t1
                    addr @t0, sntp_deadline_ns
                    mem64[t0] = r0
                    invoke rearm_nearest_timer
                end
            .done:
            end
            ret
        end

    // send_client_resp(a0=cli_idx, a1=req_id, a2=http_status, a3=err_code, a4=move_handle, a5=rights_mask) -> ret0 = err
    // Note: for simple error / OPEN_CLIENT / metadata responses with headers_len=0, body_len=0.
    align 4
    send_client_resp:
        do
            let cli @ abi.s0, hmove @ abi.s1, rmask @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cli := a0
                hmove := a4
                rmask := a5

                addr @t0, cli_flags
                t1 = mem8[t0 + cli]
                t1 &= CLI_FLAG_ACTIVE
                if t1 == 0 then
                    r0 = err.ERR_PEER_CLOSED
                    goto .done
                end

                addr @t0, cli_tx_buf
                movi @t1, phttp.HTTP_MSG_MAGIC
                mem32[t0 + phttp.HttpRespHdr.magic] = t1:32
                t1 = phttp.HTTP_PROTO_VERSION
                mem16[t0 + phttp.HttpRespHdr.version] = t1
                mem16[t0 + phttp.HttpRespHdr.http_status] = a2
                mem32[t0 + phttp.HttpRespHdr.req_id] = a1:32
                mem32[t0 + phttp.HttpRespHdr.err_code] = a3:32
                t1 = 0
                mem32[t0 + phttp.HttpRespHdr.headers_len] = t1:32
                mem32[t0 + phttp.HttpRespHdr.body_len] = t1:32

                addr @t0, chan_desc
                addr @t1, cli_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = phttp.HttpRespHdr.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                if hmove ~= 0 then
                    addr @t1, chan_grants
                    mem64[t1 + st.HandleGrant.src_handle] = hmove
                    a0 = 0
                    mem32[t1 + st.HandleGrant.dst_slot] = a0:32
                    mem32[t1 + st.HandleGrant.rights_mask] = rmask:32
                    a0 = st.GRANT_MOVE
                    mem32[t1 + st.HandleGrant.flags] = a0:32
                    a0 = 0
                    mem32[t1 + st.HandleGrant.pad] = a0:32
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                    t1 = 1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                else
                    t1 = 0
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                end
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                addr @t0, cli_handles
                a1 = mem64[t0 + cli * 8]
                addr @a2, chan_desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                r0 := r1
            .done:
            end
            ret
        end

    // conn_cleanup(a0=conn_idx) — releases all handles, VmObjs, and resets slot to CONN_ST_FREE
    align 4
    conn_cleanup:
        do
            let cidx @ abi.s0, cp @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0

                t1:32 = mem32[cp + HttpConn.state]
                if t1:32 == CONN_ST_FREE then
                    goto .done
                end

                // Cancel pending network.exe DNS/CONNECT if any
                if t1:32 == CONN_ST_DNS then
                    a0:32 = mem32[cp + HttpConn.net_req_id]
                    if a0:32 ~= 0 then
                        invoke send_netd_cancel
                    end
                elseif t1:32 == CONN_ST_CONNECT then
                    a0:32 = mem32[cp + HttpConn.net_req_id]
                    if a0:32 ~= 0 then
                        invoke send_netd_cancel
                    end
                end

                // Unbind & close TCP ByteStream
                t0 = mem64[cp + HttpConn.stream_h]
                if t0 ~= 0 then
                    a0 = sc.SYS_PORT_BIND
                    addr @t1, port_h
                    a1 = mem64[t1]
                    a2 := t0
                    a3 = 0
                    a4 = 0
                    a5 = ipc.PORT_BIND_UNBIND
                    invoke usys.u_syscall5

                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 = mem64[cp + HttpConn.stream_h]
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[cp + HttpConn.stream_h] = t1
                end

                // Unmap & close request body VmObj if mapped
                t0 = mem64[cp + HttpConn.req_vmo_va]
                if t0 ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := t0
                    a3:32 = mem32[cp + HttpConn.req_vmo_sz]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[cp + HttpConn.req_vmo_va] = t1
                end
                t0 = mem64[cp + HttpConn.req_vmo_h]
                if t0 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t0
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[cp + HttpConn.req_vmo_h] = t1
                end

                // Unmap & close response body VmObj if still owned
                t0 = mem64[cp + HttpConn.resp_vmo_va]
                if t0 ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := t0
                    a3:32 = mem32[cp + HttpConn.resp_vmo_sz]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[cp + HttpConn.resp_vmo_va] = t1
                end
                t0 = mem64[cp + HttpConn.resp_vmo_h]
                if t0 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t0
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[cp + HttpConn.resp_vmo_h] = t1
                end

                t1 = CONN_ST_FREE
                mem32[cp + HttpConn.state] = t1:32
                t1 = 0
                mem32[cp + HttpConn.net_req_id] = t1:32
                mem64[cp + HttpConn.deadline_ns] = t1
                invoke rearm_nearest_timer
            .done:
            end
            ret
        end

    // conn_fail(a0=conn_idx, a1=err_code) — notifies client and cleans up slot
    align 4
    conn_fail:
        do
            let cidx @ abi.s0, ecode @ abi.s1, cp @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cidx := a0
                ecode := a1
                invoke conn_ptr
                cp := r0

                a0:32 = mem32[cp + HttpConn.owner_cli]
                a1:32 = mem32[cp + HttpConn.req_id]
                a2 = 0
                a3 := ecode
                a4 = 0
                a5 = 0
                invoke send_client_resp

                a0 := cidx
                invoke conn_cleanup
            end
            ret
        end

    // conn_complete(a0=conn_idx) — delivers inline response OR sealed RO VmObj response, then cleans up
    align 4
    conn_complete:
        do
            let cidx @ abi.s0, cp @ abi.s1, cli @ abi.s2, hlen @ abi.s3, blen @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0

                cli:32 = mem32[cp + HttpConn.owner_cli]
                addr @t0, cli_flags
                t1 = mem8[t0 + cli]
                t1 &= CLI_FLAG_ACTIVE
                if t1 == 0 then
                    goto .cleanup
                end

                hlen:32 = mem32[cp + HttpConn.parser + core.HttpRespParser.hdrs_len]
                if hlen >u phttp.HTTP_MAX_INLINE_HDRS then
                    hlen = phttp.HTTP_MAX_INLINE_HDRS
                end
                blen:32 = mem32[cp + HttpConn.resp_body_len]

                // Build HttpRespHdr in cli_tx_buf
                addr @t0, cli_tx_buf
                movi @t1, phttp.HTTP_MSG_MAGIC
                mem32[t0 + phttp.HttpRespHdr.magic] = t1:32
                t1 = phttp.HTTP_PROTO_VERSION
                mem16[t0 + phttp.HttpRespHdr.version] = t1
                t1 = mem16[cp + HttpConn.parser + core.HttpRespParser.status_code]
                mem16[t0 + phttp.HttpRespHdr.http_status] = t1
                t1:32 = mem32[cp + HttpConn.req_id]
                mem32[t0 + phttp.HttpRespHdr.req_id] = t1:32
                t1 = err.OK
                mem32[t0 + phttp.HttpRespHdr.err_code] = t1:32
                mem32[t0 + phttp.HttpRespHdr.headers_len] = hlen:32
                mem32[t0 + phttp.HttpRespHdr.body_len] = blen:32

                // Copy inline headers immediately after HttpRespHdr
                if hlen >u 0 then
                    addr @a0, cli_tx_buf
                    a0 += phttp.HttpRespHdr.SIZE
                    a1 := cp
                    movi @t1, HttpConn.parser + core.HttpRespParser.hdrs_out
                    a1 += t1
                    a2 := hlen
                    invoke mem.copy
                end

                // Decide inline vs moved sealed RO VmObj delivery
                t0 = mem64[cp + HttpConn.resp_vmo_h]
                if t0 == 0 then
                    // Check if inline fits within HTTP_MAX_INLINE_TOTAL (3072)
                    t1 := hlen
                    t1 += blen
                    if t1 <=u phttp.HTTP_MAX_INLINE_TOTAL then
                        if blen >u 0 then
                            addr @a0, cli_tx_buf
                            a0 += phttp.HttpRespHdr.SIZE
                            a0 += hlen
                            a1 := cp
                            movi @t1, HttpConn.resp_inline_body
                            a1 += t1
                            a2 := blen
                            invoke mem.copy
                        end

                        addr @t0, chan_desc
                        addr @t1, cli_tx_buf
                        mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                        t1 = phttp.HttpRespHdr.SIZE
                        t1 += hlen
                        t1 += blen
                        mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                        t1 = 0
                        mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                        mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                        mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                        mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                        a0 = sc.SYS_CHAN_SEND
                        addr @t0, cli_handles
                        a1 = mem64[t0 + cli * 8]
                        addr @a2, chan_desc
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        goto .cleanup
                    end

                    // Inline body exceeds 3072 - headers_len -> promote to VmObj before sending
                    a0 := cidx
                    invoke conn_promote_resp_vmo
                    if r0 ~= err.OK then
                        a1 := r0
                        a0 := cidx
                        invoke conn_fail
                        goto .done
                    end
                end

                // VmObj delivery path: unmap RW BEFORE sealing RO!
                t0 = mem64[cp + HttpConn.resp_vmo_va]
                if t0 ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := t0
                    a3:32 = mem32[cp + HttpConn.resp_vmo_sz]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[cp + HttpConn.resp_vmo_va] = t1
                end

                a0 = sc.SYS_VMOBJ_SEAL_EXEC
                a1 = mem64[cp + HttpConn.resp_vmo_h]
                a2 = mm.VMO_SEAL_FLAG_READ_ONLY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a1 := r1
                    a0 := cidx
                    invoke conn_fail
                    goto .done
                end

                // Move sealed RO VmObj with RIGHT_READ | RIGHT_MAP | RIGHT_INSPECT
                addr @t1, chan_grants
                t0 = mem64[cp + HttpConn.resp_vmo_h]
                mem64[t1 + st.HandleGrant.src_handle] = t0
                t0 = 0
                mem32[t1 + st.HandleGrant.dst_slot] = t0:32
                movi @t0, typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_INSPECT
                mem32[t1 + st.HandleGrant.rights_mask] = t0:32
                t0 = st.GRANT_MOVE
                mem32[t1 + st.HandleGrant.flags] = t0:32
                t0 = 0
                mem32[t1 + st.HandleGrant.pad] = t0:32

                addr @t0, chan_desc
                addr @t1, cli_tx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = phttp.HttpRespHdr.SIZE
                t1 += hlen
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                addr @t1, chan_grants
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                t1 = 1
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                addr @t0, cli_handles
                a1 = mem64[t0 + cli * 8]
                addr @a2, chan_desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    // Handle was moved into channel; clear local copy so cleanup doesn't double-close
                    t1 = 0
                    mem64[cp + HttpConn.resp_vmo_h] = t1
                end

            .cleanup:
                a0 := cidx
                invoke conn_cleanup
            .done:
            end
            ret
        end

    // conn_begin_resolve(a0=conn_idx) — literal IPv4 -> connect; else DNS via network.exe
    align 4
    conn_begin_resolve:
        do
            let cidx @ abi.s0, cp @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0

                t1 = mem8[cp + HttpConn.url + core.ParsedUrl.has_ipv4]
                if t1 ~= 0 then
                    a0 := cidx
                    a1:32 = mem32[cp + HttpConn.url + core.ParsedUrl.ipv4_be]
                    invoke conn_begin_connect
                    goto .done
                end

                a0 := cp
                a0 += HttpConn.url + core.ParsedUrl.host
                a1:32 = mem32[cp + HttpConn.url + core.ParsedUrl.host_len]
                invoke send_netd_dns_name
                if r0 == 0 then
                    a0 := cidx
                    a1 = err.ERR_IO
                    invoke conn_fail
                    goto .done
                end
                mem32[cp + HttpConn.net_req_id] = r0:32
                t1 = CONN_ST_DNS
                mem32[cp + HttpConn.state] = t1:32
            .done:
            end
            ret
        end

    // conn_begin_connect(a0=conn_idx, a1=ipv4_be) — enforces SSRF policy & issues NETD_OP_CONNECT
    align 4
    conn_begin_connect:
        do
            let cidx @ abi.s0, ip @ abi.s1, cp @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cidx := a0
                ip := a1
                invoke conn_ptr
                cp := r0

                // SSRF check: block private/RFC1918/loopback/CGNAT/link-local/multicast unless client has ALLOW_LAN
                a0 := ip
                invoke core.is_private_ipv4
                if r0 ~= 0 then
                    t0:32 = mem32[cp + HttpConn.owner_cli]
                    addr @t1, cli_flags
                    t1 = mem8[t1 + t0]
                    t1 &= CLI_FLAG_ALLOW_LAN
                    if t1 == 0 then
                        a0 := cidx
                        a1 = err.ERR_ACCESS
                        invoke conn_fail
                        goto .done
                    end
                end

                mem32[cp + HttpConn.resolved_ip] = ip:32
                a0 = pnet.NETD_OP_CONNECT
                a1 = mem16[cp + HttpConn.url + core.ParsedUrl.port]
                a2 := ip
                a3 = 0
                a4 = 0
                a5 = 0
                invoke send_netd_hdr
                if r0 == 0 then
                    a0 := cidx
                    a1 = err.ERR_IO
                    invoke conn_fail
                    goto .done
                end
                mem32[cp + HttpConn.net_req_id] = r0:32
                t1 = CONN_ST_CONNECT
                mem32[cp + HttpConn.state] = t1:32
            .done:
            end
            ret
        end

    // conn_start_tls(a0=conn_idx) — fail-closed entropy + roots + TLS 1.3 ClientHello
    align 4
    conn_start_tls:
        do
            let cidx @ abi.s0, cp @ abi.s1, ts @ abi.s2, unow @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0
                a0 := cidx
                invoke tls_ptr
                ts := r0

                // 1. Authoritative wall-clock (fail-closed if unavailable)
                invoke get_unix_now
                unow := r0
                if unow == 0 then
                    a0 := cidx
                    a1 = err.ERR_TIMED_OUT
                    invoke conn_fail
                    goto .done
                end

                // 2. Per-connection 32-byte seed via SYS_GETRANDOM (fail-closed on error!)
                a0 = sc.SYS_GETRANDOM
                addr @a1, seed32_buf
                a2 = 32
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 := cidx
                    a1 = err.ERR_IO
                    invoke conn_fail
                    goto .done
                end
                if r0 ~= 32 then
                    a0 := cidx
                    a1 = err.ERR_IO
                    invoke conn_fail
                    goto .done
                end

                // 3. Configure WebPKI roots (RPKI VmObj if present, else fallback tls_roots.asm)
                addr @t0, rpki_va
                t1 = mem64[t0]
                if t1 ~= 0 then
                    a0 := ts
                    a1 := t1
                    addr @t0, rpki_len
                    a2 = mem64[t0]
                    invoke tlss.tls_stream_set_roots_rpki
                else
                    addr @a0, fallback_root_ptrs
                    addr @a1, fallback_root_lens
                    a2 = 16
                    invoke tlsr.tls_fill_root_tables
                    a3 := r0
                    a0 := ts
                    addr @a1, fallback_root_ptrs
                    addr @a2, fallback_root_lens
                    invoke tlss.tls_stream_set_roots
                end
                if r0 <s 0 then
                    a0 := cidx
                    a1 = err.ERR_ACCESS
                    invoke conn_fail
                    goto .done
                end

                // 4. Start TLS 1.3 handshake (SNI = parsed host)
                a0 := ts
                a1 := cp
                a1 += HttpConn.url + core.ParsedUrl.host
                a2:32 = mem32[cp + HttpConn.url + core.ParsedUrl.host_len]
                addr @a3, seed32_buf
                a4 := unow
                invoke tlss.tls_stream_start
                if r0 <s 0 then
                    a0 := cidx
                    a1 = err.ERR_ACCESS
                    invoke conn_fail
                    goto .done
                end

                t1 = CONN_ST_TLS_HS
                mem32[cp + HttpConn.state] = t1:32
            .done:
            end
            ret
        end

    // conn_flush_tls_tx(a0=conn_idx) -> ret0 = 0 OK / 1 EAGAIN / <0 fatal err
    align 4
    conn_flush_tls_tx:
        do
            let cidx @ abi.s0, cp @ abi.s1, ts @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0
                a0 := cidx
                invoke tls_ptr
                ts := r0

            .fl_lp:
                a0 := ts
                invoke tlss.tls_stream_peek_tx
                if r1 == 0 then
                    r0 = 0
                    goto .done
                end
                t0 := r0
                a3 := r1
                a2 := t0
                a0 = sc.SYS_STREAM_WRITE
                a1 = mem64[cp + HttpConn.stream_h]
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    r0 = 1
                    goto .done
                end
                if r1 ~= err.OK then
                    r0 = err.ERR_IO
                    goto .done
                end
                if r0 == 0 then
                    r0 = err.ERR_IO
                    goto .done
                end
                a1 := r0
                a0 := ts
                invoke tlss.tls_stream_consume_tx
                goto .fl_lp
            .done:
            end
            ret
        end

    // conn_pump_send(a0=conn_idx) — writes HTTP request headers + optional request body
    align 4
    conn_pump_send:
        do
            let cidx @ abi.s0, cp @ abi.s1, ts @ abi.s2, rem @ abi.s3, ptr @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0
                a0 := cidx
                invoke tls_ptr
                ts := r0

            .send_lp:
                // First flush any pending TLS ciphertext
                t1 = mem8[cp + HttpConn.url + core.ParsedUrl.is_https]
                if t1 ~= 0 then
                    a0 := cidx
                    invoke conn_flush_tls_tx
                    if r0 <s 0 then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end
                    if r0 == 1 then
                        goto .done
                    end
                end

                // Next chunk: headers first, then optional request body
                t0:32 = mem32[cp + HttpConn.req_hdr_sent]
                t1:32 = mem32[cp + HttpConn.req_hdr_len]
                if t0 <u t1 then
                    rem := t1
                    rem -= t0
                    ptr := cp
                    movi @t1, HttpConn.req_hdr_buf
                    ptr += t1
                    ptr += t0
                else
                    t0:32 = mem32[cp + HttpConn.req_body_sent]
                    t1:32 = mem32[cp + HttpConn.req_body_len]
                    if t0 >=u t1 then
                        // All request bytes queued/sent -> transition to CONN_ST_RECV
                        t1 = CONN_ST_RECV
                        mem32[cp + HttpConn.state] = t1:32
                        goto .done
                    end
                    rem := t1
                    rem -= t0
                    ptr = mem64[cp + HttpConn.req_vmo_va]
                    if ptr == 0 then
                        ptr := cp
                        movi @t1, HttpConn.req_inline_body
                        ptr += t1
                    end
                    ptr += t0
                end

                // Cap single write slice to 4096 B
                movi @t0, IO_SCRATCH_CAP
                if rem >u t0 then
                    rem := t0
                end

                t1 = mem8[cp + HttpConn.url + core.ParsedUrl.is_https]
                if t1 ~= 0 then
                    a0 := ts
                    a1 := ptr
                    a2 := rem
                    invoke tlss.tls_stream_write_plain
                    movi @t0, tlss.TLS_STREAM_ERR_OVERFLOW
                    if r0 == t0 then
                        goto .done
                    end
                    if r0 <s 0 then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end
                    // Advance sent cursor
                    t0:32 = mem32[cp + HttpConn.req_hdr_sent]
                    t1:32 = mem32[cp + HttpConn.req_hdr_len]
                    if t0 <u t1 then
                        t0 += rem
                        mem32[cp + HttpConn.req_hdr_sent] = t0:32
                    else
                        t0:32 = mem32[cp + HttpConn.req_body_sent]
                        t0 += rem
                        mem32[cp + HttpConn.req_body_sent] = t0:32
                    end
                    goto .send_lp
                else
                    a0 = sc.SYS_STREAM_WRITE
                    a1 = mem64[cp + HttpConn.stream_h]
                    a2 := ptr
                    a3 := rem
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    movi @t0, err.ERR_AGAIN
                    if r1 == t0 then
                        goto .done
                    end
                    if r1 ~= err.OK then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end
                    if r0 == 0 then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end
                    t0:32 = mem32[cp + HttpConn.req_hdr_sent]
                    t1:32 = mem32[cp + HttpConn.req_hdr_len]
                    if t0 <u t1 then
                        t0 += r0
                        mem32[cp + HttpConn.req_hdr_sent] = t0:32
                    else
                        t0:32 = mem32[cp + HttpConn.req_body_sent]
                        t0 += r0
                        mem32[cp + HttpConn.req_body_sent] = t0:32
                    end
                    goto .send_lp
                end
            .done:
            end
            ret
        end

    // conn_promote_resp_vmo(a0=conn_idx) -> ret0 = err (allocates RW VmObj of max_body aligned to 4 KiB & copies inline bytes)
    align 4
    conn_promote_resp_vmo:
        do
            let cidx @ abi.s0, cp @ abi.s1, vsz @ abi.s2, vh @ abi.s3, vva @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0

                vsz:32 = mem32[cp + HttpConn.max_body]
                movi @t1, typ.PAGE_SIZE
                if vsz <u t1 then
                    vsz := t1
                end
                vsz += typ.PAGE_OFFSET_MASK
                movi @t1, typ.PAGE_MASK
                vsz &= t1

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                a2 := vsz
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                vh := r0

                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := vh
                a3 = 0
                a4 := vsz
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 := r1
                    goto .done
                end
                vva := r0

                mem64[cp + HttpConn.resp_vmo_h] = vh
                mem64[cp + HttpConn.resp_vmo_va] = vva
                mem32[cp + HttpConn.resp_vmo_sz] = vsz:32

                // Copy any already-accumulated inline body bytes into VmObj
                t0:32 = mem32[cp + HttpConn.resp_body_len]
                if t0 >u 0 then
                    a0 := vva
                    a1 := cp
                    movi @t1, HttpConn.resp_inline_body
                    a1 += t1
                    a2 := t0
                    invoke mem.copy
                end

                r0 = err.OK
            .done:
            end
            ret
        end

    // conn_feed_response(a0=conn_idx, a1=buf_ptr, a2=buf_len) -> ret0 = 0 (more), 1 (done), <0 (err)
    align 4
    conn_feed_response:
        do
            let cidx @ abi.s0, cp @ abi.s1, bptr @ abi.s2, blen @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                cidx := a0
                bptr := a1
                blen := a2
                invoke conn_ptr
                cp := r0

                // If not yet promoted to VmObj and (resp_body_len + blen) could exceed RESP_INLINE_CAP, promote lazily!
                t0 = mem64[cp + HttpConn.resp_vmo_va]
                if t0 == 0 then
                    t1:32 = mem32[cp + HttpConn.resp_body_len]
                    t1 += blen
                    if t1 >u RESP_INLINE_CAP then
                        a0 := cidx
                        invoke conn_promote_resp_vmo
                        if r0 ~= err.OK then
                            goto .done
                        end
                    end
                end

                // Select destination buffer & remaining capacity
                t0 = mem64[cp + HttpConn.resp_vmo_va]
                t1:32 = mem32[cp + HttpConn.resp_body_len]
                if t0 ~= 0 then
                    a3 := t0
                    a3 += t1
                    a4:32 = mem32[cp + HttpConn.max_body]
                    if a4 >u t1 then
                        a4 -= t1
                    else
                        a4 = 0
                    end
                else
                    a3 := cp
                    movi @t0, HttpConn.resp_inline_body
                    a3 += t0
                    a3 += t1
                    movi @a4, RESP_INLINE_CAP
                    a4 -= t1
                end

                a0 := cp
                movi @t0, HttpConn.parser
                a0 += t0
                a1 := bptr
                a2 := blen
                addr @a5, written_tmp
                invoke core.resp_parser_feed

                addr @t0, written_tmp
                t1:32 = mem32[t0]
                t0:32 = mem32[cp + HttpConn.resp_body_len]
                t0 += t1
                mem32[cp + HttpConn.resp_body_len] = t0:32
            .done:
            end
            ret
        end

    // conn_pump_io(a0=conn_idx) — drives TLS handshake, HTTP send, and HTTP response receive
    align 4
    conn_pump_io:
        do
            let cidx @ abi.s0, cp @ abi.s1, ts @ abi.s2, nread @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                cidx := a0
                invoke conn_ptr
                cp := r0
                a0 := cidx
                invoke tls_ptr
                ts := r0

            .io_step:
                t1:32 = mem32[cp + HttpConn.state]
                if t1:32 == CONN_ST_TLS_HS then
                    // Flush outbound TLS records
                    a0 := cidx
                    invoke conn_flush_tls_tx
                    if r0 <s 0 then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end

                    // Read inbound wire bytes into io_scratch & feed TLS
                    a0 = sc.SYS_STREAM_READ
                    a1 = mem64[cp + HttpConn.stream_h]
                    addr @a2, io_scratch
                    movi @a3, IO_SCRATCH_CAP
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    movi @t0, err.ERR_AGAIN
                    if r1 == t0 then
                        goto .done
                    end
                    if r1 ~= err.OK then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end
                    if r0 == 0 then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end

                    a2 := r0
                    a0 := ts
                    addr @a1, io_scratch
                    invoke tlss.tls_stream_feed_wire
                    if r0 <s 0 then
                        a0 := cidx
                        a1 = err.ERR_ACCESS
                        invoke conn_fail
                        goto .done
                    end

                    // Flush any handshake reply (Finished)
                    a0 := cidx
                    invoke conn_flush_tls_tx
                    if r0 <s 0 then
                        a0 := cidx
                        a1 = err.ERR_IO
                        invoke conn_fail
                        goto .done
                    end

                    a0 := ts
                    invoke tlss.tls_stream_is_established
                    if r0 ~= 0 then
                        t1 = CONN_ST_SEND
                        mem32[cp + HttpConn.state] = t1:32
                        goto .io_step
                    end
                    goto .io_step
                end

                if t1:32 == CONN_ST_SEND then
                    a0 := cidx
                    invoke conn_pump_send
                    t1:32 = mem32[cp + HttpConn.state]
                    if t1:32 == CONN_ST_RECV then
                        goto .io_step
                    end
                    goto .done
                end

                if t1:32 == CONN_ST_RECV then
                    t1 = mem8[cp + HttpConn.url + core.ParsedUrl.is_https]
                    if t1 ~= 0 then
                        // Flush any remaining TLS TX first
                        a0 := cidx
                        invoke conn_flush_tls_tx
                        if r0 <s 0 then
                            a0 := cidx
                            a1 = err.ERR_IO
                            invoke conn_fail
                            goto .done
                        end

                        // Drain already-decrypted plaintext
                        a0 := ts
                        addr @a1, io_scratch
                        movi @a2, IO_SCRATCH_CAP
                        invoke tlss.tls_stream_read_plain
                        if r0 >u 0 then
                            a2 := r0
                            a0 := cidx
                            addr @a1, io_scratch
                            invoke conn_feed_response
                            if r0 == core.HTTP_PARSE_DONE then
                                a0 := cidx
                                invoke conn_complete
                                goto .done
                            end
                            if r0 <s 0 then
                                a1 := r0
                                a0 := cidx
                                invoke conn_fail
                                goto .done
                            end
                            goto .io_step
                        end

                        // Check peer close_notify
                        a0 := ts
                        invoke tlss.tls_stream_is_closed
                        if r0 ~= 0 then
                            a0 := cp
                            movi @t0, HttpConn.parser
                            a0 += t0
                            invoke core.resp_parser_eof
                            if r0 == core.HTTP_PARSE_DONE then
                                a0 := cidx
                                invoke conn_complete
                            else
                                a0 := cidx
                                a1 = err.ERR_IO
                                invoke conn_fail
                            end
                            goto .done
                        end

                        // Read more TLS wire bytes
                        a0 = sc.SYS_STREAM_READ
                        a1 = mem64[cp + HttpConn.stream_h]
                        addr @a2, io_scratch
                        movi @a3, IO_SCRATCH_CAP
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        movi @t0, err.ERR_AGAIN
                        if r1 == t0 then
                            goto .done
                        end
                        if r1 ~= err.OK then
                            a0 := cp
                            movi @t0, HttpConn.parser
                            a0 += t0
                            invoke core.resp_parser_eof
                            if r0 == core.HTTP_PARSE_DONE then
                                a0 := cidx
                                invoke conn_complete
                            else
                                a0 := cidx
                                a1 = err.ERR_IO
                                invoke conn_fail
                            end
                            goto .done
                        end
                        if r0 == 0 then
                            a0 := cp
                            movi @t0, HttpConn.parser
                            a0 += t0
                            invoke core.resp_parser_eof
                            if r0 == core.HTTP_PARSE_DONE then
                                a0 := cidx
                                invoke conn_complete
                            else
                                a0 := cidx
                                a1 = err.ERR_IO
                                invoke conn_fail
                            end
                            goto .done
                        end

                        a2 := r0
                        a0 := ts
                        addr @a1, io_scratch
                        invoke tlss.tls_stream_feed_wire
                        if r0 <s 0 then
                            a0 := cidx
                            a1 = err.ERR_IO
                            invoke conn_fail
                            goto .done
                        end
                        goto .io_step
                    else
                        // Plain HTTP receive
                        a0 = sc.SYS_STREAM_READ
                        a1 = mem64[cp + HttpConn.stream_h]
                        addr @a2, io_scratch
                        movi @a3, IO_SCRATCH_CAP
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        movi @t0, err.ERR_AGAIN
                        if r1 == t0 then
                            goto .done
                        end
                        if r1 ~= err.OK then
                            a0 := cp
                            movi @t0, HttpConn.parser
                            a0 += t0
                            invoke core.resp_parser_eof
                            if r0 == core.HTTP_PARSE_DONE then
                                a0 := cidx
                                invoke conn_complete
                            else
                                a0 := cidx
                                a1 = err.ERR_IO
                                invoke conn_fail
                            end
                            goto .done
                        end
                        if r0 == 0 then
                            a0 := cp
                            movi @t0, HttpConn.parser
                            a0 += t0
                            invoke core.resp_parser_eof
                            if r0 == core.HTTP_PARSE_DONE then
                                a0 := cidx
                                invoke conn_complete
                            else
                                a0 := cidx
                                a1 = err.ERR_IO
                                invoke conn_fail
                            end
                            goto .done
                        end
                        nread := r0
                        a0 := cidx
                        addr @a1, io_scratch
                        a2 := nread
                        invoke conn_feed_response
                        if r0 == core.HTTP_PARSE_DONE then
                            a0 := cidx
                            invoke conn_complete
                            goto .done
                        end
                        if r0 <s 0 then
                            a1 := r0
                            a0 := cidx
                            invoke conn_fail
                            goto .done
                        end
                        goto .io_step
                    end
                end
            .done:
            end
            ret
        end

    // client_close(a0=cli_idx) — closes client ChannelEnd and aborts all in-flight conns owned by it
    align 4
    client_close:
        do
            let cli @ abi.s0, idx @ abi.s1, cp @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cli := a0
                addr @t0, cli_flags
                t1 = mem8[t0 + cli]
                t1 &= CLI_FLAG_ACTIVE
                if t1 == 0 then
                    goto .done
                end

                // Clear active flag first so conn_cleanup won't attempt sends
                t1 = 0
                mem8[t0 + cli] = t1

                // Abort all connections owned by this client
                idx = 0
                while idx <u MAX_HTTP_CONNS do
                    a0 := idx
                    invoke conn_ptr
                    cp := r0
                    t1:32 = mem32[cp + HttpConn.state]
                    if t1:32 ~= CONN_ST_FREE then
                        t0:32 = mem32[cp + HttpConn.owner_cli]
                        if t0 == cli then
                            a0 := idx
                            invoke conn_cleanup
                        end
                    end
                    idx += 1
                end

                // Unbind & close client ChannelEnd
                addr @t0, cli_handles
                t1 = mem64[t0 + cli * 8]
                if t1 ~= 0 then
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, port_h
                    a1 = mem64[t0]
                    a2 := t1
                    a3 = 0
                    a4 = 0
                    a5 = ipc.PORT_BIND_UNBIND
                    invoke usys.u_syscall5

                    a0 = sc.SYS_HANDLE_CLOSE
                    addr @t0, cli_handles
                    a1 = mem64[t0 + cli * 8]
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    t1 = 0
                    addr @t0, cli_handles
                    mem64[t0 + cli * 8] = t1
                end
            .done:
            end
            ret
        end

    // handle_client_msg(a0=cli_idx) — drains all queued requests from client ChannelEnd
    align 4
    handle_client_msg:
        do
            let cli @ abi.s0, nbytes @ abi.s1, nhnd @ abi.s2, cidx @ abi.s3, cp @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(req_id: u64, op: u64, flags: u64, ulen: u64, hlen: u64, blen: u64, maxb: u64, tms: u64) align 16
                cli := a0

            .drain_lp:
                addr @t0, cli_flags
                t1 = mem8[t0 + cli]
                t1 &= CLI_FLAG_ACTIVE
                if t1 == 0 then
                    goto .done
                end

                addr @t0, chan_desc
                addr @t1, cli_rx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                addr @t1, chan_rx_handles
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                t1 = 8
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                addr @t0, cli_handles
                a1 = mem64[t0 + cli * 8]
                addr @a2, chan_desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                movi @t0, err.ERR_AGAIN
                if r1 == t0 then
                    goto .done
                end
                movi @t0, err.ERR_PEER_CLOSED
                if r1 == t0 then
                    a0 := cli
                    invoke client_close
                    goto .done
                end
                if r1 ~= err.OK then
                    goto .done
                end

                nbytes := r0
                movi @t0, 0xFFFFFFFF
                nbytes &= t0
                nhnd := r0
                nhnd >>= 32

                if nbytes <u phttp.HttpReqHdr.SIZE then
                    goto .close_unused_hnd
                end

                addr @t0, cli_rx_buf
                t1:32 = mem32[t0 + phttp.HttpReqHdr.magic]
                movi @a0, phttp.HTTP_MSG_MAGIC
                if t1:32 ~= a0:32 then
                    goto .close_unused_hnd
                end
                t1 = mem16[t0 + phttp.HttpReqHdr.version]
                if t1 ~= phttp.HTTP_PROTO_VERSION then
                    goto .close_unused_hnd
                end

                t1 = mem16[t0 + phttp.HttpReqHdr.op]
                mem64[stack + frame.op] = t1
                t1:32 = mem32[t0 + phttp.HttpReqHdr.req_id]
                mem64[stack + frame.req_id] = t1
                t1:32 = mem32[t0 + phttp.HttpReqHdr.flags]
                mem64[stack + frame.flags] = t1
                t1:32 = mem32[t0 + phttp.HttpReqHdr.timeout_ms]
                mem64[stack + frame.tms] = t1
                t1 = mem16[t0 + phttp.HttpReqHdr.url_len]
                mem64[stack + frame.ulen] = t1
                t1 = mem16[t0 + phttp.HttpReqHdr.headers_len]
                mem64[stack + frame.hlen] = t1
                t1:32 = mem32[t0 + phttp.HttpReqHdr.body_len]
                mem64[stack + frame.blen] = t1
                t1:32 = mem32[t0 + phttp.HttpReqHdr.max_body_bytes]
                mem64[stack + frame.maxb] = t1

                // ---- OP 3: HTTP_OP_OPEN_CLIENT (broker-only!) ----
                t1 = mem64[stack + frame.op]
                if t1 == phttp.HTTP_OP_OPEN_CLIENT then
                    addr @t0, cli_flags
                    t1 = mem8[t0 + cli]
                    t1 &= CLI_FLAG_CAN_MINT
                    if t1 == 0 then
                        a0 := cli
                        a1 = mem64[stack + frame.req_id]
                        a2 = 0
                        a3 = err.ERR_ACCESS
                        a4 = 0
                        a5 = 0
                        invoke send_client_resp
                        goto .close_unused_hnd
                    end

                    // Find free dynamic client slot in 1..MAX_HTTP_CLIENTS-1
                    cidx = 1
                    while cidx <u MAX_HTTP_CLIENTS do
                        addr @t0, cli_flags
                        t1 = mem8[t0 + cidx]
                        t1 &= CLI_FLAG_ACTIVE
                        if t1 == 0 then
                            break
                        end
                        cidx += 1
                    end
                    if cidx >=u MAX_HTTP_CLIENTS then
                        a0 := cli
                        a1 = mem64[stack + frame.req_id]
                        a2 = 0
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke send_client_resp
                        goto .close_unused_hnd
                    end

                    // Create ChannelEnd pair
                    a0 = sc.SYS_CHAN_CREATE
                    movi @a1, H_SELF_JOB
                    a2 = 16
                    a3 = 0
                    addr @a4, chan_ends
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        a3 := r1
                        a0 := cli
                        a1 = mem64[stack + frame.req_id]
                        a2 = 0
                        a4 = 0
                        a5 = 0
                        invoke send_client_resp
                        goto .close_unused_hnd
                    end

                    // Bind server end to port_h
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, port_h
                    a1 = mem64[t0]
                    addr @t0, chan_ends
                    a2 = mem64[t0 + 0]
                    a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                    movi @a4, KEY_CLI_BASE
                    a4 += cidx
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        a0 = sc.SYS_HANDLE_CLOSE
                        addr @t0, chan_ends
                        a1 = mem64[t0 + 0]
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        a0 = sc.SYS_HANDLE_CLOSE
                        addr @t0, chan_ends
                        a1 = mem64[t0 + 8]
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        a0 := cli
                        a1 = mem64[stack + frame.req_id]
                        a2 = 0
                        a3 = err.ERR_OOM
                        a4 = 0
                        a5 = 0
                        invoke send_client_resp
                        goto .close_unused_hnd
                    end

                    addr @t0, chan_ends
                    t1 = mem64[t0 + 0]
                    addr @t0, cli_handles
                    mem64[t0 + cidx * 8] = t1

                    t1 = CLI_FLAG_ACTIVE
                    t0 = mem64[stack + frame.flags]
                    t0 &= phttp.CLIENT_FLAG_ALLOW_LAN
                    if t0 ~= 0 then
                        t1 |= CLI_FLAG_ALLOW_LAN
                    end
                    addr @t0, cli_flags
                    mem8[t0 + cidx] = t1

                    // Send client end back to broker
                    a0 := cli
                    a1 = mem64[stack + frame.req_id]
                    a2 = 0
                    a3 = err.OK
                    addr @t0, chan_ends
                    a4 = mem64[t0 + 8]
                    movi @a5, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_WAIT | typ.RIGHT_TRANSFER
                    invoke send_client_resp
                    if r0 ~= err.OK then
                        a0 = sc.SYS_HANDLE_CLOSE
                        addr @t0, chan_ends
                        a1 = mem64[t0 + 8]
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        a0 := cidx
                        invoke client_close
                    end
                    goto .close_unused_hnd
                end

                // ---- OP 2: HTTP_OP_CANCEL ----
                if t1 == phttp.HTTP_OP_CANCEL then
                    cidx = 0
                    while cidx <u MAX_HTTP_CONNS do
                        a0 := cidx
                        invoke conn_ptr
                        cp := r0
                        t1:32 = mem32[cp + HttpConn.state]
                        if t1:32 ~= CONN_ST_FREE then
                            t0:32 = mem32[cp + HttpConn.owner_cli]
                            if t0 == cli then
                                t0:32 = mem32[cp + HttpConn.req_id]
                                t1 = mem64[stack + frame.req_id]
                                if t0 == t1 then
                                    a0 := cidx
                                    a1 = err.ERR_CANCELED
                                    invoke conn_fail
                                    goto .close_unused_hnd
                                end
                            end
                        end
                        cidx += 1
                    end
                    a0 := cli
                    a1 = mem64[stack + frame.req_id]
                    a2 = 0
                    a3 = err.ERR_NOT_FOUND
                    a4 = 0
                    a5 = 0
                    invoke send_client_resp
                    goto .close_unused_hnd
                end

                // ---- OP 1: HTTP_OP_FETCH ----
                if t1 ~= phttp.HTTP_OP_FETCH then
                    a0 := cli
                    a1 = mem64[stack + frame.req_id]
                    a2 = 0
                    a3 = err.ERR_UNSUPPORTED
                    a4 = 0
                    a5 = 0
                    invoke send_client_resp
                    goto .close_unused_hnd
                end

                // Enforce per-client concurrency cap (MAX_CONNS_PER_CLIENT = 2) & find free conn slot
                cidx = MAX_HTTP_CONNS
                a3 = 0                              // count of active conns for cli
                a4 = 0                              // scan index
                while a4 <u MAX_HTTP_CONNS do
                    a0 := a4
                    invoke conn_ptr
                    cp := r0
                    t1:32 = mem32[cp + HttpConn.state]
                    if t1:32 == CONN_ST_FREE then
                        if cidx == MAX_HTTP_CONNS then
                            cidx := a4
                        end
                    else
                        t0:32 = mem32[cp + HttpConn.owner_cli]
                        if t0 == cli then
                            a3 += 1
                        end
                    end
                    a4 += 1
                end
                if a3 >=u MAX_CONNS_PER_CLIENT then
                    a0 := cli
                    a1 = mem64[stack + frame.req_id]
                    a2 = 0
                    a3 = err.ERR_BUSY
                    a4 = 0
                    a5 = 0
                    invoke send_client_resp
                    goto .close_unused_hnd
                end
                if cidx >=u MAX_HTTP_CONNS then
                    a0 := cli
                    a1 = mem64[stack + frame.req_id]
                    a2 = 0
                    a3 = err.ERR_BUSY
                    a4 = 0
                    a5 = 0
                    invoke send_client_resp
                    goto .close_unused_hnd
                end

                // Validate inline message bounds: 32 + url_len + headers_len <= nbytes
                t0 = phttp.HttpReqHdr.SIZE
                t1 = mem64[stack + frame.ulen]
                t0 += t1
                t1 = mem64[stack + frame.hlen]
                t0 += t1
                if t0 >u nbytes then
                    a0 := cli
                    a1 = mem64[stack + frame.req_id]
                    a2 = 0
                    a3 = err.ERR_INVAL
                    a4 = 0
                    a5 = 0
                    invoke send_client_resp
                    goto .close_unused_hnd
                end

                a0 := cidx
                invoke conn_ptr
                cp := r0

                // Zero scalar fields of HttpConn
                t1 = 0
                mem32[cp + HttpConn.net_req_id] = t1:32
                mem32[cp + HttpConn.resolved_ip] = t1:32
                mem32[cp + HttpConn.req_hdr_len] = t1:32
                mem32[cp + HttpConn.req_hdr_sent] = t1:32
                mem32[cp + HttpConn.req_body_len] = t1:32
                mem32[cp + HttpConn.req_body_sent] = t1:32
                mem32[cp + HttpConn.resp_body_len] = t1:32
                mem32[cp + HttpConn.resp_vmo_sz] = t1:32
                mem32[cp + HttpConn.req_vmo_sz] = t1:32
                mem64[cp + HttpConn.stream_h] = t1
                mem64[cp + HttpConn.req_vmo_h] = t1
                mem64[cp + HttpConn.req_vmo_va] = t1
                mem64[cp + HttpConn.resp_vmo_h] = t1
                mem64[cp + HttpConn.resp_vmo_va] = t1
                mem32[cp + HttpConn.owner_cli] = cli:32
                t1 = mem64[stack + frame.req_id]
                mem32[cp + HttpConn.req_id] = t1:32

                // Parse URL
                addr @a0, cli_rx_buf
                a0 += phttp.HttpReqHdr.SIZE
                a1 = mem64[stack + frame.ulen]
                a2 := cp
                a2 += HttpConn.url
                invoke core.parse_url
                if r0 <s 0 then
                    a3 := r0
                    a0 := cli
                    a1 = mem64[stack + frame.req_id]
                    a2 = 0
                    a4 = 0
                    a5 = 0
                    invoke send_client_resp
                    goto .close_unused_hnd
                end

                // Extract method & clamp max_body / timeout_ms
                t0 = mem64[stack + frame.flags]
                t0 >>= phttp.HTTP_METHOD_SHIFT
                t0 &= phttp.HTTP_METHOD_MASK
                mem32[cp + HttpConn.method] = t0:32

                t1 = mem64[stack + frame.maxb]
                if t1 == 0 then
                    movi @t1, phttp.HTTP_DEFAULT_BODY_BYTES
                end
                movi @t0, phttp.HTTP_MAX_BODY_BYTES
                if t1 >u t0 then
                    t1 := t0
                end
                mem32[cp + HttpConn.max_body] = t1:32

                // Handle optional request body (inline OR moved RO VmObj)
                t0 = mem64[stack + frame.blen]
                if t0 >u 0 then
                    movi @t1, phttp.HTTP_MAX_BODY_BYTES
                    if t0 >u t1 then
                        a0 := cli
                        a1 = mem64[stack + frame.req_id]
                        a2 = 0
                        a3 = err.ERR_RANGE
                        a4 = 0
                        a5 = 0
                        invoke send_client_resp
                        goto .close_unused_hnd
                    end
                    mem32[cp + HttpConn.req_body_len] = t0:32

                    // Check if inline body bytes follow url + headers
                    t1 = phttp.HttpReqHdr.SIZE
                    a3 = mem64[stack + frame.ulen]
                    t1 += a3
                    a3 = mem64[stack + frame.hlen]
                    t1 += a3
                    a3 := t1
                    a3 += t0
                    if a3 <=u nbytes then
                        movi @a4, REQ_INLINE_CAP
                        if t0 <=u a4 then
                            a0 := cp
                            movi @a4, HttpConn.req_inline_body
                            a0 += a4
                            addr @a1, cli_rx_buf
                            a1 += t1
                            a2 := t0
                            invoke mem.copy
                            goto .req_body_ok
                        end
                    end
                    if nhnd >=u 1 then
                        // Moved RO VmObj in chan_rx_handles[0]
                        addr @t1, chan_rx_handles
                        a3 = mem64[t1 + 0]
                        a0 = sc.SYS_HANDLE_INSPECT
                        a1 := a3
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 ~= err.OK then
                            a0 := cli
                            a1 = mem64[stack + frame.req_id]
                            a2 = 0
                            a3 = err.ERR_BAD_HANDLE
                            a4 = 0
                            a5 = 0
                            invoke send_client_resp
                            goto .close_unused_hnd
                        end
                        r0 &= 0xFFFF
                        if r0 ~= typ.OBJ_VMOBJ then
                            a0 := cli
                            a1 = mem64[stack + frame.req_id]
                            a2 = 0
                            a3 = err.ERR_INVAL
                            a4 = 0
                            a5 = 0
                            invoke send_client_resp
                            goto .close_unused_hnd
                        end

                        a4 = mem64[stack + frame.blen]
                        a4 += typ.PAGE_OFFSET_MASK
                        movi @t1, typ.PAGE_MASK
                        a4 &= t1
                        mem32[cp + HttpConn.req_vmo_sz] = a4:32

                        movi @a0, H_SELF_SPACE
                        a1 = 0
                        addr @t1, chan_rx_handles
                        a2 = mem64[t1 + 0]
                        a3 = 0
                        a5 = mm.VM_PROT_READ
                        invoke usys.u_sys_vm_map
                        if r1 ~= err.OK then
                            a3 := r1
                            a0 := cli
                            a1 = mem64[stack + frame.req_id]
                            a2 = 0
                            a4 = 0
                            a5 = 0
                            invoke send_client_resp
                            goto .close_unused_hnd
                        end
                        addr @t1, chan_rx_handles
                        t0 = mem64[t1 + 0]
                        mem64[cp + HttpConn.req_vmo_h] = t0
                        mem64[cp + HttpConn.req_vmo_va] = r0
                        t0 = 0
                        mem64[t1 + 0] = t0          // ownership transferred to conn
                    else
                        a0 := cli
                        a1 = mem64[stack + frame.req_id]
                        a2 = 0
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke send_client_resp
                        goto .close_unused_hnd
                    end
                .req_body_ok:
                end

                // Format HTTP/1.1 request headers into conn.req_hdr_buf
                addr @t0, fmt_args
                t1 := cp
                t1 += HttpConn.url
                mem64[t0 + core.HttpReqFmtArgs.url] = t1
                addr @t1, cli_rx_buf
                t1 += phttp.HttpReqHdr.SIZE
                a0 = mem64[stack + frame.ulen]
                t1 += a0
                mem64[t0 + core.HttpReqFmtArgs.extra_hdrs] = t1
                t1 = mem64[stack + frame.hlen]
                mem32[t0 + core.HttpReqFmtArgs.extra_hdrs_len] = t1:32
                t1:32 = mem32[cp + HttpConn.method]
                mem32[t0 + core.HttpReqFmtArgs.method] = t1:32
                t1:32 = mem32[cp + HttpConn.req_body_len]
                mem32[t0 + core.HttpReqFmtArgs.body_len] = t1:32
                t1 = 0
                mem32[t0 + core.HttpReqFmtArgs.pad0] = t1:32

                a0 := t0
                a1 := cp
                movi @t1, HttpConn.req_hdr_buf
                a1 += t1
                movi @a2, REQ_HDR_BUF_CAP
                invoke core.format_http_request
                if r0 <s 0 then
                    // Release any mapped req_vmo_h on failure
                    t1 = CONN_ST_DNS
                    mem32[cp + HttpConn.state] = t1:32
                    a1 := r0
                    a0 := cidx
                    invoke conn_fail
                    goto .close_unused_hnd
                end
                mem32[cp + HttpConn.req_hdr_len] = r0:32

                // Initialize incremental HTTP/1.1 response parser
                a0 := cp
                movi @t0, HttpConn.parser
                a0 += t0
                a1:32 = mem32[cp + HttpConn.max_body]
                t1:32 = mem32[cp + HttpConn.method]
                if t1:32 == phttp.HTTP_METHOD_HEAD then
                    a2 = 1
                else
                    a2 = 0
                end
                a3 = mem8[cp + HttpConn.url + core.ParsedUrl.is_https]
                invoke core.resp_parser_init

                // Compute monotonic timeout deadline
                invoke usys.u_clock_monotonic
                t1 = mem64[stack + frame.tms]
                if t1 == 0 then
                    movi @t1, phttp.HTTP_DEFAULT_TIMEOUT_MS
                end
                movi @t0, phttp.HTTP_MAX_TIMEOUT_MS
                if t1 >u t0 then
                    t1 := t0
                end
                movi @t0, NS_PER_MS
                t1 *= t0
                r0 += t1
                mem64[cp + HttpConn.deadline_ns] = r0

                // If HTTPS and wall-clock not yet known, wait for SNTP sync before resolving/TLS
                t1 = mem8[cp + HttpConn.url + core.ParsedUrl.is_https]
                if t1 ~= 0 then
                    invoke get_unix_now
                    if r0 == 0 then
                        t1 = CONN_ST_WAIT_TIME
                        mem32[cp + HttpConn.state] = t1:32
                        invoke maybe_start_sntp
                        invoke rearm_nearest_timer
                        goto .close_unused_hnd
                    end
                end

                a0 := cidx
                invoke conn_begin_resolve
                invoke rearm_nearest_timer

            .close_unused_hnd:
                cidx = 0
                while cidx <u nhnd do
                    addr @t0, chan_rx_handles
                    a1 = mem64[t0 + cidx * 8]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    cidx += 1
                end
                goto .drain_lp

            .done:
            end
            ret
        end

    // handle_net_msg() — processes DNS, SNTP, and TCP CONNECT responses from network.exe
    align 4
    handle_net_msg:
        do
            let nbytes @ abi.s0, nhnd @ abi.s1, rid @ abi.s2, cidx @ abi.s3, cp @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(op: u64, st_code: u64, aux0: u64) align 16
            .net_lp:
                addr @t0, chan_desc
                addr @t1, net_rx_buf
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = t1
                t1 = 256
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32
                addr @t1, chan_rx_handles
                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = t1
                t1 = 8
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_HTTP_NET
                addr @a2, chan_desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .done
                end

                nbytes := r0
                movi @t0, 0xFFFFFFFF
                nbytes &= t0
                nhnd := r0
                nhnd >>= 32
                if nbytes <u pnet.NetRespHdr.SIZE then
                    goto .close_net_hnd
                end

                addr @t0, net_rx_buf
                t1:32 = mem32[t0 + pnet.NetRespHdr.magic]
                movi @a0, pnet.NETD_PROTO_MAGIC
                if t1:32 ~= a0:32 then
                    goto .close_net_hnd
                end
                t1 = mem16[t0 + pnet.NetRespHdr.op]
                mem64[stack + frame.op] = t1
                rid:32 = mem32[t0 + pnet.NetRespHdr.req_id]
                t1:32 = mem32[t0 + pnet.NetRespHdr.status]
                mem64[stack + frame.st_code] = t1
                t1 = mem64[t0 + pnet.NetRespHdr.aux0]
                mem64[stack + frame.aux0] = t1

                // ---- Check SNTP state machine first ----
                addr @t0, sntp_state
                t1:32 = mem32[t0]
                if t1:32 ~= SNTP_ST_IDLE then
                    addr @t0, sntp_req_id
                    t0:32 = mem32[t0]
                    if t0 == rid then
                        if t1:32 == SNTP_ST_DNS then
                            t0 = mem64[stack + frame.st_code]
                            if t0:32 == err.OK then
                                a0 = pnet.NETD_OP_SNTP_TIME
                                a1 = 123
                                a2 = mem64[stack + frame.aux0]
                                a3 = 0
                                a4 = 0
                                a5 = 0
                                invoke send_netd_hdr
                                if r0 ~= 0 then
                                    addr @t0, sntp_req_id
                                    mem32[t0] = r0:32
                                    t1 = SNTP_ST_QUERY
                                    addr @t0, sntp_state
                                    mem32[t0] = t1:32
                                    goto .close_net_hnd
                                end
                            end
                            // SNTP DNS failed -> fail-closed all waiting HTTPS connections
                            t1 = SNTP_ST_IDLE
                            addr @t0, sntp_state
                            mem32[t0] = t1:32
                            cidx = 0
                            while cidx <u MAX_HTTP_CONNS do
                                a0 := cidx
                                invoke conn_ptr
                                cp := r0
                                t1:32 = mem32[cp + HttpConn.state]
                                if t1:32 == CONN_ST_WAIT_TIME then
                                    a0 := cidx
                                    a1 = err.ERR_TIMED_OUT
                                    invoke conn_fail
                                end
                                cidx += 1
                            end
                            invoke rearm_nearest_timer
                            goto .close_net_hnd
                        else
                            // SNTP_ST_QUERY reply
                            t1 = SNTP_ST_IDLE
                            addr @t0, sntp_state
                            mem32[t0] = t1:32
                            t0 = mem64[stack + frame.st_code]
                            t1 = mem64[stack + frame.aux0]
                            movi @a0, MIN_VALID_UNIX_SEC
                            if t0:32 == err.OK then
                                if t1 >=u a0 then
                                    addr @t0, sntp_base_sec
                                    mem64[t0] = t1
                                    invoke usys.u_clock_monotonic
                                    addr @t0, sntp_mono_ns
                                    mem64[t0] = r0
                                    t1 = 1
                                    addr @t0, sntp_valid
                                    mem32[t0] = t1:32
                                    // Resume all CONN_ST_WAIT_TIME connections
                                    cidx = 0
                                    while cidx <u MAX_HTTP_CONNS do
                                        a0 := cidx
                                        invoke conn_ptr
                                        cp := r0
                                        t1:32 = mem32[cp + HttpConn.state]
                                        if t1:32 == CONN_ST_WAIT_TIME then
                                            a0 := cidx
                                            invoke conn_begin_resolve
                                        end
                                        cidx += 1
                                    end
                                    invoke rearm_nearest_timer
                                    goto .close_net_hnd
                                end
                            end
                            cidx = 0
                            while cidx <u MAX_HTTP_CONNS do
                                a0 := cidx
                                invoke conn_ptr
                                cp := r0
                                t1:32 = mem32[cp + HttpConn.state]
                                if t1:32 == CONN_ST_WAIT_TIME then
                                    a0 := cidx
                                    a1 = err.ERR_TIMED_OUT
                                    invoke conn_fail
                                end
                                cidx += 1
                            end
                            invoke rearm_nearest_timer
                            goto .close_net_hnd
                        end
                    end
                end

                // ---- Match connection waiting for DNS or CONNECT ----
                cidx = 0
                while cidx <u MAX_HTTP_CONNS do
                    a0 := cidx
                    invoke conn_ptr
                    cp := r0
                    t1:32 = mem32[cp + HttpConn.state]
                    if t1:32 == CONN_ST_DNS then
                        t0:32 = mem32[cp + HttpConn.net_req_id]
                        if t0 == rid then
                            break
                        end
                    elseif t1:32 == CONN_ST_CONNECT then
                        t0:32 = mem32[cp + HttpConn.net_req_id]
                        if t0 == rid then
                            break
                        end
                    end
                    cidx += 1
                end
                if cidx >=u MAX_HTTP_CONNS then
                    goto .close_net_hnd
                end

                t1:32 = mem32[cp + HttpConn.state]
                if t1:32 == CONN_ST_DNS then
                    t0 = mem64[stack + frame.st_code]
                    if t0:32 ~= err.OK then
                        a0 := cidx
                        a1 := t0
                        invoke conn_fail
                        goto .close_net_hnd
                    end
                    a0 := cidx
                    a1 = mem64[stack + frame.aux0]
                    invoke conn_begin_connect
                    goto .close_net_hnd
                end

                // CONN_ST_CONNECT reply
                t0 = mem64[stack + frame.st_code]
                if t0:32 ~= err.OK then
                    a0 := cidx
                    a1 := t0
                    invoke conn_fail
                    goto .close_net_hnd
                end
                if nhnd <u 1 then
                    a0 := cidx
                    a1 = err.ERR_IO
                    invoke conn_fail
                    goto .close_net_hnd
                end

                // Take ownership of moved TCP ByteStream handle
                addr @t0, chan_rx_handles
                t1 = mem64[t0 + 0]
                mem64[cp + HttpConn.stream_h] = t1
                a3 = 0
                mem64[t0 + 0] = a3

                // Bind TCP ByteStream to port_h
                a0 = sc.SYS_PORT_BIND
                addr @t0, port_h
                a1 = mem64[t0]
                a2 := t1
                a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                movi @a4, KEY_CONN_BASE
                a4 += cidx
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 := cidx
                    a1 := r1
                    invoke conn_fail
                    goto .close_net_hnd
                end

                t1 = mem8[cp + HttpConn.url + core.ParsedUrl.is_https]
                if t1 ~= 0 then
                    a0 := cidx
                    invoke conn_start_tls
                else
                    t1 = CONN_ST_SEND
                    mem32[cp + HttpConn.state] = t1:32
                end
                t1:32 = mem32[cp + HttpConn.state]
                if t1:32 ~= CONN_ST_FREE then
                    a0 := cidx
                    invoke conn_pump_io
                end

            .close_net_hnd:
                cidx = 0
                while cidx <u nhnd do
                    addr @t0, chan_rx_handles
                    a1 = mem64[t0 + cidx * 8]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    cidx += 1
                end
                goto .net_lp

            .done:
            end
            ret
        end

    // handle_timer_event() — expires timed-out SNTP or HTTP connections and rearms nearest deadline
    align 4
    handle_timer_event:
        do
            let now @ abi.s0, idx @ abi.s1, cp @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                t1 = 0
                addr @t0, active_timer_req_id
                mem64[t0] = t1

                invoke usys.u_clock_monotonic
                now := r0

                addr @t0, sntp_state
                t1:32 = mem32[t0]
                if t1:32 ~= SNTP_ST_IDLE then
                    addr @t0, sntp_deadline_ns
                    t0 = mem64[t0]
                    if now >=u t0 then
                        t1 = SNTP_ST_IDLE
                        addr @t0, sntp_state
                        mem32[t0] = t1:32
                    end
                end

                idx = 0
                while idx <u MAX_HTTP_CONNS do
                    a0 := idx
                    invoke conn_ptr
                    cp := r0
                    t1:32 = mem32[cp + HttpConn.state]
                    if t1:32 ~= CONN_ST_FREE then
                        t0 = mem64[cp + HttpConn.deadline_ns]
                        if t0 ~= 0 then
                            if now >=u t0 then
                                a0 := idx
                                a1 = err.ERR_TIMED_OUT
                                invoke conn_fail
                            end
                        end
                    end
                    idx += 1
                end

                invoke rearm_nearest_timer
            end
            ret
        end

    // ========================================================================
    // Entry Point: _start()
    // ========================================================================
    align 4
    _start:
        do
            let ev_kind @ abi.s0, ev_key @ abi.s1, ev_sig @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            // 1. Create single event Port
            a0 = sc.SYS_PORT_CREATE
            movi @a1, H_SELF_JOB
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                a0 = sc.SYS_PROC_EXIT
                a1 = 1
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            addr @t0, port_h
            mem64[t0] = r0

            // 2. Bind Slot 3 H_HTTP_NET (network.exe channel)
            a0 = sc.SYS_PORT_BIND
            addr @t0, port_h
            a1 = mem64[t0]
            movi @a2, H_HTTP_NET
            a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
            movi @a4, KEY_NET
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                a0 = sc.SYS_PROC_EXIT
                a1 = 2
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end

            // 3. Bind Slot 4 H_HTTP_CTL as broker client slot 0 (CAN_MINT | ALLOW_LAN)
            a0 = sc.SYS_PORT_BIND
            addr @t0, port_h
            a1 = mem64[t0]
            movi @a2, H_HTTP_CTL
            a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
            movi @a4, KEY_CLI_BASE
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                a0 = sc.SYS_PROC_EXIT
                a1 = 3
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            addr @t0, cli_handles
            movi @t1, H_HTTP_CTL
            mem64[t0 + 0] = t1
            addr @t0, cli_flags
            t1 = CLI_FLAG_ACTIVE | CLI_FLAG_ALLOW_LAN | CLI_FLAG_CAN_MINT
            mem8[t0 + 0] = t1

            // 4. Probe optional Slot 5 H_HTTP_ROOTS ("RPKI" WebPKI CA pack; fallback tls_roots.asm)
            invoke probe_roots_vmo

            // 5. Pure Single-Port Event Loop (0% idle CPU in SYS_PORT_WAIT)
        .main_loop:
            a0 = sc.SYS_PORT_WAIT
            addr @t0, port_h
            a1 = mem64[t0]
            addr @a2, ev_buf
            a3 = 1
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                goto .main_loop
            end

            addr @t0, ev_buf
            ev_kind = mem16[t0 + ipc.PortEvent.kind]
            ev_key  = mem64[t0 + ipc.PortEvent.user_key]
            ev_sig  = mem64[t0 + ipc.PortEvent.result0]

            if ev_kind == ipc.PORT_EV_TIMER then
                invoke handle_timer_event
                goto .main_loop
            end

            if ev_kind ~= ipc.PORT_EV_READY then
                goto .main_loop
            end

            if ev_key == KEY_NET then
                invoke handle_net_msg
                goto .main_loop
            end

            movi @t0, KEY_CLI_BASE
            movi @t1, KEY_CLI_BASE + MAX_HTTP_CLIENTS
            if ev_key >=u t0 then
                if ev_key <u t1 then
                    a0 := ev_key
                    a0 -= t0
                    t1 := ev_sig
                    t1 &= ipc.SIG_PEER_CLOSED
                    if t1 ~= 0 then
                        invoke client_close
                    else
                        invoke handle_client_msg
                    end
                    goto .main_loop
                end
            end

            movi @t0, KEY_CONN_BASE
            movi @t1, KEY_CONN_BASE + MAX_HTTP_CONNS
            if ev_key >=u t0 then
                if ev_key <u t1 then
                    a0 := ev_key
                    a0 -= t0
                    invoke conn_pump_io
                    goto .main_loop
                end
            end

            goto .main_loop
        end

    emit mem.text
    emit usys.text
    emit core.text
    emit tlss.text
    emit tlsr.text
end
