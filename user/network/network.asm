// user/network/network.asm — Ruby Restartable Userspace Network Service (GEX_KIND_USER, 100% PIC)
// Spec: docs/spec/07-storage-fs-and-networking.md §3, docs/spec/17-updates-and-versioning.md §2–§3
// Pre-wired handles from overseer:
//   Slot 0 = Self Proc, Slot 1 = Self VmSpace, Slot 2 = Owning Job,
//   Slot 3 = DEV_KIND_NET (OBJ_DEVICE NetQueue) OR standalone NET1 microdriver (OBJ_CHANNEL_END),
//   Slot 4 = App ByteStream (roles 1/2) OR H_NETD_CTL0 ChannelEnd (roles 0/100; agent.exe),
//   Slot 5 = optional H_NETD_CTL1 ChannelEnd (roles 0/100; shell.exe),
//   Slot 6 = optional H_NETD_HANDOVER ChannelEnd (roles 0/100; live baton-pass control channel),
//   Slot 7 = optional H_NETD_CTL2 ChannelEnd (roles 0/100; http.exe / emerald.exe broker),
//   Slot 8 = optional H_NETD_LOG ByteStream (roles 0/100; DHCP bound logging)
// Entry arg (arg0):
//   0   = Production Client Service (QEMU SLIRP IP 10.0.2.15, GW 10.0.2.2, DNS 10.0.2.3):
//         RFC 1071 IPv4/TCP/UDP + ARP + 32-socket Client TCP + 8-slot UDP DNS-A & SNTP over network_messages.asm!
//   1   = Guest A Server (IP 10.0.2.1): ARP responder + UDP/TCP echo + forwards payloads to Slot 4 ByteStream (M6)
//   2   = Guest B Client (IP 10.0.2.2): ARP resolves 10.0.2.1, Round-Trip #1 (UDP) & Round-Trip #2 (TCP) (M6)
//   100 = Standby Activation Mode (v(N+1) live handover target): waits on Slot 6 H_NETD_HANDOVER for
//         HO_OP_ACTIVATE before acquiring lease, binding CTL0/CTL1/SOCK streams, and posting RX DMA slots!
//
// ============================================================================
// H_NETD_HANDOVER (Slot 6) Wire & Handle-Passing Protocol for `overseer`
// ============================================================================
// Uses canonical `user/lib/handover.asm` 32B `HandoverControlMsg` ("RHO1" v1.0)
// and 4 KiB sealed-RO `HandoverBlob` VmObj ("RHB1" v1.0, `HO_SVC_NETWORK == 2`):
//   Blob layout (max 48 + 32 + 32*16 + 32*96 = 3664 B <= 4096 B):
//     +0x00: HandoverBlobHeader (48 B, CRC32C finalized over [0..48+payload_bytes))
//     +0x30: NetHandoverHeader  (32 B: local/gw/mask/dns IP, ip_id_ctr, ephem_port, isn_ctr, arp_count, tcp_count)
//     +0x50: ArpEntry[arp_count] (16 B each; active entries with ip_nbo != 0)
//     +...:  TcpSock[tcp_count]  (96 B each; active entries with state != Closed;
//            stream_h = 1 if a server ByteStream handle accompanies this socket else 0;
//            client_h = 1 if an undelivered client ByteStream handle accompanies this socket else 0)
//
// 1) Probe (any time on active v(N) or standby v(N+1)):
//      overseer -> network: HO_OP_PING { epoch }
//      network  -> overseer: HO_OP_PONG { epoch }
// 2) Quiesce & Checkpoint (active v(N)):
//      overseer -> v(N): HO_OP_PREPARE { epoch }
//        v(N) unbinds CTL0, CTL1, and active TcpSock.stream_h from its Port (PORT_BIND_UNBIND)
//        so queued client requests remain buffered in kernel, writes & seals RO HandoverBlob VmObj,
//        duplicates live socket ByteStream handles (retaining its own for HO_OP_RESUME_LOCAL!),
//        and replies:
//      v(N) -> overseer: HO_OP_CHECKPOINT_OK { flags = sock_h_cnt, epoch, aux = blob_total_bytes }
//        handles[0] = sealed RO HandoverBlob VmObj (GRANT_MOVE, RIGHT_READ|RIGHT_MAP|RIGHT_TRANSFER)
//        handles[1..min(7, sock_h_cnt)] = duped active socket ByteStream handles (GRANT_MOVE, RIGHT_ALL)
//        in exact TcpSock[0..tcp_count-1] order (stream_h if nonzero, then client_h if nonzero).
//      If sock_h_cnt > 7, v(N) immediately sends companion HO_OP_CHECKPOINT_OK messages
//        { flags = sock_h_cnt, epoch, aux = batch_start_idx } carrying up to 8 handles per message
//        in handles[0..batch-1] until all sock_h_cnt handles are transferred.
//      (On error, v(N) re-binds client handles, replies HO_OP_CHECKPOINT_FAIL { epoch, aux = err }, and resumes.)
// 3) Commit or Rollback (v(N) blocked waiting on H_NETD_HANDOVER after HO_OP_CHECKPOINT_OK):
//      overseer -> v(N): HO_OP_RESUME_LOCAL { epoch } -> re-acquires lease (best-effort), re-binds CTL0/CTL1/SOCK,
//                        reposts any quiesced RX completions, replies HO_OP_READY { epoch }, resumes serving.
//      overseer -> v(N): HO_OP_RETIRE { epoch } (or peer close / SIG_PEER_CLOSED) ->
//                        closes handles cleanly (NO RST, NO STREAM_ABORT) and SYS_PROC_EXIT(0).
// 4) Standby Activation (v(N+1) spawned with entry_arg == 100 and pre-wired Slots 0..6):
//      overseer -> v(N+1): HO_OP_ACTIVATE { flags = sock_h_cnt, epoch, aux = blob_total_bytes (or 0 -> 4096) }
//        handles[0] = sealed RO HandoverBlob VmObj (GRANT_MOVE)
//        handles[1..k] (0 <= k <= 7) = optional initial batch of socket ByteStream handles (GRANT_MOVE)
//      If total handles required by restored TcpSock records exceeds k, overseer sends companion
//        HO_OP_ACTIVATE messages carrying remaining ByteStream handles in handles[0..batch-1] (1..8 per msg).
//      v(N+1) maps blob RO, validates via handover.validate_blob_header(..., HO_SVC_NETWORK) + NetHandoverHeader
//        bounds (on failure: replies HO_OP_CHECKPOINT_FAIL { epoch, aux = ERR_INVAL } and exits 1),
//        restores counters/ARP/TCP state & re-attaches ByteStream handles, unmaps/closes blob VmObj,
//        calls SYS_DEV_LEASE_ACQUIRE(H_NET_DEV, 0) (best-effort), binds CTL0/CTL1/active SOCK/H_NETD_HANDOVER,
//        posts 7 RX DMA slots, replies HO_OP_READY { epoch }, and enters role0_service loop!

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/dev_types.asm" as devt
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "std/hash/crc32c.asm" as crc
import "std/net/dhcp4.asm" as dhcp4
import "user/lib/system_calls.asm" as usys
import "user/lib/console_messages.asm" as pcon
import "user/lib/network_messages.asm" as pnet
import "user/lib/handover.asm" as handover
import "user/lib/driver.asm" as drv
import "user/network/tcp_core.asm" as tcp

export _start

H_SELF_PROC     = pcon.H_SLOT_SELF_PROC
H_SELF_SPACE    = pcon.H_SLOT_SELF_SPACE
H_SELF_JOB      = pcon.H_SLOT_SELF_JOB
H_NET_DEV       = pcon.H_NETD_DEV
H_APP_STREAM    = (1 << 16) | 4
H_NETD_HANDOVER = (1 << 16) | 6
H_NETD_CTL2     = (1 << 16) | 7
H_NETD_LOG      = (1 << 16) | 8

ROLE_STANDBY    = 100

// M6 test IPv4 constants: 10.0.2.1 = 0x0102000a (LE), 10.0.2.2 = 0x0202000a (LE)
IP_GUEST_A_LE = 0x0102000a
IP_GUEST_B_LE = 0x0202000a

// Role 0 Port event keys & timing constants
KEY_RX          = 100
KEY_TX          = 200
KEY_HANDOVER    = 402
KEY_TICK        = 500
KEY_NET_CHAN_RX_POLL = 501                      // on-demand NET1 RX poll timer (active sockets/UDP/DHCP only)
KEY_DHCP_TIMER  = 502                           // one-shot DHCPv4 retry / lease renewal timer
KEY_NET_CHAN_SYNC   = 1                         // net_chan_port_h binding key for H_NET_DEV
KEY_SOCK_BASE   = 600                           // 600..631 (TCP_MAX_SOCKS == 32)
KEY_CTL_BASE    = 700                           // 700..715 (MAX_NET_CLIENTS == 16; zero collision!)

// Multi-client table & per-client quota constants
MAX_NET_CLIENTS      = 16                       // 0..2 pre-wired escrowed system clients, 3..15 dynamic clients
NET_DYN_CLI_FIRST    = 3
NET_DYN_CLI_COUNT    = 13                       // MAX_NET_CLIENTS - NET_DYN_CLI_FIRST
CLI_FLAG_ACTIVE      = 1                        // BIT 0: client slot active
CLI_FLAG_CAN_MINT    = 2                        // BIT 1: permitted to call NETD_OP_OPEN_CLIENT
CLI_FLAG_ESCROWED    = 4                        // BIT 2: pre-wired escrowed system client
CLI_FLAG_CAN_LISTEN  = 8                        // BIT 3: permitted to call NETD_OP_LISTEN / ACCEPT / UNLISTEN
CLI_SYS_SOCK_QUOTA   = 16                       // TCP socket quota for escrowed system clients (0..2)
CLI_DYN_SOCK_DEFAULT = 4                        // default TCP socket quota for dynamic clients (arg0 == 0)
CLI_DYN_SOCK_MAX     = 8                        // maximum TCP socket quota for dynamic clients (clamped 1..8)
MAX_UDP_PER_SYS_CLI  = 4                        // concurrent UDP slots per escrowed system client
MAX_UDP_PER_DYN_CLI  = 2                        // concurrent UDP slots per dynamic client
TCP_MAX_LISTENERS    = 4                        // bounded active TCP listeners
TCP_BACKLOG_DEFAULT  = 4                        // default listener backlog (arg0 == 0)
TCP_BACKLOG_MAX      = 4                        // maximum listener backlog (clamped 1..4)
RTO_NS          = 250000000                 // 250 ms RTO
SYNRCVD_RTO_NS  = 500000000                 // 500 ms SynRcvd SYN+ACK RTO (3 retries = 1.5 s)
TICK_NS         = 50000000                  // 50 ms tick timer
DHCP_CLIENT_PORT = 68
DHCP_SERVER_PORT = 67
DHCP_RETRY_NS   = 500000000                 // 500 ms DHCPv4 retry interval
DHCP_MAX_RETRIES = 3                        // max 3 retries before clean DHCP_STATE_FALLBACK
DHCP_RENEW_MIN_S = 60                       // minimum lease renewal interval (seconds)
DHCP_RENEW_MAX_S = 86400                    // maximum lease renewal interval (24 h, prevents ns wraparound)
DHCP_MIN_PAY_LEN = 300                      // RFC 1542 / BOOTP minimum padded UDP payload length
DHCP_STATE_IDLE        = 0
DHCP_STATE_DISCOVERING = 1
DHCP_STATE_REQUESTING  = 2
DHCP_STATE_BOUND       = 3
DHCP_STATE_FALLBACK    = 4
NET_CHAN_RX_POLL_NS = 2000000                   // 2 ms active NET1 RX poll cadence (0% idle CPU when inactive)
NET_CHAN_WAIT_STEP_NS = 50000000                // 50 ms Port wait quantum during NET1 RPC / driver handover
NET_CHAN_RPC_TIMEOUT_NS = 2000000000            // 2 s total NET1 RPC deadline
NET_CHAN_TX_STAGE_SZ = 1536                     // >= DrvNetReq(16) + max Ethernet frame(1518) = 1534 B
NET_CHAN_RX_STAGE_SZ = 2048                     // >= DrvNetResp(32) + max Ethernet frame(1518) = 1550 B
NET_CHAN_MIN_FRAME  = 14
NET_CHAN_MAX_FRAME  = 1518
NET_CHAN_RX_BURST   = 16                        // max NET1 RX frames drained per active poll wakeup
RETX_BUF_STRIDE = 1536                      // >= TCP_MSS (1400)
STREAM_CAP      = 65536                     // 64 KiB ByteStream ring capacity
UDP_MAX_SLOTS   = 16                        // concurrent in-flight UDP (DNS/SNTP) requests
UDP_PAY_STRIDE  = 512                       // per-slot UDP request payload buffer
UDP_SOCK_INIT_CAP = 64                      // initial dynamic userspace UdpSock table capacity
UDP_SOCK_MAX_CAP  = 1024                    // max dynamic userspace UdpSock table capacity (64..1024)
UDP_SOCK_QUOTA_SYS = 256                    // per-client general UDP socket quota for escrowed clients (0..2)
UDP_SOCK_QUOTA_DYN = 64                     // per-client general UDP socket quota for dynamic clients (3..15)
UDP_SOCK_MAX_RX_QUEUE = 64                  // per-socket tail-drop RX FIFO cap (prevents global UdpRxNode DoS)
UDP_RX_INIT_CAP   = 64                      // initial dynamic UdpRxNode pool capacity (96 KiB)
UDP_RX_MAX_CAP    = 512                     // max dynamic UdpRxNode pool capacity (768 KiB)
UDP_ARP_STAGE_TTL_NS = 500000000            // 500 ms RFC 1122 ARP-miss staging expiry
HO_BLOB_VMO_SZ  = 4096                      // 1 page >= 48 + 32 + 32*16 + 32*96 + 13 = 3677 B
HO_BLOB_MAX_SZ  = 65536                     // upper bound on RO HandoverBlob map length
HO_MAX_HANDLES  = 96                        // up to 64 TcpSock ByteStreams + 13 dynamic client ChannelEnds (<= 96)

struct UdpSlot, layout=c
    deadline_ns: u64                        // +0x00  RTO deadline (0 = no timer)
    req_id:      u32                        // +0x08  caller req_id
    dst_ip:      u32                        // +0x0C  destination IPv4 (NBO)
    nh_ip:       u32                        // +0x10  next-hop IPv4 (NBO)
    pay_len:     u32                        // +0x14  UDP payload byte length
    retx:        u32                        // +0x18  retransmit count
    sport:       u16                        // +0x1C  ephemeral local UDP port (key)
    dport:       u16                        // +0x1E  remote UDP port
    txid:        u16                        // +0x20  DNS transaction ID
    op:          u8                         // +0x22  0=idle, 1=DNS_A, 2=SNTP
    cli:         u8                         // +0x23  0=CTL0, 1=CTL1
    arp_wait:    u8                         // +0x24  1=waiting on ARP resolution
    pad0:        u8                         // +0x25
    pad1:        u16                        // +0x26
end
assert UdpSlot.SIZE == 40

struct TcpListener, layout=c
    pending_accept_req_id: u32              // +0x00  caller req_id of waiting NETD_OP_ACCEPT
    local_port:            u16              // +0x04  bound TCP port (host byte order)
    in_use:                u8               // +0x06  1 = active listener, 0 = free
    cli_idx:               u8               // +0x07  owning client index (0..15)
    backlog_max:           u8               // +0x08  clamped 1..4
    accept_waiting:        u8               // +0x09  1 = NETD_OP_ACCEPT waiter active
    accept_cli_idx:        u8               // +0x0A  client index waiting on accept
    pad0:                  u8               // +0x0B
    pad1:                  u32              // +0x0C
end
assert TcpListener.SIZE == 16

region rodata, alloc, align=16
    msg_pkt1: byte "RUBY-OS-NETD-1!", 0
    msg_pkt2: byte "RUBY-OS-NETD-2!", 0
    bcast_mac: byte 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
    str_dhcp_pfx: byte "[network] dhcp4 bound ip=", 0
    str_dhcp_gw:  byte " gw=", 0
    str_dhcp_dns: byte " dns=", 0
    align 16
    emit crc.rodata
end

region bss, write, nobits, align=16
    my_mac:      reserve u8[8]
    peer_mac:    reserve u8[8]
    sq_buf:      reserve u8[ipc.IoSubmitEntry.SIZE]
    ev_buf:      reserve u8[ipc.PortEvent.SIZE]
    port_h:      reserve u64
    dma_h:       reserve u64
    pkt_va:      reserve u64                // 32 KiB packet pool: 7 RX pages (slot 0 @0, slots 1..6 @(slot+1)*4096) + TX page @4096
    rx_copy_buf: reserve u8[2048]           // copy-out RX frame so DMA RX buffer can be reposted BEFORE any TX!

    // Role 0 TCP/UDP/ARP/Control state
    arp_tbl:        reserve u8[tcp.ArpEntry.SIZE * tcp.ARP_CAP]
    tcp_socks:      reserve u8[tcp.TcpSock.SIZE * tcp.TCP_MAX_SOCKS]
    tcp_listeners:  reserve u8[TcpListener.SIZE * TCP_MAX_LISTENERS]
    sock_listener_tag: reserve u8[tcp.TCP_MAX_SOCKS]    // 0 = none/outbound, 1..4 = listener_idx + 1
    sock_pending_acc:  reserve u8[tcp.TCP_MAX_SOCKS]    // 1 = Established child waiting for NETD_OP_ACCEPT
    sock_birth_seq:    reserve u32[tcp.TCP_MAX_SOCKS]   // monotonic birth seq for oldest SynRcvd eviction & FIFO accept
    sock_birth_ctr:    reserve u32                      // monotonic counter for inbound child sockets
    isn_rand_buf:      reserve u32                      // 4-byte CSPRNG scratch for inbound ISN
    retx_bufs:      reserve u8[RETX_BUF_STRIDE * tcp.TCP_MAX_SOCKS]
    cli_handles:    reserve u64[MAX_NET_CLIENTS]
    cli_flags:      reserve u8[MAX_NET_CLIENTS]
    cli_sock_quota: reserve u8[MAX_NET_CLIENTS]
    cli_sock_used:  reserve u8[MAX_NET_CLIENTS]
    cli_udp_used:   reserve u8[MAX_NET_CLIENTS]
    ctl_rx_buf:     reserve u8[4096]
    ctl_rx_hnd:     reserve u64[8]
    ctl_tx_buf:     reserve u8[2048]            // >= NetRespHdr(24) + NETD_UDP_MAX_PAYLOAD(1472) = 1496 B
    chan_desc:      reserve u8[ipc.ChanMsgDesc.SIZE]
    grant_one:      reserve u8[st.HandleGrant.SIZE]
    stream_ends:    reserve u64[2]
    chan_ends:      reserve u64[2]
    tcp_bargs:   reserve u8[tcp.TcpBuildArgs.SIZE]
    tcp_parsed:  reserve u8[tcp.TcpParsed.SIZE]
    udp_bargs:   reserve u8[tcp.UdpBuildArgs.SIZE]
    udp_parsed:  reserve u8[tcp.UdpParsed.SIZE]
    udp_slots:   reserve u8[UdpSlot.SIZE * UDP_MAX_SLOTS]
    udp_pay_bufs: reserve u8[UDP_PAY_STRIDE * UDP_MAX_SLOTS]
    tmp_mac:     reserve u8[8]
    ip_id_ctr:   reserve u32
    ephem_port:  reserve u32
    isn_ctr:     reserve u32
    timer_armed: reserve u32

    // Live Handover control state (Wave 5A-1)
    ho_ctl_h:       reserve u64             // H_NETD_HANDOVER if Slot 6 is OBJ_CHANNEL_END, else 0
    ho_rx_buf:      reserve u8[64]          // >= HandoverControlMsg.SIZE (32 B)
    ho_tx_buf:      reserve u8[64]          // >= HandoverControlMsg.SIZE (32 B)
    ho_rx_hnd:      reserve u64[8]          // received handles per SYS_CHAN_RECV
    ho_tx_grants:   reserve u8[st.HandleGrant.SIZE * 8]
    ho_sock_hnds:   reserve u64[HO_MAX_HANDLES]
    ho_quiesced_rx: reserve u8[8]           // RX slots completed while quiesced (reposted on HO_OP_RESUME_LOCAL)

    // NET1 Userspace Microdriver Channel Backend State (Wave D3B)
    pkt_vmo_h:       reserve u64            // backing 32 KiB VmObj handle for pkt_va (pinned only when OBJ_DEVICE)
    net_is_channel:  reserve u32            // 0 = kernel DEV_KIND_NET (OBJ_DEVICE), 1 = NET1 microdriver (OBJ_CHANNEL_END)
    nic_link_up:     reserve u32            // 1 = link up, 0 = link down (live from DrvNetResp.link_up when channel)
    net_chan_poll_armed: reserve u32            // 1 = KEY_NET_CHAN_RX_POLL timer currently armed on port_h
    net_chan_pad:        reserve u32
    net_chan_port_h:     reserve u64            // dedicated sync Port for Slot 3 NET1 RPCs
    net_chan_seq:        reserve u64            // monotonic NET1 request sequence counter
    net_chan_chan_desc:  reserve u8[ipc.ChanMsgDesc.SIZE]
    net_chan_ev_buf:     reserve u8[ipc.PortEvent.SIZE]
    net_chan_rx_hnd:     reserve u64[8]
    net_chan_tx_buf:     reserve u8[NET_CHAN_TX_STAGE_SZ]
    net_chan_rx_buf:     reserve u8[NET_CHAN_RX_STAGE_SZ]

    // Dynamic IPv4 Configuration & RFC 2131 DHCPv4 Client State (Wave H2-D)
    cfg_local_ip:        reserve u32            // active local IPv4 (NBO, fallback GUEST_IP_NBO)
    cfg_gw_ip:           reserve u32            // active default gateway IPv4 (NBO, fallback GATEWAY_IP_NBO)
    cfg_mask_ip:         reserve u32            // active subnet mask (NBO, fallback SUBNET_MASK_NBO)
    cfg_dns_ip:          reserve u32            // active DNS server IPv4 (NBO, fallback DNS_IP_NBO)
    dhcp_state:          reserve u32            // 0=IDLE, 1=DISCOVERING, 2=REQUESTING, 3=BOUND, 4=FALLBACK
    dhcp_xid:            reserve u32            // active DHCPv4 transaction ID (host u32)
    dhcp_retries:        reserve u32            // retry count for active DISCOVER/REQUEST phase
    dhcp_lease_s:        reserve u32            // granted lease duration (seconds)
    dhcp_offer_ip:       reserve u32            // offered yiaddr (NBO) during REQUESTING
    dhcp_server_ip:      reserve u32            // DHCP server identifier (NBO)
    dhcp_timer_req:      reserve u64            // active KEY_DHCP_TIMER Port req_id (0 = disarmed)
    log_stream_h:        reserve u64            // optional Slot 7 OBJ_BYTE_STREAM log handle (0 = absent)
    dhcp_pkt_buf:        reserve u8[576]        // RFC 2131 BOOTP/DHCP TX staging buffer
    dhcp_msg:            reserve u8[dhcp4.Dhcp4Msg.SIZE]
    dhcp_log_buf:        reserve u8[128]        // formatted DHCP bound log buffer

    // General Userspace UDP Socket Table, Pooled RX Queue, Per-Client Lock-Free Rings & ARP Staging (Issue #3)
    udp_sock_vmo_h:        reserve u64          // dynamically grown VmObj backing UdpSock[udp_sock_cap]
    udp_sock_va:           reserve u64          // RW mapped VA of UdpSock table
    udp_sock_map_sz:       reserve u64          // page-aligned byte length of udp_sock_va
    udp_sock_cap:          reserve u32          // 0 -> 64 -> 128 -> 256 -> 512 -> 1024
    udp_sock_active_count: reserve u32          // active userspace UdpSock count (drives has_active_net_io)
    udp_rx_vmo_h:          reserve u64          // dynamically grown VmObj backing UdpRxNode[udp_rx_cap]
    udp_rx_va:             reserve u64          // RW mapped VA of UdpRxNode pool
    udp_rx_map_sz:         reserve u64          // page-aligned byte length of udp_rx_va
    udp_rx_cap:            reserve u32          // 0 -> 64 -> 128 -> 256 -> 512
    udp_rx_free_head:      reserve u32          // free list head index (UDP_RX_NONE when empty)
    cli_udp_ring_h:        reserve u64[MAX_NET_CLIENTS] // per-client shared datagram ring VmObj handle
    cli_udp_ring_va:       reserve u64[MAX_NET_CLIENTS] // per-client RW mapped VA
    cli_udp_ring_cap:      reserve u32[MAX_NET_CLIENTS] // per-client slot capacity (32)
    cli_udp_ring_tx_rd:    reserve u32[MAX_NET_CLIENTS] // netd-private trusted tx_read_idx
    cli_udp_ring_rx_wr:    reserve u32[MAX_NET_CLIENTS] // netd-private trusted rx_write_idx
    cli_udp_ring_socks:    reserve u32[MAX_NET_CLIENTS] // active ring-mode UdpSock count per client
    cli_udp_sock_used:     reserve u32[MAX_NET_CLIENTS] // active general UdpSock count per client (enforces quota)
    udp_tx_stage_pay:      reserve u8[pnet.NETD_UDP_MAX_PAYLOAD + 64] // TOCTOU-proof TX ring copy-out buffer
    udp_arp_stage_seq:     reserve u32          // monotonic sequence for RFC 1122 ARP-miss staging pool
    udp_arp_stage_pad:     reserve u32
    udp_arp_stage:         reserve u8[tcp.UdpArpStage.SIZE * tcp.UDP_ARP_STAGE_CAP] // 8 * 1536 B = 12 KiB
end

contract route_next_hop
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
    stack_max 128
    stack_net 0
end

contract cfg_init_defaults
    inputs    none
    outputs   none
    clobbers  abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract dhcp_cancel_timer
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract dhcp_arm_timer
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract fmt_append_u8_dec
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract fmt_append_ipv4
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.t0, abi.t1, flags
    stack_max 64
    stack_net 0
end

contract log_dhcp_bound
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract dhcp_send_udp_bcast
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract dhcp_send_discover
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 576
    stack_net 0
end

contract dhcp_send_request
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 576
    stack_net 0
end

contract dhcp_start
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

contract dhcp_handle_rx
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

contract dhcp_on_timer
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 704
    stack_net 0
end

contract net_chan_rpc
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract net_chan_init_channel
    inputs    none
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract init_net_backend
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 320
    stack_net 0
end

contract arm_net_chan_rx_poll
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract send_tx
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract next_ip_id
    inputs    none
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract udp_rx_ptr
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract udp_sock_grow
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract udp_rx_grow
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract cli_udp_ring_teardown
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract cli_udp_ring_ensure
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

region text, exec, align=16
    // helper: post_rx_slot(arg0=slot 0..6) — submits 1 IO_OP_NET_RX for slot 0 (@0) or 1..6 (@(slot+1)*4096)
    align 4
    post_rx_slot:
        do
            let sl @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1
            addr @t0, net_is_channel
            t1:32 = mem32[t0]
            if t1:32 ~= 0 then
                ret
            end
            frame save abi.lr, abi.s0, align 16
                sl = a0
                addr @t0, sq_buf
                t1 = KEY_RX
                t1 += sl
                mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                movi @t1, H_NET_DEV
                mem64[t0 + ipc.IoSubmitEntry.target] = t1
                addr @t1, dma_h
                t1 = mem64[t1]
                mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                t1 = ipc.IO_OP_NET_RX
                mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                t1 = 0
                mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                mem64[t0 + ipc.IoSubmitEntry.target_off] = t1
                if sl == 0 then
                    t1 = 0
                else
                    t1 := sl
                    t1 += 1
                    t1 <<= 12
                end
                mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                movi @t1, 1600
                mem64[t0 + ipc.IoSubmitEntry.len] = t1
                t1 = 0
                mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                a0 = sc.SYS_PORT_SUBMIT_BATCH
                addr @t1, port_h
                a1 = mem64[t1]
                addr @a2, sq_buf
                a3 = 1
                a4 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // helper: post_rx() — submits slot 0 (used by M6 roles 1/2)
    align 4
    post_rx:
        do
            let a0 @ abi.arg0
            frame save abi.lr, align 16
                a0 = 0
                invoke post_rx_slot
            end
            ret
        end

    // helper: net_chan_rpc(arg0=op, arg1=frame_ptr_or_0, arg2=frame_len_or_0) -> (ret0=rx_or_tx_len, ret1=err)
    // Synchronous NET1 RPC over Slot 3 OBJ_CHANNEL_END with ERR_AGAIN retry via net_chan_port_h (SIG_WRITABLE / SIG_READABLE).
    align 4
    net_chan_rpc:
        do
            let op_s @ abi.s0, fptr_s @ abi.s1, flen_s @ abi.s2, seq_s @ abi.s3, end_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(tx_len: u64, mbytes: u64, bad_cnt: u64), align 16
                op_s := a0
                fptr_s := a1
                flen_s := a2
                t0 = 0
                mem64[stack + frame.bad_cnt] = t0

                addr @t0, net_chan_port_h
                t0 = mem64[t0]
                if t0 == 0 then
                    r0 = 0
                    r1 = err.ERR_BAD_HANDLE
                    goto .done
                end

                // Validate inline TX frame bounds (14..1518 B -> total msg <= 1534 B <= NET_CHAN_TX_STAGE_SZ)
                if op_s == drv.DRV_NET_OP_TX then
                    if fptr_s == 0 then
                        r0 = 0
                        r1 = err.ERR_INVAL
                        goto .done
                    end
                    if flen_s <u NET_CHAN_MIN_FRAME then
                        r0 = 0
                        r1 = err.ERR_INVAL
                        goto .done
                    end
                    if flen_s >u NET_CHAN_MAX_FRAME then
                        r0 = 0
                        r1 = err.ERR_RANGE
                        goto .done
                    end
                end

                // Assign monotonic sequence number
                addr @t0, net_chan_seq
                seq_s = mem64[t0]
                seq_s += 1
                mem64[t0] = seq_s

                // Pack 16B DrvNetReq header (+ optional TX frame bytes) into bounded net_chan_tx_buf
                addr @t0, net_chan_tx_buf
                movi @t1, drv.DRV_NET_MAGIC
                mem32[t0 + drv.DrvNetReq.magic] = t1:32
                mem16[t0 + drv.DrvNetReq.op] = op_s
                mem64[t0 + drv.DrvNetReq.seq] = seq_s
                if op_s == drv.DRV_NET_OP_TX then
                    mem16[t0 + drv.DrvNetReq.frame_len] = flen_s
                    a0 := t0
                    a0 += drv.DrvNetReq.SIZE
                    a1 := fptr_s
                    a2 := flen_s
                    invoke mem.copy
                    t1 := flen_s
                    t1 += drv.DrvNetReq.SIZE
                    mem64[stack + frame.tx_len] = t1
                else
                    t1 = 0
                    mem16[t0 + drv.DrvNetReq.frame_len] = t1
                    t1 = drv.DrvNetReq.SIZE
                    mem64[stack + frame.tx_len] = t1
                end

                // Compute total RPC deadline (tolerates live microdriver RHO1 handover without dropping packets)
                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                end_s := r0
                movi @t0, NET_CHAN_RPC_TIMEOUT_NS
                end_s += t0

            .send_try:
                addr @a2, net_chan_chan_desc
                addr @t0, net_chan_tx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 = 0
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t1
                t0 = mem64[stack + frame.tx_len]
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t0:32
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                movi @a1, H_NET_DEV
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    goto .recv_try
                end
                t0 = err.ERR_AGAIN
                if r1 ~= t0 then
                    r0 = 0
                    goto .done
                end

                // Channel temporarily full (e.g. driver handover quiesce): wait on net_chan_port_h for SIG_WRITABLE
                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r0 >=u end_s then
                    r0 = 0
                    r1 = err.ERR_TIMED_OUT
                    goto .done
                end
                movi @t0, NET_CHAN_WAIT_STEP_NS
                a4 := r0
                a4 += t0
                if a4 >u end_s then
                    a4 := end_s
                end
                a0 = sc.SYS_PORT_WAIT
                addr @t0, net_chan_port_h
                a1 = mem64[t0]
                addr @a2, net_chan_ev_buf
                a3 = 1
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    addr @t0, net_chan_ev_buf
                    t1 = mem64[t0 + ipc.PortEvent.result0]
                    t1 &= ipc.SIG_PEER_CLOSED
                    if t1 ~= 0 then
                        r0 = 0
                        r1 = err.ERR_PEER_CLOSED
                        goto .done
                    end
                end
                goto .send_try

            .recv_try:
                addr @a2, net_chan_chan_desc
                addr @t0, net_chan_rx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                addr @t0, net_chan_rx_hnd
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t0
                movi @t1, NET_CHAN_RX_STAGE_SZ
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 8
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                movi @a1, H_NET_DEV
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    t0 = err.ERR_AGAIN
                    if r1 ~= t0 then
                        r0 = 0
                        goto .done
                    end
                    a0 = sc.SYS_CLOCK_MONOTONIC
                    a1 = 0
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r0 >=u end_s then
                        r0 = 0
                        r1 = err.ERR_TIMED_OUT
                        goto .done
                    end
                    movi @t0, NET_CHAN_WAIT_STEP_NS
                    a4 := r0
                    a4 += t0
                    if a4 >u end_s then
                        a4 := end_s
                    end
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, net_chan_port_h
                    a1 = mem64[t0]
                    addr @a2, net_chan_ev_buf
                    a3 = 1
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        addr @t0, net_chan_ev_buf
                        t0 = mem64[t0 + ipc.PortEvent.result0]
                        t1 := t0
                        t1 &= ipc.SIG_PEER_CLOSED
                        if t1 ~= 0 then
                            t0 &= ipc.SIG_READABLE
                            if t0 == 0 then
                                r0 = 0
                                r1 = err.ERR_PEER_CLOSED
                                goto .done
                            end
                        end
                    end
                    goto .recv_try
                end

                // Unpack bytes_len (low 32) & handles_cnt (high 32), closing any unexpected handles
                t0 := r0
                movi @t1, 0xffffffff
                t0 &= t1
                mem64[stack + frame.mbytes] = t0
                flen_s := r0
                flen_s >>= 32

                fptr_s = 0
                while fptr_s <u flen_s do
                    addr @t0, net_chan_rx_hnd
                    a1 = mem64[t0 + fptr_s * 8]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    fptr_s += 1
                end

                // Validate DrvNetResp framing, magic, and matching sequence number (bounded against hostile floods)
                t0 = mem64[stack + frame.mbytes]
                if t0 <u drv.DrvNetResp.SIZE then
                    goto .recv_bad
                end
                addr @t0, net_chan_rx_buf
                t1:32 = mem32[t0 + drv.DrvNetResp.magic]
                movi @a0, drv.DRV_NET_MAGIC
                if t1:32 ~= a0:32 then
                    goto .recv_bad
                end
                t1 = mem64[t0 + drv.DrvNetResp.seq]
                if t1 ~= seq_s then
                    goto .recv_bad
                end
                goto .recv_valid

            .recv_bad:
                t0 = mem64[stack + frame.bad_cnt]
                t0 += 1
                mem64[stack + frame.bad_cnt] = t0
                if t0 >=u 32 then
                    r0 = 0
                    r1 = err.ERR_IO
                    goto .done
                end
                goto .recv_try

            .recv_valid:

                // Update live link_up state from driver response
                t1 = mem16[t0 + drv.DrvNetResp.link_up]
                if t1 ~= 0 then
                    t1 = 1
                end
                addr @a0, nic_link_up
                mem32[a0] = t1:32

                // Check i32 status (sign-extending negative Ruby error codes to canonical 64-bit i64)
                t1:32 = mem32[t0 + drv.DrvNetResp.status]
                if t1:32 ~= err.OK then
                    r1 := t1
                    r1 <<= 32
                    if_arch x86
                        sar @r1, 32
                    elseif_arch aarch64
                        asr @r1, @r1, 32
                    end
                    r0 = 0
                    goto .done
                end

                if op_s == drv.DRV_NET_OP_INFO then
                    addr @a0, my_mac
                    addr @a1, net_chan_rx_buf
                    a1 += drv.DrvNetResp.mac
                    a2 = 6
                    invoke mem.copy
                    r0 = 0
                    r1 = err.OK
                    goto .done
                end

                if op_s == drv.DRV_NET_OP_TX then
                    addr @t0, net_chan_rx_buf
                    r0:32 = mem32[t0 + drv.DrvNetResp.frame_len]
                    r1 = err.OK
                    goto .done
                end

                // DRV_NET_OP_RX_POLL: bounds-check returned Ethernet frame length against received message bytes
                addr @t0, net_chan_rx_buf
                r0:32 = mem32[t0 + drv.DrvNetResp.frame_len]
                if r0 >=u NET_CHAN_MIN_FRAME then
                    if r0 <=u NET_CHAN_MAX_FRAME then
                        t1 := r0
                        t1 += drv.DrvNetResp.SIZE
                        a3 = mem64[stack + frame.mbytes]
                        if a3 >=u t1 then
                            r1 = err.OK
                            goto .done
                        end
                    end
                end
                r0 = 0
                r1 = err.ERR_AGAIN
            .done:
            end
            ret
        end

    // helper: net_chan_init_channel() -> ret0=err
    // Creates dedicated sync Port (net_chan_port_h), binds Slot 3 H_NET_DEV, and queries DRV_NET_OP_INFO for MAC & link_up.
    align 4
    net_chan_init_channel:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, align 16
                addr @t0, net_chan_port_h
                t0 = mem64[t0]
                if t0 == 0 then
                    a0 = sc.SYS_PORT_CREATE
                    movi @a1, H_SELF_JOB
                    a2 = 4
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    addr @t0, net_chan_port_h
                    mem64[t0] = r0

                    a1 := r0
                    a0 = sc.SYS_PORT_BIND
                    movi @a2, H_NET_DEV
                    a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                    a4 = KEY_NET_CHAN_SYNC
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                end

                a0 = drv.DRV_NET_OP_INFO
                a1 = 0
                a2 = 0
                invoke net_chan_rpc
                r0 := r1
            .done:
            end
            ret
        end

    // helper: init_net_backend(arg0=acquire_lease)
    // Auto-detects Slot 3 (H_NET_DEV) via SYS_HANDLE_INSPECT:
    //   - OBJ_CHANNEL_END -> net_is_channel=1, skips DmaBuf & lease, queries NET1 DRV_NET_OP_INFO
    //   - OBJ_DEVICE      -> net_is_channel=0, runs unchanged DEV_OP_NET_MAC + SYS_DMABUF_CREATE (+ optional lease)
    align 4
    init_net_backend:
        do
            let acq_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                acq_s := a0

                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_NET_DEV
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    t0 := r0
                    t0 &= 0xffff
                    if t0 == typ.OBJ_CHANNEL_END then
                        addr @t0, net_is_channel
                        t1 = 1
                        mem32[t0] = t1:32
                        addr @t0, nic_link_up
                        t1 = 0
                        mem32[t0] = t1:32
                        invoke net_chan_init_channel
                        goto .done
                    end
                end

                // Kernel DEV_KIND_NET (OBJ_DEVICE) path — 100% unchanged semantics
                addr @t0, net_is_channel
                t1 = 0
                mem32[t0] = t1:32
                addr @t0, nic_link_up
                t1 = 1
                mem32[t0] = t1:32

                a0 = sc.SYS_DEV_CONTROL
                movi @a1, H_NET_DEV
                a2 = devt.DEV_OP_NET_MAC
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                addr @t0, my_mac
                mem64[t0] = r0

                addr @t0, dma_h
                t1 = mem64[t0]
                if t1 == 0 then
                    a0 = sc.SYS_DMABUF_CREATE
                    addr @t0, pkt_vmo_h
                    a1 = mem64[t0]
                    a2 = 0
                    movi @a3, 32768
                    a4 = devt.DMA_DIR_BIDIR
                    movi @a5, H_NET_DEV
                    invoke usys.u_syscall5
                    addr @t0, dma_h
                    mem64[t0] = r0
                end

                if acq_s ~= 0 then
                    a0 = sc.SYS_DEV_LEASE_ACQUIRE
                    movi @a1, H_NET_DEV
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            .done:
            end
            ret
        end

    // helper: has_active_net_io() -> ret0=1 if any TCP socket, UDP slot, or DHCPv4 handshake is active, else 0
    align 4
    has_active_net_io:
        do
            let idx @ abi.s0
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, abi.s0, align 16
                addr @t0, dhcp_state
                t0:32 = mem32[t0]
                if t0:32 == DHCP_STATE_DISCOVERING then
                    r0 = 1
                    goto .done
                end
                if t0:32 == DHCP_STATE_REQUESTING then
                    r0 = 1
                    goto .done
                end
                addr @t0, udp_sock_active_count
                t0:32 = mem32[t0]
                if t0:32 ~= 0 then
                    r0 = 1
                    goto .done
                end
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    t0:32 = mem32[r0 + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        r0 = 1
                        goto .done
                    end
                    idx += 1
                end
                idx = 0
                while idx <u UDP_MAX_SLOTS do
                    a0 := idx
                    invoke udp_slot_ptr
                    t0 = mem8[r0 + UdpSlot.op]
                    if t0 ~= 0 then
                        r0 = 1
                        goto .done
                    end
                    idx += 1
                end
                idx = 0
                while idx <u TCP_MAX_LISTENERS do
                    a0 := idx
                    invoke listener_ptr
                    t0 = mem8[r0 + TcpListener.in_use]
                    if t0 ~= 0 then
                        r0 = 1
                        goto .done
                    end
                    idx += 1
                end
                idx = 0
                while idx <u tcp.UDP_ARP_STAGE_CAP do
                    a0 := idx
                    movi @t0, tcp.UdpArpStage.SIZE
                    a0 *= t0
                    addr @t0, udp_arp_stage
                    a0 += t0
                    t0 = mem64[a0 + tcp.UdpArpStage.expiry_ns]
                    if t0 ~= 0 then
                        r0 = 1
                        goto .done
                    end
                    idx += 1
                end
                r0 = 0
            .done:
            end
            ret
        end

    // helper: arm_net_chan_rx_poll() — arms lightweight on-demand NET1 RX poll timer ONLY when net_is_channel != 0
    align 4
    arm_net_chan_rx_poll:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, net_is_channel
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    goto .done
                end
                addr @t0, net_chan_poll_armed
                t1:32 = mem32[t0]
                if t1:32 ~= 0 then
                    goto .done
                end
                t1 = 1
                mem32[t0] = t1:32

                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                movi @t0, NET_CHAN_RX_POLL_NS
                a2 := r0
                a2 += t0
                a0 = sc.SYS_PORT_TIMER
                addr @t0, port_h
                a1 = mem64[t0]
                movi @a3, KEY_NET_CHAN_RX_POLL
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    addr @t0, net_chan_poll_armed
                    t1 = 0
                    mem32[t0] = t1:32
                end
            .done:
            end
            ret
        end

    // helper: send_tx(arg0=len) — transmits pkt_va[4096..4096+len) via NET1 (if channel) or IO_OP_NET_TX (if device)
    align 4
    send_tx:
        do
            let nlen @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                nlen = a0
                addr @t0, net_is_channel
                t1:32 = mem32[t0]
                if t1:32 ~= 0 then
                    a0 = drv.DRV_NET_OP_TX
                    addr @t0, pkt_va
                    a1 = mem64[t0]
                    movi @t0, 4096
                    a1 += t0
                    a2 := nlen
                    invoke net_chan_rpc
                    goto .tx_done
                end

                addr @t0, sq_buf
                t1 = KEY_TX
                mem64[t0 + ipc.IoSubmitEntry.user_key] = t1
                movi @t1, H_NET_DEV
                mem64[t0 + ipc.IoSubmitEntry.target] = t1
                addr @t1, dma_h
                t1 = mem64[t1]
                mem64[t0 + ipc.IoSubmitEntry.buf_handle] = t1
                t1 = ipc.IO_OP_NET_TX
                mem16[t0 + ipc.IoSubmitEntry.opcode] = t1
                t1 = 0
                mem16[t0 + ipc.IoSubmitEntry.flags] = t1
                mem32[t0 + ipc.IoSubmitEntry.aux32] = t1:32
                mem64[t0 + ipc.IoSubmitEntry.target_off] = t1
                movi @t1, 4096
                mem64[t0 + ipc.IoSubmitEntry.buf_off] = t1
                mem64[t0 + ipc.IoSubmitEntry.len] = nlen
                t1 = 0
                mem64[t0 + ipc.IoSubmitEntry.req_id] = t1

                a0 = sc.SYS_PORT_SUBMIT_BATCH
                addr @t1, port_h
                a1 = mem64[t1]
                addr @a2, sq_buf
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            .tx_done:
            end
            ret
        end

    // helper: copy_mac(arg0=dst, arg1=src) — copies 6-byte Ethernet MAC
    align 4
    copy_mac:
        do
            let dst @ abi.arg0, src @ abi.arg1, t0 @ abi.t0, t1 @ abi.t1
            t0 = 0
            while t0 <u 6 do
                t1 = mem8[src + t0]
                mem8[dst + t0] = t1
                t0 += 1
            end
            ret
        end

    // helper: build_ipv4_pkt(arg0=proto(17=UDP,6=TCP), arg1=payload_ptr, arg2=payload_len) -> ret0=frame_len
    // (Used by M6 role == 2 Guest B Client — preserved 100% intact!)
    align 4
    build_ipv4_pkt:
        do
            let proto @ abi.s0, pay @ abi.s1, plen @ abi.s2, tx @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                proto = a0
                pay = a1
                plen = a2
                addr @t0, pkt_va
                tx = mem64[t0]
                movi @t0, 4096
                tx += t0

                // Zero 64 bytes
                a0 := tx
                a1 = 64
                invoke mem.zero

                // Ethernet header [0..14): dst=peer_mac, src=my_mac, type=0x0800 (BE: 08 00)
                a0 := tx
                addr @a1, peer_mac
                invoke copy_mac
                a0 = tx
                a0 += 6
                addr @a1, my_mac
                invoke copy_mac
                t0 = 0x08
                mem8[tx + 12] = t0
                t0 = 0x00
                mem8[tx + 13] = t0

                // IPv4 header [14..34): ver/ihl=0x45, tot_len=28+plen, ttl=64, proto, src=10.0.2.2, dst=10.0.2.1
                t0 = 0x45
                mem8[tx + 14] = t0
                t0 = 28
                t0 += plen
                mem8[tx + 17] = t0
                t0 = 64
                mem8[tx + 22] = t0
                mem8[tx + 23] = proto
                movi @t0, IP_GUEST_B_LE
                mem32[tx + 26] = t0:32
                movi @t0, IP_GUEST_A_LE
                mem32[tx + 30] = t0:32

                // L4 ports [34..42): sport=9000 (0x2328), dport=9001 (0x2329)
                t0 = 0x23
                mem8[tx + 34] = t0
                t0 = 0x28
                mem8[tx + 35] = t0
                t0 = 0x23
                mem8[tx + 36] = t0
                t0 = 0x29
                mem8[tx + 37] = t0
                t0 = 8
                t0 += plen
                mem8[tx + 39] = t0

                // Payload [42..42+plen)
                a0 := tx
                a0 += 42
                a1 := pay
                a2 := plen
                invoke mem.copy
                r0 = 42
                r0 += plen
            end
            ret
        end

    // =========================================================================
    // Role 0 Production Network Service Helpers
    // =========================================================================

    // sock_ptr(arg0=idx) -> ret0=&tcp_socks[idx]
    align 4
    sock_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, tcp.TcpSock.SIZE
            t0 *= t1
            addr @r0, tcp_socks
            r0 += t0
            ret
        end

    // retx_ptr(arg0=idx) -> ret0=&retx_bufs[idx]
    align 4
    retx_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, RETX_BUF_STRIDE
            t0 *= t1
            addr @r0, retx_bufs
            r0 += t0
            ret
        end

    // udp_slot_ptr(arg0=idx) -> ret0=&udp_slots[idx]
    align 4
    udp_slot_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, UdpSlot.SIZE
            t0 *= t1
            addr @r0, udp_slots
            r0 += t0
            ret
        end

    // udp_pay_ptr(arg0=idx) -> ret0=&udp_pay_bufs[idx]
    align 4
    udp_pay_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, UDP_PAY_STRIDE
            t0 *= t1
            addr @r0, udp_pay_bufs
            r0 += t0
            ret
        end

    // listener_ptr(arg0=idx) -> ret0=&tcp_listeners[idx]
    align 4
    listener_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, TcpListener.SIZE
            t0 *= t1
            addr @r0, tcp_listeners
            r0 += t0
            ret
        end

    // cli_handle(arg0=cli_idx) -> ret0=cli_handles[cli_idx] (or 0 if out of range)
    align 4
    cli_handle:
        do
            let cli @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            if cli >=u MAX_NET_CLIENTS then
                r0 = 0
                ret
            end
            addr @t0, cli_handles
            r0 = mem64[t0 + cli * 8]
            ret
        end

    // cli_is_active(arg0=cli_idx) -> ret0=1 if cli_idx < MAX_NET_CLIENTS, ACTIVE, and handle != 0, else 0
    align 4
    cli_is_active:
        do
            let cli @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if cli >=u MAX_NET_CLIENTS then
                r0 = 0
                ret
            end
            addr @t0, cli_flags
            t1 = mem8[t0 + cli]
            t1 &= CLI_FLAG_ACTIVE
            if t1 == 0 then
                r0 = 0
                ret
            end
            addr @t0, cli_handles
            t1 = mem64[t0 + cli * 8]
            if t1 == 0 then
                r0 = 0
                ret
            end
            r0 = 1
            ret
        end

    // cli_dec_sock(arg0=cli_idx) — saturating decrement of cli_sock_used[cli_idx]
    align 4
    cli_dec_sock:
        do
            let cli @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            if cli <u MAX_NET_CLIENTS then
                addr @t0, cli_sock_used
                t1 = mem8[t0 + cli]
                if t1 >u 0 then
                    t1 -= 1
                    mem8[t0 + cli] = t1
                end
            end
            ret
        end

    // cli_dec_udp(arg0=cli_idx) — saturating decrement of cli_udp_used[cli_idx]
    align 4
    cli_dec_udp:
        do
            let cli @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            if cli <u MAX_NET_CLIENTS then
                addr @t0, cli_udp_used
                t1 = mem8[t0 + cli]
                if t1 >u 0 then
                    t1 -= 1
                    mem8[t0 + cli] = t1
                end
            end
            ret
        end

    // cli_udp_limit(arg0=cli_idx) -> ret0=MAX_UDP_PER_SYS_CLI (4) for escrowed clients, else MAX_UDP_PER_DYN_CLI (2)
    align 4
    cli_udp_limit:
        do
            let cli @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if cli >=u MAX_NET_CLIENTS then
                r0 = 0
                ret
            end
            addr @t0, cli_flags
            t1 = mem8[t0 + cli]
            t1 &= CLI_FLAG_ESCROWED
            if t1 ~= 0 then
                r0 = MAX_UDP_PER_SYS_CLI
            else
                r0 = MAX_UDP_PER_DYN_CLI
            end
            ret
        end

    // cli_udp_sock_quota(arg0=cli_idx) -> ret0=UDP_SOCK_QUOTA_SYS (256) for escrowed clients, else UDP_SOCK_QUOTA_DYN (64)
    align 4
    cli_udp_sock_quota:
        do
            let cli @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if cli >=u MAX_NET_CLIENTS then
                r0 = 0
                ret
            end
            addr @t0, cli_flags
            t1 = mem8[t0 + cli]
            t1 &= CLI_FLAG_ESCROWED
            if t1 ~= 0 then
                movi @r0, UDP_SOCK_QUOTA_SYS
            else
                movi @r0, UDP_SOCK_QUOTA_DYN
            end
            ret
        end

    // next_ip_id() -> ret0=u16
    align 4
    next_ip_id:
        do
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            addr @t0, ip_id_ctr
            t1:32 = mem32[t0]
            t1 += 1
            mem32[t0] = t1:32
            r0 = t1
            movi @t0, 0xffff
            r0 &= t0
            ret
        end

    // next_ephem_port() -> ret0=u16 (49152..65000)
    align 4
    next_ephem_port:
        do
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            addr @t0, ephem_port
            r0:32 = mem32[t0]
            r0 += 1
            movi @t1, 65000
            if r0 >=u t1 then
                movi @r0, 49152
            end
            mem32[t0] = r0:32
            ret
        end

    // udp_sock_ptr(arg0=idx) -> ret0=&udp_sock_va[idx]
    align 4
    udp_sock_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, tcp.UdpSock.SIZE
            t0 *= t1
            addr @t1, udp_sock_va
            r0 = mem64[t1]
            r0 += t0
            ret
        end

    // udp_rx_ptr(arg0=idx) -> ret0=&udp_rx_va[idx]
    align 4
    udp_rx_ptr:
        do
            let idx @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, tcp.UdpRxNode.SIZE
            t0 *= t1
            addr @t1, udp_rx_va
            r0 = mem64[t1]
            r0 += t0
            ret
        end

    // udp_port_in_use(arg0=port_hbo) -> ret0=1 if reserved/active (DHCP 68, UdpSlot, or UdpSock), else 0
    align 4
    udp_port_in_use:
        do
            let prt @ abi.s0, idx @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                prt := a0
                if prt == DHCP_CLIENT_PORT then
                    r0 = 1
                    goto .upiu_done
                end
                idx = 0
                while idx <u UDP_MAX_SLOTS do
                    a0 := idx
                    invoke udp_slot_ptr
                    t0 = mem8[r0 + UdpSlot.op]
                    if t0 ~= 0 then
                        t1 = mem16[r0 + UdpSlot.sport]
                        if t1 == prt then
                            r0 = 1
                            goto .upiu_done
                        end
                    end
                    idx += 1
                end
                addr @t0, udp_sock_va
                a0 = mem64[t0]
                if a0 ~= 0 then
                    addr @t0, udp_sock_cap
                    a1:32 = mem32[t0]
                    if a1:32 ~= 0 then
                        a2 := prt
                        invoke tcp.udp_sock_port_in_use
                        goto .upiu_done
                    end
                end
                r0 = 0
            .upiu_done:
            end
            ret
        end

    // alloc_ephem_udp_port() -> ret0=unused ephemeral UDP port (49152..64999), or 0 if exhausted
    align 4
    alloc_ephem_udp_port:
        do
            let tries @ abi.s0, cand @ abi.s1
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
                tries = 0
                movi @t0, 15848
            .aeup_loop:
                if tries >=u t0 then
                    r0 = 0
                    goto .aeup_done
                end
                invoke next_ephem_port
                cand := r0
                a0 := cand
                invoke udp_port_in_use
                if r0 == 0 then
                    r0 := cand
                    goto .aeup_done
                end
                tries += 1
                movi @t0, 15848
                goto .aeup_loop
            .aeup_done:
            end
            ret
        end

    // arm_tick_if_needed() — arms 50 ms Port timer (KEY_TICK) if not already armed
    align 4
    arm_tick_if_needed:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, timer_armed
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    t1 = 1
                    mem32[t0] = t1:32
                    a0 = sc.SYS_CLOCK_MONOTONIC
                    a1 = 0
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    movi @t0, TICK_NS
                    a2 = r0
                    a2 += t0
                    a0 = sc.SYS_PORT_TIMER
                    addr @t0, port_h
                    a1 = mem64[t0]
                    movi @a3, KEY_TICK
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            end
            ret
        end

    // =========================================================================
    // Dynamic IPv4 Configuration & RFC 2131 DHCPv4 Client (Wave H2-D)
    // =========================================================================

    // route_next_hop(arg0=dst_ip_nbo) -> ret0=next_hop_nbo using active cfg_local_ip/cfg_mask_ip/cfg_gw_ip
    align 4
    route_next_hop:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0
            frame save abi.lr, align 16
                addr @t0, cfg_local_ip
                a1:32 = mem32[t0]
                addr @t0, cfg_mask_ip
                a2:32 = mem32[t0]
                addr @t0, cfg_gw_ip
                a3:32 = mem32[t0]
                invoke tcp.next_hop_ip_cfg
            end
            ret
        end

    // cfg_init_defaults() — initializes dynamic IPv4 config to safe QEMU SLIRP fallback defaults
    align 4
    cfg_init_defaults:
        do
            let t0 @ abi.t0, t1 @ abi.t1
            addr @t0, cfg_local_ip
            movi @t1, tcp.GUEST_IP_NBO
            mem32[t0] = t1:32
            addr @t0, cfg_gw_ip
            movi @t1, tcp.GATEWAY_IP_NBO
            mem32[t0] = t1:32
            addr @t0, cfg_mask_ip
            movi @t1, tcp.SUBNET_MASK_NBO
            mem32[t0] = t1:32
            addr @t0, cfg_dns_ip
            movi @t1, tcp.DNS_IP_NBO
            mem32[t0] = t1:32
            ret
        end

    // dhcp_cancel_timer() — cancels any currently armed KEY_DHCP_TIMER cleanly (0% idle CPU)
    align 4
    dhcp_cancel_timer:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, dhcp_timer_req
                a2 = mem64[t0]
                if a2 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    a0 = sc.SYS_PORT_CANCEL
                    addr @t0, port_h
                    a1 = mem64[t0]
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            end
            ret
        end

    // dhcp_arm_timer(arg0=delay_ns) — arms one-shot KEY_DHCP_TIMER on port_h, cancelling any prior DHCP timer
    align 4
    dhcp_arm_timer:
        do
            let delay_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, align 16
                delay_s := a0
                invoke dhcp_cancel_timer

                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                a2 := r0
                a2 += delay_s

                a0 = sc.SYS_PORT_TIMER
                addr @t0, port_h
                a1 = mem64[t0]
                movi @a3, KEY_DHCP_TIMER
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    addr @t0, dhcp_timer_req
                    mem64[t0] = r0
                end
            end
            ret
        end

    // fmt_append_u8_dec(arg0=dst_ptr, arg1=val_u8) -> ret0=updated_dst_ptr (no hardware div, dual-arch)
    align 4
    fmt_append_u8_dec:
        do
            let dst @ abi.arg0, val @ abi.arg1, h @ abi.arg2, tens @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            val &= 0xff
            h = 0
            while val >=u 100 do
                val -= 100
                h += 1
            end
            tens = 0
            while val >=u 10 do
                val -= 10
                tens += 1
            end
            if h ~= 0 then
                t0 := h
                t0 += '0'
                mem8[dst] = t0
                dst += 1
                t0 := tens
                t0 += '0'
                mem8[dst] = t0
                dst += 1
            elseif tens ~= 0 then
                t0 := tens
                t0 += '0'
                mem8[dst] = t0
                dst += 1
            end
            t0 := val
            t0 += '0'
            mem8[dst] = t0
            dst += 1
            r0 := dst
            ret
        end

    // fmt_append_ipv4(arg0=dst_ptr, arg1=ip_nbo) -> ret0=updated_dst_ptr ("a.b.c.d")
    align 4
    fmt_append_ipv4:
        do
            let dst_s @ abi.s0, ip_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
                dst_s := a0
                ip_s := a1

                a0 := dst_s
                a1 := ip_s
                invoke fmt_append_u8_dec
                t0 = '.'
                mem8[r0] = t0
                dst_s := r0
                dst_s += 1

                a0 := dst_s
                a1 := ip_s
                a1 >>= 8
                invoke fmt_append_u8_dec
                t0 = '.'
                mem8[r0] = t0
                dst_s := r0
                dst_s += 1

                a0 := dst_s
                a1 := ip_s
                a1 >>= 16
                invoke fmt_append_u8_dec
                t0 = '.'
                mem8[r0] = t0
                dst_s := r0
                dst_s += 1

                a0 := dst_s
                a1 := ip_s
                a1 >>= 24
                invoke fmt_append_u8_dec
            end
            ret
        end

    // log_dhcp_bound() — emits "[network] dhcp4 bound ip=... gw=... dns=...\n" if optional Slot 7 log stream exists
    align 4
    log_dhcp_bound:
        do
            let cur @ abi.s0, base @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
                addr @t0, log_stream_h
                t0 = mem64[t0]
                if t0 == 0 then
                    goto .ldb_done
                end

                addr @base, dhcp_log_buf
                cur := base
                a0 := cur
                addr @a1, str_dhcp_pfx
                a2 = 25
                invoke mem.copy
                cur += 25

                a0 := cur
                addr @t0, cfg_local_ip
                a1:32 = mem32[t0]
                invoke fmt_append_ipv4
                cur := r0

                a0 := cur
                addr @a1, str_dhcp_gw
                a2 = 4
                invoke mem.copy
                cur += 4

                a0 := cur
                addr @t0, cfg_gw_ip
                a1:32 = mem32[t0]
                invoke fmt_append_ipv4
                cur := r0

                a0 := cur
                addr @a1, str_dhcp_dns
                a2 = 5
                invoke mem.copy
                cur += 5

                a0 := cur
                addr @t0, cfg_dns_ip
                a1:32 = mem32[t0]
                invoke fmt_append_ipv4
                cur := r0

                t0 = 10
                mem8[cur] = t0
                cur += 1

                a0 = sc.SYS_STREAM_WRITE
                addr @t0, log_stream_h
                a1 = mem64[t0]
                a2 := base
                a3 := cur
                a3 -= base
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            .ldb_done:
            end
            ret
        end

    // dhcp_send_udp_bcast(arg0=dhcp_pay_len) — wraps dhcp_pkt_buf in broadcast Eth/IPv4(0.0.0.0->255.255.255.255)/UDP(68->67)
    align 4
    dhcp_send_udp_bcast:
        do
            let plen_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                plen_s := a0
                if plen_s == 0 then
                    goto .dsub_done
                end
                movi @t0, DHCP_MIN_PAY_LEN
                if plen_s <u t0 then
                    plen_s := t0
                end

                invoke next_ip_id
                addr @t0, udp_bargs
                mem16[t0 + tcp.UdpBuildArgs.ip_id] = r0
                addr @t1, my_mac
                mem64[t0 + tcp.UdpBuildArgs.my_mac] = t1
                addr @t1, bcast_mac
                mem64[t0 + tcp.UdpBuildArgs.dst_mac] = t1
                addr @t1, dhcp_pkt_buf
                mem64[t0 + tcp.UdpBuildArgs.payload] = t1
                t1 = 0
                mem32[t0 + tcp.UdpBuildArgs.my_ip] = t1:32
                movi @t1, 0xffffffff
                mem32[t0 + tcp.UdpBuildArgs.dst_ip] = t1:32
                mem32[t0 + tcp.UdpBuildArgs.plen] = plen_s:32
                t1 = DHCP_CLIENT_PORT
                mem16[t0 + tcp.UdpBuildArgs.sport] = t1
                t1 = DHCP_SERVER_PORT
                mem16[t0 + tcp.UdpBuildArgs.dport] = t1

                addr @t1, pkt_va
                a0 = mem64[t1]
                movi @t1, 4096
                a0 += t1
                addr @a1, udp_bargs
                invoke tcp.udp_build_frame
                a0 := r0
                invoke send_tx
            .dsub_done:
            end
            ret
        end

    // dhcp_send_discover() — builds & broadcasts RFC 2131 DHCPDISCOVER
    align 4
    dhcp_send_discover:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, align 16
                addr @a0, dhcp_pkt_buf
                movi @a1, 576
                invoke mem.zero

                addr @a0, dhcp_pkt_buf
                movi @a1, 576
                addr @t0, dhcp_xid
                a2:32 = mem32[t0]
                addr @a3, my_mac
                invoke dhcp4.build_discover
                if r0 >u 0 then
                    a0 := r0
                    invoke dhcp_send_udp_bcast
                end
            end
            ret
        end

    // dhcp_send_request() — builds & broadcasts RFC 2131 DHCPREQUEST for dhcp_offer_ip / dhcp_server_ip
    align 4
    dhcp_send_request:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, align 16
                addr @a0, dhcp_pkt_buf
                movi @a1, 576
                invoke mem.zero

                addr @a0, dhcp_pkt_buf
                movi @a1, 576
                addr @t0, dhcp_xid
                a2:32 = mem32[t0]
                addr @a3, my_mac
                addr @t0, dhcp_offer_ip
                a4:32 = mem32[t0]
                addr @t0, dhcp_server_ip
                a5:32 = mem32[t0]
                invoke dhcp4.build_request
                if r0 >u 0 then
                    a0 := r0
                    invoke dhcp_send_udp_bcast
                end
            end
            ret
        end

    // dhcp_start() — seeds XID from MAC + monotonic clock, enters DISCOVERING, transmits DHCPDISCOVER & arms 500 ms timer
    align 4
    dhcp_start:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, nic_link_up
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    goto .dstart_done
                end

                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                a2 := r0

                addr @a0, my_mac
                t0:32 = mem32[a0 + 0]
                t1 = mem16[a0 + 4]
                t1 <<= 16
                t0 ^= t1
                t0 ^= a2
                movi @t1, 0xffffffff
                t0 &= t1
                if t0:32 == 0 then
                    movi @t0, 0x52554259
                end
                addr @a0, dhcp_xid
                mem32[a0] = t0:32

                t1 = DHCP_STATE_DISCOVERING
                addr @a0, dhcp_state
                mem32[a0] = t1:32
                t1 = 0
                addr @a0, dhcp_retries
                mem32[a0] = t1:32
                addr @a0, dhcp_offer_ip
                mem32[a0] = t1:32
                addr @a0, dhcp_server_ip
                mem32[a0] = t1:32

                invoke dhcp_send_discover
                movi @a0, DHCP_RETRY_NS
                invoke dhcp_arm_timer
                invoke arm_net_chan_rx_poll
            .dstart_done:
            end
            ret
        end

    // dhcp_handle_rx(arg0=udp_pay_ptr, arg1=udp_pay_len, arg2=udp_src_ip_nbo) — processes RFC 2131 DHCPOFFER / DHCPACK / DHCPNAK
    align 4
    dhcp_handle_rx:
        do
            let src_ip_s @ abi.s0, st_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                src_ip_s := a2

                addr @t0, dhcp_state
                st_s:32 = mem32[t0]
                if st_s:32 ~= DHCP_STATE_DISCOVERING then
                    if st_s:32 ~= DHCP_STATE_REQUESTING then
                        goto .drx_done
                    end
                end

                addr @a2, dhcp_msg
                invoke dhcp4.parse
                if r0 == 0 then
                    goto .drx_done
                end

                // Verify op == DHCP_OP_REPLY, xid == dhcp_xid, and 6-byte chaddr == my_mac
                addr @a0, dhcp_msg
                t0 = mem8[a0 + dhcp4.Dhcp4Msg.op]
                if t0 ~= dhcp4.DHCP_OP_REPLY then
                    goto .drx_done
                end
                t0:32 = mem32[a0 + dhcp4.Dhcp4Msg.xid]
                addr @t1, dhcp_xid
                t1:32 = mem32[t1]
                if t0:32 ~= t1:32 then
                    goto .drx_done
                end
                addr @a1, my_mac
                t0:32 = mem32[a0 + dhcp4.Dhcp4Msg.chaddr + 0]
                t1:32 = mem32[a1 + 0]
                if t0:32 ~= t1:32 then
                    goto .drx_done
                end
                t0 = mem16[a0 + dhcp4.Dhcp4Msg.chaddr + 4]
                t1 = mem16[a1 + 4]
                if t0 ~= t1 then
                    goto .drx_done
                end

                t0 = mem8[a0 + dhcp4.Dhcp4Msg.msg_type]
                if st_s:32 == DHCP_STATE_DISCOVERING then
                    if t0 == dhcp4.DHCP_OFFER then
                        t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.yiaddr]
                        if t1:32 == 0 then
                            goto .drx_done
                        end
                        addr @a1, dhcp_offer_ip
                        mem32[a1] = t1:32

                        t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.server_id]
                        if t1:32 == 0 then
                            t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.siaddr]
                        end
                        if t1:32 == 0 then
                            t1:32 = src_ip_s:32
                        end
                        addr @a1, dhcp_server_ip
                        mem32[a1] = t1:32

                        t1 = DHCP_STATE_REQUESTING
                        addr @a1, dhcp_state
                        mem32[a1] = t1:32
                        t1 = 0
                        addr @a1, dhcp_retries
                        mem32[a1] = t1:32

                        invoke dhcp_send_request
                        movi @a0, DHCP_RETRY_NS
                        invoke dhcp_arm_timer
                        invoke arm_net_chan_rx_poll
                    end
                    goto .drx_done
                end

                // st_s == DHCP_STATE_REQUESTING
                if t0 == dhcp4.DHCP_ACK then
                    t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.yiaddr]
                    if t1:32 == 0 then
                        goto .drx_done
                    end
                    addr @a1, cfg_local_ip
                    mem32[a1] = t1:32

                    t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.subnet_mask]
                    if t1:32 ~= 0 then
                        addr @a1, cfg_mask_ip
                        mem32[a1] = t1:32
                    end
                    t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.router]
                    if t1:32 ~= 0 then
                        addr @a1, cfg_gw_ip
                        mem32[a1] = t1:32
                    end
                    t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.dns]
                    if t1:32 ~= 0 then
                        addr @a1, cfg_dns_ip
                        mem32[a1] = t1:32
                    end
                    t1:32 = mem32[a0 + dhcp4.Dhcp4Msg.lease_time]
                    addr @a1, dhcp_lease_s
                    mem32[a1] = t1:32

                    t1 = DHCP_STATE_BOUND
                    addr @a1, dhcp_state
                    mem32[a1] = t1:32
                    t1 = 0
                    addr @a1, dhcp_retries
                    mem32[a1] = t1:32

                    // Disarm retry timer; arm single renewal timer at lease/2 (clamped [60s..86400s]) if lease > 0
                    invoke dhcp_cancel_timer
                    addr @a1, dhcp_lease_s
                    a0:32 = mem32[a1]
                    if a0:32 ~= 0 then
                        a0 >>= 1
                        movi @t1, DHCP_RENEW_MIN_S
                        if a0 <u t1 then
                            a0 := t1
                        end
                        movi @t1, DHCP_RENEW_MAX_S
                        if a0 >u t1 then
                            a0 := t1
                        end
                        movi @t1, 1000000000
                        a0 *= t1
                        invoke dhcp_arm_timer
                    end
                    invoke log_dhcp_bound
                    goto .drx_done
                end

                if t0 == dhcp4.DHCP_NAK then
                    addr @a1, dhcp_retries
                    t1:32 = mem32[a1]
                    t1 += 1
                    mem32[a1] = t1:32
                    if t1:32 >u DHCP_MAX_RETRIES then
                        invoke cfg_init_defaults
                        t1 = DHCP_STATE_FALLBACK
                        addr @a1, dhcp_state
                        mem32[a1] = t1:32
                        invoke dhcp_cancel_timer
                    else
                        t1 = DHCP_STATE_DISCOVERING
                        addr @a1, dhcp_state
                        mem32[a1] = t1:32
                        invoke dhcp_send_discover
                        movi @a0, DHCP_RETRY_NS
                        invoke dhcp_arm_timer
                        invoke arm_net_chan_rx_poll
                    end
                end
            .drx_done:
            end
            ret
        end

    // dhcp_on_timer() — handles one-shot KEY_DHCP_TIMER retry expiry or lease renewal
    align 4
    dhcp_on_timer:
        do
            let st_s @ abi.s0
            let a0 @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                addr @t0, dhcp_state
                st_s:32 = mem32[t0]

                if st_s:32 == DHCP_STATE_DISCOVERING then
                    addr @t0, dhcp_retries
                    t1:32 = mem32[t0]
                    t1 += 1
                    mem32[t0] = t1:32
                    if t1:32 >u DHCP_MAX_RETRIES then
                        invoke cfg_init_defaults
                        t1 = DHCP_STATE_FALLBACK
                        addr @t0, dhcp_state
                        mem32[t0] = t1:32
                        goto .dtmr_done
                    end
                    invoke dhcp_send_discover
                    movi @a0, DHCP_RETRY_NS
                    invoke dhcp_arm_timer
                    invoke arm_net_chan_rx_poll
                    goto .dtmr_done
                end

                if st_s:32 == DHCP_STATE_REQUESTING then
                    addr @t0, dhcp_retries
                    t1:32 = mem32[t0]
                    t1 += 1
                    mem32[t0] = t1:32
                    if t1:32 >u DHCP_MAX_RETRIES then
                        invoke cfg_init_defaults
                        t1 = DHCP_STATE_FALLBACK
                        addr @t0, dhcp_state
                        mem32[t0] = t1:32
                        goto .dtmr_done
                    end
                    invoke dhcp_send_request
                    movi @a0, DHCP_RETRY_NS
                    invoke dhcp_arm_timer
                    invoke arm_net_chan_rx_poll
                    goto .dtmr_done
                end

                if st_s:32 == DHCP_STATE_BOUND then
                    // Lease half-life renewal timer fired -> re-run DHCPv4 acquisition cleanly
                    invoke dhcp_start
                end
            .dtmr_done:
            end
            ret
        end

    // ctl_send_resp(arg0=cli, arg1=op, arg2=req_id, arg3=status_i32, arg4=aux0_u64, arg5=move_handle_or_0) -> ret0=err
    align 4
    ctl_send_resp:
        do
            let cli @ abi.s0, op_v @ abi.s1, rid_v @ abi.s2, st_v @ abi.s3, aux_v @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(mh_s: u64, err_s: u64), align 16
                cli = a0
                op_v = a1
                rid_v = a2
                st_v = a3
                aux_v = a4
                mem64[stack + frame.mh_s] = a5

                a0 := cli
                invoke cli_is_active
                if r0 == 0 then
                    t0 = mem64[stack + frame.mh_s]
                    if t0 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := t0
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    r0 = err.ERR_PEER_CLOSED
                    goto .resp_done
                end

                addr @t0, ctl_tx_buf
                movi @t1, pnet.NETD_PROTO_MAGIC
                mem32[t0 + pnet.NetRespHdr.magic] = t1:32
                t1 = pnet.NETD_PROTO_VERSION
                mem16[t0 + pnet.NetRespHdr.version] = t1
                mem16[t0 + pnet.NetRespHdr.op] = op_v
                mem32[t0 + pnet.NetRespHdr.req_id] = rid_v:32
                mem32[t0 + pnet.NetRespHdr.status] = st_v:32
                mem64[t0 + pnet.NetRespHdr.aux0] = aux_v

                addr @a2, chan_desc
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 = pnet.NetRespHdr.SIZE
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 0
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                t0 = mem64[stack + frame.mh_s]
                if t0 ~= 0 then
                    addr @a3, grant_one
                    mem64[a3 + st.HandleGrant.src_handle] = t0
                    mem32[a3 + st.HandleGrant.dst_slot] = t1:32
                    movi @t1, typ.RIGHT_ALL
                    mem32[a3 + st.HandleGrant.rights_mask] = t1:32
                    t1 = st.GRANT_MOVE
                    mem32[a3 + st.HandleGrant.flags] = t1:32
                    t1 = 0
                    mem32[a3 + st.HandleGrant.pad] = t1:32
                    mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = a3
                    t1 = 1
                    mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                else
                    mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t1
                    mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                end

                a0 := cli
                invoke cli_handle
                a1 := r0
                a0 = sc.SYS_CHAN_SEND
                addr @a2, chan_desc
                invoke usys.u_syscall5
                mem64[stack + frame.err_s] = r1
                if r1 ~= err.OK then
                    t0 = mem64[stack + frame.mh_s]
                    if t0 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := t0
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end
                r0 = mem64[stack + frame.err_s]
            .resp_done:
            end
            ret
        end

    // ctl_send_udp_rx_resp(arg0=cli, arg1=req_id, arg2=aux0_u64, arg3=pay_ptr, arg4=pay_len)
    // Replies NETD_OP_UDP_RECVFROM with 24B NetRespHdr (status=OK) + inline UDP payload [0..pay_len).
    align 4
    ctl_send_udp_rx_resp:
        do
            let cli @ abi.s0, rid_v @ abi.s1, aux_v @ abi.s2, pay_p @ abi.s3, pay_n @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cli := a0
                rid_v := a1
                aux_v := a2
                pay_p := a3
                pay_n := a4

                a0 := cli
                invoke cli_is_active
                if r0 == 0 then
                    goto .urx_done
                end

                movi @t0, pnet.NETD_UDP_MAX_PAYLOAD
                if pay_n >u t0 then
                    pay_n := t0
                end

                addr @t0, ctl_tx_buf
                movi @t1, pnet.NETD_PROTO_MAGIC
                mem32[t0 + pnet.NetRespHdr.magic] = t1:32
                t1 = pnet.NETD_PROTO_VERSION
                mem16[t0 + pnet.NetRespHdr.version] = t1
                t1 = pnet.NETD_OP_UDP_RECVFROM
                mem16[t0 + pnet.NetRespHdr.op] = t1
                mem32[t0 + pnet.NetRespHdr.req_id] = rid_v:32
                t1 = err.OK
                mem32[t0 + pnet.NetRespHdr.status] = t1:32
                mem64[t0 + pnet.NetRespHdr.aux0] = aux_v

                if pay_n >u 0 then
                    a0 := t0
                    a0 += pnet.NetRespHdr.SIZE
                    a1 := pay_p
                    a2 := pay_n
                    invoke mem.copy
                end

                addr @a2, chan_desc
                addr @t0, ctl_tx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 := pay_n
                t1 += pnet.NetRespHdr.SIZE
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 0
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 := cli
                invoke cli_handle
                a1 := r0
                a0 = sc.SYS_CHAN_SEND
                addr @a2, chan_desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            .urx_done:
            end
            ret
        end

    // ctl_send_status(arg0=cli, arg1=req_id) — sends 24B NetRespHdr + 16B NetStatusPayload (40 bytes)
    align 4
    ctl_send_status:
        do
            let cli @ abi.s0, rid_v @ abi.s1, idx @ abi.s2, act_cnt @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                cli = a0
                rid_v = a1
                a0 := cli
                invoke cli_is_active
                if r0 == 0 then
                    goto .st_done
                end

                // When running over NET1 microdriver channel, refresh live MAC & link_up!
                addr @t0, net_is_channel
                t1:32 = mem32[t0]
                if t1:32 ~= 0 then
                    a0 = drv.DRV_NET_OP_INFO
                    a1 = 0
                    a2 = 0
                    invoke net_chan_rpc
                    if r1 ~= err.OK then
                        addr @t0, nic_link_up
                        t1 = 0
                        mem32[t0] = t1:32
                    else
                        addr @t0, nic_link_up
                        t1:32 = mem32[t0]
                        if t1:32 ~= 0 then
                            addr @t0, dhcp_state
                            t1:32 = mem32[t0]
                            if t1:32 == DHCP_STATE_IDLE then
                                invoke dhcp_start
                            end
                        end
                    end
                end

                // Count active TCP sockets
                act_cnt = 0
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    t0:32 = mem32[r0 + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        act_cnt += 1
                    end
                    idx += 1
                end

                // Fill 24B NetRespHdr
                addr @t0, ctl_tx_buf
                movi @t1, pnet.NETD_PROTO_MAGIC
                mem32[t0 + pnet.NetRespHdr.magic] = t1:32
                t1 = pnet.NETD_PROTO_VERSION
                mem16[t0 + pnet.NetRespHdr.version] = t1
                t1 = pnet.NETD_OP_STATUS
                mem16[t0 + pnet.NetRespHdr.op] = t1
                mem32[t0 + pnet.NetRespHdr.req_id] = rid_v:32
                t1 = err.OK
                mem32[t0 + pnet.NetRespHdr.status] = t1:32
                t1 = 0
                mem64[t0 + pnet.NetRespHdr.aux0] = t1

                // Fill 16B NetStatusPayload immediately after NetRespHdr
                a0 = t0
                a0 += pnet.NetRespHdr.SIZE
                addr @a1, my_mac
                invoke copy_mac
                addr @t0, ctl_tx_buf
                t0 += pnet.NetRespHdr.SIZE
                addr @a0, nic_link_up
                t1:32 = mem32[a0]
                mem8[t0 + pnet.NetStatusPayload.link_up] = t1
                mem8[t0 + pnet.NetStatusPayload.active_tcp] = act_cnt
                addr @a0, cfg_local_ip
                t1:32 = mem32[a0]
                mem32[t0 + pnet.NetStatusPayload.local_ip] = t1:32
                addr @a0, cfg_gw_ip
                t1:32 = mem32[a0]
                mem32[t0 + pnet.NetStatusPayload.gw_ip] = t1:32

                addr @a2, chan_desc
                addr @t0, ctl_tx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 = pnet.NetRespHdr.SIZE + pnet.NetStatusPayload.SIZE
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 0
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t1
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 := cli
                invoke cli_handle
                a1 := r0
                a0 = sc.SYS_CHAN_SEND
                addr @a2, chan_desc
                invoke usys.u_syscall5
            .st_done:
            end
            ret
        end

    // sock_send_seg(arg0=sock_ptr, arg1=seq, arg2=flags, arg3=pay_ptr, arg4=pay_len)
    align 4
    sock_send_seg:
        do
            let sk @ abi.s0, seq_v @ abi.s1, flg_v @ abi.s2, pay_p @ abi.s3, pay_n @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                sk = a0
                seq_v = a1
                flg_v = a2
                pay_p = a3
                pay_n = a4

                invoke next_ip_id
                addr @t0, tcp_bargs
                mem16[t0 + tcp.TcpBuildArgs.ip_id] = r0

                addr @t1, my_mac
                mem64[t0 + tcp.TcpBuildArgs.my_mac] = t1
                t1 = sk
                t1 += tcp.TcpSock.peer_mac
                mem64[t0 + tcp.TcpBuildArgs.dst_mac] = t1
                mem64[t0 + tcp.TcpBuildArgs.payload] = pay_p
                addr @t1, cfg_local_ip
                t1:32 = mem32[t1]
                mem32[t0 + tcp.TcpBuildArgs.my_ip] = t1:32
                t1:32 = mem32[sk + tcp.TcpSock.remote_ip]
                mem32[t0 + tcp.TcpBuildArgs.dst_ip] = t1:32
                mem32[t0 + tcp.TcpBuildArgs.seq] = seq_v:32
                t1:32 = mem32[sk + tcp.TcpSock.rcv_nxt]
                mem32[t0 + tcp.TcpBuildArgs.ack] = t1:32
                mem32[t0 + tcp.TcpBuildArgs.plen] = pay_n:32
                t1 = mem16[sk + tcp.TcpSock.local_port]
                mem16[t0 + tcp.TcpBuildArgs.sport] = t1
                t1 = mem16[sk + tcp.TcpSock.remote_port]
                mem16[t0 + tcp.TcpBuildArgs.dport] = t1
                t1:32 = mem32[sk + tcp.TcpSock.rcv_wnd]
                mem16[t0 + tcp.TcpBuildArgs.wnd] = t1
                mem8[t0 + tcp.TcpBuildArgs.flags] = flg_v

                addr @t1, pkt_va
                a0 = mem64[t1]
                movi @t1, 4096
                a0 += t1
                addr @a1, tcp_bargs
                invoke tcp.tcp_build_frame
                a0 := r0
                invoke send_tx
            end
            ret
        end

    // sock_abort_rst(arg0=sock_ptr) — sends TCP RST|ACK (if peer MAC known), aborts & closes handles, frees slot!
    align 4
    sock_abort_rst:
        do
            let sk @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                sk = a0
                t0 = mem8[sk + tcp.TcpSock.mac_valid]
                if t0 ~= 0 then
                    a0 := sk
                    a1:32 = mem32[sk + tcp.TcpSock.snd_nxt]
                    a2 = tcp.TCP_RST | tcp.TCP_ACK
                    a3 = 0
                    a4 = 0
                    invoke sock_send_seg
                end
                t1 = mem64[sk + tcp.TcpSock.client_h]
                if t1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t1
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[sk + tcp.TcpSock.client_h] = t1
                end
                t1 = mem64[sk + tcp.TcpSock.stream_h]
                if t1 ~= 0 then
                    a0 = sc.SYS_STREAM_HALF_CLOSE
                    a1 := t1
                    a2 = ipc.STREAM_ABORT
                    invoke usys.u_syscall5
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 = mem64[sk + tcp.TcpSock.stream_h]
                    a2 = 0
                    invoke usys.u_syscall5
                    t1 = 0
                    mem64[sk + tcp.TcpSock.stream_h] = t1
                end
                t0:32 = mem32[sk + tcp.TcpSock.state]
                if t0:32 ~= tcp.TcpState__Closed then
                    a0 = mem8[sk + tcp.TcpSock.owner_cli]
                    invoke cli_dec_sock
                end
                t1 = tcp.TcpState__Closed
                mem32[sk + tcp.TcpSock.state] = t1:32
                t1 = 0
                mem64[sk + tcp.TcpSock.deadline_ns] = t1
                mem8[sk + tcp.TcpSock.rx_stalled] = t1
                mem8[sk + tcp.TcpSock.mac_valid] = t1
            end
            ret
        end

    // listener_close(arg0=listener_idx) — closes listener, cancels waiting ACCEPT, aborts SynRcvd & unaccepted children
    align 4
    listener_close:
        do
            let li @ abi.s0, lst @ abi.s1, idx @ abi.s2, sk @ abi.s3, tag @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                li := a0
                if li >=u TCP_MAX_LISTENERS then
                    goto .lc_done
                end
                a0 := li
                invoke listener_ptr
                lst := r0
                t0 = mem8[lst + TcpListener.in_use]
                if t0 == 0 then
                    goto .lc_done
                end

                // Cancel any waiting NETD_OP_ACCEPT with ERR_CANCELED
                t0 = mem8[lst + TcpListener.accept_waiting]
                if t0 ~= 0 then
                    a0 = mem8[lst + TcpListener.accept_cli_idx]
                    a2:32 = mem32[lst + TcpListener.pending_accept_req_id]
                    t1 = 0
                    mem8[lst + TcpListener.accept_waiting] = t1
                    mem32[lst + TcpListener.pending_accept_req_id] = t1:32
                    a1 = pnet.NETD_OP_ACCEPT
                    a3 = err.ERR_CANCELED
                    a4 = 0
                    a5 = 0
                    invoke ctl_send_resp
                end

                // Clear TcpListener slot
                a0 := lst
                a1 = TcpListener.SIZE
                invoke tcp.zero_bytes

                // Abort SynRcvd or unaccepted children; detach already-accepted children
                tag = li
                tag += 1
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    addr @t0, sock_listener_tag
                    t1 = mem8[t0 + idx]
                    if t1 == tag then
                        t1 = 0
                        mem8[t0 + idx] = t1
                        a0 := idx
                        invoke sock_ptr
                        sk := r0
                        t0:32 = mem32[sk + tcp.TcpSock.state]
                        addr @a0, sock_pending_acc
                        t1 = mem8[a0 + idx]
                        if t0:32 == tcp.TcpState__SynRcvd then
                            goto .lc_abort_child
                        end
                        if t1 ~= 0 then
                        .lc_abort_child:
                            t1 = 0
                            mem8[a0 + idx] = t1
                            if t0:32 ~= tcp.TcpState__Closed then
                                a0 := sk
                                invoke sock_abort_rst
                            end
                        end
                    end
                    idx += 1
                end
            .lc_done:
            end
            ret
        end

    // sock_deliver_accept(arg0=sock_idx, arg1=cli_idx, arg2=req_id) -> ret0=1 if delivered else 0
    // Creates ByteStream pair, binds server end to port_h, replies NETD_OP_ACCEPT moving client end!
    align 4
    sock_deliver_accept:
        do
            let sidx @ abi.s0, cli @ abi.s1, rid @ abi.s2, sk @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(err_v: u64), align 16
                sidx := a0
                cli := a1
                rid := a2

                a0 := sidx
                invoke sock_ptr
                sk := r0

                // Create 64 KiB ByteStream pair
                a0 = sc.SYS_STREAM_CREATE
                movi @a1, H_SELF_JOB
                movi @a2, STREAM_CAP
                a3 = 0
                addr @a4, stream_ends
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.err_v] = r1
                    addr @t0, sock_listener_tag
                    t1 = 0
                    mem8[t0 + sidx] = t1
                    addr @t0, sock_pending_acc
                    mem8[t0 + sidx] = t1
                    a0 := sk
                    invoke sock_abort_rst
                    a0 := cli
                    a1 = pnet.NETD_OP_ACCEPT
                    a2 := rid
                    a3 = mem64[stack + frame.err_v]
                    a4 = 0
                    a5 = 0
                    invoke ctl_send_resp
                    r0 = 0
                    goto .sda_done
                end

                // Bind server ByteStream end (stream_ends[0]) to port_h
                a0 = sc.SYS_PORT_BIND
                addr @t0, port_h
                a1 = mem64[t0]
                addr @t0, stream_ends
                a2 = mem64[t0 + 0]
                a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                movi @a4, KEY_SOCK_BASE
                a4 += sidx
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.err_v] = r1
                    addr @t0, stream_ends
                    a1 = mem64[t0 + 0]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        invoke usys.u_syscall5
                    end
                    addr @t0, stream_ends
                    a1 = mem64[t0 + 8]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        invoke usys.u_syscall5
                    end
                    addr @t0, sock_listener_tag
                    t1 = 0
                    mem8[t0 + sidx] = t1
                    addr @t0, sock_pending_acc
                    mem8[t0 + sidx] = t1
                    a0 := sk
                    invoke sock_abort_rst
                    a0 := cli
                    a1 = pnet.NETD_OP_ACCEPT
                    a2 := rid
                    a3 = mem64[stack + frame.err_v]
                    a4 = 0
                    a5 = 0
                    invoke ctl_send_resp
                    r0 = 0
                    goto .sda_done
                end

                // Attach stream_h and clear pending_accept marker
                addr @t0, stream_ends
                t1 = mem64[t0 + 0]
                mem64[sk + tcp.TcpSock.stream_h] = t1
                t1 = 0
                mem64[sk + tcp.TcpSock.client_h] = t1
                addr @t0, sock_pending_acc
                mem8[t0 + sidx] = t1

                // aux0 = (remote_port << 32) | remote_ip_be
                a4 = mem16[sk + tcp.TcpSock.remote_port]
                a4 <<= 32
                t0:32 = mem32[sk + tcp.TcpSock.remote_ip]
                a4 |= t0

                addr @t0, stream_ends
                a5 = mem64[t0 + 8]
                a0 := cli
                a1 = pnet.NETD_OP_ACCEPT
                a2 := rid
                a3 = err.OK
                invoke ctl_send_resp

                // If peer sent data while waiting for accept, reopen window & ACK now!
                t0 = mem8[sk + tcp.TcpSock.rx_stalled]
                if t0 ~= 0 then
                    t1 = 0
                    mem8[sk + tcp.TcpSock.rx_stalled] = t1
                    movi @t1, tcp.TCP_RCV_WND
                    mem32[sk + tcp.TcpSock.rcv_wnd] = t1:32
                    a0 := sk
                    a1:32 = mem32[sk + tcp.TcpSock.snd_nxt]
                    a2 = tcp.TCP_ACK
                    a3 = 0
                    a4 = 0
                    invoke sock_send_seg
                end

                // If peer already closed write side before accept, propagate STREAM_SHUT_WR!
                t0:32 = mem32[sk + tcp.TcpSock.peer_fin]
                if t0:32 ~= 0 then
                    a0 = sc.SYS_STREAM_HALF_CLOSE
                    a1 = mem64[sk + tcp.TcpSock.stream_h]
                    a2 = ipc.STREAM_SHUT_WR
                    invoke usys.u_syscall5
                end

                r0 = 1
            .sda_done:
            end
            ret
        end

    // handle_inbound_syn(arg0=rx_buf) — passive open on matching TcpListener with bounded SynRcvd & SYN-flood eviction
    align 4
    handle_inbound_syn:
        do
            let rx @ abi.s0, li @ abi.s1, lst @ abi.s2, idx @ abi.s3, sk @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(owner_cli: u64, bmax: u64, syn_cnt: u64, oldest_idx: u64, oldest_seq: u64, free_idx: u64, isn: u64), align 16
                rx := a0

                // 1. Find active TcpListener matching tcp_parsed.dport
                li = 0
                while li <u TCP_MAX_LISTENERS do
                    a0 := li
                    invoke listener_ptr
                    lst := r0
                    t0 = mem8[lst + TcpListener.in_use]
                    if t0 ~= 0 then
                        addr @t0, tcp_parsed
                        t1 = mem16[t0 + tcp.TcpParsed.dport]
                        a0 = mem16[lst + TcpListener.local_port]
                        if t1 == a0 then
                            break
                        end
                    end
                    li += 1
                end
                if li >=u TCP_MAX_LISTENERS then
                    goto .his_done
                end

                t0 = mem8[lst + TcpListener.cli_idx]
                mem64[stack + frame.owner_cli] = t0
                a0 := t0
                invoke cli_is_active
                if r0 == 0 then
                    goto .his_done
                end

                t0 = mem8[lst + TcpListener.backlog_max]
                if t0 == 0 then
                    t0 = 1
                elseif t0 >u TCP_BACKLOG_MAX then
                    t0 = TCP_BACKLOG_MAX
                end
                mem64[stack + frame.bmax] = t0

                // 2. Scan tcp_socks for free slot, SynRcvd count for this listener, and oldest SynRcvd for this listener
                t0 = 0
                mem64[stack + frame.syn_cnt] = t0
                t0 = 0xff
                mem64[stack + frame.oldest_idx] = t0
                mem64[stack + frame.free_idx] = t0
                movi @t0, 0xffffffff
                mem64[stack + frame.oldest_seq] = t0

                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    sk := r0
                    t0:32 = mem32[sk + tcp.TcpSock.state]
                    if t0:32 == tcp.TcpState__Closed then
                        t1 = mem64[stack + frame.free_idx]
                        if t1 == 0xff then
                            mem64[stack + frame.free_idx] = idx
                        end
                    elseif t0:32 == tcp.TcpState__SynRcvd then
                        addr @t0, sock_listener_tag
                        t1 = mem8[t0 + idx]
                        a0 = li
                        a0 += 1
                        if t1 == a0 then
                            t0 = mem64[stack + frame.syn_cnt]
                            t0 += 1
                            mem64[stack + frame.syn_cnt] = t0

                            addr @t0, sock_birth_seq
                            t1:32 = mem32[t0 + idx * 4]
                            a0 = mem64[stack + frame.oldest_idx]
                            if a0 == 0xff then
                                mem64[stack + frame.oldest_idx] = idx
                                mem64[stack + frame.oldest_seq] = t1
                            else
                                a0 = mem64[stack + frame.oldest_seq]
                                if t1 <u a0 then
                                    mem64[stack + frame.oldest_idx] = idx
                                    mem64[stack + frame.oldest_seq] = t1
                                end
                            end
                        end
                    end
                    idx += 1
                end

                // 3. Enforce bounded SynRcvd (<= bmax), per-client socket quota, and global 32-sock table
                //    Under SYN pressure, evict ONLY the oldest SynRcvd belonging to THIS listener!
                t0 = mem64[stack + frame.syn_cnt]
                t1 = mem64[stack + frame.bmax]
                if t0 >=u t1 then
                    goto .his_evict
                end
                t0 = mem64[stack + frame.owner_cli]
                addr @a0, cli_sock_used
                t1 = mem8[a0 + t0]
                addr @a0, cli_sock_quota
                a1 = mem8[a0 + t0]
                if t1 >=u a1 then
                    goto .his_evict
                end
                t0 = mem64[stack + frame.free_idx]
                if t0 <u tcp.TCP_MAX_SOCKS then
                    goto .his_alloc
                end

            .his_evict:
                idx = mem64[stack + frame.oldest_idx]
                if idx >=u tcp.TCP_MAX_SOCKS then
                    goto .his_done
                end
                addr @t0, sock_listener_tag
                t1 = 0
                mem8[t0 + idx] = t1
                addr @t0, sock_pending_acc
                mem8[t0 + idx] = t1
                a0 := idx
                invoke sock_ptr
                a0 := r0
                invoke sock_abort_rst
                mem64[stack + frame.free_idx] = idx

                // Re-verify per-client quota after eviction
                t0 = mem64[stack + frame.owner_cli]
                addr @a0, cli_sock_used
                t1 = mem8[a0 + t0]
                addr @a0, cli_sock_quota
                a1 = mem8[a0 + t0]
                if t1 >=u a1 then
                    goto .his_done
                end

            .his_alloc:
                idx = mem64[stack + frame.free_idx]
                a0 := idx
                invoke sock_ptr
                sk := r0

                a0 := sk
                a1 = tcp.TcpSock.SIZE
                invoke tcp.zero_bytes

                t1 = tcp.TcpState__SynRcvd
                mem32[sk + tcp.TcpSock.state] = t1:32

                addr @t0, tcp_parsed
                t1 = mem16[t0 + tcp.TcpParsed.dport]
                mem16[sk + tcp.TcpSock.local_port] = t1
                t1 = mem16[t0 + tcp.TcpParsed.sport]
                mem16[sk + tcp.TcpSock.remote_port] = t1
                a0:32 = mem32[t0 + tcp.TcpParsed.src_ip]
                mem32[sk + tcp.TcpSock.remote_ip] = a0:32
                t1:32 = mem32[t0 + tcp.TcpParsed.seq]
                t1 += 1
                mem32[sk + tcp.TcpSock.rcv_nxt] = t1:32
                invoke route_next_hop
                mem32[sk + tcp.TcpSock.next_hop] = r0:32

                movi @t1, tcp.TCP_RCV_WND
                mem32[sk + tcp.TcpSock.rcv_wnd] = t1:32

                t0 = mem64[stack + frame.owner_cli]
                mem8[sk + tcp.TcpSock.owner_cli] = t0
                addr @a0, cli_sock_used
                t1 = mem8[a0 + t0]
                t1 += 1
                mem8[a0 + t0] = t1

                // Capture peer Ethernet source MAC from rx[6..12]
                a0 := sk
                a0 += tcp.TcpSock.peer_mac
                a1 := rx
                a1 += 6
                a2 = 6
                invoke tcp.copy_bytes
                t1 = 1
                mem8[sk + tcp.TcpSock.mac_valid] = t1

                // Generate CSPRNG ISN via SYS_GETRANDOM (fallback to monotonic isn_ctr on error)
                a0 = sc.SYS_GETRANDOM
                addr @a1, isn_rand_buf
                a2 = 4
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    if r0 == 4 then
                        addr @t0, isn_rand_buf
                        t1:32 = mem32[t0]
                        goto .his_isn_ok
                    end
                end
                addr @t0, isn_ctr
                t1:32 = mem32[t0]
                movi @a0, 64000
                t1 += a0
                mem32[t0] = t1:32
            .his_isn_ok:
                mem64[stack + frame.isn] = t1
                mem32[sk + tcp.TcpSock.snd_una] = t1:32
                mem32[sk + tcp.TcpSock.retx_seq] = t1:32
                t1 += 1
                mem32[sk + tcp.TcpSock.snd_nxt] = t1:32
                t1 = tcp.TCP_SYN | tcp.TCP_ACK
                mem32[sk + tcp.TcpSock.retx_flags] = t1:32

                // Record listener tag (li + 1) and monotonic birth sequence
                t1 = li
                t1 += 1
                addr @t0, sock_listener_tag
                mem8[t0 + idx] = t1
                t1 = 0
                addr @t0, sock_pending_acc
                mem8[t0 + idx] = t1
                addr @t0, sock_birth_ctr
                t1:32 = mem32[t0]
                t1 += 1
                if t1:32 == 0 then
                    t1 = 1
                end
                mem32[t0] = t1:32
                addr @t0, sock_birth_seq
                mem32[t0 + idx * 4] = t1:32

                // Arm 500 ms SynRcvd RTO deadline (3 retries = 1.5 s)
                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                invoke usys.u_syscall5
                movi @t0, SYNRCVD_RTO_NS
                r0 += t0
                mem64[sk + tcp.TcpSock.deadline_ns] = r0
                invoke arm_tick_if_needed
                invoke arm_net_chan_rx_poll

                // Immediately transmit SYN+ACK
                a0 := sk
                a1 = mem64[stack + frame.isn]
                a2 = tcp.TCP_SYN | tcp.TCP_ACK
                a3 = 0
                a4 = 0
                invoke sock_send_seg
            .his_done:
            end
            ret
        end

    // cli_on_peer_closed(arg0=cli_idx) — sends RST for all sockets owned by cli, clears UDP ops, unbinds & closes ctl handle
    align 4
    cli_on_peer_closed:
        do
            let cli @ abi.s0, idx @ abi.s1, sk @ abi.s2, ctl_h @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                cli = a0
                if cli >=u MAX_NET_CLIENTS then
                    goto .cpc_done
                end
                addr @t0, cli_flags
                t1 = mem8[t0 + cli]
                t1 &= CLI_FLAG_ACTIVE
                if t1 == 0 then
                    goto .cpc_done
                end

                addr @t0, cli_handles
                ctl_h = mem64[t0 + cli * 8]
                t1 = 0
                mem64[t0 + cli * 8] = t1
                addr @t0, cli_flags
                mem8[t0 + cli] = t1
                addr @t0, cli_sock_quota
                mem8[t0 + cli] = t1
                addr @t0, cli_sock_used
                mem8[t0 + cli] = t1
                addr @t0, cli_udp_used
                mem8[t0 + cli] = t1
                addr @t0, cli_udp_sock_used
                mem32[t0 + cli * 4] = t1:32

                idx = 0
                while idx <u TCP_MAX_LISTENERS do
                    a0 := idx
                    invoke listener_ptr
                    sk := r0
                    t0 = mem8[sk + TcpListener.in_use]
                    if t0 ~= 0 then
                        t1 = mem8[sk + TcpListener.cli_idx]
                        if t1 == cli then
                            a0 := idx
                            invoke listener_close
                        end
                    end
                    idx += 1
                end

                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    sk := r0
                    t0:32 = mem32[sk + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        t1 = mem8[sk + tcp.TcpSock.owner_cli]
                        if t1 == cli then
                            addr @t0, sock_listener_tag
                            t1 = 0
                            mem8[t0 + idx] = t1
                            addr @t0, sock_pending_acc
                            mem8[t0 + idx] = t1
                            a0 := sk
                            invoke sock_abort_rst
                        end
                    end
                    idx += 1
                end

                idx = 0
                while idx <u UDP_MAX_SLOTS do
                    a0 := idx
                    invoke udp_slot_ptr
                    sk := r0
                    t0 = mem8[sk + UdpSlot.op]
                    if t0 ~= 0 then
                        t1 = mem8[sk + UdpSlot.cli]
                        if t1 == cli then
                            t1 = 0
                            mem8[sk + UdpSlot.op] = t1
                            mem8[sk + UdpSlot.arp_wait] = t1
                            mem64[sk + UdpSlot.deadline_ns] = t1
                        end
                    end
                    idx += 1
                end

                // Close all general userspace UDP sockets owned by cli & tear down client's shared ring VmObj
                addr @t0, udp_sock_va
                t0 = mem64[t0]
                if t0 ~= 0 then
                    idx = 0
                .cpc_udp_loop:
                    addr @t0, udp_sock_cap
                    t1:32 = mem32[t0]
                    if idx <u t1 then
                        a0 := idx
                        invoke udp_sock_ptr
                        sk := r0
                        t0 = mem8[sk + tcp.UdpSock.flags]
                        t0 &= tcp.UDP_SOCK_FLAG_ACTIVE
                        if t0 ~= 0 then
                            t1 = mem8[sk + tcp.UdpSock.owner_cli]
                            if t1 == cli then
                                a0 := idx
                                a1 = 0
                                invoke udp_sock_close
                            end
                        end
                        idx += 1
                        goto .cpc_udp_loop
                    end
                end
                a0 := cli
                invoke cli_udp_ring_teardown

                if ctl_h ~= 0 then
                    // Unbind from port_h BEFORE closing handle (prevents Port CQ credit leak!)
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, port_h
                    a1 = mem64[t0]
                    a2 := ctl_h
                    a3 = 0
                    movi @a4, KEY_CTL_BASE
                    a4 += cli
                    a5 = ipc.PORT_BIND_UNBIND
                    invoke usys.u_syscall5

                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := ctl_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            .cpc_done:
            end
            ret
        end

    // sock_pump_tx(arg0=idx) — reads next chunk from ByteStream & transmits PSH|ACK, FIN|ACK (clean EOF), or RST|ACK (abort)
    align 4
    sock_pump_tx:
        do
            let idx @ abi.s0, sk @ abi.s1, rb @ abi.s2, nread @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                idx = a0
                invoke sock_ptr
                sk := r0
                t0:32 = mem32[sk + tcp.TcpSock.state]
                if t0:32 ~= tcp.TcpState__Established then
                    if t0:32 ~= tcp.TcpState__CloseWait then
                        goto .pump_done
                    end
                end
                t0:32 = mem32[sk + tcp.TcpSock.snd_una]
                t1:32 = mem32[sk + tcp.TcpSock.snd_nxt]
                if t0:32 ~= t1:32 then
                    goto .pump_done
                end
                t0:32 = mem32[sk + tcp.TcpSock.fin_sent]
                if t0:32 ~= 0 then
                    goto .pump_done
                end

                a0 := idx
                invoke retx_ptr
                rb := r0

                a0 = sc.SYS_STREAM_READ
                a1 = mem64[sk + tcp.TcpSock.stream_h]
                a2 := rb
                movi @a3, tcp.TCP_MSS
                invoke usys.u_syscall5
                if r1 == err.OK then
                    if r0 >u 0 then
                        nread := r0
                        t0:32 = mem32[sk + tcp.TcpSock.snd_nxt]
                        mem32[sk + tcp.TcpSock.retx_seq] = t0:32
                        mem32[sk + tcp.TcpSock.retx_len] = nread:32
                        t1 = tcp.TCP_PSH | tcp.TCP_ACK
                        mem32[sk + tcp.TcpSock.retx_flags] = t1:32
                        t1 = 0
                        mem32[sk + tcp.TcpSock.retx_count] = t1:32
                        t1 = t0
                        t1 += nread
                        mem32[sk + tcp.TcpSock.snd_nxt] = t1:32

                        a0 = sc.SYS_CLOCK_MONOTONIC
                        a1 = 0
                        a2 = 0
                        invoke usys.u_syscall5
                        movi @t0, RTO_NS
                        r0 += t0
                        mem64[sk + tcp.TcpSock.deadline_ns] = r0
                        invoke arm_tick_if_needed
                        invoke arm_net_chan_rx_poll

                        a0 := sk
                        a1:32 = mem32[sk + tcp.TcpSock.retx_seq]
                        a2 = tcp.TCP_PSH | tcp.TCP_ACK
                        a3 := rb
                        a4 := nread
                        invoke sock_send_seg
                        goto .pump_done
                    end
                    // r0 == 0, r1 == OK -> clean EOF (peer closed cleanly or STREAM_SHUT_WR)! Send FIN|ACK
                    t1 = 1
                    mem32[sk + tcp.TcpSock.fin_sent] = t1:32
                    t1 = 0
                    mem32[sk + tcp.TcpSock.retx_len] = t1:32
                    mem32[sk + tcp.TcpSock.retx_count] = t1:32
                    t0:32 = mem32[sk + tcp.TcpSock.snd_nxt]
                    mem32[sk + tcp.TcpSock.retx_seq] = t0:32
                    t1 = tcp.TCP_FIN | tcp.TCP_ACK
                    mem32[sk + tcp.TcpSock.retx_flags] = t1:32
                    t1 = t0
                    t1 += 1
                    mem32[sk + tcp.TcpSock.snd_nxt] = t1:32
                    t1 = tcp.TcpState__FinWait
                    mem32[sk + tcp.TcpSock.state] = t1:32

                    a0 = sc.SYS_CLOCK_MONOTONIC
                    a1 = 0
                    a2 = 0
                    invoke usys.u_syscall5
                    movi @t0, RTO_NS
                    r0 += t0
                    mem64[sk + tcp.TcpSock.deadline_ns] = r0
                    invoke arm_tick_if_needed
                    invoke arm_net_chan_rx_poll

                    a0 := sk
                    a1:32 = mem32[sk + tcp.TcpSock.retx_seq]
                    a2 = tcp.TCP_FIN | tcp.TCP_ACK
                    a3 = 0
                    a4 = 0
                    invoke sock_send_seg
                    goto .pump_done
                end
                t0 = err.ERR_AGAIN
                if r1 == t0 then
                    goto .pump_done
                end
                // ERR_PEER_CLOSED (STREAM_ABORT) or stream error -> send TCP RST|ACK and free slot immediately!
                a0 := sk
                invoke sock_abort_rst
            .pump_done:
            end
            ret
        end

    // udp_send_now(arg0=slot_idx) — sends pending UDP packet using tmp_mac (already resolved!)
    align 4
    udp_send_now:
        do
            let idx @ abi.s0, us @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                idx = a0
                invoke udp_slot_ptr
                us := r0

                invoke next_ip_id
                addr @t0, udp_bargs
                mem16[t0 + tcp.UdpBuildArgs.ip_id] = r0
                addr @t1, my_mac
                mem64[t0 + tcp.UdpBuildArgs.my_mac] = t1
                addr @t1, tmp_mac
                mem64[t0 + tcp.UdpBuildArgs.dst_mac] = t1

                a0 := idx
                invoke udp_pay_ptr
                addr @t0, udp_bargs
                mem64[t0 + tcp.UdpBuildArgs.payload] = r0
                addr @t1, cfg_local_ip
                t1:32 = mem32[t1]
                mem32[t0 + tcp.UdpBuildArgs.my_ip] = t1:32
                t1:32 = mem32[us + UdpSlot.dst_ip]
                mem32[t0 + tcp.UdpBuildArgs.dst_ip] = t1:32
                t1:32 = mem32[us + UdpSlot.pay_len]
                mem32[t0 + tcp.UdpBuildArgs.plen] = t1:32
                t1 = mem16[us + UdpSlot.sport]
                mem16[t0 + tcp.UdpBuildArgs.sport] = t1
                t1 = mem16[us + UdpSlot.dport]
                mem16[t0 + tcp.UdpBuildArgs.dport] = t1

                addr @t1, pkt_va
                a0 = mem64[t1]
                movi @t1, 4096
                a0 += t1
                addr @a1, udp_bargs
                invoke tcp.udp_build_frame
                a0 := r0
                invoke send_tx
            end
            ret
        end

    // udp_try_send(arg0=slot_idx) — sends UDP packet if next-hop MAC is cached, else sends ARP Request
    align 4
    udp_try_send:
        do
            let idx @ abi.s0, us @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                idx = a0
                invoke udp_slot_ptr
                us := r0

                addr @a0, arp_tbl
                a1:32 = mem32[us + UdpSlot.nh_ip]
                addr @a2, tmp_mac
                invoke tcp.arp_lookup
                if r0 ~= 0 then
                    t1 = 0
                    mem8[us + UdpSlot.arp_wait] = t1
                    a0 := idx
                    invoke udp_send_now
                else
                    t1 = 1
                    mem8[us + UdpSlot.arp_wait] = t1
                    addr @t1, pkt_va
                    a0 = mem64[t1]
                    movi @t1, 4096
                    a0 += t1
                    addr @a1, my_mac
                    addr @t1, cfg_local_ip
                    a2:32 = mem32[t1]
                    a3:32 = mem32[us + UdpSlot.nh_ip]
                    invoke tcp.arp_build_request
                    a0 := r0
                    invoke send_tx
                end
            end
            ret
        end

    // on_arp_updated() — wakes any TCP_ARP_WAIT sockets & ARP-waiting UDP slots whose MAC is now cached
    align 4
    on_arp_updated:
        do
            let idx @ abi.s0, sk @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    sk := r0
                    t0:32 = mem32[sk + tcp.TcpSock.state]
                    if t0:32 == tcp.TcpState__ArpWait then
                        addr @a0, arp_tbl
                        a1:32 = mem32[sk + tcp.TcpSock.next_hop]
                        a2 = sk
                        a2 += tcp.TcpSock.peer_mac
                        invoke tcp.arp_lookup
                        if r0 ~= 0 then
                            t1 = 1
                            mem8[sk + tcp.TcpSock.mac_valid] = t1
                            t1 = tcp.TcpState__SynSent
                            mem32[sk + tcp.TcpSock.state] = t1:32
                            t1 = 0
                            mem32[sk + tcp.TcpSock.retx_count] = t1:32

                            a0 = sc.SYS_CLOCK_MONOTONIC
                            invoke usys.u_syscall5
                            movi @t0, RTO_NS
                            r0 += t0
                            mem64[sk + tcp.TcpSock.deadline_ns] = r0
                            invoke arm_tick_if_needed

                            a0 := sk
                            a1:32 = mem32[sk + tcp.TcpSock.retx_seq]
                            a2 = tcp.TCP_SYN
                            a3 = 0
                            a4 = 0
                            invoke sock_send_seg
                        end
                    end
                    idx += 1
                end

                idx = 0
                while idx <u UDP_MAX_SLOTS do
                    a0 := idx
                    invoke udp_slot_ptr
                    sk := r0
                    t0 = mem8[sk + UdpSlot.op]
                    if t0 ~= 0 then
                        t0 = mem8[sk + UdpSlot.arp_wait]
                        if t0 ~= 0 then
                            addr @a0, arp_tbl
                            a1:32 = mem32[sk + UdpSlot.nh_ip]
                            addr @a2, tmp_mac
                            invoke tcp.arp_lookup
                            if r0 ~= 0 then
                                t1 = 0
                                mem8[sk + UdpSlot.arp_wait] = t1
                                a0 := idx
                                invoke udp_send_now
                            end
                        end
                    end
                    idx += 1
                end

                invoke udp_arp_stage_flush
            end
            ret
        end

    // =========================================================================
    // General Userspace UDP Sockets, Pooled RX FIFO, Lock-Free Shared Rings & ARP Staging
    // =========================================================================

    // udp_sock_grow() -> ret0=err — doubles UdpSock VmObj capacity (64->128->256->512->1024), unmapping & closing old VmObj
    align 4
    udp_sock_grow:
        do
            let old_cap @ abi.s0, new_cap @ abi.s1, new_sz @ abi.s2, new_h @ abi.s3, new_va @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                addr @t0, udp_sock_cap
                old_cap:32 = mem32[t0]
                if old_cap == 0 then
                    movi @new_cap, UDP_SOCK_INIT_CAP
                else
                    new_cap := old_cap
                    new_cap <<= 1
                end
                movi @t0, UDP_SOCK_MAX_CAP
                if new_cap >u t0 then
                    r0 = err.ERR_BUSY
                    goto .usg_done
                end

                new_sz := new_cap
                movi @t0, tcp.UdpSock.SIZE
                new_sz *= t0
                movi @t0, typ.PAGE_OFFSET_MASK
                new_sz += t0
                movi @t0, typ.PAGE_MASK
                new_sz &= t0

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                a2 := new_sz
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .usg_done
                end
                new_h := r0

                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := new_h
                a3 = 0
                a4 := new_sz
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    new_va := r1
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := new_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 := new_va
                    goto .usg_done
                end
                new_va := r0

                a0 := new_va
                a1 := new_sz
                invoke mem.zero

                addr @t0, udp_sock_va
                a1 = mem64[t0]
                if a1 ~= 0 then
                    if old_cap >u 0 then
                        a0 := new_va
                        a2 := old_cap
                        movi @t1, tcp.UdpSock.SIZE
                        a2 *= t1
                        invoke mem.copy
                    end
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    addr @t0, udp_sock_va
                    a2 = mem64[t0]
                    addr @t0, udp_sock_map_sz
                    a3 = mem64[t0]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    addr @t0, udp_sock_vmo_h
                    a1 = mem64[t0]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end

                addr @t0, udp_sock_vmo_h
                mem64[t0] = new_h
                addr @t0, udp_sock_va
                mem64[t0] = new_va
                addr @t0, udp_sock_map_sz
                mem64[t0] = new_sz
                addr @t0, udp_sock_cap
                mem32[t0] = new_cap:32
                r0 = err.OK
            .usg_done:
            end
            ret
        end

    // udp_sock_alloc() -> (ret0=idx, ret1=err)
    align 4
    udp_sock_alloc:
        do
            let idx @ abi.s0, cap_v @ abi.s1
            let a0 @ abi.arg0, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
                addr @t0, udp_sock_cap
                cap_v:32 = mem32[t0]
                idx = 0
                while idx <u cap_v do
                    a0 := idx
                    invoke udp_sock_ptr
                    t0 = mem8[r0 + tcp.UdpSock.flags]
                    t0 &= tcp.UDP_SOCK_FLAG_ACTIVE
                    if t0 == 0 then
                        r0 := idx
                        r1 = err.OK
                        goto .usa_done
                    end
                    idx += 1
                end
                invoke udp_sock_grow
                if r0 ~= err.OK then
                    r1 := r0
                    r0 = 0
                    goto .usa_done
                end
                r0 := cap_v
                r1 = err.OK
            .usa_done:
            end
            ret
        end

    // udp_sock_lookup_owned(arg0=cli, arg1=sock_id) -> (ret0=sock_ptr, ret1=err)
    align 4
    udp_sock_lookup_owned:
        do
            let cli @ abi.s0, sid @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                cli := a0
                sid := a1
                if sid == 0 then
                    r0 = 0
                    r1 = err.ERR_NOT_FOUND
                    goto .uslo_done
                end
                addr @t0, udp_sock_va
                t0 = mem64[t0]
                if t0 == 0 then
                    r0 = 0
                    r1 = err.ERR_NOT_FOUND
                    goto .uslo_done
                end
                sid -= 1
                addr @t0, udp_sock_cap
                t1:32 = mem32[t0]
                if sid >=u t1 then
                    r0 = 0
                    r1 = err.ERR_NOT_FOUND
                    goto .uslo_done
                end
                a0 := sid
                invoke udp_sock_ptr
                t0 = mem8[r0 + tcp.UdpSock.flags]
                t0 &= tcp.UDP_SOCK_FLAG_ACTIVE
                if t0 == 0 then
                    r0 = 0
                    r1 = err.ERR_NOT_FOUND
                    goto .uslo_done
                end
                t0 = mem8[r0 + tcp.UdpSock.owner_cli]
                if t0 ~= cli then
                    r0 = 0
                    r1 = err.ERR_ACCESS
                    goto .uslo_done
                end
                r1 = err.OK
            .uslo_done:
            end
            ret
        end

    // udp_rx_grow() -> ret0=err — doubles UdpRxNode VmObj pool (64->128->256->512) & links new nodes onto free list
    align 4
    udp_rx_grow:
        do
            let old_cap @ abi.s0, new_cap @ abi.s1, new_sz @ abi.s2, new_h @ abi.s3, new_va @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(old_free: u64), align 16
                addr @t0, udp_rx_cap
                old_cap:32 = mem32[t0]
                if old_cap == 0 then
                    movi @new_cap, UDP_RX_INIT_CAP
                    movi @t0, tcp.UDP_RX_NONE
                    mem64[stack + frame.old_free] = t0
                else
                    new_cap := old_cap
                    new_cap <<= 1
                    addr @t0, udp_rx_free_head
                    t1:32 = mem32[t0]
                    mem64[stack + frame.old_free] = t1
                end
                movi @t0, UDP_RX_MAX_CAP
                if new_cap >u t0 then
                    r0 = err.ERR_OOM
                    goto .urg_done
                end

                new_sz := new_cap
                movi @t0, tcp.UdpRxNode.SIZE
                new_sz *= t0

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                a2 := new_sz
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .urg_done
                end
                new_h := r0

                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := new_h
                a3 = 0
                a4 := new_sz
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    new_va := r1
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := new_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 := new_va
                    goto .urg_done
                end
                new_va := r0

                addr @t0, udp_rx_va
                a1 = mem64[t0]
                if a1 ~= 0 then
                    if old_cap >u 0 then
                        a0 := new_va
                        a2 := old_cap
                        movi @t1, tcp.UdpRxNode.SIZE
                        a2 *= t1
                        invoke mem.copy
                    end
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    addr @t0, udp_rx_va
                    a2 = mem64[t0]
                    addr @t0, udp_rx_map_sz
                    a3 = mem64[t0]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    addr @t0, udp_rx_vmo_h
                    a1 = mem64[t0]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end

                addr @t0, udp_rx_vmo_h
                mem64[t0] = new_h
                addr @t0, udp_rx_va
                mem64[t0] = new_va
                addr @t0, udp_rx_map_sz
                mem64[t0] = new_sz
                addr @t0, udp_rx_cap
                mem32[t0] = new_cap:32

                // Link newly added nodes [old_cap .. new_cap-1] onto free list head
                a4 := old_cap
                while a4 <u new_cap do
                    a0 := a4
                    invoke udp_rx_ptr
                    t0 = 0
                    mem32[r0 + tcp.UdpRxNode.in_use] = t0:32
                    t1 := a4
                    t1 += 1
                    if t1 <u new_cap then
                        mem32[r0 + tcp.UdpRxNode.next_idx] = t1:32
                    else
                        t1 = mem64[stack + frame.old_free]
                        mem32[r0 + tcp.UdpRxNode.next_idx] = t1:32
                    end
                    a4 += 1
                end
                addr @t0, udp_rx_free_head
                mem32[t0] = old_cap:32
                r0 = err.OK
            .urg_done:
            end
            ret
        end

    // udp_rx_alloc() -> ret0=node_idx or UDP_RX_NONE
    align 4
    udp_rx_alloc:
        do
            let nidx @ abi.s0
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                addr @t0, udp_rx_cap
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    invoke udp_rx_grow
                    if r0 ~= err.OK then
                        movi @r0, tcp.UDP_RX_NONE
                        goto .ura_done
                    end
                end
                addr @t0, udp_rx_free_head
                nidx:32 = mem32[t0]
                movi @t1, tcp.UDP_RX_NONE
                if nidx:32 == t1:32 then
                    invoke udp_rx_grow
                    if r0 ~= err.OK then
                        movi @r0, tcp.UDP_RX_NONE
                        goto .ura_done
                    end
                    addr @t0, udp_rx_free_head
                    nidx:32 = mem32[t0]
                end
                a0 := nidx
                invoke udp_rx_ptr
                t1:32 = mem32[r0 + tcp.UdpRxNode.next_idx]
                addr @t0, udp_rx_free_head
                mem32[t0] = t1:32
                movi @t1, tcp.UDP_RX_NONE
                mem32[r0 + tcp.UdpRxNode.next_idx] = t1:32
                t1 = 1
                mem32[r0 + tcp.UdpRxNode.in_use] = t1:32
                r0 := nidx
            .ura_done:
            end
            ret
        end

    // udp_rx_free(arg0=node_idx)
    align 4
    udp_rx_free:
        do
            let nidx @ abi.s0
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                nidx := a0
                addr @t0, udp_rx_cap
                t1:32 = mem32[t0]
                if nidx >=u t1 then
                    goto .urf_done
                end
                a0 := nidx
                invoke udp_rx_ptr
                t0 = 0
                mem32[r0 + tcp.UdpRxNode.in_use] = t0:32
                addr @t0, udp_rx_free_head
                t1:32 = mem32[t0]
                mem32[r0 + tcp.UdpRxNode.next_idx] = t1:32
                mem32[t0] = nidx:32
            .urf_done:
            end
            ret
        end

    // udp_sock_enqueue_rx(arg0=sock_ptr, arg1=src_ip_be, arg2=src_port, arg3=pay_ptr, arg4=pay_len)
    align 4
    udp_sock_enqueue_rx:
        do
            let sk @ abi.s0, sip @ abi.s1, sprt @ abi.s2, pay_p @ abi.s3, pay_n @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(nidx_s: u64, nd_s: u64), align 16
                sk := a0
                sip := a1
                sprt := a2
                pay_p := a3
                pay_n := a4

                movi @t0, pnet.NETD_UDP_MAX_PAYLOAD
                if pay_n >u t0 then
                    goto .useq_done
                end
                t0:32 = mem32[sk + tcp.UdpSock.rx_queued]
                movi @t1, UDP_SOCK_MAX_RX_QUEUE
                if t0:32 >=u t1:32 then
                    goto .useq_done
                end

                invoke udp_rx_alloc
                movi @t0, tcp.UDP_RX_NONE
                if r0:32 == t0:32 then
                    goto .useq_done
                end
                mem64[stack + frame.nidx_s] = r0

                a0 := r0
                invoke udp_rx_ptr
                mem64[stack + frame.nd_s] = r0
                mem32[r0 + tcp.UdpRxNode.src_ip_be] = sip:32
                mem16[r0 + tcp.UdpRxNode.src_port] = sprt
                mem16[r0 + tcp.UdpRxNode.pay_len] = pay_n
                movi @t0, tcp.UDP_RX_NONE
                mem32[r0 + tcp.UdpRxNode.next_idx] = t0:32
                if pay_n >u 0 then
                    a0 := r0
                    a0 += tcp.UdpRxNode.payload
                    a1 := pay_p
                    a2 := pay_n
                    invoke mem.copy
                end

                // Append nidx to socket's FIFO tail
                t0:32 = mem32[sk + tcp.UdpSock.rx_head]
                movi @t1, tcp.UDP_RX_NONE
                a1 = mem64[stack + frame.nidx_s]
                if t0:32 == t1:32 then
                    mem32[sk + tcp.UdpSock.rx_head] = a1:32
                    mem32[sk + tcp.UdpSock.rx_tail] = a1:32
                else
                    a0:32 = mem32[sk + tcp.UdpSock.rx_tail]
                    invoke udp_rx_ptr
                    a1 = mem64[stack + frame.nidx_s]
                    mem32[r0 + tcp.UdpRxNode.next_idx] = a1:32
                    mem32[sk + tcp.UdpSock.rx_tail] = a1:32
                end
                t0:32 = mem32[sk + tcp.UdpSock.rx_queued]
                t0 += 1
                mem32[sk + tcp.UdpSock.rx_queued] = t0:32
            .useq_done:
            end
            ret
        end

    // cli_udp_ring_teardown(arg0=cli) — unmaps & closes client's multiplexed shared UDP datagram ring VmObj
    align 4
    cli_udp_ring_teardown:
        do
            let cli @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                cli := a0
                if cli >=u MAX_NET_CLIENTS then
                    goto .curt_done
                end
                addr @t0, cli_udp_ring_va
                a2 = mem64[t0 + cli * 8]
                if a2 ~= 0 then
                    t1 = 0
                    mem64[t0 + cli * 8] = t1
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    movi @a3, pnet.NETD_UDP_RING_VMO_SIZE
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, cli_udp_ring_h
                a1 = mem64[t0 + cli * 8]
                if a1 ~= 0 then
                    t1 = 0
                    mem64[t0 + cli * 8] = t1
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                t1 = 0
                addr @t0, cli_udp_ring_cap
                mem32[t0 + cli * 4] = t1:32
                addr @t0, cli_udp_ring_tx_rd
                mem32[t0 + cli * 4] = t1:32
                addr @t0, cli_udp_ring_rx_wr
                mem32[t0 + cli * 4] = t1:32
                addr @t0, cli_udp_ring_socks
                mem32[t0 + cli * 4] = t1:32
            .curt_done:
            end
            ret
        end

    // cli_udp_ring_ensure(arg0=cli) -> ret0=err — creates, maps & initializes per-client lock-free UDP datagram ring
    align 4
    cli_udp_ring_ensure:
        do
            let cli @ abi.s0, rh @ abi.s1, rva @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cli := a0
                if cli >=u MAX_NET_CLIENTS then
                    r0 = err.ERR_INVAL
                    goto .cure_done
                end
                addr @t0, cli_udp_ring_h
                t1 = mem64[t0 + cli * 8]
                if t1 ~= 0 then
                    r0 = err.OK
                    goto .cure_done
                end

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                movi @a2, pnet.NETD_UDP_RING_VMO_SIZE
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .cure_done
                end
                rh := r0

                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := rh
                a3 = 0
                movi @a4, pnet.NETD_UDP_RING_VMO_SIZE
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    rva := r1
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 := rva
                    goto .cure_done
                end
                rva := r0

                a0 := rva
                movi @a1, pnet.NETD_UDP_RING_DEFAULT_CAP
                invoke tcp.udp_ring_init

                addr @t0, cli_udp_ring_h
                mem64[t0 + cli * 8] = rh
                addr @t0, cli_udp_ring_va
                mem64[t0 + cli * 8] = rva
                movi @t1, pnet.NETD_UDP_RING_DEFAULT_CAP
                addr @t0, cli_udp_ring_cap
                mem32[t0 + cli * 4] = t1:32
                t1 = 0
                addr @t0, cli_udp_ring_tx_rd
                mem32[t0 + cli * 4] = t1:32
                addr @t0, cli_udp_ring_rx_wr
                mem32[t0 + cli * 4] = t1:32
                addr @t0, cli_udp_ring_socks
                mem32[t0 + cli * 4] = t1:32
                r0 = err.OK
            .cure_done:
            end
            ret
        end

    // udp_sock_close(arg0=sock_idx, arg1=send_cancel_reply)
    align 4
    udp_sock_close:
        do
            let sidx @ abi.s0, scancel @ abi.s1, sk @ abi.s2, ocli @ abi.s3, cur @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(fl_s: u64, rw_s: u64, rid_s: u64), align 16
                sidx := a0
                scancel := a1
                addr @t0, udp_sock_cap
                t1:32 = mem32[t0]
                if sidx >=u t1 then
                    goto .usc_done
                end
                a0 := sidx
                invoke udp_sock_ptr
                sk := r0
                t0 = mem8[sk + tcp.UdpSock.flags]
                t1 := t0
                t1 &= tcp.UDP_SOCK_FLAG_ACTIVE
                if t1 == 0 then
                    goto .usc_done
                end
                mem64[stack + frame.fl_s] = t0
                ocli = mem8[sk + tcp.UdpSock.owner_cli]
                t0 = mem8[sk + tcp.UdpSock.recv_waiting]
                mem64[stack + frame.rw_s] = t0
                t0:32 = mem32[sk + tcp.UdpSock.recv_req_id]
                mem64[stack + frame.rid_s] = t0
                cur:32 = mem32[sk + tcp.UdpSock.rx_head]

                // Mark socket inactive immediately
                a0 := sk
                a1 = tcp.UdpSock.SIZE
                invoke tcp.zero_bytes
                movi @t0, tcp.UDP_RX_NONE
                mem32[sk + tcp.UdpSock.rx_head] = t0:32
                mem32[sk + tcp.UdpSock.rx_tail] = t0:32

                addr @t0, udp_sock_active_count
                t1:32 = mem32[t0]
                if t1:32 >u 0 then
                    t1 -= 1
                    mem32[t0] = t1:32
                end
                if ocli <u MAX_NET_CLIENTS then
                    addr @t0, cli_udp_sock_used
                    t1:32 = mem32[t0 + ocli * 4]
                    if t1:32 >u 0 then
                        t1 -= 1
                        mem32[t0 + ocli * 4] = t1:32
                    end
                end

                // Free all queued RX datagrams on this socket
                movi @t1, tcp.UDP_RX_NONE
                while cur:32 ~= t1:32 do
                    a0 := cur
                    invoke udp_rx_ptr
                    t0:32 = mem32[r0 + tcp.UdpRxNode.next_idx]
                    a0 := cur
                    cur := t0
                    invoke udp_rx_free
                    movi @t1, tcp.UDP_RX_NONE
                end

                // Decrement per-client ring socket refcount & tear down ring when last ring socket closes
                t0 = mem64[stack + frame.fl_s]
                t0 &= tcp.UDP_SOCK_FLAG_RING
                if t0 ~= 0 then
                    if ocli <u MAX_NET_CLIENTS then
                        addr @t0, cli_udp_ring_socks
                        t1:32 = mem32[t0 + ocli * 4]
                        if t1:32 >u 0 then
                            t1 -= 1
                            mem32[t0 + ocli * 4] = t1:32
                        end
                        if t1:32 == 0 then
                            a0 := ocli
                            invoke cli_udp_ring_teardown
                        end
                    end
                end

                // Wake any parked RECVFROM waiter with ERR_CANCELED
                if scancel ~= 0 then
                    t0 = mem64[stack + frame.rw_s]
                    if t0 ~= 0 then
                        a0 := ocli
                        a1 = pnet.NETD_OP_UDP_RECVFROM
                        a2 = mem64[stack + frame.rid_s]
                        a3 = err.ERR_CANCELED
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                    end
                end
            .usc_done:
            end
            ret
        end

    // udp_deliver_rx_dgram(arg0=src_ip, arg1=src_port, arg2=dst_ip, arg3=dst_port, arg4=pay_ptr, arg5=pay_len) -> ret0=1 if matched else 0
    align 4
    udp_deliver_rx_dgram:
        do
            let sip @ abi.s0, sprt @ abi.s1, pay_p @ abi.s2, pay_n @ abi.s3, sk @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(dip_s: u64, dprt_s: u64, midx_s: u64, rva_s: u64, rcap_s: u64, rwr_s: u64, tcli_s: u64), align 16
                sip := a0
                sprt := a1
                mem64[stack + frame.dip_s] = a2
                mem64[stack + frame.dprt_s] = a3
                pay_p := a4
                pay_n := a5

                addr @t0, udp_sock_va
                a0 = mem64[t0]
                if a0 == 0 then
                    r0 = 0
                    goto .udrd_done
                end
                addr @t0, udp_sock_cap
                a1:32 = mem32[t0]
                if a1:32 == 0 then
                    r0 = 0
                    goto .udrd_done
                end
                a2 = mem64[stack + frame.dip_s]
                a3 = mem64[stack + frame.dprt_s]
                invoke tcp.udp_sock_find_rx
                movi @t0, tcp.UDP_RX_NONE
                if r0:32 == t0:32 then
                    r0 = 0
                    goto .udrd_done
                end
                mem64[stack + frame.midx_s] = r0

                a0 := r0
                invoke udp_sock_ptr
                sk := r0

                t0 = mem8[sk + tcp.UdpSock.flags]
                t0 &= tcp.UDP_SOCK_FLAG_RING
                if t0 ~= 0 then
                    // Ring-mode delivery: push directly into target client's multiplexed lock-free RX ring!
                    t0 = mem8[sk + tcp.UdpSock.owner_cli]
                    mem64[stack + frame.tcli_s] = t0
                    addr @a0, cli_udp_ring_va
                    a1 = mem64[a0 + t0 * 8]
                    if a1 == 0 then
                        r0 = 0
                        goto .udrd_done
                    end
                    mem64[stack + frame.rva_s] = a1
                    addr @a0, cli_udp_ring_cap
                    a2:32 = mem32[a0 + t0 * 4]
                    if a2:32 == 0 then
                        r0 = 0
                        goto .udrd_done
                    end
                    mem64[stack + frame.rcap_s] = a2

                    // Snapshot client's rx_read_idx ONCE + acquire barrier
                    a1:32 = mem32[a1 + pnet.NetUdpRingHdr.rx_read_idx]
                    if_arch x86
                        lfence
                    elseif_arch aarch64
                        dmb ishld
                    end

                    addr @t1, cli_udp_ring_rx_wr
                    a0:32 = mem32[t1 + t0 * 4]
                    mem64[stack + frame.rwr_s] = a0
                    invoke tcp.udp_ring_rx_has_space
                    if r0 == 0 then
                        t0 = mem64[stack + frame.rva_s]
                        t1:32 = mem32[t0 + pnet.NetUdpRingHdr.rx_drops]
                        t1 += 1
                        mem32[t0 + pnet.NetUdpRingHdr.rx_drops] = t1:32
                        r0 = 1
                        goto .udrd_done
                    end

                    // Compute slot_ptr = rva + NETD_UDP_RING_RX_OFF + (rwr & (rcap - 1)) * 1536
                    t0 = mem64[stack + frame.rcap_s]
                    t0 -= 1
                    a0 = mem64[stack + frame.rwr_s]
                    a0 &= t0
                    movi @t1, pnet.NETD_UDP_RING_SLOT_STRIDE
                    a0 *= t1
                    movi @t1, pnet.NETD_UDP_RING_RX_OFF
                    a0 += t1
                    t1 = mem64[stack + frame.rva_s]
                    a0 += t1

                    a1 = mem64[stack + frame.midx_s]
                    a1 += 1                             // 1-based sock_id
                    a2 := sip
                    a3 := sprt
                    a4 := pay_p
                    a5 := pay_n
                    invoke tcp.udp_ring_slot_write
                    if r0 == 0 then
                        t0 = mem64[stack + frame.rva_s]
                        t1:32 = mem32[t0 + pnet.NetUdpRingHdr.rx_drops]
                        t1 += 1
                        mem32[t0 + pnet.NetUdpRingHdr.rx_drops] = t1:32
                        r0 = 1
                        goto .udrd_done
                    end

                    // Advance netd's private rx_write_idx, release barrier, then publish to shared header!
                    t0 = mem64[stack + frame.rwr_s]
                    t0 += 1
                    a0 = mem64[stack + frame.tcli_s]
                    addr @a1, cli_udp_ring_rx_wr
                    mem32[a1 + a0 * 4] = t0:32
                    if_arch x86
                        sfence
                    elseif_arch aarch64
                        dmb ish
                    end
                    a1 = mem64[stack + frame.rva_s]
                    mem32[a1 + pnet.NetUdpRingHdr.rx_write_idx] = t0:32
                    r0 = 1
                    goto .udrd_done
                end

                // Control-channel mode: wake parked RECVFROM waiter immediately, or enqueue into socket RX FIFO!
                t0 = mem8[sk + tcp.UdpSock.recv_waiting]
                if t0 ~= 0 then
                    a1:32 = mem32[sk + tcp.UdpSock.recv_req_id]
                    t1 = 0
                    mem8[sk + tcp.UdpSock.recv_waiting] = t1
                    mem32[sk + tcp.UdpSock.recv_req_id] = t1:32
                    a0 = mem8[sk + tcp.UdpSock.owner_cli]
                    a2 := sprt
                    a2 <<= 32
                    movi @t0, 0xffffffff
                    t1 := sip
                    t1 &= t0
                    a2 |= t1
                    a3 := pay_p
                    a4 := pay_n
                    invoke ctl_send_udp_rx_resp
                    r0 = 1
                    goto .udrd_done
                end

                a0 := sk
                a1 := sip
                a2 := sprt
                a3 := pay_p
                a4 := pay_n
                invoke udp_sock_enqueue_rx
                r0 = 1
            .udrd_done:
            end
            ret
        end

    // udp_send_raw_ext(arg0=dst_ip_be, arg1=sport, arg2=dport, arg3=pay_ptr, arg4=pay_len)
    // Sends external IPv4/UDP datagram if ARP hits, or stages in 8-slot RFC 1122 ARP-miss pool + sends ARP Request (zero HoL!)
    align 4
    udp_send_raw_ext:
        do
            let dip @ abi.s0, sprt @ abi.s1, dprt @ abi.s2, pay_p @ abi.s3, pay_n @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(nh_s: u64, now_s: u64, st_p: u64), align 16
                dip := a0
                sprt := a1
                dprt := a2
                pay_p := a3
                pay_n := a4

                // Limited broadcast (255.255.255.255) or local directed subnet broadcast -> bypass ARP, use bcast_mac!
                movi @t0, 0xffffffff
                if dip:32 == t0:32 then
                    goto .usre_use_bcast
                end
                addr @t1, cfg_mask_ip
                a0:32 = mem32[t1]
                if a0:32 ~= t0:32 then
                    a1 := dip
                    a1 &= a0
                    addr @t1, cfg_local_ip
                    a2:32 = mem32[t1]
                    a2 &= a0
                    if a1:32 == a2:32 then
                        a1 := dip
                        a1 |= a0
                        if a1:32 == t0:32 then
                        .usre_use_bcast:
                            addr @a0, tmp_mac
                            addr @a1, bcast_mac
                            invoke copy_mac
                            goto .usre_send_now
                        end
                    end
                end

                a0 := dip
                invoke route_next_hop
                mem64[stack + frame.nh_s] = r0

                a1 := r0
                addr @a0, arp_tbl
                addr @a2, tmp_mac
                invoke tcp.arp_lookup
                if r0 ~= 0 then
                .usre_send_now:
                    invoke next_ip_id
                    addr @t0, udp_bargs
                    mem16[t0 + tcp.UdpBuildArgs.ip_id] = r0
                    addr @t1, my_mac
                    mem64[t0 + tcp.UdpBuildArgs.my_mac] = t1
                    addr @t1, tmp_mac
                    mem64[t0 + tcp.UdpBuildArgs.dst_mac] = t1
                    mem64[t0 + tcp.UdpBuildArgs.payload] = pay_p
                    addr @t1, cfg_local_ip
                    t1:32 = mem32[t1]
                    mem32[t0 + tcp.UdpBuildArgs.my_ip] = t1:32
                    mem32[t0 + tcp.UdpBuildArgs.dst_ip] = dip:32
                    mem32[t0 + tcp.UdpBuildArgs.plen] = pay_n:32
                    mem16[t0 + tcp.UdpBuildArgs.sport] = sprt
                    mem16[t0 + tcp.UdpBuildArgs.dport] = dprt

                    addr @t1, pkt_va
                    a0 = mem64[t1]
                    movi @t1, 4096
                    a0 += t1
                    addr @a1, udp_bargs
                    invoke tcp.udp_build_frame
                    a0 := r0
                    invoke send_tx
                    goto .usre_done
                end

                // ARP miss -> stage in 8-slot global BSS pool (500 ms expiry, newest-overwrites-oldest) + send ARP Request!
                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                mem64[stack + frame.now_s] = r0

                a2 := r0
                addr @a0, udp_arp_stage
                a1 = tcp.UDP_ARP_STAGE_CAP
                invoke tcp.udp_arp_stage_alloc

                movi @t1, tcp.UdpArpStage.SIZE
                r0 *= t1
                addr @t0, udp_arp_stage
                r0 += t0
                mem64[stack + frame.st_p] = r0

                t0 = mem64[stack + frame.now_s]
                movi @t1, UDP_ARP_STAGE_TTL_NS
                t0 += t1
                mem64[r0 + tcp.UdpArpStage.expiry_ns] = t0
                mem32[r0 + tcp.UdpArpStage.dst_ip_be] = dip:32
                t0 = mem64[stack + frame.nh_s]
                mem32[r0 + tcp.UdpArpStage.nh_ip_be] = t0:32
                addr @t0, udp_arp_stage_seq
                t1:32 = mem32[t0]
                t1 += 1
                mem32[t0] = t1:32
                mem32[r0 + tcp.UdpArpStage.seq] = t1:32
                mem16[r0 + tcp.UdpArpStage.sport] = sprt
                mem16[r0 + tcp.UdpArpStage.dport] = dprt
                mem16[r0 + tcp.UdpArpStage.pay_len] = pay_n
                if pay_n >u 0 then
                    a0 := r0
                    a0 += tcp.UdpArpStage.payload
                    a1 := pay_p
                    a2 := pay_n
                    invoke mem.copy
                end

                addr @t1, pkt_va
                a0 = mem64[t1]
                movi @t1, 4096
                a0 += t1
                addr @a1, my_mac
                addr @t1, cfg_local_ip
                a2:32 = mem32[t1]
                a3 = mem64[stack + frame.nh_s]
                invoke tcp.arp_build_request
                a0 := r0
                invoke send_tx
                invoke arm_tick_if_needed
                invoke arm_net_chan_rx_poll
            .usre_done:
            end
            ret
        end

    // udp_sock_send_dgram(arg0=sock_ptr, arg1=dst_ip_be, arg2=dst_port, arg3=pay_ptr, arg4=pay_len) -> ret0=err
    align 4
    udp_sock_send_dgram:
        do
            let sk @ abi.s0, dip @ abi.s1, dprt @ abi.s2, pay_p @ abi.s3, pay_n @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                sk := a0
                dip := a1
                dprt := a2
                pay_p := a3
                pay_n := a4

                // Enforce strict loopback/interface zone isolation:
                //   bind_ip == 127.0.0.1     -> dst_ip MUST be 127.x.x.x
                //   bind_ip == cfg_local_ip  -> dst_ip MUST NOT spoof 127.x.x.x
                t0:32 = mem32[sk + tcp.UdpSock.bind_ip]
                if t0:32 ~= 0 then
                    t1 := dip
                    t1 &= 0xff
                    movi @a0, pnet.NETD_UDP_LOOPBACK_IP
                    if t0:32 == a0:32 then
                        if t1 ~= 127 then
                            r0 = err.ERR_INVAL
                            goto .ussd_done
                        end
                    else
                        if t1 == 127 then
                            r0 = err.ERR_INVAL
                            goto .ussd_done
                        end
                    end
                end

                a0 := dip
                addr @t0, cfg_local_ip
                a1:32 = mem32[t0]
                invoke tcp.udp_is_loopback_dst
                if r0 ~= 0 then
                    a0:32 = mem32[sk + tcp.UdpSock.bind_ip]
                    if a0:32 == 0 then
                        a0 := dip
                    end
                    a1 = mem16[sk + tcp.UdpSock.local_port]
                    a2 := dip
                    a3 := dprt
                    a4 := pay_p
                    a5 := pay_n
                    invoke udp_deliver_rx_dgram
                    r0 = err.OK
                    goto .ussd_done
                end

                a0 := dip
                a1 = mem16[sk + tcp.UdpSock.local_port]
                a2 := dprt
                a3 := pay_p
                a4 := pay_n
                invoke udp_send_raw_ext
                r0 = err.OK
            .ussd_done:
            end
            ret
        end

    // udp_arp_stage_flush() — transmits any non-expired ARP-staged UDP datagrams whose next-hop MAC is now resolved
    align 4
    udp_arp_stage_flush:
        do
            let idx @ abi.s0, st @ abi.s1, now_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                now_s := r0

                idx = 0
                while idx <u tcp.UDP_ARP_STAGE_CAP do
                    st := idx
                    movi @t0, tcp.UdpArpStage.SIZE
                    st *= t0
                    addr @t0, udp_arp_stage
                    st += t0
                    t0 = mem64[st + tcp.UdpArpStage.expiry_ns]
                    if t0 ~= 0 then
                        if now_s >=u t0 then
                            t1 = 0
                            mem64[st + tcp.UdpArpStage.expiry_ns] = t1
                        else
                            addr @a0, arp_tbl
                            a1:32 = mem32[st + tcp.UdpArpStage.nh_ip_be]
                            addr @a2, tmp_mac
                            invoke tcp.arp_lookup
                            if r0 ~= 0 then
                                invoke next_ip_id
                                addr @t0, udp_bargs
                                mem16[t0 + tcp.UdpBuildArgs.ip_id] = r0
                                addr @t1, my_mac
                                mem64[t0 + tcp.UdpBuildArgs.my_mac] = t1
                                addr @t1, tmp_mac
                                mem64[t0 + tcp.UdpBuildArgs.dst_mac] = t1
                                t1 := st
                                t1 += tcp.UdpArpStage.payload
                                mem64[t0 + tcp.UdpBuildArgs.payload] = t1
                                addr @t1, cfg_local_ip
                                t1:32 = mem32[t1]
                                mem32[t0 + tcp.UdpBuildArgs.my_ip] = t1:32
                                t1:32 = mem32[st + tcp.UdpArpStage.dst_ip_be]
                                mem32[t0 + tcp.UdpBuildArgs.dst_ip] = t1:32
                                t1 = mem16[st + tcp.UdpArpStage.pay_len]
                                mem32[t0 + tcp.UdpBuildArgs.plen] = t1:32
                                t1 = mem16[st + tcp.UdpArpStage.sport]
                                mem16[t0 + tcp.UdpBuildArgs.sport] = t1
                                t1 = mem16[st + tcp.UdpArpStage.dport]
                                mem16[t0 + tcp.UdpBuildArgs.dport] = t1

                                addr @t1, pkt_va
                                a0 = mem64[t1]
                                movi @t1, 4096
                                a0 += t1
                                addr @a1, udp_bargs
                                invoke tcp.udp_build_frame
                                a0 := r0
                                invoke send_tx

                                t1 = 0
                                mem64[st + tcp.UdpArpStage.expiry_ns] = t1
                            end
                        end
                    end
                    idx += 1
                end
            end
            ret
        end

    // udp_ring_drain_tx(arg0=cli) -> ret0=drained_count — TOCTOU-proof batch drain of client's lock-free TX datagram ring
    align 4
    udp_ring_drain_tx:
        do
            let cli @ abi.s0, rva @ abi.s1, rcap @ abi.s2, tr @ abi.s3, avail @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(drained: u64, step: u64, s_ip: u64, s_prt: u64, s_len: u64, s_ptr: u64, sk_p: u64, snap_wr: u64), align 16
                cli := a0
                addr @t0, cli_udp_ring_va
                rva = mem64[t0 + cli * 8]
                if rva == 0 then
                    r0 = 0
                    goto .urdt_done
                end
                addr @t0, cli_udp_ring_cap
                rcap:32 = mem32[t0 + cli * 4]
                if rcap == 0 then
                    r0 = 0
                    goto .urdt_done
                end

                // 1. Snapshot client's tx_write_idx ONCE + acquire barrier
                a0:32 = mem32[rva + pnet.NetUdpRingHdr.tx_write_idx]
                if_arch x86
                    lfence
                elseif_arch aarch64
                    dmb ishld
                end
                mem64[stack + frame.snap_wr] = a0

                addr @t0, cli_udp_ring_tx_rd
                tr:32 = mem32[t0 + cli * 4]
                a1 := tr
                a2 := rcap
                invoke tcp.udp_ring_tx_avail
                avail := r0
                movi @t0, tcp.UDP_RING_TX_OVERRUN
                if avail:32 == t0:32 then
                    // Hostile tx_write_idx wraparound/overrun: resync read index, count drop, replay 0 frames!
                    tr = mem64[stack + frame.snap_wr]
                    t1:32 = mem32[rva + pnet.NetUdpRingHdr.tx_drops]
                    t1 += 1
                    mem32[rva + pnet.NetUdpRingHdr.tx_drops] = t1:32
                    t0 = 0
                    mem64[stack + frame.drained] = t0
                    goto .urdt_publish
                end
                if avail == 0 then
                    r0 = 0
                    goto .urdt_done
                end

                t0 = 0
                mem64[stack + frame.drained] = t0
                mem64[stack + frame.step] = t0

            .urdt_loop:
                t0 = mem64[stack + frame.step]
                if t0 >=u avail then
                    goto .urdt_publish
                end

                // Compute slot_ptr = rva + NETD_UDP_RING_TX_OFF + (tr & (rcap - 1)) * 1536
                t1 := rcap
                t1 -= 1
                a0 := tr
                a0 &= t1
                movi @t1, pnet.NETD_UDP_RING_SLOT_STRIDE
                a0 *= t1
                movi @t1, pnet.NETD_UDP_RING_TX_OFF
                a0 += t1
                a0 += rva
                mem64[stack + frame.s_ptr] = a0

                // Snapshot slot metadata ONCE before validation (TOCTOU-proof!)
                a1:32 = mem32[a0 + pnet.NetUdpRingSlot.sock_id]
                t0:32 = mem32[a0 + pnet.NetUdpRingSlot.peer_ip_be]
                mem64[stack + frame.s_ip] = t0
                t0 = mem16[a0 + pnet.NetUdpRingSlot.peer_port]
                mem64[stack + frame.s_prt] = t0
                t0 = mem16[a0 + pnet.NetUdpRingSlot.pay_len]
                mem64[stack + frame.s_len] = t0

                // Validate pay_len <= 1472, dst_ip != 0, dst_port != 0, and sock_id owned by cli
                movi @t1, pnet.NETD_UDP_MAX_PAYLOAD
                if t0 >u t1 then
                    goto .urdt_drop
                end
                t0 = mem64[stack + frame.s_ip]
                if t0 == 0 then
                    goto .urdt_drop
                end
                t0 = mem64[stack + frame.s_prt]
                if t0 == 0 then
                    goto .urdt_drop
                end
                a0 := cli
                invoke udp_sock_lookup_owned
                if r1 ~= err.OK then
                    goto .urdt_drop
                end
                mem64[stack + frame.sk_p] = r0

                // Copy payload out of shared memory to private BSS staging buffer BEFORE send!
                a2 = mem64[stack + frame.s_len]
                if a2 >u 0 then
                    addr @a0, udp_tx_stage_pay
                    a1 = mem64[stack + frame.s_ptr]
                    a1 += pnet.NetUdpRingSlot.payload
                    invoke mem.copy
                end

                a0 = mem64[stack + frame.sk_p]
                a1 = mem64[stack + frame.s_ip]
                a2 = mem64[stack + frame.s_prt]
                addr @a3, udp_tx_stage_pay
                a4 = mem64[stack + frame.s_len]
                invoke udp_sock_send_dgram
                if r0 ~= err.OK then
                    goto .urdt_drop
                end

                t0 = mem64[stack + frame.drained]
                t0 += 1
                mem64[stack + frame.drained] = t0
                goto .urdt_next

            .urdt_drop:
                t1:32 = mem32[rva + pnet.NetUdpRingHdr.tx_drops]
                t1 += 1
                mem32[rva + pnet.NetUdpRingHdr.tx_drops] = t1:32

            .urdt_next:
                tr += 1
                movi @t0, 0xffffffff
                tr &= t0
                t0 = mem64[stack + frame.step]
                t0 += 1
                mem64[stack + frame.step] = t0
                goto .urdt_loop

            .urdt_publish:
                addr @t0, cli_udp_ring_tx_rd
                mem32[t0 + cli * 4] = tr:32
                if_arch x86
                    sfence
                elseif_arch aarch64
                    dmb ish
                end
                mem32[rva + pnet.NetUdpRingHdr.tx_read_idx] = tr:32
                r0 = mem64[stack + frame.drained]
            .urdt_done:
            end
            ret
        end

    // handle_ctl_msg(arg0=cli, arg1=msg_bytes) — dispatches one validated network_messages.asm v2 request in ctl_rx_buf
    align 4
    handle_ctl_msg:
        do
            let cli @ abi.s0, mlen @ abi.s1, req_op @ abi.s2, req_id @ abi.s3, idx @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(sk_s: u64, tgt_id: u64, best_idx: u64, best_seq: u64), align 16
                cli = a0
                mlen = a1

                if mlen <u pnet.NetReqHdr.SIZE then
                    a0 := cli
                    a1 = 0
                    a2 = 0
                    a3 = err.ERR_INVAL
                    a4 = 0
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                addr @t0, ctl_rx_buf
                req_op = mem16[t0 + pnet.NetReqHdr.op]
                req_id:32 = mem32[t0 + pnet.NetReqHdr.req_id]

                t1:32 = mem32[t0 + pnet.NetReqHdr.magic]
                movi @a0, pnet.NETD_PROTO_MAGIC
                if t1:32 ~= a0:32 then
                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.ERR_INVAL
                    a4 = 0
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                t1 = mem16[t0 + pnet.NetReqHdr.version]
                if t1 ~= pnet.NETD_PROTO_VERSION then
                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.ERR_INVAL
                    a4 = 0
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // -- OP 4: NETD_OP_STATUS -> 24B NetRespHdr + 16B NetStatusPayload --
                if req_op == pnet.NETD_OP_STATUS then
                    a0 := cli
                    a1 := req_id
                    invoke ctl_send_status
                    goto .msg_done
                end

                // -- OP 1: NETD_OP_CONNECT(ipv4_be, port) --
                if req_op == pnet.NETD_OP_CONNECT then
                    // Enforce per-client TCP socket quota
                    addr @t0, cli_sock_used
                    t1 = mem8[t0 + cli]
                    addr @a0, cli_sock_quota
                    a1 = mem8[a0 + cli]
                    if t1 >=u a1 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    idx = 0
                    while idx <u tcp.TCP_MAX_SOCKS do
                        a0 := idx
                        invoke sock_ptr
                        mem64[stack + frame.sk_s] = r0
                        t0:32 = mem32[r0 + tcp.TcpSock.state]
                        if t0:32 == tcp.TcpState__Closed then
                            break
                        end
                        idx += 1
                    end
                    if idx >=u tcp.TCP_MAX_SOCKS then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Create 64 KiB ByteStream pair
                    a0 = sc.SYS_STREAM_CREATE
                    movi @a1, H_SELF_JOB
                    movi @a2, STREAM_CAP
                    a3 = 0
                    addr @a4, stream_ends
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        a3 := r1
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Zero TcpSock slot & clear listener metadata
                    t1 = 0
                    addr @t0, sock_listener_tag
                    mem8[t0 + idx] = t1
                    addr @t0, sock_pending_acc
                    mem8[t0 + idx] = t1
                    a0 = mem64[stack + frame.sk_s]
                    a1 = tcp.TcpSock.SIZE
                    invoke tcp.zero_bytes

                    idx = mem64[stack + frame.sk_s]     // sk pointer in idx!
                    addr @t0, stream_ends
                    t1 = mem64[t0 + 0]
                    mem64[idx + tcp.TcpSock.stream_h] = t1
                    t1 = mem64[t0 + 8]
                    mem64[idx + tcp.TcpSock.client_h] = t1
                    mem8[idx + tcp.TcpSock.owner_cli] = cli
                    mem32[idx + tcp.TcpSock.req_id] = req_id:32
                    addr @t0, cli_sock_used
                    t1 = mem8[t0 + cli]
                    t1 += 1
                    mem8[t0 + cli] = t1

                    invoke next_ephem_port
                    mem16[idx + tcp.TcpSock.local_port] = r0

                    addr @t0, ctl_rx_buf
                    t1 = mem16[t0 + pnet.NetReqHdr.port]
                    mem16[idx + tcp.TcpSock.remote_port] = t1
                    a0:32 = mem32[t0 + pnet.NetReqHdr.ipv4_be]
                    mem32[idx + tcp.TcpSock.remote_ip] = a0:32
                    invoke route_next_hop
                    mem32[idx + tcp.TcpSock.next_hop] = r0:32

                    // Assign monotonic ISN
                    addr @t0, isn_ctr
                    t1:32 = mem32[t0]
                    movi @a0, 64000
                    t1 += a0
                    mem32[t0] = t1:32
                    mem32[idx + tcp.TcpSock.snd_una] = t1:32
                    mem32[idx + tcp.TcpSock.retx_seq] = t1:32
                    t1 += 1
                    mem32[idx + tcp.TcpSock.snd_nxt] = t1:32
                    movi @t1, tcp.TCP_RCV_WND
                    mem32[idx + tcp.TcpSock.rcv_wnd] = t1:32
                    t1 = tcp.TCP_SYN
                    mem32[idx + tcp.TcpSock.retx_flags] = t1:32

                    // Set initial RTO deadline
                    a0 = sc.SYS_CLOCK_MONOTONIC
                    invoke usys.u_syscall5
                    movi @t0, RTO_NS
                    r0 += t0
                    mem64[idx + tcp.TcpSock.deadline_ns] = r0
                    invoke arm_tick_if_needed
                    invoke arm_net_chan_rx_poll

                    // ARP lookup for next_hop
                    addr @a0, arp_tbl
                    a1:32 = mem32[idx + tcp.TcpSock.next_hop]
                    a2 = idx
                    a2 += tcp.TcpSock.peer_mac
                    invoke tcp.arp_lookup
                    if r0 ~= 0 then
                        t1 = 1
                        mem8[idx + tcp.TcpSock.mac_valid] = t1
                        t1 = tcp.TcpState__SynSent
                        mem32[idx + tcp.TcpSock.state] = t1:32
                        a0 := idx
                        a1:32 = mem32[idx + tcp.TcpSock.retx_seq]
                        a2 = tcp.TCP_SYN
                        a3 = 0
                        a4 = 0
                        invoke sock_send_seg
                    else
                        t1 = tcp.TcpState__ArpWait
                        mem32[idx + tcp.TcpSock.state] = t1:32
                        addr @t0, pkt_va
                        a0 = mem64[t0]
                        movi @t0, 4096
                        a0 += t0
                        addr @a1, my_mac
                        addr @t0, cfg_local_ip
                        a2:32 = mem32[t0]
                        a3:32 = mem32[idx + tcp.TcpSock.next_hop]
                        invoke tcp.arp_build_request
                        a0 := r0
                        invoke send_tx
                    end
                    goto .msg_done
                end

                // -- OP 2: NETD_OP_DNS_A(hostname payload) --
                if req_op == pnet.NETD_OP_DNS_A then
                    if mlen <=u pnet.NetReqHdr.SIZE then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    a0 := cli
                    invoke cli_udp_limit
                    addr @t0, cli_udp_used
                    t1 = mem8[t0 + cli]
                    if t1 >=u r0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    idx = 0
                    while idx <u UDP_MAX_SLOTS do
                        a0 := idx
                        invoke udp_slot_ptr
                        mem64[stack + frame.sk_s] = r0
                        t0 = mem8[r0 + UdpSlot.op]
                        if t0 == 0 then
                            break
                        end
                        idx += 1
                    end
                    if idx >=u UDP_MAX_SLOTS then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    invoke next_ip_id
                    t0 = mem64[stack + frame.sk_s]
                    mem16[t0 + UdpSlot.txid] = r0
                    a0 := idx
                    invoke udp_pay_ptr
                    a0 := r0
                    movi @a1, UDP_PAY_STRIDE
                    t0 = mem64[stack + frame.sk_s]
                    a2 = mem16[t0 + UdpSlot.txid]
                    addr @a3, ctl_rx_buf
                    a3 += pnet.NetReqHdr.SIZE
                    a4 = mlen
                    a4 -= pnet.NetReqHdr.SIZE
                    invoke tcp.dns_build_query_a
                    if r0 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    t0 = mem64[stack + frame.sk_s]
                    mem32[t0 + UdpSlot.pay_len] = r0:32
                    invoke alloc_ephem_udp_port
                    if r0 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    t0 = mem64[stack + frame.sk_s]
                    mem16[t0 + UdpSlot.sport] = r0
                    t1 = 53
                    mem16[t0 + UdpSlot.dport] = t1
                    addr @a0, cfg_dns_ip
                    t1:32 = mem32[a0]
                    mem32[t0 + UdpSlot.dst_ip] = t1:32
                    a0 := t1
                    invoke route_next_hop
                    t0 = mem64[stack + frame.sk_s]
                    mem32[t0 + UdpSlot.nh_ip] = r0:32
                    t1 = 0
                    mem32[t0 + UdpSlot.retx] = t1:32
                    mem8[t0 + UdpSlot.arp_wait] = t1
                    mem8[t0 + UdpSlot.cli] = cli
                    mem32[t0 + UdpSlot.req_id] = req_id:32
                    t1 = 1
                    mem8[t0 + UdpSlot.op] = t1
                    addr @t0, cli_udp_used
                    t1 = mem8[t0 + cli]
                    t1 += 1
                    mem8[t0 + cli] = t1

                    a0 = sc.SYS_CLOCK_MONOTONIC
                    invoke usys.u_syscall5
                    movi @t0, RTO_NS
                    r0 += t0
                    t0 = mem64[stack + frame.sk_s]
                    mem64[t0 + UdpSlot.deadline_ns] = r0
                    invoke arm_tick_if_needed
                    invoke arm_net_chan_rx_poll
                    a0 := idx
                    invoke udp_try_send
                    goto .msg_done
                end

                // -- OP 3: NETD_OP_SNTP_TIME --
                if req_op == pnet.NETD_OP_SNTP_TIME then
                    a0 := cli
                    invoke cli_udp_limit
                    addr @t0, cli_udp_used
                    t1 = mem8[t0 + cli]
                    if t1 >=u r0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    idx = 0
                    while idx <u UDP_MAX_SLOTS do
                        a0 := idx
                        invoke udp_slot_ptr
                        mem64[stack + frame.sk_s] = r0
                        t0 = mem8[r0 + UdpSlot.op]
                        if t0 == 0 then
                            break
                        end
                        idx += 1
                    end
                    if idx >=u UDP_MAX_SLOTS then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    a0 := idx
                    invoke udp_pay_ptr
                    a0 := r0
                    invoke tcp.sntp_build_request
                    t0 = mem64[stack + frame.sk_s]
                    mem32[t0 + UdpSlot.pay_len] = r0:32
                    invoke alloc_ephem_udp_port
                    if r0 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    t0 = mem64[stack + frame.sk_s]
                    mem16[t0 + UdpSlot.sport] = r0

                    addr @a1, ctl_rx_buf
                    t1 = mem16[a1 + pnet.NetReqHdr.port]
                    if t1 == 0 then
                        t1 = 123
                    end
                    mem16[t0 + UdpSlot.dport] = t1
                    a0:32 = mem32[a1 + pnet.NetReqHdr.ipv4_be]
                    if a0:32 == 0 then
                        addr @a1, cfg_gw_ip
                        a0:32 = mem32[a1]
                    end
                    mem32[t0 + UdpSlot.dst_ip] = a0:32
                    invoke route_next_hop
                    t0 = mem64[stack + frame.sk_s]
                    mem32[t0 + UdpSlot.nh_ip] = r0:32
                    t1 = 0
                    mem32[t0 + UdpSlot.retx] = t1:32
                    mem8[t0 + UdpSlot.arp_wait] = t1
                    mem8[t0 + UdpSlot.cli] = cli
                    mem32[t0 + UdpSlot.req_id] = req_id:32
                    t1 = 2
                    mem8[t0 + UdpSlot.op] = t1
                    addr @t0, cli_udp_used
                    t1 = mem8[t0 + cli]
                    t1 += 1
                    mem8[t0 + cli] = t1

                    a0 = sc.SYS_CLOCK_MONOTONIC
                    invoke usys.u_syscall5
                    movi @t0, RTO_NS
                    r0 += t0
                    t0 = mem64[stack + frame.sk_s]
                    mem64[t0 + UdpSlot.deadline_ns] = r0
                    invoke arm_tick_if_needed
                    invoke arm_net_chan_rx_poll
                    a0 := idx
                    invoke udp_try_send
                    goto .msg_done
                end

                // -- OP 5: NETD_OP_CANCEL(arg0 = target req_id) --
                if req_op == pnet.NETD_OP_CANCEL then
                    addr @t0, ctl_rx_buf
                    t1:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    mem64[stack + frame.tgt_id] = t1

                    // 1) Check pending ARP_WAIT / SYN_SENT sockets owned by (cli, target_id)
                    idx = 0
                    while idx <u tcp.TCP_MAX_SOCKS do
                        a0 := idx
                        invoke sock_ptr
                        t0:32 = mem32[r0 + tcp.TcpSock.state]
                        if t0:32 == tcp.TcpState__SynSent then
                            goto .chk_cancel_sk
                        end
                        if t0:32 == tcp.TcpState__ArpWait then
                        .chk_cancel_sk:
                            t1 = mem8[r0 + tcp.TcpSock.owner_cli]
                            if t1 == cli then
                                t0:32 = mem32[r0 + tcp.TcpSock.req_id]
                                t1 = mem64[stack + frame.tgt_id]
                                if t0:32 == t1:32 then
                                    a0 := r0
                                    invoke sock_abort_rst
                                    a0 := cli
                                    a1 := req_op
                                    a2 := req_id
                                    a3 = err.OK
                                    a4 = 0
                                    a5 = 0
                                    invoke ctl_send_resp
                                    goto .msg_done
                                end
                            end
                        end
                        idx += 1
                    end

                    // 2) Check pending UDP ops owned by (cli, target_id)
                    idx = 0
                    while idx <u UDP_MAX_SLOTS do
                        a0 := idx
                        invoke udp_slot_ptr
                        t0 = mem8[r0 + UdpSlot.op]
                        if t0 ~= 0 then
                            t1 = mem8[r0 + UdpSlot.cli]
                            if t1 == cli then
                                t0:32 = mem32[r0 + UdpSlot.req_id]
                                t1 = mem64[stack + frame.tgt_id]
                                if t0:32 == t1:32 then
                                    t1 = 0
                                    mem8[r0 + UdpSlot.op] = t1
                                    mem8[r0 + UdpSlot.arp_wait] = t1
                                    mem64[r0 + UdpSlot.deadline_ns] = t1
                                    a0 := cli
                                    invoke cli_dec_udp
                                    a0 := cli
                                    a1 := req_op
                                    a2 := req_id
                                    a3 = err.OK
                                    a4 = 0
                                    a5 = 0
                                    invoke ctl_send_resp
                                    goto .msg_done
                                end
                            end
                        end
                        idx += 1
                    end

                    // 3) Check pending NETD_OP_ACCEPT waiters on tcp_listeners owned by (cli, target_id)
                    idx = 0
                    while idx <u TCP_MAX_LISTENERS do
                        a0 := idx
                        invoke listener_ptr
                        t0 = mem8[r0 + TcpListener.in_use]
                        if t0 ~= 0 then
                            t0 = mem8[r0 + TcpListener.accept_waiting]
                            if t0 ~= 0 then
                                t1 = mem8[r0 + TcpListener.accept_cli_idx]
                                if t1 == cli then
                                    t0:32 = mem32[r0 + TcpListener.pending_accept_req_id]
                                    t1 = mem64[stack + frame.tgt_id]
                                    if t0:32 == t1:32 then
                                        t1 = 0
                                        mem8[r0 + TcpListener.accept_waiting] = t1
                                        mem32[r0 + TcpListener.pending_accept_req_id] = t1:32
                                        a0 := cli
                                        a1 := req_op
                                        a2 := req_id
                                        a3 = err.OK
                                        a4 = 0
                                        a5 = 0
                                        invoke ctl_send_resp
                                        goto .msg_done
                                    end
                                end
                            end
                        end
                        idx += 1
                    end

                    // 4) Check pending NETD_OP_UDP_RECVFROM waiters on UdpSock owned by (cli, target_id)
                    addr @t0, udp_sock_va
                    t0 = mem64[t0]
                    if t0 ~= 0 then
                        idx = 0
                    .chk_cancel_usock:
                        addr @t0, udp_sock_cap
                        t1:32 = mem32[t0]
                        if idx <u t1 then
                            a0 := idx
                            invoke udp_sock_ptr
                            t0 = mem8[r0 + tcp.UdpSock.flags]
                            t0 &= tcp.UDP_SOCK_FLAG_ACTIVE
                            if t0 ~= 0 then
                                t0 = mem8[r0 + tcp.UdpSock.recv_waiting]
                                if t0 ~= 0 then
                                    t1 = mem8[r0 + tcp.UdpSock.owner_cli]
                                    if t1 == cli then
                                        t0:32 = mem32[r0 + tcp.UdpSock.recv_req_id]
                                        t1 = mem64[stack + frame.tgt_id]
                                        if t0:32 == t1:32 then
                                            t1 = 0
                                            mem8[r0 + tcp.UdpSock.recv_waiting] = t1
                                            mem32[r0 + tcp.UdpSock.recv_req_id] = t1:32
                                            a0 := cli
                                            a1 := req_op
                                            a2 := req_id
                                            a3 = err.OK
                                            a4 = 0
                                            a5 = 0
                                            invoke ctl_send_resp
                                            goto .msg_done
                                        end
                                    end
                                end
                            end
                            idx += 1
                            goto .chk_cancel_usock
                        end
                    end

                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.ERR_NOT_FOUND
                    a4 = 0
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // -- OP 6: NETD_OP_OPEN_CLIENT(arg0 = max_sockets: 0->4, clamped 1..8) -> moves 1 ChannelEnd, aux0=cli_idx --
                if req_op == pnet.NETD_OP_OPEN_CLIENT then
                    // Require CLI_FLAG_CAN_MINT (reject dynamic .app clients with ERR_ACCESS!)
                    addr @t0, cli_flags
                    t1 = mem8[t0 + cli]
                    t1 &= CLI_FLAG_CAN_MINT
                    if t1 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_ACCESS
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Clamp requested socket quota (0 -> default 4, > 8 -> 8)
                    addr @t0, ctl_rx_buf
                    t1:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    if t1:32 == 0 then
                        t1 = CLI_DYN_SOCK_DEFAULT
                    elseif t1:32 >u CLI_DYN_SOCK_MAX then
                        t1 = CLI_DYN_SOCK_MAX
                    end
                    mem64[stack + frame.tgt_id] = t1

                    // Allocate free dynamic client slot c in [NET_DYN_CLI_FIRST .. MAX_NET_CLIENTS)
                    idx = NET_DYN_CLI_FIRST
                    while idx <u MAX_NET_CLIENTS do
                        addr @t0, cli_flags
                        t1 = mem8[t0 + idx]
                        t1 &= CLI_FLAG_ACTIVE
                        if t1 == 0 then
                            break
                        end
                        idx += 1
                    end
                    if idx >=u MAX_NET_CLIENTS then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Create ChannelEnd pair (capacity 16): chan_ends[0]=srv_h, chan_ends[1]=cli_h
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
                        a1 := req_op
                        a2 := req_id
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Bind srv_h to port_h with KEY_CTL_BASE + idx
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, port_h
                    a1 = mem64[t0]
                    addr @t0, chan_ends
                    a2 = mem64[t0 + 0]
                    a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                    movi @a4, KEY_CTL_BASE
                    a4 += idx
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        mem64[stack + frame.sk_s] = r1
                        addr @t0, chan_ends
                        a1 = mem64[t0 + 0]
                        if a1 ~= 0 then
                            a0 = sc.SYS_HANDLE_CLOSE
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                        addr @t0, chan_ends
                        a1 = mem64[t0 + 8]
                        if a1 ~= 0 then
                            a0 = sc.SYS_HANDLE_CLOSE
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = mem64[stack + frame.sk_s]
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Commit dynamic client slot & reply moving cli_h via GRANT_MOVE!
                    addr @t0, chan_ends
                    t1 = mem64[t0 + 0]
                    addr @a0, cli_handles
                    mem64[a0 + idx * 8] = t1
                    t1 = CLI_FLAG_ACTIVE
                    addr @a0, ctl_rx_buf
                    a1 = mem16[a0 + pnet.NetReqHdr.flags]
                    a1 &= pnet.NETD_FLAG_CAN_LISTEN
                    if a1 ~= 0 then
                        t1 |= CLI_FLAG_CAN_LISTEN
                    end
                    addr @a0, cli_flags
                    mem8[a0 + idx] = t1
                    t1 = mem64[stack + frame.tgt_id]
                    addr @a0, cli_sock_quota
                    mem8[a0 + idx] = t1
                    t1 = 0
                    addr @a0, cli_sock_used
                    mem8[a0 + idx] = t1
                    addr @a0, cli_udp_used
                    mem8[a0 + idx] = t1
                    addr @a0, cli_udp_sock_used
                    mem32[a0 + idx * 4] = t1:32

                    a5 = mem64[t0 + 8]
                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.OK
                    a4 := idx
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // -- OP 7: NETD_OP_LISTEN(port, arg0=backlog: 0->4, clamped 1..4) -> aux0=listener_idx --
                if req_op == pnet.NETD_OP_LISTEN then
                    addr @t0, cli_flags
                    t1 = mem8[t0 + cli]
                    t1 &= CLI_FLAG_CAN_LISTEN
                    if t1 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_ACCESS
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    addr @t0, ctl_rx_buf
                    t1 = mem16[t0 + pnet.NetReqHdr.port]
                    if t1 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    mem64[stack + frame.sk_s] = t1          // requested local_port

                    // Clamp backlog (0 -> 4, > 4 -> 4)
                    t1:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    if t1:32 == 0 then
                        t1 = TCP_BACKLOG_DEFAULT
                    elseif t1:32 >u TCP_BACKLOG_MAX then
                        t1 = TCP_BACKLOG_MAX
                    end
                    mem64[stack + frame.tgt_id] = t1        // clamped backlog_max

                    // Reject duplicate active listener on the same port & locate first free slot
                    t0 = 0xff
                    mem64[stack + frame.best_idx] = t0
                    idx = 0
                    while idx <u TCP_MAX_LISTENERS do
                        a0 := idx
                        invoke listener_ptr
                        t0 = mem8[r0 + TcpListener.in_use]
                        if t0 ~= 0 then
                            t1 = mem16[r0 + TcpListener.local_port]
                            a0 = mem64[stack + frame.sk_s]
                            if t1 == a0 then
                                a0 := cli
                                a1 := req_op
                                a2 := req_id
                                a3 = err.ERR_EXISTS
                                a4 = 0
                                a5 = 0
                                invoke ctl_send_resp
                                goto .msg_done
                            end
                        else
                            t1 = mem64[stack + frame.best_idx]
                            if t1 == 0xff then
                                mem64[stack + frame.best_idx] = idx
                            end
                        end
                        idx += 1
                    end

                    idx = mem64[stack + frame.best_idx]
                    if idx >=u TCP_MAX_LISTENERS then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    a0 := idx
                    invoke listener_ptr
                    a0 := r0
                    mem64[stack + frame.best_seq] = r0      // lst ptr
                    a1 = TcpListener.SIZE
                    invoke tcp.zero_bytes
                    t0 = mem64[stack + frame.best_seq]
                    t1 = 1
                    mem8[t0 + TcpListener.in_use] = t1
                    mem8[t0 + TcpListener.cli_idx] = cli
                    t1 = mem64[stack + frame.sk_s]
                    mem16[t0 + TcpListener.local_port] = t1
                    t1 = mem64[stack + frame.tgt_id]
                    mem8[t0 + TcpListener.backlog_max] = t1

                    invoke arm_net_chan_rx_poll

                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.OK
                    a4 := idx
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // -- OP 8: NETD_OP_ACCEPT(arg0=listener_idx) -> moves 1 ByteStream, aux0=(remote_port<<32)|remote_ip_be --
                if req_op == pnet.NETD_OP_ACCEPT then
                    addr @t0, cli_flags
                    t1 = mem8[t0 + cli]
                    t1 &= CLI_FLAG_CAN_LISTEN
                    if t1 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_ACCESS
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    addr @t0, ctl_rx_buf
                    idx:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    if idx >=u TCP_MAX_LISTENERS then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    a0 := idx
                    invoke listener_ptr
                    mem64[stack + frame.sk_s] = r0          // lst ptr
                    t0 = mem8[r0 + TcpListener.in_use]
                    if t0 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_NOT_FOUND
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    t0 = mem8[r0 + TcpListener.cli_idx]
                    if t0 ~= cli then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_ACCESS
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    t0 = mem8[r0 + TcpListener.accept_waiting]
                    if t0 ~= 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Check if any Established / CloseWait child is already queued (pick oldest by birth_seq)
                    t0 = idx
                    t0 += 1
                    mem64[stack + frame.tgt_id] = t0        // target listener tag = li + 1
                    t0 = 0xff
                    mem64[stack + frame.best_idx] = t0
                    movi @t0, 0xffffffff
                    mem64[stack + frame.best_seq] = t0

                    idx = 0
                    while idx <u tcp.TCP_MAX_SOCKS do
                        addr @t0, sock_listener_tag
                        t1 = mem8[t0 + idx]
                        a0 = mem64[stack + frame.tgt_id]
                        if t1 == a0 then
                            addr @t0, sock_pending_acc
                            t1 = mem8[t0 + idx]
                            if t1 ~= 0 then
                                a0 := idx
                                invoke sock_ptr
                                t0:32 = mem32[r0 + tcp.TcpSock.state]
                                if t0:32 ~= tcp.TcpState__Closed then
                                    addr @t0, sock_birth_seq
                                    t1:32 = mem32[t0 + idx * 4]
                                    a0 = mem64[stack + frame.best_idx]
                                    if a0 == 0xff then
                                        mem64[stack + frame.best_idx] = idx
                                        mem64[stack + frame.best_seq] = t1
                                    else
                                        a0 = mem64[stack + frame.best_seq]
                                        if t1 <u a0 then
                                            mem64[stack + frame.best_idx] = idx
                                            mem64[stack + frame.best_seq] = t1
                                        end
                                    end
                                end
                            end
                        end
                        idx += 1
                    end

                    idx = mem64[stack + frame.best_idx]
                    if idx <u tcp.TCP_MAX_SOCKS then
                        a0 := idx
                        a1 := cli
                        a2 := req_id
                        invoke sock_deliver_accept
                        goto .msg_done
                    end

                    // No ready child yet -> register async ACCEPT waiter on listener!
                    t0 = mem64[stack + frame.sk_s]
                    t1 = 1
                    mem8[t0 + TcpListener.accept_waiting] = t1
                    mem8[t0 + TcpListener.accept_cli_idx] = cli
                    mem32[t0 + TcpListener.pending_accept_req_id] = req_id:32
                    goto .msg_done
                end

                // -- OP 9: NETD_OP_UNLISTEN(arg0=listener_idx) --
                if req_op == pnet.NETD_OP_UNLISTEN then
                    addr @t0, cli_flags
                    t1 = mem8[t0 + cli]
                    t1 &= CLI_FLAG_CAN_LISTEN
                    if t1 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_ACCESS
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    addr @t0, ctl_rx_buf
                    idx:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    if idx >=u TCP_MAX_LISTENERS then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    a0 := idx
                    invoke listener_ptr
                    t0 = mem8[r0 + TcpListener.in_use]
                    if t0 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_NOT_FOUND
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    t0 = mem8[r0 + TcpListener.cli_idx]
                    if t0 ~= cli then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_ACCESS
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    a0 := idx
                    invoke listener_close

                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.OK
                    a4 := idx
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // -- OP 10: NETD_OP_UDP_BIND(port, ipv4_be, flags, arg0) -> aux0=(bound_port<<32)|sock_id (+ optional ring VmObj) --
                if req_op == pnet.NETD_OP_UDP_BIND then
                    // Enforce per-client general UDP socket quota (256 escrowed / 64 dynamic)
                    a0 := cli
                    invoke cli_udp_sock_quota
                    addr @t0, cli_udp_sock_used
                    t1:32 = mem32[t0 + cli * 4]
                    if t1:32 >=u r0:32 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    addr @t0, ctl_rx_buf
                    t1 = mem16[t0 + pnet.NetReqHdr.flags]
                    mem64[stack + frame.tgt_id] = t1        // req_flags
                    a0:32 = mem32[t0 + pnet.NetReqHdr.ipv4_be]
                    // Restrict bind_ip to {0 (INADDR_ANY), 127.0.0.1, cfg_local_ip}
                    if a0:32 ~= 0 then
                        movi @t1, pnet.NETD_UDP_LOOPBACK_IP
                        if a0:32 ~= t1:32 then
                            addr @t1, cfg_local_ip
                            t1:32 = mem32[t1]
                            if a0:32 ~= t1:32 then
                                a0 := cli
                                a1 := req_op
                                a2 := req_id
                                a3 = err.ERR_INVAL
                                a4 = 0
                                a5 = 0
                                invoke ctl_send_resp
                                goto .msg_done
                            end
                        end
                    end
                    mem64[stack + frame.best_seq] = a0      // bind_ip
                    a0 = mem16[t0 + pnet.NetReqHdr.port]

                    if a0 ~= 0 then
                        // Reject DHCP client port 68 unconditionally
                        if a0 == DHCP_CLIENT_PORT then
                            a0 := cli
                            a1 := req_op
                            a2 := req_id
                            a3 = err.ERR_ACCESS
                            a4 = 0
                            a5 = 0
                            invoke ctl_send_resp
                            goto .msg_done
                        end
                        // Privileged ports (< 1024) require CLI_FLAG_CAN_LISTEN
                        movi @t1, 1024
                        if a0 <u t1 then
                            addr @t0, cli_flags
                            t1 = mem8[t0 + cli]
                            t1 &= CLI_FLAG_CAN_LISTEN
                            if t1 == 0 then
                                a0 := cli
                                a1 := req_op
                                a2 := req_id
                                a3 = err.ERR_ACCESS
                                a4 = 0
                                a5 = 0
                                invoke ctl_send_resp
                                goto .msg_done
                            end
                        end
                        mem64[stack + frame.sk_s] = a0      // bound_port
                        invoke udp_port_in_use
                        if r0 ~= 0 then
                            a0 := cli
                            a1 := req_op
                            a2 := req_id
                            a3 = err.ERR_EXISTS
                            a4 = 0
                            a5 = 0
                            invoke ctl_send_resp
                            goto .msg_done
                        end
                    else
                        invoke alloc_ephem_udp_port
                        if r0 == 0 then
                            a0 := cli
                            a1 := req_op
                            a2 := req_id
                            a3 = err.ERR_BUSY
                            a4 = 0
                            a5 = 0
                            invoke ctl_send_resp
                            goto .msg_done
                        end
                        mem64[stack + frame.sk_s] = r0      // bound_port
                    end

                    // Optional per-client shared lock-free datagram ring attachment
                    t0 = 0
                    mem64[stack + frame.best_idx] = t0      // move_h
                    t0 = mem64[stack + frame.tgt_id]
                    t1 := t0
                    t1 &= pnet.NETD_UDP_FLAG_RING | pnet.NETD_UDP_FLAG_RING_ATTACHED
                    if t1 ~= 0 then
                        t1 := t0
                        t1 &= pnet.NETD_UDP_FLAG_RING
                        if t1 == 0 then
                            // NETD_UDP_FLAG_RING_ATTACHED requires existing per-client ring
                            addr @t0, cli_udp_ring_h
                            t1 = mem64[t0 + cli * 8]
                            if t1 == 0 then
                                a0 := cli
                                a1 := req_op
                                a2 := req_id
                                a3 = err.ERR_INVAL
                                a4 = 0
                                a5 = 0
                                invoke ctl_send_resp
                                goto .msg_done
                            end
                        else
                            a0 := cli
                            invoke cli_udp_ring_ensure
                            if r0 ~= err.OK then
                                a3 := r0
                                a0 := cli
                                a1 := req_op
                                a2 := req_id
                                a4 = 0
                                a5 = 0
                                invoke ctl_send_resp
                                goto .msg_done
                            end
                            a0 = sc.SYS_HANDLE_DUP
                            addr @t0, cli_udp_ring_h
                            a1 = mem64[t0 + cli * 8]
                            movi @a2, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_MAP | typ.RIGHT_TRANSFER
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                            if r1 ~= err.OK then
                                mem64[stack + frame.best_idx] = r1
                                addr @t0, cli_udp_ring_socks
                                t1:32 = mem32[t0 + cli * 4]
                                if t1:32 == 0 then
                                    a0 := cli
                                    invoke cli_udp_ring_teardown
                                end
                                a0 := cli
                                a1 := req_op
                                a2 := req_id
                                a3 = mem64[stack + frame.best_idx]
                                a4 = 0
                                a5 = 0
                                invoke ctl_send_resp
                                goto .msg_done
                            end
                            mem64[stack + frame.best_idx] = r0
                        end
                    end

                    // Allocate UdpSock slot (grows dynamically 64 -> 128 -> 256 -> 512 -> 1024)
                    invoke udp_sock_alloc
                    if r1 ~= err.OK then
                        idx := r1
                        a1 = mem64[stack + frame.best_idx]
                        if a1 ~= 0 then
                            a0 = sc.SYS_HANDLE_CLOSE
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                        t0 = mem64[stack + frame.tgt_id]
                        t0 &= pnet.NETD_UDP_FLAG_RING | pnet.NETD_UDP_FLAG_RING_ATTACHED
                        if t0 ~= 0 then
                            addr @t0, cli_udp_ring_socks
                            t1:32 = mem32[t0 + cli * 4]
                            if t1:32 == 0 then
                                a0 := cli
                                invoke cli_udp_ring_teardown
                            end
                        end
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 := idx
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    idx := r0

                    // Initialize allocated UdpSock
                    a0 := idx
                    invoke udp_sock_ptr
                    a0 := r0
                    a1 = tcp.UdpSock.SIZE
                    invoke tcp.zero_bytes
                    a0 := idx
                    invoke udp_sock_ptr
                    t0 = mem64[stack + frame.best_seq]
                    mem32[r0 + tcp.UdpSock.bind_ip] = t0:32
                    movi @t0, tcp.UDP_RX_NONE
                    mem32[r0 + tcp.UdpSock.rx_head] = t0:32
                    mem32[r0 + tcp.UdpSock.rx_tail] = t0:32
                    t0 = mem64[stack + frame.sk_s]
                    mem16[r0 + tcp.UdpSock.local_port] = t0
                    mem8[r0 + tcp.UdpSock.owner_cli] = cli

                    a1 = tcp.UDP_SOCK_FLAG_ACTIVE
                    t0 = mem64[stack + frame.tgt_id]
                    t1 := t0
                    t1 &= pnet.NETD_UDP_FLAG_RING | pnet.NETD_UDP_FLAG_RING_ATTACHED
                    if t1 ~= 0 then
                        a1 |= tcp.UDP_SOCK_FLAG_RING
                        addr @a2, cli_udp_ring_socks
                        t1:32 = mem32[a2 + cli * 4]
                        t1 += 1
                        mem32[a2 + cli * 4] = t1:32
                    end
                    t1 := t0
                    t1 &= pnet.NETD_UDP_FLAG_NONBLOCK
                    if t1 ~= 0 then
                        a1 |= tcp.UDP_SOCK_FLAG_NONBLOCK
                    end
                    mem8[r0 + tcp.UdpSock.flags] = a1

                    addr @t0, udp_sock_active_count
                    t1:32 = mem32[t0]
                    t1 += 1
                    mem32[t0] = t1:32
                    addr @t0, cli_udp_sock_used
                    t1:32 = mem32[t0 + cli * 4]
                    t1 += 1
                    mem32[t0 + cli * 4] = t1:32

                    invoke arm_net_chan_rx_poll

                    // aux0 = (bound_port << 32) | (idx + 1)
                    a4 = mem64[stack + frame.sk_s]
                    a4 <<= 32
                    t0 := idx
                    t0 += 1
                    a4 |= t0
                    a5 = mem64[stack + frame.best_idx]
                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.OK
                    invoke ctl_send_resp
                    if r0 ~= err.OK then
                        // Roll back newly allocated UdpSock (and ring refcount/teardown if ring mode) on send failure!
                        a0 := idx
                        a1 = 0
                        invoke udp_sock_close
                    end
                    goto .msg_done
                end

                // -- OP 11: NETD_OP_UDP_SENDTO(arg0=sock_id, ipv4_be=dst_ip, port=dst_port) + inline payload -> aux0=plen --
                if req_op == pnet.NETD_OP_UDP_SENDTO then
                    t0 := mlen
                    t0 -= pnet.NetReqHdr.SIZE
                    movi @t1, pnet.NETD_UDP_MAX_PAYLOAD
                    if t0 >u t1 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_RANGE
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    mem64[stack + frame.tgt_id] = t0        // plen

                    addr @t0, ctl_rx_buf
                    a1:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    a2:32 = mem32[t0 + pnet.NetReqHdr.ipv4_be]
                    a3 = mem16[t0 + pnet.NetReqHdr.port]
                    if a2:32 == 0 then
                        goto .usend_inval
                    end
                    if a3 == 0 then
                    .usend_inval:
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    mem64[stack + frame.best_idx] = a2      // dst_ip
                    mem64[stack + frame.best_seq] = a3      // dst_port

                    a0 := cli
                    invoke udp_sock_lookup_owned
                    if r1 ~= err.OK then
                        a3 := r1
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    a0 := r0
                    a1 = mem64[stack + frame.best_idx]
                    a2 = mem64[stack + frame.best_seq]
                    addr @a3, ctl_rx_buf
                    a3 += pnet.NetReqHdr.SIZE
                    a4 = mem64[stack + frame.tgt_id]
                    invoke udp_sock_send_dgram
                    if r0 ~= err.OK then
                        a3 := r0
                        a4 = 0
                    else
                        a3 = err.OK
                        a4 = mem64[stack + frame.tgt_id]
                    end

                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // -- OP 12: NETD_OP_UDP_RECVFROM(arg0=sock_id, flags: NONBLOCK) -> aux0=(src_port<<32)|src_ip + payload --
                if req_op == pnet.NETD_OP_UDP_RECVFROM then
                    addr @t0, ctl_rx_buf
                    a1:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    t1 = mem16[t0 + pnet.NetReqHdr.flags]
                    mem64[stack + frame.tgt_id] = t1        // req_flags

                    a0 := cli
                    invoke udp_sock_lookup_owned
                    if r1 ~= err.OK then
                        a3 := r1
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    mem64[stack + frame.sk_s] = r0

                    // Reject RECVFROM on ring-mode sockets immediately instead of parking forever!
                    t0 = mem8[r0 + tcp.UdpSock.flags]
                    t0 &= tcp.UDP_SOCK_FLAG_RING
                    if t0 ~= 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_INVAL
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Check if RX FIFO has a queued datagram
                    idx:32 = mem32[r0 + tcp.UdpSock.rx_head]
                    movi @t1, tcp.UDP_RX_NONE
                    if idx:32 ~= t1:32 then
                        a0 := idx
                        invoke udp_rx_ptr
                        mem64[stack + frame.best_idx] = r0  // nd ptr
                        t0:32 = mem32[r0 + tcp.UdpRxNode.next_idx]
                        a1 = mem64[stack + frame.sk_s]
                        mem32[a1 + tcp.UdpSock.rx_head] = t0:32
                        movi @t1, tcp.UDP_RX_NONE
                        if t0:32 == t1:32 then
                            mem32[a1 + tcp.UdpSock.rx_tail] = t1:32
                        end
                        t0:32 = mem32[a1 + tcp.UdpSock.rx_queued]
                        if t0:32 >u 0 then
                            t0 -= 1
                            mem32[a1 + tcp.UdpSock.rx_queued] = t0:32
                        end

                        a2 = mem16[r0 + tcp.UdpRxNode.src_port]
                        a2 <<= 32
                        t0:32 = mem32[r0 + tcp.UdpRxNode.src_ip_be]
                        a2 |= t0
                        a3 := r0
                        a3 += tcp.UdpRxNode.payload
                        a4 = mem16[r0 + tcp.UdpRxNode.pay_len]
                        a0 := cli
                        a1 := req_id
                        invoke ctl_send_udp_rx_resp

                        a0 := idx
                        invoke udp_rx_free
                        goto .msg_done
                    end

                    // RX queue empty: check NONBLOCK flag (request or socket default)
                    t0 = mem64[stack + frame.tgt_id]
                    t0 &= pnet.NETD_UDP_FLAG_NONBLOCK
                    if t0 ~= 0 then
                        goto .urecv_again
                    end
                    t0 = mem64[stack + frame.sk_s]
                    t1 = mem8[t0 + tcp.UdpSock.flags]
                    t1 &= tcp.UDP_SOCK_FLAG_NONBLOCK
                    if t1 ~= 0 then
                    .urecv_again:
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_AGAIN
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    // Blocking RECVFROM: park 1 async waiter (reject duplicate waiter with ERR_BUSY)
                    t1 = mem8[t0 + tcp.UdpSock.recv_waiting]
                    if t1 ~= 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_BUSY
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end
                    t1 = 1
                    mem8[t0 + tcp.UdpSock.recv_waiting] = t1
                    mem32[t0 + tcp.UdpSock.recv_req_id] = req_id:32
                    goto .msg_done
                end

                // -- OP 13: NETD_OP_UDP_CLOSE(arg0=sock_id) --
                if req_op == pnet.NETD_OP_UDP_CLOSE then
                    addr @t0, ctl_rx_buf
                    a1:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    mem64[stack + frame.tgt_id] = a1        // sock_id
                    a0 := cli
                    invoke udp_sock_lookup_owned
                    if r1 ~= err.OK then
                        a3 := r1
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    a0 = mem64[stack + frame.tgt_id]
                    a0 -= 1
                    a1 = 1
                    invoke udp_sock_close

                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.OK
                    a4 = mem64[stack + frame.tgt_id]
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // -- OP 14: NETD_OP_UDP_KICK(arg0=sock_id or 0 for all client ring sockets) -> aux0=drained_count --
                if req_op == pnet.NETD_OP_UDP_KICK then
                    addr @t0, cli_udp_ring_va
                    t1 = mem64[t0 + cli * 8]
                    if t1 == 0 then
                        a0 := cli
                        a1 := req_op
                        a2 := req_id
                        a3 = err.ERR_NOT_FOUND
                        a4 = 0
                        a5 = 0
                        invoke ctl_send_resp
                        goto .msg_done
                    end

                    addr @t0, ctl_rx_buf
                    a1:32 = mem32[t0 + pnet.NetReqHdr.arg0]
                    if a1 ~= 0 then
                        a0 := cli
                        invoke udp_sock_lookup_owned
                        if r1 ~= err.OK then
                            a3 := r1
                            a0 := cli
                            a1 := req_op
                            a2 := req_id
                            a4 = 0
                            a5 = 0
                            invoke ctl_send_resp
                            goto .msg_done
                        end
                    end

                    a0 := cli
                    invoke udp_ring_drain_tx
                    a4 := r0
                    a0 := cli
                    a1 := req_op
                    a2 := req_id
                    a3 = err.OK
                    a5 = 0
                    invoke ctl_send_resp
                    goto .msg_done
                end

                // Unknown op
                a0 := cli
                a1 := req_op
                a2 := req_id
                a3 = err.ERR_UNSUPPORTED
                a4 = 0
                a5 = 0
                invoke ctl_send_resp
            .msg_done:
            end
            ret
        end

    // handle_ctl_event(arg0=cli, arg1=ev_sig) — handles SIG_PEER_CLOSED & drains ALL queued messages until ERR_AGAIN!
    align 4
    handle_ctl_event:
        do
            let cli @ abi.s0, ev_sig @ abi.s1, mbytes @ abi.s2, mhcnt @ abi.s3, hi @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cli = a0
                ev_sig = a1

                a0 := cli
                invoke cli_is_active
                if r0 == 0 then
                    goto .ev_done
                end

                t0 = ev_sig
                t0 &= ipc.SIG_PEER_CLOSED
                if t0 ~= 0 then
                    a0 := cli
                    invoke cli_on_peer_closed
                    goto .ev_done
                end

            .drain_loop:
                a0 := cli
                invoke cli_is_active
                if r0 == 0 then
                    goto .ev_done
                end

                addr @a2, chan_desc
                addr @t0, ctl_rx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                addr @t0, ctl_rx_hnd
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t0
                movi @t1, 4096
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 8
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 := cli
                invoke cli_handle
                a1 := r0
                a0 = sc.SYS_CHAN_RECV
                addr @a2, chan_desc
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    t0 = err.ERR_PEER_CLOSED
                    if r1 == t0 then
                        a0 := cli
                        invoke cli_on_peer_closed
                    end
                    goto .ev_done
                end

                // Unpack bytes_len (low 32) and handles_count (high 32)
                mbytes := r0
                movi @t0, 0xffffffff
                mbytes &= t0
                mhcnt := r0
                mhcnt >>= 32

                // Close any unexpected handles received on control channel!
                hi = 0
                while hi <u mhcnt do
                    addr @t0, ctl_rx_hnd
                    a1 = mem64[t0 + hi * 8]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        invoke usys.u_syscall5
                    end
                    hi += 1
                end

                a0 := cli
                a1 := mbytes
                invoke handle_ctl_msg
                goto .drain_loop
            .ev_done:
            end
            ret
        end

    // =========================================================================
    // Live Handover Protocol Helpers (Wave 5A-1, H_NETD_HANDOVER Slot 6)
    // =========================================================================

    // ho_fill_grant(arg0=slot_idx_0_to_7, arg1=src_handle, arg2=rights_mask)
    align 4
    ho_fill_grant:
        do
            let idx @ abi.arg0, sh @ abi.arg1, rm @ abi.arg2
            let t0 @ abi.t0, t1 @ abi.t1
            t0 := idx
            movi @t1, st.HandleGrant.SIZE
            t0 *= t1
            addr @t1, ho_tx_grants
            t0 += t1
            mem64[t0 + st.HandleGrant.src_handle] = sh
            t1 = 0
            mem32[t0 + st.HandleGrant.dst_slot] = t1:32
            mem32[t0 + st.HandleGrant.rights_mask] = rm:32
            t1 = st.GRANT_MOVE
            mem32[t0 + st.HandleGrant.flags] = t1:32
            t1 = 0
            mem32[t0 + st.HandleGrant.pad] = t1:32
            ret
        end

    // ho_send_msg(arg0=op, arg1=flags, arg2=epoch, arg3=aux, arg4=grants_ptr, arg5=grants_len) -> ret0=err
    align 4
    ho_send_msg:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, ho_ctl_h
                t1 = mem64[t0]
                if t1 == 0 then
                    r0 = err.ERR_BAD_HANDLE
                    goto .hsm_done
                end

                addr @t0, ho_tx_buf
                movi @t1, handover.HANDOVER_MAGIC
                mem32[t0 + handover.HandoverControlMsg.magic] = t1:32
                t1 = handover.HANDOVER_VER_MAJOR
                mem16[t0 + handover.HandoverControlMsg.ver_major] = t1
                t1 = handover.HANDOVER_VER_MINOR
                mem16[t0 + handover.HandoverControlMsg.ver_minor] = t1
                mem32[t0 + handover.HandoverControlMsg.op] = a0:32
                mem32[t0 + handover.HandoverControlMsg.flags] = a1:32
                mem64[t0 + handover.HandoverControlMsg.epoch] = a2
                mem64[t0 + handover.HandoverControlMsg.aux] = a3

                addr @a2, chan_desc
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = a4
                t1 = handover.HandoverControlMsg.SIZE
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = a5:32
                t1 = 0
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                addr @t0, ho_ctl_h
                a1 = mem64[t0]
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                r0 := r1
            .hsm_done:
            end
            ret
        end

    // ho_recv_one() -> (ret0 = bytes_len | (handles_cnt << 32), ret1 = err)
    align 4
    ho_recv_one:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @a2, chan_desc
                addr @t0, ho_rx_buf
                mem64[a2 + ipc.ChanMsgDesc.bytes_ptr] = t0
                addr @t0, ho_rx_hnd
                mem64[a2 + ipc.ChanMsgDesc.handles_ptr] = t0
                t1 = 64
                mem32[a2 + ipc.ChanMsgDesc.bytes_len] = t1:32
                t1 = 8
                mem32[a2 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a2 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a2 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_RECV
                addr @t0, ho_ctl_h
                a1 = mem64[t0]
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // ho_close_rx_handles(arg0=start_idx, arg1=count)
    align 4
    ho_close_rx_handles:
        do
            let idx @ abi.s0, cnt @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
                idx = a0
                cnt = a1
                while idx <u cnt do
                    addr @t0, ho_rx_hnd
                    a1 = mem64[t0 + idx * 8]
                    if a1 ~= 0 then
                        a0 = 0
                        mem64[t0 + idx * 8] = a0
                        a0 = sc.SYS_HANDLE_CLOSE
                        invoke usys.u_syscall5
                    end
                    idx += 1
                end
            end
            ret
        end

    // ho_close_sock_hnds(arg0=start_idx, arg1=count)
    align 4
    ho_close_sock_hnds:
        do
            let idx @ abi.s0, cnt @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, align 16
                idx = a0
                cnt = a1
                while idx <u cnt do
                    addr @t0, ho_sock_hnds
                    a1 = mem64[t0 + idx * 8]
                    if a1 ~= 0 then
                        a0 = 0
                        mem64[t0 + idx * 8] = a0
                        a0 = sc.SYS_HANDLE_CLOSE
                        invoke usys.u_syscall5
                    end
                    idx += 1
                end
            end
            ret
        end

    // ho_validate_ctl_msg(arg0=mbytes) -> ret0 = 1 if valid HandoverControlMsg v1 in ho_rx_buf, else 0
    align 4
    ho_validate_ctl_msg:
        do
            let mbytes @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if mbytes <u handover.HandoverControlMsg.SIZE then
                r0 = 0
                ret
            end
            addr @t0, ho_rx_buf
            t1:32 = mem32[t0 + handover.HandoverControlMsg.magic]
            movi @r0, handover.HANDOVER_MAGIC
            if t1:32 ~= r0:32 then
                r0 = 0
                ret
            end
            t1 = mem16[t0 + handover.HandoverControlMsg.ver_major]
            if t1 ~= handover.HANDOVER_VER_MAJOR then
                r0 = 0
                ret
            end
            r0 = 1
            ret
        end

    // ho_probe_escrowed_cli(arg0=cli_idx, arg1=handle) — probes pre-wired escrowed slot via SYS_HANDLE_INSPECT & binds if OBJ_CHANNEL_END
    align 4
    ho_probe_escrowed_cli:
        do
            let cli @ abi.s0, h @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                cli := a0
                h := a1

                t1 = 0
                addr @t0, cli_handles
                mem64[t0 + cli * 8] = t1
                addr @t0, cli_flags
                mem8[t0 + cli] = t1
                addr @t0, cli_sock_quota
                mem8[t0 + cli] = t1

                a0 = sc.SYS_HANDLE_INSPECT
                a1 := h
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .pec_done
                end
                t0 := r0
                t0 &= 0xffff
                if t0 ~= typ.OBJ_CHANNEL_END then
                    goto .pec_done
                end

                a0 = sc.SYS_PORT_BIND
                addr @t0, port_h
                a1 = mem64[t0]
                a2 := h
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                movi @a4, KEY_CTL_BASE
                a4 += cli
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    addr @t0, cli_handles
                    mem64[t0 + cli * 8] = h
                    t1 = CLI_FLAG_ACTIVE | CLI_FLAG_CAN_MINT | CLI_FLAG_ESCROWED | CLI_FLAG_CAN_LISTEN
                    addr @t0, cli_flags
                    mem8[t0 + cli] = t1
                    t1 = CLI_SYS_SOCK_QUOTA
                    addr @t0, cli_sock_quota
                    mem8[t0 + cli] = t1
                end
            .pec_done:
            end
            ret
        end

    // ho_bind_client_handles(arg0=probe_ctl_slots)
    // If probe_ctl_slots != 0, probes/binds escrowed CTL0/CTL1/CTL2 (Slots 4/5/7) and binds active dynamic clients 3..15.
    // Otherwise re-binds all active clients 0..15. Always binds active established TCP sockets!
    align 4
    ho_bind_client_handles:
        do
            let probe @ abi.s0, idx @ abi.s1, sk @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                probe = a0

                if probe ~= 0 then
                    a0 = 0
                    movi @a1, pcon.H_NETD_CTL0
                    invoke ho_probe_escrowed_cli

                    a0 = 1
                    movi @a1, pcon.H_NETD_CTL1
                    invoke ho_probe_escrowed_cli

                    a0 = 2
                    movi @a1, H_NETD_CTL2
                    invoke ho_probe_escrowed_cli

                    idx = NET_DYN_CLI_FIRST
                else
                    idx = 0
                end

                while idx <u MAX_NET_CLIENTS do
                    a0 := idx
                    invoke cli_is_active
                    if r0 ~= 0 then
                        a0 := idx
                        invoke cli_handle
                        a2 := r0
                        a0 = sc.SYS_PORT_BIND
                        addr @t0, port_h
                        a1 = mem64[t0]
                        a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                        movi @a4, KEY_CTL_BASE
                        a4 += idx
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    idx += 1
                end

                // Bind all active established TCP socket ByteStreams (client_h == 0 && stream_h != 0)
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    sk := r0
                    t0:32 = mem32[sk + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        t0 = mem64[sk + tcp.TcpSock.stream_h]
                        t1 = mem64[sk + tcp.TcpSock.client_h]
                        if t0 ~= 0 then
                            if t1 == 0 then
                                a0 = sc.SYS_PORT_BIND
                                addr @t1, port_h
                                a1 = mem64[t1]
                                a2 := t0
                                a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                                movi @a4, KEY_SOCK_BASE
                                a4 += idx
                                a5 = 0
                                invoke usys.u_syscall5
                            end
                        end
                    end
                    idx += 1
                end
            end
            ret
        end

    // ho_unbind_client_handles() — unbinds all active clients 0..15 and active TcpSock.stream_h using PORT_BIND_UNBIND
    align 4
    ho_unbind_client_handles:
        do
            let idx @ abi.s0, sk @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                idx = 0
                while idx <u MAX_NET_CLIENTS do
                    a0 := idx
                    invoke cli_is_active
                    if r0 ~= 0 then
                        a0 := idx
                        invoke cli_handle
                        a2 := r0
                        a0 = sc.SYS_PORT_BIND
                        addr @t0, port_h
                        a1 = mem64[t0]
                        a3 = 0
                        movi @a4, KEY_CTL_BASE
                        a4 += idx
                        a5 = ipc.PORT_BIND_UNBIND
                        invoke usys.u_syscall5
                    end
                    idx += 1
                end

                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    sk := r0
                    t0:32 = mem32[sk + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        t0 = mem64[sk + tcp.TcpSock.stream_h]
                        t1 = mem64[sk + tcp.TcpSock.client_h]
                        if t0 ~= 0 then
                            if t1 == 0 then
                                a0 = sc.SYS_PORT_BIND
                                addr @t1, port_h
                                a1 = mem64[t1]
                                a2 := t0
                                a3 = 0
                                movi @a4, KEY_SOCK_BASE
                                a4 += idx
                                a5 = ipc.PORT_BIND_UNBIND
                                invoke usys.u_syscall5
                            end
                        end
                    end
                    idx += 1
                end
            end
            ret
        end

    // ho_rearm_tick_if_deadlines() — re-arms 50 ms tick timer if any TCP socket or UDP slot has a pending deadline
    align 4
    ho_rearm_tick_if_deadlines:
        do
            let idx @ abi.s0
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, abi.s0, align 16
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    t0:32 = mem32[r0 + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        t0 = mem64[r0 + tcp.TcpSock.deadline_ns]
                        if t0 ~= 0 then
                            invoke arm_tick_if_needed
                            goto .hrt_done
                        end
                    end
                    idx += 1
                end
                idx = 0
                while idx <u UDP_MAX_SLOTS do
                    a0 := idx
                    invoke udp_slot_ptr
                    t0 = mem8[r0 + UdpSlot.op]
                    if t0 ~= 0 then
                        t0 = mem64[r0 + UdpSlot.deadline_ns]
                        if t0 ~= 0 then
                            invoke arm_tick_if_needed
                            goto .hrt_done
                        end
                    end
                    idx += 1
                end
            .hrt_done:
                addr @t0, dhcp_state
                t0:32 = mem32[t0]
                if t0:32 == DHCP_STATE_DISCOVERING then
                    goto .hrt_chk_dhcp
                end
                if t0:32 == DHCP_STATE_REQUESTING then
                .hrt_chk_dhcp:
                    addr @t0, dhcp_timer_req
                    t0 = mem64[t0]
                    if t0 == 0 then
                        movi @a0, DHCP_RETRY_NS
                        invoke dhcp_arm_timer
                    end
                end
                addr @t0, net_is_channel
                t0:32 = mem32[t0]
                if t0:32 ~= 0 then
                    invoke has_active_net_io
                    if r0 ~= 0 then
                        invoke arm_net_chan_rx_poll
                    end
                end
            end
            ret
        end

    // ho_retire_and_exit() — closes all handles cleanly (NO RST, NO STREAM_ABORT) and exits 0!
    align 4
    ho_retire_and_exit:
        do
            let idx @ abi.s0, sk @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    sk := r0
                    t0 = mem64[sk + tcp.TcpSock.stream_h]
                    if t0 ~= 0 then
                        t1 = 0
                        mem64[sk + tcp.TcpSock.stream_h] = t1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := t0
                        a2 = 0
                        invoke usys.u_syscall5
                    end
                    t0 = mem64[sk + tcp.TcpSock.client_h]
                    if t0 ~= 0 then
                        t1 = 0
                        mem64[sk + tcp.TcpSock.client_h] = t1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := t0
                        a2 = 0
                        invoke usys.u_syscall5
                    end
                    idx += 1
                end

                idx = 0
                while idx <u MAX_NET_CLIENTS do
                    // Notify client of live handover retire via NETD_UDP_RING_F_CLOSED before unmapping
                    addr @t0, cli_udp_ring_va
                    a1 = mem64[t0 + idx * 8]
                    if a1 ~= 0 then
                        t1:32 = mem32[a1 + pnet.NetUdpRingHdr.flags]
                        t1 |= pnet.NETD_UDP_RING_F_CLOSED
                        if_arch x86
                            sfence
                        elseif_arch aarch64
                            dmb ish
                        end
                        mem32[a1 + pnet.NetUdpRingHdr.flags] = t1:32
                        a0 := idx
                        invoke cli_udp_ring_teardown
                    end
                    addr @t0, cli_handles
                    a1 = mem64[t0 + idx * 8]
                    if a1 ~= 0 then
                        t1 = 0
                        mem64[t0 + idx * 8] = t1
                        addr @t0, cli_flags
                        mem8[t0 + idx] = t1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        invoke usys.u_syscall5
                    end
                    idx += 1
                end
                addr @t0, udp_sock_va
                a2 = mem64[t0]
                if a2 ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    addr @t0, udp_sock_map_sz
                    a3 = mem64[t0]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, udp_sock_vmo_h
                a1 = mem64[t0]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, udp_rx_va
                a2 = mem64[t0]
                if a2 ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    addr @t0, udp_rx_map_sz
                    a3 = mem64[t0]
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, udp_rx_vmo_h
                a1 = mem64[t0]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, ho_ctl_h
                t1 = mem64[t0]
                if t1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t1
                    a2 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, log_stream_h
                t1 = mem64[t0]
                if t1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t1
                    a2 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, dma_h
                t1 = mem64[t0]
                if t1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t1
                    a2 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, net_chan_port_h
                t1 = mem64[t0]
                if t1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t1
                    a2 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, port_h
                t1 = mem64[t0]
                if t1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t1
                    a2 = 0
                    invoke usys.u_syscall5
                end

                a0 = sc.SYS_PROC_EXIT
                a1 = 0
                a2 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // ho_handle_prepare(arg0=req_epoch) — quiesces, checkpoints to sealed RO HandoverBlob, waits for RESUME_LOCAL or RETIRE
    align 4
    ho_handle_prepare:
        do
            let ep @ abi.s0, blob_h @ abi.s1, blob_va @ abi.s2, idx @ abi.s3, cnt @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(arp_cnt: u64, tcp_cnt: u64, sh_cnt: u64, tot_b: u64, fail_e: u64, sent_h: u64, dst_p: u64, sk_p: u64, ev_sig: u64, dyn_mask: u64), align 16
                ep = a0
                blob_h = 0
                blob_va = 0
                t0 = 0
                mem64[stack + frame.arp_cnt] = t0
                mem64[stack + frame.tcp_cnt] = t0
                mem64[stack + frame.sh_cnt] = t0
                mem64[stack + frame.tot_b] = t0
                mem64[stack + frame.fail_e] = t0
                mem64[stack + frame.dyn_mask] = t0

                // Clear quiesced RX completion tracker
                addr @a0, ho_quiesced_rx
                a1 = 8
                invoke mem.zero

                // 1. Unbind CTL0, CTL1, and active TcpSock.stream_h from port_h (client msgs stay buffered in kernel!)
                invoke ho_unbind_client_handles

                // 2. Allocate 4 KiB VmObj & map RW for HandoverBlob
                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, H_SELF_JOB
                movi @a2, HO_BLOB_VMO_SZ
                a3 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_e] = r1
                    goto .prep_fail
                end
                blob_h := r0

                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := blob_h
                a3 = 0
                movi @a4, HO_BLOB_VMO_SZ
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_e] = r1
                    goto .prep_fail
                end
                blob_va := r0

                a0 := blob_va
                movi @a1, HO_BLOB_VMO_SZ
                invoke mem.zero

                // 3. Copy active ArpEntry records (ip_nbo != 0) starting at blob_va + 80
                t0 = blob_va
                t0 += handover.HandoverBlobHeader.SIZE + handover.NetHandoverHeader.SIZE
                mem64[stack + frame.dst_p] = t0
                cnt = 0
                idx = 0
                while idx <u tcp.ARP_CAP do
                    a0 := idx
                    movi @t1, tcp.ArpEntry.SIZE
                    a0 *= t1
                    addr @t0, arp_tbl
                    a0 += t0
                    t1:32 = mem32[a0 + tcp.ArpEntry.ip_nbo]
                    if t1:32 ~= 0 then
                        a1 := a0
                        a0 = mem64[stack + frame.dst_p]
                        a2 = tcp.ArpEntry.SIZE
                        invoke mem.copy
                        t0 = mem64[stack + frame.dst_p]
                        t0 += tcp.ArpEntry.SIZE
                        mem64[stack + frame.dst_p] = t0
                        cnt += 1
                    end
                    idx += 1
                end
                mem64[stack + frame.arp_cnt] = cnt

                // 4. Copy active TcpSock records (Closed < state <= CloseWait) & dup live ByteStream handles (preserving local copies for RESUME_LOCAL!)
                cnt = 0
                idx = 0
                while idx <u tcp.TCP_MAX_SOCKS do
                    a0 := idx
                    invoke sock_ptr
                    mem64[stack + frame.sk_p] = r0
                    t0:32 = mem32[r0 + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        if t0:32 <=u tcp.TcpState__CloseWait then
                            a1 := r0
                            a0 = mem64[stack + frame.dst_p]
                            movi @a2, tcp.TcpSock.SIZE
                            invoke mem.copy

                            // Replace process-local handles in serialized blob with 0/1 presence markers and dup live handles!
                            t0 = mem64[stack + frame.dst_p]
                            t1 = 0
                            mem64[t0 + tcp.TcpSock.stream_h] = t1
                            mem64[t0 + tcp.TcpSock.client_h] = t1

                            a1 = mem64[stack + frame.sk_p]
                            a1 = mem64[a1 + tcp.TcpSock.stream_h]
                            if a1 ~= 0 then
                                a0 = sc.SYS_HANDLE_DUP
                                movi @a2, typ.RIGHT_ALL
                                a3 = 0
                                a4 = 0
                                a5 = 0
                                invoke usys.u_syscall5
                                if r1 ~= err.OK then
                                    mem64[stack + frame.fail_e] = r1
                                    goto .prep_fail
                                end
                                t0 = mem64[stack + frame.sh_cnt]
                                addr @t1, ho_sock_hnds
                                mem64[t1 + t0 * 8] = r0
                                t0 += 1
                                mem64[stack + frame.sh_cnt] = t0
                                t0 = mem64[stack + frame.dst_p]
                                t1 = 1
                                mem64[t0 + tcp.TcpSock.stream_h] = t1
                            end

                            a1 = mem64[stack + frame.sk_p]
                            a1 = mem64[a1 + tcp.TcpSock.client_h]
                            if a1 ~= 0 then
                                a0 = sc.SYS_HANDLE_DUP
                                movi @a2, typ.RIGHT_ALL
                                a3 = 0
                                a4 = 0
                                a5 = 0
                                invoke usys.u_syscall5
                                if r1 ~= err.OK then
                                    mem64[stack + frame.fail_e] = r1
                                    goto .prep_fail
                                end
                                t0 = mem64[stack + frame.sh_cnt]
                                addr @t1, ho_sock_hnds
                                mem64[t1 + t0 * 8] = r0
                                t0 += 1
                                mem64[stack + frame.sh_cnt] = t0
                                t0 = mem64[stack + frame.dst_p]
                                t1 = 1
                                mem64[t0 + tcp.TcpSock.client_h] = t1
                            end

                            t0 = mem64[stack + frame.dst_p]
                            t0 += tcp.TcpSock.SIZE
                            mem64[stack + frame.dst_p] = t0
                            cnt += 1
                        end
                    end
                    idx += 1
                end
                mem64[stack + frame.tcp_cnt] = cnt

                // 4b. Append cli_sock_quota[3..15] (13 B) & dup active dynamic client ChannelEnds (cli = 3..15)
                a0 = mem64[stack + frame.dst_p]
                addr @a1, cli_sock_quota
                a1 += NET_DYN_CLI_FIRST
                a2 = NET_DYN_CLI_COUNT
                invoke mem.copy
                t0 = mem64[stack + frame.dst_p]
                t0 += NET_DYN_CLI_COUNT
                mem64[stack + frame.dst_p] = t0

                idx = NET_DYN_CLI_FIRST
                while idx <u MAX_NET_CLIENTS do
                    a0 := idx
                    invoke cli_is_active
                    if r0 ~= 0 then
                        a0 := idx
                        invoke cli_handle
                        a1 := r0
                        a0 = sc.SYS_HANDLE_DUP
                        movi @a2, typ.RIGHT_ALL
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 ~= err.OK then
                            mem64[stack + frame.fail_e] = r1
                            goto .prep_fail
                        end
                        t0 = mem64[stack + frame.sh_cnt]
                        addr @t1, ho_sock_hnds
                        mem64[t1 + t0 * 8] = r0
                        t0 += 1
                        mem64[stack + frame.sh_cnt] = t0

                        t0 = 1
                        if_arch x86
                            mov ecx, @idx:32
                            shl @t0, cl
                        elseif_arch aarch64
                            lsl @t0, @t0, @idx
                        end
                        t1 = mem64[stack + frame.dyn_mask]
                        t1 |= t0
                        mem64[stack + frame.dyn_mask] = t1
                    end
                    idx += 1
                end

                // 5. Populate NetHandoverHeader at blob_va + 48
                t0 = blob_va
                t0 += handover.HandoverBlobHeader.SIZE
                addr @a0, cfg_local_ip
                t1:32 = mem32[a0]
                mem32[t0 + handover.NetHandoverHeader.local_ip] = t1:32
                addr @a0, cfg_gw_ip
                t1:32 = mem32[a0]
                mem32[t0 + handover.NetHandoverHeader.gw_ip] = t1:32
                addr @a0, cfg_mask_ip
                t1:32 = mem32[a0]
                mem32[t0 + handover.NetHandoverHeader.mask_ip] = t1:32
                addr @a0, cfg_dns_ip
                t1:32 = mem32[a0]
                mem32[t0 + handover.NetHandoverHeader.dns_ip] = t1:32
                addr @a0, ip_id_ctr
                t1:32 = mem32[a0]
                mem32[t0 + handover.NetHandoverHeader.ip_id_ctr] = t1:32
                addr @a0, ephem_port
                t1:32 = mem32[a0]
                mem32[t0 + handover.NetHandoverHeader.ephem_port] = t1:32
                addr @a0, isn_ctr
                t1:32 = mem32[a0]
                mem32[t0 + handover.NetHandoverHeader.isn_ctr] = t1:32
                t1 = mem64[stack + frame.arp_cnt]
                mem16[t0 + handover.NetHandoverHeader.arp_count] = t1
                t1 = mem64[stack + frame.tcp_cnt]
                mem16[t0 + handover.NetHandoverHeader.tcp_count] = t1

                // 6. Populate HandoverBlobHeader at blob_va + 0 & finalize CRC32C
                t0 = mem64[stack + frame.dst_p]
                t0 -= blob_va                           // total_bytes = 48 + payload_bytes
                mem64[stack + frame.tot_b] = t0
                t1 := t0
                t1 -= handover.HandoverBlobHeader.SIZE  // payload_bytes

                movi @a0, handover.HANDOVER_BLOB_MAGIC
                mem32[blob_va + handover.HandoverBlobHeader.magic] = a0:32
                a0 = handover.HO_SVC_NETWORK
                mem16[blob_va + handover.HandoverBlobHeader.service_kind] = a0
                a0 = handover.HANDOVER_VER_MAJOR
                mem16[blob_va + handover.HandoverBlobHeader.ver_major] = a0
                a0 = handover.HANDOVER_VER_MINOR
                mem16[blob_va + handover.HandoverBlobHeader.ver_minor] = a0
                a0 = mem64[stack + frame.dyn_mask]
                mem16[blob_va + handover.HandoverBlobHeader.flags] = a0
                a0 = 0
                mem32[blob_va + handover.HandoverBlobHeader._pad] = a0:32
                mem64[blob_va + handover.HandoverBlobHeader.epoch] = ep
                mem64[blob_va + handover.HandoverBlobHeader.payload_bytes] = t1
                a1 = mem64[stack + frame.arp_cnt]
                a2 = mem64[stack + frame.tcp_cnt]
                a1 += a2
                mem32[blob_va + handover.HandoverBlobHeader.entry_count] = a1:32
                mem32[blob_va + handover.HandoverBlobHeader.crc32c] = a0:32
                mem64[blob_va + handover.HandoverBlobHeader.reserved] = a0

                a0 := blob_va
                movi @a1, HO_BLOB_VMO_SZ
                invoke handover.finalize_blob_header
                if r0 ~= err.OK then
                    mem64[stack + frame.fail_e] = r0
                    goto .prep_fail
                end

                // 7. Unmap RW BEFORE sealing RO (kernel requires write_maps == 0!)
                a0 = sc.SYS_VM_UNMAP
                movi @a1, H_SELF_SPACE
                a2 := blob_va
                movi @a3, HO_BLOB_VMO_SZ
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                blob_va = 0

                a0 = sc.SYS_VMOBJ_SEAL_EXEC
                a1 := blob_h
                a2 = mm.VMO_SEAL_FLAG_READ_ONLY
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.fail_e] = r1
                    goto .prep_fail
                end

                // 8. Send primary HO_OP_CHECKPOINT_OK carrying sealed RO HandoverBlob + up to 7 duped socket handles
                a0 = 0
                a1 := blob_h
                movi @a2, typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_TRANSFER
                invoke ho_fill_grant

                cnt = mem64[stack + frame.sh_cnt]
                if cnt >u 7 then
                    cnt = 7
                end
                idx = 0
                while idx <u cnt do
                    a0 = idx
                    a0 += 1
                    addr @t0, ho_sock_hnds
                    a1 = mem64[t0 + idx * 8]
                    movi @a2, typ.RIGHT_ALL
                    invoke ho_fill_grant
                    idx += 1
                end

                a0 = handover.HO_OP_CHECKPOINT_OK
                a1 = mem64[stack + frame.sh_cnt]
                a2 := ep
                a3 = mem64[stack + frame.tot_b]
                addr @a4, ho_tx_grants
                a5 = cnt
                a5 += 1
                invoke ho_send_msg
                if r0 ~= err.OK then
                    mem64[stack + frame.fail_e] = r0
                    goto .prep_fail
                end

                // Primary send succeeded (blob_h + first `cnt` duped handles moved cleanly!)
                blob_h = 0
                mem64[stack + frame.sent_h] = cnt

                // 9. Send companion HO_OP_CHECKPOINT_OK batches if sock_h_cnt > 7 (up to 8 handles per message)
            .prep_batch_loop:
                t0 = mem64[stack + frame.sent_h]
                t1 = mem64[stack + frame.sh_cnt]
                if t0 <u t1 then
                    cnt = t1
                    cnt -= t0
                    if cnt >u 8 then
                        cnt = 8
                    end
                    idx = 0
                    while idx <u cnt do
                        a0 := idx
                        t1 = mem64[stack + frame.sent_h]
                        t1 += idx
                        addr @a2, ho_sock_hnds
                        a1 = mem64[a2 + t1 * 8]
                        movi @a2, typ.RIGHT_ALL
                        invoke ho_fill_grant
                        idx += 1
                    end
                    a0 = handover.HO_OP_CHECKPOINT_OK
                    a1 = mem64[stack + frame.sh_cnt]
                    a2 := ep
                    a3 = mem64[stack + frame.sent_h]
                    addr @a4, ho_tx_grants
                    a5 := cnt
                    invoke ho_send_msg
                    if r0 ~= err.OK then
                        a0 = mem64[stack + frame.sent_h]
                        a1 = mem64[stack + frame.sh_cnt]
                        invoke ho_close_sock_hnds
                        a0 = 0
                        invoke ho_bind_client_handles
                        goto .prep_done
                    end
                    t0 = mem64[stack + frame.sent_h]
                    t0 += cnt
                    mem64[stack + frame.sent_h] = t0
                    goto .prep_batch_loop
                end

                // 10. Quiesced wait: drain any already-queued reply, else block on port_h for HO_OP_RESUME_LOCAL / HO_OP_RETIRE!
                t0 = 0
                mem64[stack + frame.ev_sig] = t0
                goto .prep_drain

            .prep_wait:
                a0 = sc.SYS_PORT_WAIT
                addr @t0, port_h
                a1 = mem64[t0]
                addr @a2, ev_buf
                a3 = 1
                a4 = 0
                invoke usys.u_syscall5

                addr @t0, ev_buf
                t1 = mem64[t0 + ipc.PortEvent.user_key]

                // Track any in-flight RX DMA completions without reposting during quiesce!
                if t1 >=u KEY_RX then
                    if t1 <u (KEY_RX + 7) then
                        idx := t1
                        idx -= KEY_RX
                        addr @t0, ho_quiesced_rx
                        t1 = 1
                        mem8[t0 + idx] = t1
                        goto .prep_wait
                    end
                end
                movi @t0, KEY_TICK
                if t1 == t0 then
                    addr @t0, timer_armed
                    t1 = 0
                    mem32[t0] = t1:32
                    goto .prep_wait
                end
                movi @t0, KEY_NET_CHAN_RX_POLL
                if t1 == t0 then
                    addr @t0, net_chan_poll_armed
                    t1 = 0
                    mem32[t0] = t1:32
                    goto .prep_wait
                end
                movi @t0, KEY_DHCP_TIMER
                if t1 == t0 then
                    addr @t0, ev_buf
                    a0 = mem64[t0 + ipc.PortEvent.req_id]
                    addr @t1, dhcp_timer_req
                    a1 = mem64[t1]
                    if a0 == a1 then
                        a2 = 0
                        mem64[t1] = a2
                    end
                    goto .prep_wait
                end
                movi @t0, KEY_HANDOVER
                if t1 ~= t0 then
                    goto .prep_wait
                end

                addr @t0, ev_buf
                t1 = mem64[t0 + ipc.PortEvent.result0]
                mem64[stack + frame.ev_sig] = t1

            .prep_drain:
                invoke ho_recv_one
                if r1 ~= err.OK then
                    t0 = err.ERR_AGAIN
                    if r1 == t0 then
                        t0 = mem64[stack + frame.ev_sig]
                        t0 &= ipc.SIG_PEER_CLOSED
                        if t0 ~= 0 then
                            invoke ho_retire_and_exit
                        end
                        goto .prep_wait
                    end
                    // ERR_PEER_CLOSED or fatal error -> clean retire!
                    invoke ho_retire_and_exit
                end

                idx := r0
                movi @t0, 0xffffffff
                idx &= t0                               // mbytes
                cnt := r0
                cnt >>= 32                              // mhcnt
                a0 = 0
                a1 := cnt
                invoke ho_close_rx_handles

                a0 := idx
                invoke ho_validate_ctl_msg
                if r0 == 0 then
                    goto .prep_drain
                end

                addr @t0, ho_rx_buf
                t1:32 = mem32[t0 + handover.HandoverControlMsg.op]
                if t1:32 == handover.HO_OP_RETIRE then
                    invoke ho_retire_and_exit
                end
                if t1:32 == handover.HO_OP_PING then
                    a2 = mem64[t0 + handover.HandoverControlMsg.epoch]
                    a0 = handover.HO_OP_PONG
                    a1 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke ho_send_msg
                    goto .prep_drain
                end
                if t1:32 == handover.HO_OP_RESUME_LOCAL then
                    ep = mem64[t0 + handover.HandoverControlMsg.epoch]

                    // Re-acquire device lease & repost quiesced RX slots ONLY for kernel OBJ_DEVICE backend!
                    addr @t0, net_is_channel
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        a0 = sc.SYS_DEV_LEASE_ACQUIRE
                        movi @a1, H_NET_DEV
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end

                    // Re-bind CTL0, CTL1, and active TCP sockets
                    a0 = 0
                    invoke ho_bind_client_handles

                    // Repost any RX slots that completed while quiesced (OBJ_DEVICE only)
                    addr @t0, net_is_channel
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        idx = 0
                        while idx <u 7 do
                            addr @t0, ho_quiesced_rx
                            t1 = mem8[t0 + idx]
                            if t1 ~= 0 then
                                t1 = 0
                                mem8[t0 + idx] = t1
                                a0 := idx
                                invoke post_rx_slot
                            end
                            idx += 1
                        end
                    end

                    invoke ho_rearm_tick_if_deadlines

                    // Confirm resumed locally with HO_OP_READY
                    a0 = handover.HO_OP_READY
                    a1 = 0
                    a2 := ep
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke ho_send_msg
                    goto .prep_done
                end
                goto .prep_drain

            .prep_fail:
                if blob_va ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := blob_va
                    movi @a3, HO_BLOB_VMO_SZ
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if blob_h ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := blob_h
                    a2 = 0
                    invoke usys.u_syscall5
                end
                a0 = 0
                a1 = mem64[stack + frame.sh_cnt]
                invoke ho_close_sock_hnds
                a0 = 0
                invoke ho_bind_client_handles
                a0 = handover.HO_OP_CHECKPOINT_FAIL
                a1 = 0
                a2 := ep
                a3 = mem64[stack + frame.fail_e]
                a4 = 0
                a5 = 0
                invoke ho_send_msg
            .prep_done:
            end
            ret
        end

    // handle_handover_event(arg0=ev_sig) — drains H_NETD_HANDOVER messages in normal role0_service mode
    align 4
    handle_handover_event:
        do
            let ev_sig @ abi.s0, mbytes @ abi.s1, mhcnt @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                ev_sig = a0

            .ho_drain:
                addr @t0, ho_ctl_h
                t1 = mem64[t0]
                if t1 == 0 then
                    goto .ho_ev_done
                end

                invoke ho_recv_one
                if r1 ~= err.OK then
                    t0 = err.ERR_AGAIN
                    if r1 == t0 then
                        t0 = ev_sig
                        t0 &= ipc.SIG_PEER_CLOSED
                        if t0 == 0 then
                            goto .ho_ev_done
                        end
                    end
                    // Peer closed during normal operation: unbind & close ho_ctl_h, keep serving clients!
                    addr @t0, ho_ctl_h
                    a2 = mem64[t0]
                    if a2 ~= 0 then
                        a0 = sc.SYS_PORT_BIND
                        addr @t1, port_h
                        a1 = mem64[t1]
                        a3 = 0
                        movi @a4, KEY_HANDOVER
                        a5 = ipc.PORT_BIND_UNBIND
                        invoke usys.u_syscall5
                        a0 = sc.SYS_HANDLE_CLOSE
                        addr @t0, ho_ctl_h
                        a1 = mem64[t0]
                        a2 = 0
                        t1 = 0
                        mem64[t0] = t1
                        invoke usys.u_syscall5
                    end
                    goto .ho_ev_done
                end

                mbytes := r0
                movi @t0, 0xffffffff
                mbytes &= t0
                mhcnt := r0
                mhcnt >>= 32
                a0 = 0
                a1 := mhcnt
                invoke ho_close_rx_handles

                a0 := mbytes
                invoke ho_validate_ctl_msg
                if r0 == 0 then
                    goto .ho_drain
                end

                addr @t0, ho_rx_buf
                t1:32 = mem32[t0 + handover.HandoverControlMsg.op]
                if t1:32 == handover.HO_OP_PING then
                    a2 = mem64[t0 + handover.HandoverControlMsg.epoch]
                    a0 = handover.HO_OP_PONG
                    a1 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke ho_send_msg
                    goto .ho_drain
                end
                if t1:32 == handover.HO_OP_PREPARE then
                    a0 = mem64[t0 + handover.HandoverControlMsg.epoch]
                    invoke ho_handle_prepare
                    goto .ho_drain
                end
                if t1:32 == handover.HO_OP_RETIRE then
                    invoke ho_retire_and_exit
                end
                goto .ho_drain
            .ho_ev_done:
            end
            ret
        end

    // standby_activate() — Role 100 v(N+1) standby activation over Slot 6 H_NETD_HANDOVER!
    // Waits for HO_OP_ACTIVATE, validates sealed RO HandoverBlob, restores ARP/TCP state & ByteStream handles,
    // acquires lease (best-effort), binds CTL0/CTL1/SOCK/HANDOVER, posts 7 RX slots, replies HO_OP_READY, and runs role0_service!
    align 4
    standby_activate:
        do
            let blob_h @ abi.s0, blob_va @ abi.s1, map_len @ abi.s2, idx @ abi.s3, have_h @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(act_ep: u64, act_aux: u64, val_len: u64, arp_cnt: u64, tcp_cnt: u64, need_h: u64, mhcnt: u64, cur_h: u64, dyn_mask: u64, need_cli: u64, need_tot: u64, has_q: u64, base_pay: u64), align 16
                blob_h = 0
                blob_va = 0
                map_len = 0
                have_h = 0
                t0 = 0
                mem64[stack + frame.act_ep] = t0
                mem64[stack + frame.need_h] = t0
                mem64[stack + frame.dyn_mask] = t0
                mem64[stack + frame.need_cli] = t0
                mem64[stack + frame.need_tot] = t0
                mem64[stack + frame.has_q] = t0
                mem64[stack + frame.base_pay] = t0

                // 1. Verify Slot 6 H_NETD_HANDOVER is a live OBJ_CHANNEL_END
                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, H_NETD_HANDOVER
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = sc.SYS_PROC_EXIT
                    a1 = 1
                    a2 = 0
                    invoke usys.u_syscall5
                end
                t0 = r0
                t0 &= 0xffff
                if t0 ~= typ.OBJ_CHANNEL_END then
                    a0 = sc.SYS_PROC_EXIT
                    a1 = 1
                    a2 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, ho_ctl_h
                movi @t1, H_NETD_HANDOVER
                mem64[t0] = t1

                // Bind ONLY H_NETD_HANDOVER while in standby (do NOT bind CTL0/CTL1 or post RX yet!)
                a0 = sc.SYS_PORT_BIND
                addr @t0, port_h
                a1 = mem64[t0]
                movi @a2, H_NETD_HANDOVER
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                movi @a4, KEY_HANDOVER
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = sc.SYS_PROC_EXIT
                    a1 = 1
                    a2 = 0
                    invoke usys.u_syscall5
                end

                // 2. Wait on H_NETD_HANDOVER for HO_OP_ACTIVATE
            .sb_wait_act:
                invoke ho_recv_one
                if r1 ~= err.OK then
                    t0 = err.ERR_AGAIN
                    if r1 == t0 then
                        a0 = sc.SYS_PORT_WAIT
                        addr @t0, port_h
                        a1 = mem64[t0]
                        addr @a2, ev_buf
                        a3 = 1
                        a4 = 0
                        invoke usys.u_syscall5
                        goto .sb_wait_act
                    end
                    a0 = sc.SYS_PROC_EXIT
                    a1 = 1
                    invoke usys.u_syscall5
                end

                idx := r0
                movi @t0, 0xffffffff
                idx &= t0                               // mbytes
                t0 := r0
                t0 >>= 32                               // mhcnt
                mem64[stack + frame.mhcnt] = t0

                a0 := idx
                invoke ho_validate_ctl_msg
                if r0 == 0 then
                    a0 = 0
                    a1 = mem64[stack + frame.mhcnt]
                    invoke ho_close_rx_handles
                    goto .sb_fail_inval
                end

                addr @t0, ho_rx_buf
                t1 = mem64[t0 + handover.HandoverControlMsg.epoch]
                mem64[stack + frame.act_ep] = t1
                t1 = mem64[t0 + handover.HandoverControlMsg.aux]
                mem64[stack + frame.act_aux] = t1
                t1:32 = mem32[t0 + handover.HandoverControlMsg.op]

                if t1:32 == handover.HO_OP_PING then
                    a0 = 0
                    a1 = mem64[stack + frame.mhcnt]
                    invoke ho_close_rx_handles
                    a0 = handover.HO_OP_PONG
                    a1 = 0
                    a2 = mem64[stack + frame.act_ep]
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke ho_send_msg
                    goto .sb_wait_act
                end
                if t1:32 == handover.HO_OP_RETIRE then
                    a0 = 0
                    a1 = mem64[stack + frame.mhcnt]
                    invoke ho_close_rx_handles
                    invoke ho_retire_and_exit
                end
                if t1:32 ~= handover.HO_OP_ACTIVATE then
                    a0 = 0
                    a1 = mem64[stack + frame.mhcnt]
                    invoke ho_close_rx_handles
                    goto .sb_fail_inval
                end

                // 3. Extract HandoverBlob VmObj (handles[0]) and any initial ByteStream handles (handles[1..mhcnt-1])
                t0 = mem64[stack + frame.mhcnt]
                if t0 == 0 then
                    goto .sb_fail_inval
                end
                addr @t1, ho_rx_hnd
                blob_h = mem64[t1 + 0]
                a0 = 0
                mem64[t1 + 0] = a0

                idx = 1
            .sb_init_hnds:
                t0 = mem64[stack + frame.mhcnt]
                if idx <u t0 then
                    addr @t0, ho_rx_hnd
                    a1 = mem64[t0 + idx * 8]
                    t1 = 0
                    mem64[t0 + idx * 8] = t1
                    if a1 ~= 0 then
                        if have_h <u HO_MAX_HANDLES then
                            addr @t0, ho_sock_hnds
                            mem64[t0 + have_h * 8] = a1
                            have_h += 1
                        else
                            a0 = sc.SYS_HANDLE_CLOSE
                            invoke usys.u_syscall5
                        end
                    end
                    idx += 1
                    goto .sb_init_hnds
                end

                // Verify blob_h is OBJ_VMOBJ
                a0 = sc.SYS_HANDLE_INSPECT
                a1 := blob_h
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .sb_fail_inval
                end
                t0 = r0
                t0 &= 0xffff
                if t0 ~= typ.OBJ_VMOBJ then
                    goto .sb_fail_inval
                end

                // Determine RO mapping length & validation length from aux (0 -> default 4096 B)
                t0 = mem64[stack + frame.act_aux]
                if t0 == 0 then
                    movi @map_len, HO_BLOB_VMO_SZ
                    mem64[stack + frame.val_len] = map_len
                else
                    movi @t1, HO_BLOB_MAX_SZ
                    if t0 >u t1 then
                        goto .sb_fail_inval
                    end
                    mem64[stack + frame.val_len] = t0
                    movi @t1, typ.PAGE_OFFSET_MASK
                    map_len := t0
                    map_len += t1
                    movi @t1, typ.PAGE_MASK
                    map_len &= t1
                end

                // 4. Map HandoverBlob RO & validate header + CRC32C via handover.validate_blob_header
                movi @a0, H_SELF_SPACE
                a1 = 0
                a2 := blob_h
                a3 = 0
                a4 := map_len
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .sb_fail_inval
                end
                blob_va := r0

                a0 := blob_va
                a1 = mem64[stack + frame.val_len]
                a2 = handover.HO_SVC_NETWORK
                invoke handover.validate_blob_header
                if r0 ~= err.OK then
                    goto .sb_fail_inval
                end

                // Validate dynamic client bitmask (bits 3..15 only; bits 0..2 must be 0!)
                t0 = mem16[blob_va + handover.HandoverBlobHeader.flags]
                t1 := t0
                t1 &= 7
                if t1 ~= 0 then
                    goto .sb_fail_inval
                end
                mem64[stack + frame.dyn_mask] = t0

                // Validate NetHandoverHeader payload geometry strictly (zero wraparound/truncation)
                t0 = mem64[blob_va + handover.HandoverBlobHeader.payload_bytes]
                if t0 <u handover.NetHandoverHeader.SIZE then
                    goto .sb_fail_inval
                end
                a0 = blob_va
                a0 += handover.HandoverBlobHeader.SIZE
                a1 = mem16[a0 + handover.NetHandoverHeader.arp_count]
                a2 = mem16[a0 + handover.NetHandoverHeader.tcp_count]
                if a1 >u tcp.ARP_CAP then
                    goto .sb_fail_inval
                end
                if a2 >u tcp.TCP_MAX_SOCKS then
                    goto .sb_fail_inval
                end
                mem64[stack + frame.arp_cnt] = a1
                mem64[stack + frame.tcp_cnt] = a2

                // base_pay = 32 + arp_cnt*16 + tcp_cnt*96; new blobs append cli_sock_quota[3..15] (+13 B)
                a3 := a1
                movi @t1, tcp.ArpEntry.SIZE
                a3 *= t1
                a4 := a2
                movi @t1, tcp.TcpSock.SIZE
                a4 *= t1
                a3 += a4
                a3 += handover.NetHandoverHeader.SIZE
                mem64[stack + frame.base_pay] = a3
                a4 := a3
                a4 += NET_DYN_CLI_COUNT
                if t0 == a4 then
                    t1 = 1
                    mem64[stack + frame.has_q] = t1
                elseif t0 == a3 then
                    t1 = mem64[stack + frame.dyn_mask]
                    if t1 ~= 0 then
                        goto .sb_fail_inval
                    end
                    t1 = 0
                    mem64[stack + frame.has_q] = t1
                else
                    goto .sb_fail_inval
                end

                // 5. Restore counters, ARP table, and TCP socket state from validated blob
                addr @a0, arp_tbl
                movi @a1, tcp.ArpEntry.SIZE * tcp.ARP_CAP
                invoke mem.zero
                addr @a0, tcp_socks
                movi @a1, tcp.TcpSock.SIZE * tcp.TCP_MAX_SOCKS
                invoke mem.zero

                // Restore dynamic IPv4 lease configuration from NetHandoverHeader (preserving active lease!)
                invoke cfg_init_defaults
                t0 = blob_va
                t0 += handover.HandoverBlobHeader.SIZE
                t1:32 = mem32[t0 + handover.NetHandoverHeader.local_ip]
                if t1:32 ~= 0 then
                    addr @a0, cfg_local_ip
                    mem32[a0] = t1:32
                end
                t1:32 = mem32[t0 + handover.NetHandoverHeader.gw_ip]
                if t1:32 ~= 0 then
                    addr @a0, cfg_gw_ip
                    mem32[a0] = t1:32
                end
                t1:32 = mem32[t0 + handover.NetHandoverHeader.mask_ip]
                if t1:32 ~= 0 then
                    addr @a0, cfg_mask_ip
                    mem32[a0] = t1:32
                end
                t1:32 = mem32[t0 + handover.NetHandoverHeader.dns_ip]
                if t1:32 ~= 0 then
                    addr @a0, cfg_dns_ip
                    mem32[a0] = t1:32
                end
                t1 = DHCP_STATE_BOUND
                addr @a0, dhcp_state
                mem32[a0] = t1:32
                t1 = 0
                addr @a0, dhcp_timer_req
                mem64[a0] = t1

                t1:32 = mem32[t0 + handover.NetHandoverHeader.ip_id_ctr]
                addr @a0, ip_id_ctr
                mem32[a0] = t1:32
                t1:32 = mem32[t0 + handover.NetHandoverHeader.ephem_port]
                movi @a1, 49152
                movi @a2, 65000
                if t1 <u a1 then
                    t1 := a1
                elseif t1 >=u a2 then
                    t1 := a1
                end
                addr @a0, ephem_port
                mem32[a0] = t1:32
                t1:32 = mem32[t0 + handover.NetHandoverHeader.isn_ctr]
                addr @a0, isn_ctr
                mem32[a0] = t1:32

                // Copy ArpEntry[arp_cnt]
                a2 = mem64[stack + frame.arp_cnt]
                if a2 >u 0 then
                    movi @t1, tcp.ArpEntry.SIZE
                    a2 *= t1
                    addr @a0, arp_tbl
                    a1 = blob_va
                    a1 += handover.HandoverBlobHeader.SIZE + handover.NetHandoverHeader.SIZE
                    invoke mem.copy
                end

                // Copy TcpSock[tcp_cnt]
                a2 = mem64[stack + frame.tcp_cnt]
                if a2 >u 0 then
                    movi @t1, tcp.TcpSock.SIZE
                    a2 *= t1
                    addr @a0, tcp_socks
                    a1 = mem64[stack + frame.arp_cnt]
                    movi @t1, tcp.ArpEntry.SIZE
                    a1 *= t1
                    a1 += blob_va
                    a1 += handover.HandoverBlobHeader.SIZE + handover.NetHandoverHeader.SIZE
                    invoke mem.copy
                end

                // Reset client table & restore dynamic client socket quotas (cli_sock_quota[3..15]) if present
                addr @a0, cli_handles
                a1 = MAX_NET_CLIENTS * 8
                invoke mem.zero
                addr @a0, cli_flags
                a1 = MAX_NET_CLIENTS
                invoke mem.zero
                addr @a0, cli_sock_quota
                a1 = MAX_NET_CLIENTS
                invoke mem.zero
                addr @a0, cli_sock_used
                a1 = MAX_NET_CLIENTS
                invoke mem.zero
                addr @a0, cli_udp_used
                a1 = MAX_NET_CLIENTS
                invoke mem.zero

                t0 = mem64[stack + frame.has_q]
                if t0 ~= 0 then
                    addr @a0, cli_sock_quota
                    a0 += NET_DYN_CLI_FIRST
                    a1 = blob_va
                    a1 += handover.HandoverBlobHeader.SIZE
                    t1 = mem64[stack + frame.base_pay]
                    a1 += t1
                    a2 = NET_DYN_CLI_COUNT
                    invoke mem.copy
                end

                // Unmap & close HandoverBlob VmObj now that state is copied!
                a0 = sc.SYS_VM_UNMAP
                movi @a1, H_SELF_SPACE
                a2 := blob_va
                a3 := map_len
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                blob_va = 0

                a0 = sc.SYS_HANDLE_CLOSE
                a1 := blob_h
                a2 = 0
                invoke usys.u_syscall5
                blob_h = 0

                // 6. Sanitize restored TcpSock states & count required ByteStream handles
                idx = 0
            .sb_cnt_need:
                t0 = mem64[stack + frame.tcp_cnt]
                if idx <u t0 then
                    a0 := idx
                    invoke sock_ptr
                    t0:32 = mem32[r0 + tcp.TcpSock.state]
                    if t0:32 >u tcp.TcpState__CloseWait then
                        a0 := r0
                        movi @a1, tcp.TcpSock.SIZE
                        invoke mem.zero
                    elseif t0:32 ~= tcp.TcpState__Closed then
                        t1 = mem64[r0 + tcp.TcpSock.stream_h]
                        if t1 ~= 0 then
                            t1 = mem64[stack + frame.need_h]
                            t1 += 1
                            mem64[stack + frame.need_h] = t1
                        end
                        t1 = mem64[r0 + tcp.TcpSock.client_h]
                        if t1 ~= 0 then
                            t1 = mem64[stack + frame.need_h]
                            t1 += 1
                            mem64[stack + frame.need_h] = t1
                        end
                    end
                    idx += 1
                    goto .sb_cnt_need
                end

                // Count required dynamic client ChannelEnd handles from dyn_mask (bits 3..15)
                a0 = 0
                idx = NET_DYN_CLI_FIRST
                while idx <u MAX_NET_CLIENTS do
                    t0 = 1
                    if_arch x86
                        mov ecx, @idx:32
                        shl @t0, cl
                    elseif_arch aarch64
                        lsl @t0, @t0, @idx
                    end
                    t1 = mem64[stack + frame.dyn_mask]
                    t1 &= t0
                    if t1 ~= 0 then
                        a0 += 1
                    end
                    idx += 1
                end
                mem64[stack + frame.need_cli] = a0
                t0 = mem64[stack + frame.need_h]
                t0 += a0
                if t0 >u HO_MAX_HANDLES then
                    goto .sb_fail_inval
                end
                mem64[stack + frame.need_tot] = t0

                // Receive companion HO_OP_ACTIVATE messages if more handles are needed
            .sb_more_hnds:
                t0 = mem64[stack + frame.need_tot]
                if have_h <u t0 then
                    invoke ho_recv_one
                    if r1 ~= err.OK then
                        t0 = err.ERR_AGAIN
                        if r1 == t0 then
                            a0 = sc.SYS_PORT_WAIT
                            addr @t0, port_h
                            a1 = mem64[t0]
                            addr @a2, ev_buf
                            a3 = 1
                            a4 = 0
                            invoke usys.u_syscall5
                            goto .sb_more_hnds
                        end
                        goto .sb_fail_inval
                    end
                    idx := r0
                    movi @t0, 0xffffffff
                    idx &= t0                           // mbytes
                    t0 := r0
                    t0 >>= 32                           // mhcnt
                    mem64[stack + frame.mhcnt] = t0

                    a0 := idx
                    invoke ho_validate_ctl_msg
                    if r0 == 0 then
                        a0 = 0
                        a1 = mem64[stack + frame.mhcnt]
                        invoke ho_close_rx_handles
                        goto .sb_fail_inval
                    end
                    addr @t0, ho_rx_buf
                    t1:32 = mem32[t0 + handover.HandoverControlMsg.op]
                    if t1:32 ~= handover.HO_OP_ACTIVATE then
                        a0 = 0
                        a1 = mem64[stack + frame.mhcnt]
                        invoke ho_close_rx_handles
                        goto .sb_fail_inval
                    end
                    t0 = mem64[stack + frame.mhcnt]
                    if t0 == 0 then
                        goto .sb_fail_inval
                    end

                    idx = 0
                .sb_extra_hnds:
                    t0 = mem64[stack + frame.mhcnt]
                    if idx <u t0 then
                        addr @t0, ho_rx_hnd
                        a1 = mem64[t0 + idx * 8]
                        t1 = 0
                        mem64[t0 + idx * 8] = t1
                        if a1 ~= 0 then
                            if have_h <u HO_MAX_HANDLES then
                                addr @t0, ho_sock_hnds
                                mem64[t0 + have_h * 8] = a1
                                have_h += 1
                            else
                                a0 = sc.SYS_HANDLE_CLOSE
                                a2 = 0
                                a3 = 0
                                a4 = 0
                                a5 = 0
                                invoke usys.u_syscall5
                            end
                        end
                        idx += 1
                        goto .sb_extra_hnds
                    end
                    goto .sb_more_hnds
                end

                // Validate [0 .. need_h) as OBJ_BYTE_STREAM and [need_h .. need_tot) as OBJ_CHANNEL_END!
                idx = 0
            .sb_val_hnds:
                t0 = mem64[stack + frame.need_h]
                if idx <u t0 then
                    addr @t0, ho_sock_hnds
                    a1 = mem64[t0 + idx * 8]
                    a0 = sc.SYS_HANDLE_INSPECT
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        goto .sb_fail_inval
                    end
                    t0 = r0
                    t0 &= 0xffff
                    if t0 ~= typ.OBJ_BYTE_STREAM then
                        goto .sb_fail_inval
                    end
                    idx += 1
                    goto .sb_val_hnds
                end

            .sb_val_cli_hnds:
                t0 = mem64[stack + frame.need_tot]
                if idx <u t0 then
                    addr @t0, ho_sock_hnds
                    a1 = mem64[t0 + idx * 8]
                    a0 = sc.SYS_HANDLE_INSPECT
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        goto .sb_fail_inval
                    end
                    t0 = r0
                    t0 &= 0xffff
                    if t0 ~= typ.OBJ_CHANNEL_END then
                        goto .sb_fail_inval
                    end
                    idx += 1
                    goto .sb_val_cli_hnds
                end

                // Attach validated ByteStream handles to restored TcpSock records & recount cli_sock_used[]!
                t0 = 0
                mem64[stack + frame.cur_h] = t0
                idx = 0
            .sb_attach_hnds:
                t0 = mem64[stack + frame.tcp_cnt]
                if idx <u t0 then
                    a0 := idx
                    invoke sock_ptr
                    a3 := r0
                    t0:32 = mem32[a3 + tcp.TcpSock.state]
                    if t0:32 ~= tcp.TcpState__Closed then
                        t1 = mem64[a3 + tcp.TcpSock.stream_h]
                        if t1 ~= 0 then
                            a0 = mem64[stack + frame.cur_h]
                            addr @a1, ho_sock_hnds
                            t1 = mem64[a1 + a0 * 8]
                            a2 = 0
                            mem64[a1 + a0 * 8] = a2
                            mem64[a3 + tcp.TcpSock.stream_h] = t1
                            a0 += 1
                            mem64[stack + frame.cur_h] = a0
                        end
                        t1 = mem64[a3 + tcp.TcpSock.client_h]
                        if t1 ~= 0 then
                            a0 = mem64[stack + frame.cur_h]
                            addr @a1, ho_sock_hnds
                            t1 = mem64[a1 + a0 * 8]
                            a2 = 0
                            mem64[a1 + a0 * 8] = a2
                            mem64[a3 + tcp.TcpSock.client_h] = t1
                            a0 += 1
                            mem64[stack + frame.cur_h] = a0
                        end
                        a0 = mem8[a3 + tcp.TcpSock.owner_cli]
                        if a0 <u MAX_NET_CLIENTS then
                            addr @a1, cli_sock_used
                            t1 = mem8[a1 + a0]
                            t1 += 1
                            mem8[a1 + a0] = t1
                        end
                    end
                    idx += 1
                    goto .sb_attach_hnds
                end

                // Attach validated dynamic client ChannelEnds to exact cli indices 3..15!
                idx = NET_DYN_CLI_FIRST
                while idx <u MAX_NET_CLIENTS do
                    t0 = 1
                    if_arch x86
                        mov ecx, @idx:32
                        shl @t0, cl
                    elseif_arch aarch64
                        lsl @t0, @t0, @idx
                    end
                    t1 = mem64[stack + frame.dyn_mask]
                    t1 &= t0
                    if t1 ~= 0 then
                        a0 = mem64[stack + frame.cur_h]
                        addr @a1, ho_sock_hnds
                        t1 = mem64[a1 + a0 * 8]
                        a2 = 0
                        mem64[a1 + a0 * 8] = a2
                        addr @a1, cli_handles
                        mem64[a1 + idx * 8] = t1
                        a0 += 1
                        mem64[stack + frame.cur_h] = a0

                        t1 = CLI_FLAG_ACTIVE
                        addr @a1, cli_flags
                        mem8[a1 + idx] = t1

                        addr @a1, cli_sock_quota
                        t1 = mem8[a1 + idx]
                        if t1 == 0 then
                            t1 = CLI_DYN_SOCK_DEFAULT
                        elseif t1 >u CLI_DYN_SOCK_MAX then
                            t1 = CLI_DYN_SOCK_MAX
                        end
                        mem8[a1 + idx] = t1
                    end
                    idx += 1
                end

                // Close any surplus unused handles cleanly
                a0 = mem64[stack + frame.cur_h]
                a1 := have_h
                invoke ho_close_sock_hnds

                // 7. Auto-detect Slot 3 backend (OBJ_CHANNEL_END NET1 vs OBJ_DEVICE DEV_KIND_NET + lease)
                a0 = 1
                invoke init_net_backend

                // 8. Bind CTL0, CTL1, and active restored TCP sockets to port_h (H_NETD_HANDOVER is already bound!)
                a0 = 1
                invoke ho_bind_client_handles

                // 9. Post all 7 RX DMA slots (OBJ_DEVICE only) & re-arm tick / active NET1 RX poll
                addr @t0, net_is_channel
                t1:32 = mem32[t0]
                if t1:32 == 0 then
                    idx = 0
                    while idx <u 7 do
                        a0 := idx
                        invoke post_rx_slot
                        idx += 1
                    end
                end
                invoke ho_rearm_tick_if_deadlines

                // 10. Reply HO_OP_READY and enter normal role0_service event loop!
                a0 = handover.HO_OP_READY
                a1 = 0
                a2 = mem64[stack + frame.act_ep]
                a3 = 0
                a4 = 0
                a5 = 0
                invoke ho_send_msg

                a0 = 1                                  // pre_initialized = 1 (skip cold-start init!)
                invoke role0_service
                a0 = sc.SYS_PROC_EXIT
                a1 = 0
                invoke usys.u_syscall5

            .sb_fail_inval:
                if blob_va ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, H_SELF_SPACE
                    a2 := blob_va
                    a3 := map_len
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if blob_h ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := blob_h
                    a2 = 0
                    invoke usys.u_syscall5
                end
                a0 = 0
                a1 := have_h
                invoke ho_close_sock_hnds
                a0 = handover.HO_OP_CHECKPOINT_FAIL
                a1 = 0
                a2 = mem64[stack + frame.act_ep]
                a3 = err.ERR_INVAL
                a4 = 0
                a5 = 0
                invoke ho_send_msg
                a0 = sc.SYS_PROC_EXIT
                a1 = 1
                invoke usys.u_syscall5
            end
            ret
        end

    // process_rx_frame(arg0=rx_len) — shared ARP / IPv4 / TCP / UDP RX pipeline operating on rx_copy_buf[0..rx_len)
    align 4
    process_rx_frame:
        do
            let rx @ abi.s0, tx @ abi.s1, idx @ abi.s2, sk @ abi.s3, acts @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(pay_len: u64, written: u64, got_fin: u64, tmp_v: u64, matched: u64), align 16
                acts := a0
                addr @rx, rx_copy_buf
                addr @t0, pkt_va
                tx = mem64[t0]
                movi @t0, 4096
                tx += t0

                if acts >=u 14 then
                    t0 = mem8[rx + 12]
                    t1 = mem8[rx + 13]
                    if t0 == 0x08 then
                        if t1 == 0x06 then
                            // ARP frame!
                            addr @a0, arp_tbl
                            a1 := rx
                            a2 := acts
                            a3 := tx
                            addr @a4, my_mac
                            addr @t0, cfg_local_ip
                            a5:32 = mem32[t0]
                            invoke tcp.arp_handle_rx
                            if r0 >u 0 then
                                a0 := r0
                                invoke send_tx
                            end
                            invoke on_arp_updated
                        elseif t1 == 0x00 then
                            // IPv4 frame! Check protocol at rx[23]
                            if acts >=u 34 then
                                t0 = mem8[rx + 23]
                                if t0 == tcp.IpProto__Tcp then
                                    a0 := rx
                                    a1 := acts
                                    addr @t1, cfg_local_ip
                                    a2:32 = mem32[t1]
                                    addr @a3, tcp_parsed
                                    invoke tcp.tcp_parse_frame
                                    if r0 ~= 0 then
                                        // Pass 1: Match active/established/SynRcvd TcpSock on (local_port, remote_ip, remote_port)
                                        t0 = 0
                                        mem64[stack + frame.matched] = t0
                                        idx = 0
                                        while idx <u tcp.TCP_MAX_SOCKS do
                                            a0 := idx
                                            invoke sock_ptr
                                            sk := r0
                                            t0:32 = mem32[sk + tcp.TcpSock.state]
                                            if t0:32 ~= tcp.TcpState__Closed then
                                                addr @t0, tcp_parsed
                                                t1 = mem16[t0 + tcp.TcpParsed.dport]
                                                a0 = mem16[sk + tcp.TcpSock.local_port]
                                                if t1 == a0 then
                                                    t1:32 = mem32[t0 + tcp.TcpParsed.src_ip]
                                                    a0:32 = mem32[sk + tcp.TcpSock.remote_ip]
                                                    if t1:32 == a0:32 then
                                                        t1 = mem16[t0 + tcp.TcpParsed.sport]
                                                        a0 = mem16[sk + tcp.TcpSock.remote_port]
                                                        if t1 == a0 then
                                                            t0 = 1
                                                            mem64[stack + frame.matched] = t0
                                                            a0 := sk
                                                            addr @a1, tcp_parsed
                                                            invoke tcp.tcp_sock_on_rx
                                                            acts := r0

                                                            // 0a) Duplicate SYN in SynRcvd -> re-send SYN+ACK
                                                            t0 = acts
                                                            t0 &= tcp.ACT_SEND_SYN_ACK
                                                            if t0 ~= 0 then
                                                                a0 := sk
                                                                a1:32 = mem32[sk + tcp.TcpSock.retx_seq]
                                                                a2 = tcp.TCP_SYN | tcp.TCP_ACK
                                                                a3 = 0
                                                                a4 = 0
                                                                invoke sock_send_seg
                                                            end

                                                            // 0b) Inbound passive open completed (SynRcvd -> Established)!
                                                            t0 = acts
                                                            t0 &= tcp.ACT_ACCEPTED
                                                            if t0 ~= 0 then
                                                                addr @t0, sock_listener_tag
                                                                t1 = mem8[t0 + idx]
                                                                if t1 >=u 1 then
                                                                    if t1 <=u TCP_MAX_LISTENERS then
                                                                        a0 = t1
                                                                        a0 -= 1
                                                                        invoke listener_ptr
                                                                        mem64[stack + frame.tmp_v] = r0
                                                                        t0 = mem8[r0 + TcpListener.in_use]
                                                                        if t0 == 0 then
                                                                            addr @t0, sock_listener_tag
                                                                            t1 = 0
                                                                            mem8[t0 + idx] = t1
                                                                            addr @t0, sock_pending_acc
                                                                            mem8[t0 + idx] = t1
                                                                            a0 := sk
                                                                            invoke sock_abort_rst
                                                                            break
                                                                        end
                                                                        t0 = mem8[r0 + TcpListener.accept_waiting]
                                                                        if t0 ~= 0 then
                                                                            a1 = mem8[r0 + TcpListener.accept_cli_idx]
                                                                            a2:32 = mem32[r0 + TcpListener.pending_accept_req_id]
                                                                            t1 = 0
                                                                            mem8[r0 + TcpListener.accept_waiting] = t1
                                                                            mem32[r0 + TcpListener.pending_accept_req_id] = t1:32
                                                                            a0 := idx
                                                                            invoke sock_deliver_accept
                                                                            if r0 == 0 then
                                                                                break
                                                                            end
                                                                        else
                                                                            // Count queued pending_accept children for this listener
                                                                            a0 = 0
                                                                            a1 = 0
                                                                            while a1 <u tcp.TCP_MAX_SOCKS do
                                                                                addr @t0, sock_listener_tag
                                                                                a2 = mem8[t0 + a1]
                                                                                if a2 == t1 then
                                                                                    addr @t0, sock_pending_acc
                                                                                    a2 = mem8[t0 + a1]
                                                                                    if a2 ~= 0 then
                                                                                        a0 += 1
                                                                                    end
                                                                                end
                                                                                a1 += 1
                                                                            end
                                                                            t0 = mem64[stack + frame.tmp_v]
                                                                            a2 = mem8[t0 + TcpListener.backlog_max]
                                                                            if a0 <u a2 then
                                                                                addr @t0, sock_pending_acc
                                                                                a0 = 1
                                                                                mem8[t0 + idx] = a0
                                                                            else
                                                                                addr @t0, sock_listener_tag
                                                                                a0 = 0
                                                                                mem8[t0 + idx] = a0
                                                                                addr @t0, sock_pending_acc
                                                                                mem8[t0 + idx] = a0
                                                                                a0 := sk
                                                                                invoke sock_abort_rst
                                                                                break
                                                                            end
                                                                        end
                                                                    end
                                                                end
                                                            end

                                                            // 1) Exact RX backpressure: write to ByteStream THEN commit exact written bytes + deferred FIN!
                                                            //    (If stream_h == 0, e.g. unaccepted child received piggybacked data, stall window until ACCEPT!)
                                                            t0 = acts
                                                            t1 = tcp.ACT_DELIVER_DATA | tcp.ACT_PEER_FIN
                                                            t0 &= t1
                                                            if t0 ~= 0 then
                                                                t0 = mem64[sk + tcp.TcpSock.stream_h]
                                                                if t0 == 0 then
                                                                    t0 = acts
                                                                    t0 &= tcp.ACT_DELIVER_DATA
                                                                    if t0 ~= 0 then
                                                                        t1 = 1
                                                                        mem8[sk + tcp.TcpSock.rx_stalled] = t1
                                                                        t1 = 0
                                                                        mem32[sk + tcp.TcpSock.rcv_wnd] = t1:32
                                                                        t0 = acts
                                                                        t1 = tcp.ACT_DELIVER_DATA | tcp.ACT_PEER_FIN
                                                                        t0 &= t1
                                                                        acts -= t0
                                                                    else
                                                                        // Pure FIN on unaccepted socket: commit FIN to state; sock_deliver_accept propagates SHUT_WR!
                                                                        t0 = acts
                                                                        t0 &= tcp.ACT_PEER_FIN
                                                                        if t0 ~= 0 then
                                                                            acts -= t0
                                                                        end
                                                                        a0 := sk
                                                                        a1 = 0
                                                                        a2 = 0
                                                                        a3 = 1
                                                                        invoke tcp.tcp_sock_commit_rx
                                                                        acts |= r0
                                                                    end
                                                                else
                                                                    t0 = acts
                                                                    t0 &= tcp.ACT_PEER_FIN
                                                                    if t0 ~= 0 then
                                                                        acts -= t0
                                                                        t1 = 1
                                                                    else
                                                                        t1 = 0
                                                                    end
                                                                    mem64[stack + frame.got_fin] = t1
                                                                    t0 = 0
                                                                    mem64[stack + frame.pay_len] = t0
                                                                    mem64[stack + frame.written] = t0

                                                                    t0 = acts
                                                                    t0 &= tcp.ACT_DELIVER_DATA
                                                                    if t0 ~= 0 then
                                                                        addr @t0, tcp_parsed
                                                                        a3:32 = mem32[t0 + tcp.TcpParsed.pay_len]
                                                                        mem64[stack + frame.pay_len] = a3
                                                                        a2:32 = mem32[t0 + tcp.TcpParsed.pay_off]
                                                                        a2 += rx
                                                                        a0 = sc.SYS_STREAM_WRITE
                                                                        a1 = mem64[sk + tcp.TcpSock.stream_h]
                                                                        invoke usys.u_syscall5
                                                                        if r1 == err.OK then
                                                                            mem64[stack + frame.written] = r0
                                                                        else
                                                                            t0 = err.ERR_AGAIN
                                                                            if r1 == t0 then
                                                                                t1 = 0
                                                                                mem64[stack + frame.written] = t1
                                                                            else
                                                                                // Local stream closed/aborted -> send TCP RST & free slot!
                                                                                addr @t0, sock_listener_tag
                                                                                t1 = 0
                                                                                mem8[t0 + idx] = t1
                                                                                addr @t0, sock_pending_acc
                                                                                mem8[t0 + idx] = t1
                                                                                a0 := sk
                                                                                invoke sock_abort_rst
                                                                                break
                                                                            end
                                                                        end
                                                                    end

                                                                    a0 := sk
                                                                    a1 = mem64[stack + frame.pay_len]
                                                                    a2 = mem64[stack + frame.written]
                                                                    a3 = mem64[stack + frame.got_fin]
                                                                    invoke tcp.tcp_sock_commit_rx
                                                                    acts |= r0
                                                                end
                                                            end

                                                            // 2) Committed Peer FIN -> STREAM_SHUT_WR (if stream_h bound)
                                                            t0 = acts
                                                            t0 &= tcp.ACT_PEER_FIN
                                                            if t0 ~= 0 then
                                                                a1 = mem64[sk + tcp.TcpSock.stream_h]
                                                                if a1 ~= 0 then
                                                                    a0 = sc.SYS_STREAM_HALF_CLOSE
                                                                    a2 = ipc.STREAM_SHUT_WR
                                                                    invoke usys.u_syscall5
                                                                end
                                                            end

                                                            // 3) Send ACK (uses updated rcv_nxt & rcv_wnd from tcp_sock_commit_rx!)
                                                            t0 = acts
                                                            t0 &= tcp.ACT_SEND_ACK
                                                            if t0 ~= 0 then
                                                                a0 := sk
                                                                a1:32 = mem32[sk + tcp.TcpSock.snd_nxt]
                                                                a2 = tcp.TCP_ACK
                                                                a3 = 0
                                                                a4 = 0
                                                                invoke sock_send_seg
                                                            end

                                                            // 4) Connected (SYN-ACK accepted)! Bind stream_h (incl. SIG_WRITABLE) & reply GRANT_MOVE client_h!
                                                            t0 = acts
                                                            t0 &= tcp.ACT_CONNECTED
                                                            if t0 ~= 0 then
                                                                a0 = sc.SYS_PORT_BIND
                                                                addr @t0, port_h
                                                                a1 = mem64[t0]
                                                                a2 = mem64[sk + tcp.TcpSock.stream_h]
                                                                a3 = ipc.SIG_READABLE | ipc.SIG_WRITABLE | ipc.SIG_PEER_CLOSED
                                                                movi @a4, KEY_SOCK_BASE
                                                                a4 += idx
                                                                a5 = 0
                                                                invoke usys.u_syscall5

                                                                a5 = mem64[sk + tcp.TcpSock.client_h]
                                                                t1 = 0
                                                                mem64[sk + tcp.TcpSock.client_h] = t1
                                                                a0 = mem8[sk + tcp.TcpSock.owner_cli]
                                                                a1 = pnet.NETD_OP_CONNECT
                                                                a2:32 = mem32[sk + tcp.TcpSock.req_id]
                                                                a3 = err.OK
                                                                a4 := idx
                                                                invoke ctl_send_resp
                                                            end

                                                            // 5) Peer RST
                                                            t0 = acts
                                                            t0 &= tcp.ACT_PEER_RST
                                                            if t0 ~= 0 then
                                                                t1 = mem64[sk + tcp.TcpSock.client_h]
                                                                if t1 ~= 0 then
                                                                    a0 = sc.SYS_HANDLE_CLOSE
                                                                    a1 := t1
                                                                    a2 = 0
                                                                    invoke usys.u_syscall5
                                                                    t1 = 0
                                                                    mem64[sk + tcp.TcpSock.client_h] = t1
                                                                    a0 = mem8[sk + tcp.TcpSock.owner_cli]
                                                                    a1 = pnet.NETD_OP_CONNECT
                                                                    a2:32 = mem32[sk + tcp.TcpSock.req_id]
                                                                    a3 = err.ERR_PEER_CLOSED
                                                                    a4 = 0
                                                                    a5 = 0
                                                                    invoke ctl_send_resp
                                                                else
                                                                    t1 = mem64[sk + tcp.TcpSock.stream_h]
                                                                    if t1 ~= 0 then
                                                                        a0 = sc.SYS_STREAM_HALF_CLOSE
                                                                        a1 := t1
                                                                        a2 = ipc.STREAM_ABORT
                                                                        invoke usys.u_syscall5
                                                                    end
                                                                end
                                                            end

                                                            // 6) Socket closed -> close stream_h, clear listener metadata & decrement owner_cli quota
                                                            t0 = acts
                                                            t0 &= tcp.ACT_SOCK_CLOSED
                                                            if t0 ~= 0 then
                                                                t1 = 0
                                                                addr @t0, sock_listener_tag
                                                                mem8[t0 + idx] = t1
                                                                addr @t0, sock_pending_acc
                                                                mem8[t0 + idx] = t1
                                                                a0 = mem8[sk + tcp.TcpSock.owner_cli]
                                                                invoke cli_dec_sock
                                                                t1 = mem64[sk + tcp.TcpSock.stream_h]
                                                                if t1 ~= 0 then
                                                                    a0 = sc.SYS_HANDLE_CLOSE
                                                                    a1 := t1
                                                                    a2 = 0
                                                                    invoke usys.u_syscall5
                                                                    t1 = 0
                                                                    mem64[sk + tcp.TcpSock.stream_h] = t1
                                                                end
                                                                t1 = 0
                                                                mem8[sk + tcp.TcpSock.rx_stalled] = t1
                                                            end

                                                            // 7) TX freed -> pump next chunk from ByteStream!
                                                            t0 = acts
                                                            t0 &= tcp.ACT_TX_FREED
                                                            if t0 ~= 0 then
                                                                a0 := idx
                                                                invoke sock_pump_tx
                                                            end
                                                            break
                                                        end
                                                    end
                                                end
                                            end
                                            idx += 1
                                        end

                                        // Pass 2: Passive open fallback on pure SYN matching an active TcpListener
                                        t0 = mem64[stack + frame.matched]
                                        if t0 == 0 then
                                            addr @t0, tcp_parsed
                                            t1 = mem8[t0 + tcp.TcpParsed.flags]
                                            t0 = tcp.TCP_SYN | tcp.TCP_ACK
                                            t1 &= t0
                                            if t1 == tcp.TCP_SYN then
                                                a0 := rx
                                                invoke handle_inbound_syn
                                            end
                                        end
                                    end
                                elseif t0 == tcp.IpProto__Udp then
                                    a0 := rx
                                    a1 := acts
                                    addr @a2, udp_parsed
                                    invoke tcp.udp_parse_frame_any
                                    if r0 ~= 0 then
                                        // 1) Check RFC 2131 DHCPv4 server reply (UDP src=67 -> dst=68)
                                        addr @t0, udp_parsed
                                        a0 = mem16[t0 + tcp.UdpParsed.dport]
                                        if a0 == DHCP_CLIENT_PORT then
                                            a1 = mem16[t0 + tcp.UdpParsed.sport]
                                            if a1 == DHCP_SERVER_PORT then
                                                a2:32 = mem32[t0 + tcp.UdpParsed.dst_ip]
                                                movi @t1, 0xffffffff
                                                if a2:32 == t1:32 then
                                                    goto .udp_is_dhcp
                                                end
                                                addr @t1, cfg_local_ip
                                                t1:32 = mem32[t1]
                                                if a2:32 == t1:32 then
                                                    goto .udp_is_dhcp
                                                end
                                                addr @t1, dhcp_state
                                                t1:32 = mem32[t1]
                                                if t1:32 == DHCP_STATE_DISCOVERING then
                                                    goto .udp_is_dhcp
                                                end
                                                if t1:32 == DHCP_STATE_REQUESTING then
                                                .udp_is_dhcp:
                                                    addr @t0, udp_parsed
                                                    a0:32 = mem32[t0 + tcp.UdpParsed.pay_off]
                                                    a0 += rx
                                                    a1:32 = mem32[t0 + tcp.UdpParsed.pay_len]
                                                    a2:32 = mem32[t0 + tcp.UdpParsed.src_ip]
                                                    invoke dhcp_handle_rx
                                                    goto .rx_done
                                                end
                                            end
                                        end

                                        // 2) Normal unicast UDP (DNS / SNTP): require dst_ip == cfg_local_ip
                                        t0 = 0
                                        mem64[stack + frame.matched] = t0
                                        addr @t0, udp_parsed
                                        a0:32 = mem32[t0 + tcp.UdpParsed.dst_ip]
                                        addr @t1, cfg_local_ip
                                        t1:32 = mem32[t1]
                                        if a0:32 == t1:32 then
                                            idx = 0
                                            while idx <u UDP_MAX_SLOTS do
                                                a0 := idx
                                                invoke udp_slot_ptr
                                                sk := r0
                                                t1 = mem8[sk + UdpSlot.op]
                                                if t1 ~= 0 then
                                                    addr @t0, udp_parsed
                                                    a0 = mem16[t0 + tcp.UdpParsed.dport]
                                                    a1 = mem16[sk + UdpSlot.sport]
                                                    if a0 == a1 then
                                                        if t1 == 1 then
                                                            // DNS A-record response!
                                                            a0:32 = mem32[t0 + tcp.UdpParsed.pay_off]
                                                            a0 += rx
                                                            a1:32 = mem32[t0 + tcp.UdpParsed.pay_len]
                                                            a2 = mem16[sk + UdpSlot.txid]
                                                            invoke tcp.dns_parse_response_a
                                                            if r0 ~= 0 then
                                                                mem64[stack + frame.tmp_v] = r0
                                                                t1 = 1
                                                                mem64[stack + frame.matched] = t1
                                                                t1 = 0
                                                                mem8[sk + UdpSlot.op] = t1
                                                                mem8[sk + UdpSlot.arp_wait] = t1
                                                                mem64[sk + UdpSlot.deadline_ns] = t1
                                                                a0 = mem8[sk + UdpSlot.cli]
                                                                invoke cli_dec_udp
                                                                a0 = mem8[sk + UdpSlot.cli]
                                                                a1 = pnet.NETD_OP_DNS_A
                                                                a2:32 = mem32[sk + UdpSlot.req_id]
                                                                a3 = err.OK
                                                                a4 = mem64[stack + frame.tmp_v]
                                                                a5 = 0
                                                                invoke ctl_send_resp
                                                                break
                                                            end
                                                        elseif t1 == 2 then
                                                            // SNTP v4 response!
                                                            a0:32 = mem32[t0 + tcp.UdpParsed.pay_off]
                                                            a0 += rx
                                                            a1:32 = mem32[t0 + tcp.UdpParsed.pay_len]
                                                            invoke tcp.sntp_parse_response
                                                            if r0 ~= 0 then
                                                                mem64[stack + frame.tmp_v] = r0
                                                                t1 = 1
                                                                mem64[stack + frame.matched] = t1
                                                                t1 = 0
                                                                mem8[sk + UdpSlot.op] = t1
                                                                mem8[sk + UdpSlot.arp_wait] = t1
                                                                mem64[sk + UdpSlot.deadline_ns] = t1
                                                                a0 = mem8[sk + UdpSlot.cli]
                                                                invoke cli_dec_udp
                                                                a0 = mem8[sk + UdpSlot.cli]
                                                                a1 = pnet.NETD_OP_SNTP_TIME
                                                                a2:32 = mem32[sk + UdpSlot.req_id]
                                                                a3 = err.OK
                                                                a4 = mem64[stack + frame.tmp_v]
                                                                a5 = 0
                                                                invoke ctl_send_resp
                                                                break
                                                            end
                                                        end
                                                    end
                                                end
                                                idx += 1
                                            end
                                        end

                                        // 3) General userspace UDP socket delivery (unicast to cfg_local_ip or broadcast)
                                        t0 = mem64[stack + frame.matched]
                                        if t0 == 0 then
                                            addr @t0, udp_sock_active_count
                                            t0:32 = mem32[t0]
                                            if t0:32 ~= 0 then
                                                addr @t0, udp_parsed
                                                a2:32 = mem32[t0 + tcp.UdpParsed.dst_ip]
                                                addr @t1, cfg_local_ip
                                                t1:32 = mem32[t1]
                                                if a2:32 == t1:32 then
                                                    goto .udp_deliver_sock
                                                end
                                                movi @t1, 0xffffffff
                                                if a2:32 == t1:32 then
                                                .udp_deliver_sock:
                                                    a0:32 = mem32[t0 + tcp.UdpParsed.src_ip]
                                                    a1 = mem16[t0 + tcp.UdpParsed.sport]
                                                    a3 = mem16[t0 + tcp.UdpParsed.dport]
                                                    a4:32 = mem32[t0 + tcp.UdpParsed.pay_off]
                                                    a4 += rx
                                                    a5:32 = mem32[t0 + tcp.UdpParsed.pay_len]
                                                    invoke udp_deliver_rx_dgram
                                                end
                                            end
                                        end
                                    end
                                end
                            end
                        end
                    end
                end
            .rx_done:
                r0 = 0
            end
            ret
        end

    // role0_service(arg0=pre_initialized) — Production Multi-Client IPv4 + ARP + TCP + UDP (DNS/SNTP) Daemon!
    // When pre_initialized == 0: cold start (detect Slot 3 backend, init counters, probe Slot 6, bind CTL0/CTL1, post 7 RX if OBJ_DEVICE).
    // When pre_initialized != 0: resumed from standby_activate() (state, backend, bindings, and RX path already live!).
    align 4
    role0_service:
        do
            let rx @ abi.s0, tx @ abi.s1, idx @ abi.s2, sk @ abi.s3, acts @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(tmp_v: u64), align 16
                idx = a0                                // save pre_initialized flag
                addr @t0, pkt_va
                rx = mem64[t0]
                tx = rx
                movi @t0, 4096
                tx += t0

                if idx == 0 then
                    // Initialize dynamic IPv4 defaults before backend / DHCP startup
                    invoke cfg_init_defaults
                    t1 = DHCP_STATE_IDLE
                    addr @t0, dhcp_state
                    mem32[t0] = t1:32
                    t1 = 0
                    addr @t0, dhcp_timer_req
                    mem64[t0] = t1

                    // Auto-detect Slot 3 backend (OBJ_CHANNEL_END NET1 vs OBJ_DEVICE DEV_KIND_NET)
                    a0 = 0
                    invoke init_net_backend

                    // Init counters (mix clock into ISN)
                    addr @t0, ip_id_ctr
                    t1 = 1
                    mem32[t0] = t1:32
                    addr @t0, ephem_port
                    movi @t1, 49152
                    mem32[t0] = t1:32
                    a0 = sc.SYS_CLOCK_MONOTONIC
                    a1 = 0
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    addr @t0, isn_ctr
                    movi @t1, 0x12345678
                    r0 += t1
                    mem32[t0] = r0:32

                    // Probe optional Slot 6 H_NETD_HANDOVER via SYS_HANDLE_INSPECT (zero behavior change if absent!)
                    addr @t0, ho_ctl_h
                    t1 = 0
                    mem64[t0] = t1
                    a0 = sc.SYS_HANDLE_INSPECT
                    movi @a1, H_NETD_HANDOVER
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        t0 = r0
                        t0 &= 0xffff
                        if t0 == typ.OBJ_CHANNEL_END then
                            addr @t0, ho_ctl_h
                            movi @t1, H_NETD_HANDOVER
                            mem64[t0] = t1
                            a0 = sc.SYS_PORT_BIND
                            addr @t0, port_h
                            a1 = mem64[t0]
                            movi @a2, H_NETD_HANDOVER
                            a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                            movi @a4, KEY_HANDOVER
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                    end

                    // Probe optional Slot 8 H_NETD_LOG (OBJ_BYTE_STREAM) for DHCP bound logging
                    addr @t0, log_stream_h
                    t1 = 0
                    mem64[t0] = t1
                    a0 = sc.SYS_HANDLE_INSPECT
                    movi @a1, H_NETD_LOG
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        t0 = r0
                        t0 &= 0xffff
                        if t0 == typ.OBJ_BYTE_STREAM then
                            addr @t0, log_stream_h
                            movi @t1, H_NETD_LOG
                            mem64[t0] = t1
                        end
                    end

                    // Probe & bind escrowed system clients (Slots 4/5/7 -> KEY_CTL_BASE + 0..2)
                    a0 = 1
                    invoke ho_bind_client_handles

                    // Post 7 concurrent RX descriptors (slots 0..6) ONLY for kernel OBJ_DEVICE backend!
                    addr @t0, net_is_channel
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        idx = 0
                        while idx <u 7 do
                            a0 := idx
                            invoke post_rx_slot
                            idx += 1
                        end
                    end

                    // Start live RFC 2131 DHCPv4 client on cold boot (skipped on RHO1 standby handover!)
                    invoke dhcp_start
                end

            .r0_loop:
                a0 = sc.SYS_PORT_WAIT
                addr @t0, port_h
                a1 = mem64[t0]
                addr @a2, ev_buf
                a3 = 1
                a4 = 0
                invoke usys.u_syscall5

                addr @t0, ev_buf
                t1 = mem64[t0 + ipc.PortEvent.user_key]

                // ---- Event 1: VirtIO-Net RX completion (KEY_RX..KEY_RX+6 == 100..106) ----
                if t1 >=u KEY_RX then
                    if t1 <u (KEY_RX + 7) then
                        idx := t1
                        idx -= KEY_RX
                        acts = mem64[t0 + ipc.PortEvent.result0]    // rx_len
                        movi @t0, 2048
                        if acts >u t0 then
                            acts := t0
                        end
                        addr @t0, pkt_va
                        a0 = mem64[t0]
                        if idx ~= 0 then
                            t0 := idx
                            t0 += 1
                            t0 <<= 12
                            a0 += t0
                        end
                        addr @rx, rx_copy_buf
                        a1 = 0
                        while a1 <u acts do
                            t1 = mem8[a0 + a1]
                            mem8[rx + a1] = t1
                            a1 += 1
                        end
                        // Repost this exact DMA RX slot IMMEDIATELY before any TX!
                        a0 := idx
                        invoke post_rx_slot
                        a0 := acts
                        invoke process_rx_frame
                        goto .r0_loop
                    end
                end

                // ---- Event 2: Control Channels (KEY_CTL_BASE..KEY_CTL_BASE+MAX_NET_CLIENTS-1 == 700..715) ----
                movi @t0, KEY_CTL_BASE
                if t1 >=u t0 then
                    idx = t1
                    idx -= t0
                    if idx <u MAX_NET_CLIENTS then
                        addr @t0, ev_buf
                        a1 = mem64[t0 + ipc.PortEvent.result0]
                        a0 := idx
                        invoke handle_ctl_event
                        goto .r0_loop
                    end
                end

                // ---- Event 2b: Live Handover Control Channel H_NETD_HANDOVER (KEY_HANDOVER == 402) ----
                movi @t0, KEY_HANDOVER
                if t1 == t0 then
                    addr @t0, ev_buf
                    a0 = mem64[t0 + ipc.PortEvent.result0]
                    invoke handle_handover_event
                    goto .r0_loop
                end

                // ---- Event 3: Socket ByteStream readable / writable / peer closed (KEY_SOCK_BASE..KEY_SOCK_BASE+TCP_MAX_SOCKS-1) ----
                movi @t0, KEY_SOCK_BASE
                if t1 >=u t0 then
                    idx = t1
                    idx -= t0
                    if idx <u tcp.TCP_MAX_SOCKS then
                        addr @t0, ev_buf
                        acts = mem64[t0 + ipc.PortEvent.result0]
                        a0 := idx
                        invoke sock_ptr
                        sk := r0
                        t0:32 = mem32[sk + tcp.TcpSock.state]
                        if t0:32 ~= tcp.TcpState__Closed then
                            // 1) Window update when stalled ByteStream becomes writable!
                            t0 = acts
                            t0 &= ipc.SIG_WRITABLE
                            if t0 ~= 0 then
                                t0 = mem8[sk + tcp.TcpSock.rx_stalled]
                                if t0 ~= 0 then
                                    t1 = 0
                                    mem8[sk + tcp.TcpSock.rx_stalled] = t1
                                    movi @t1, tcp.TCP_RCV_WND
                                    mem32[sk + tcp.TcpSock.rcv_wnd] = t1:32
                                    a0 := sk
                                    a1:32 = mem32[sk + tcp.TcpSock.snd_nxt]
                                    a2 = tcp.TCP_ACK
                                    a3 = 0
                                    a4 = 0
                                    invoke sock_send_seg
                                end
                            end
                            // 2) Pump TX on SIG_READABLE or SIG_PEER_CLOSED!
                            t0 = acts
                            t1 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                            t0 &= t1
                            if t0 ~= 0 then
                                a0 := idx
                                invoke sock_pump_tx
                            end
                        end
                    end
                    goto .r0_loop
                end

                // ---- Event 4: 50 ms RTO / ARP Tick Timer (KEY_TICK == 500) ----
                movi @t0, KEY_TICK
                if t1 == t0 then
                    addr @t0, timer_armed
                    t1 = 0
                    mem32[t0] = t1:32

                    a0 = sc.SYS_CLOCK_MONOTONIC
                    a1 = 0
                    a2 = 0
                    invoke usys.u_syscall5
                    acts := r0                                  // now_ns

                    // Check all TCP_MAX_SOCKS TCP sockets for RTO expiry
                    idx = 0
                    while idx <u tcp.TCP_MAX_SOCKS do
                        a0 := idx
                        invoke sock_ptr
                        sk := r0
                        t0:32 = mem32[sk + tcp.TcpSock.state]
                        if t0:32 == tcp.TcpState__SynRcvd then
                            a0 := sk
                            a1 := acts
                            movi @a2, SYNRCVD_RTO_NS
                            invoke tcp.tcp_sock_on_tick
                            t0 := r0
                            t0 &= tcp.ACT_SEND_SYN_ACK
                            if t0 ~= 0 then
                                a0 := sk
                                a1:32 = mem32[sk + tcp.TcpSock.retx_seq]
                                a2 = tcp.TCP_SYN | tcp.TCP_ACK
                                a3 = 0
                                a4 = 0
                                invoke sock_send_seg
                            else
                                t0 := r0
                                t0 &= tcp.ACT_SOCK_CLOSED
                                if t0 ~= 0 then
                                    t1 = 0
                                    addr @t0, sock_listener_tag
                                    mem8[t0 + idx] = t1
                                    addr @t0, sock_pending_acc
                                    mem8[t0 + idx] = t1
                                    a0 = mem8[sk + tcp.TcpSock.owner_cli]
                                    invoke cli_dec_sock
                                end
                            end
                        elseif t0:32 ~= tcp.TcpState__Closed then
                            t1 = mem64[sk + tcp.TcpSock.deadline_ns]
                            if t1 ~= 0 then
                                if acts >=u t1 then
                                    t0:32 = mem32[sk + tcp.TcpSock.retx_count]
                                    t0 += 1
                                    mem32[sk + tcp.TcpSock.retx_count] = t0:32
                                    if t0:32 >u tcp.TCP_RETX_MAX then
                                        // Max retries exceeded -> timeout!
                                        t1 = 0
                                        addr @t0, sock_listener_tag
                                        mem8[t0 + idx] = t1
                                        addr @t0, sock_pending_acc
                                        mem8[t0 + idx] = t1
                                        a0 = mem8[sk + tcp.TcpSock.owner_cli]
                                        invoke cli_dec_sock
                                        t1 = tcp.TcpState__Closed
                                        mem32[sk + tcp.TcpSock.state] = t1:32
                                        t1 = 0
                                        mem64[sk + tcp.TcpSock.deadline_ns] = t1
                                        mem8[sk + tcp.TcpSock.rx_stalled] = t1
                                        t1 = mem64[sk + tcp.TcpSock.client_h]
                                        if t1 ~= 0 then
                                            a0 = sc.SYS_HANDLE_CLOSE
                                            a1 := t1
                                            invoke usys.u_syscall5
                                            t1 = 0
                                            mem64[sk + tcp.TcpSock.client_h] = t1
                                            a0 = mem8[sk + tcp.TcpSock.owner_cli]
                                            a1 = pnet.NETD_OP_CONNECT
                                            a2:32 = mem32[sk + tcp.TcpSock.req_id]
                                            a3 = err.ERR_TIMED_OUT
                                            a4 = 0
                                            a5 = 0
                                            invoke ctl_send_resp
                                        else
                                            t1 = mem64[sk + tcp.TcpSock.stream_h]
                                            if t1 ~= 0 then
                                                a0 = sc.SYS_STREAM_HALF_CLOSE
                                                a1 := t1
                                                a2 = ipc.STREAM_ABORT
                                                invoke usys.u_syscall5
                                            end
                                        end
                                        t1 = mem64[sk + tcp.TcpSock.stream_h]
                                        if t1 ~= 0 then
                                            a0 = sc.SYS_HANDLE_CLOSE
                                            a1 := t1
                                            a2 = 0
                                            invoke usys.u_syscall5
                                            t1 = 0
                                            mem64[sk + tcp.TcpSock.stream_h] = t1
                                        end
                                    else
                                        // Exponential RTO backoff: 250ms * 2^min(retx_count-1, 4) -> 250ms..4s
                                        a0 := t0
                                        a0 -= 1
                                        if a0 >u 4 then
                                            a0 = 4
                                        end
                                        movi @t0, RTO_NS
                                        if_arch x86
                                            mov ecx, @a0:32
                                            shl @t0, cl
                                        elseif_arch aarch64
                                            lsl @t0, @t0, @a0
                                        end
                                        t1 = acts
                                        t1 += t0
                                        mem64[sk + tcp.TcpSock.deadline_ns] = t1
                                        t0:32 = mem32[sk + tcp.TcpSock.state]
                                        if t0:32 == tcp.TcpState__ArpWait then
                                            a0 := tx
                                            addr @a1, my_mac
                                            addr @t0, cfg_local_ip
                                            a2:32 = mem32[t0]
                                            a3:32 = mem32[sk + tcp.TcpSock.next_hop]
                                            invoke tcp.arp_build_request
                                            a0 := r0
                                            invoke send_tx
                                        else
                                            a0 := idx
                                            invoke retx_ptr
                                            a3 := r0
                                            a0 := sk
                                            a1:32 = mem32[sk + tcp.TcpSock.retx_seq]
                                            a2:32 = mem32[sk + tcp.TcpSock.retx_flags]
                                            a4:32 = mem32[sk + tcp.TcpSock.retx_len]
                                            invoke sock_send_seg
                                        end
                                    end
                                end
                            end
                        end
                        idx += 1
                    end

                    // Check all pending UDP (DNS/SNTP) slots for RTO expiry
                    idx = 0
                    while idx <u UDP_MAX_SLOTS do
                        a0 := idx
                        invoke udp_slot_ptr
                        sk := r0
                        t1 = mem8[sk + UdpSlot.op]
                        if t1 ~= 0 then
                            mem64[stack + frame.tmp_v] = t1
                            t1 = mem64[sk + UdpSlot.deadline_ns]
                            if t1 ~= 0 then
                                if acts >=u t1 then
                                    t1:32 = mem32[sk + UdpSlot.retx]
                                    t1 += 1
                                    mem32[sk + UdpSlot.retx] = t1:32
                                    if t1:32 >u tcp.TCP_RETX_MAX then
                                        t1 = 0
                                        mem8[sk + UdpSlot.op] = t1
                                        mem8[sk + UdpSlot.arp_wait] = t1
                                        mem64[sk + UdpSlot.deadline_ns] = t1
                                        a0 = mem8[sk + UdpSlot.cli]
                                        invoke cli_dec_udp
                                        t0 = mem64[stack + frame.tmp_v]
                                        if t0 == 1 then
                                            a1 = pnet.NETD_OP_DNS_A
                                        else
                                            a1 = pnet.NETD_OP_SNTP_TIME
                                        end
                                        a0 = mem8[sk + UdpSlot.cli]
                                        a2:32 = mem32[sk + UdpSlot.req_id]
                                        a3 = err.ERR_TIMED_OUT
                                        a4 = 0
                                        a5 = 0
                                        invoke ctl_send_resp
                                    else
                                        // Exponential RTO backoff: 250ms * 2^min(retx-1, 4) -> 250ms..4s
                                        a0 := t1
                                        a0 -= 1
                                        if a0 >u 4 then
                                            a0 = 4
                                        end
                                        movi @t0, RTO_NS
                                        if_arch x86
                                            mov ecx, @a0:32
                                            shl @t0, cl
                                        elseif_arch aarch64
                                            lsl @t0, @t0, @a0
                                        end
                                        t1 = acts
                                        t1 += t0
                                        mem64[sk + UdpSlot.deadline_ns] = t1
                                        a0 := idx
                                        invoke udp_try_send
                                    end
                                end
                            end
                        end
                        idx += 1
                    end

                    // Re-arm tick timer if any socket or UDP slot still has an active deadline!
                    idx = 0
                    while idx <u tcp.TCP_MAX_SOCKS do
                        a0 := idx
                        invoke sock_ptr
                        t0 = mem64[r0 + tcp.TcpSock.deadline_ns]
                        if t0 ~= 0 then
                            invoke arm_tick_if_needed
                            break
                        end
                        idx += 1
                    end
                    idx = 0
                    while idx <u UDP_MAX_SLOTS do
                        a0 := idx
                        invoke udp_slot_ptr
                        t0 = mem64[r0 + UdpSlot.deadline_ns]
                        if t0 ~= 0 then
                            invoke arm_tick_if_needed
                            break
                        end
                        idx += 1
                    end
                    // Expire timed-out RFC 1122 UDP ARP-miss staging entries & re-arm tick if any live entry remains
                    idx = 0
                    while idx <u tcp.UDP_ARP_STAGE_CAP do
                        a0 := idx
                        movi @t0, tcp.UdpArpStage.SIZE
                        a0 *= t0
                        addr @t0, udp_arp_stage
                        a0 += t0
                        t0 = mem64[a0 + tcp.UdpArpStage.expiry_ns]
                        if t0 ~= 0 then
                            if acts >=u t0 then
                                t1 = 0
                                mem64[a0 + tcp.UdpArpStage.expiry_ns] = t1
                            else
                                invoke arm_tick_if_needed
                            end
                        end
                        idx += 1
                    end
                    goto .r0_loop
                end

                // ---- Event 4b: On-Demand NET1 Microdriver RX Poll (KEY_NET_CHAN_RX_POLL == 501; 0% idle CPU when inactive!) ----
                movi @t0, KEY_NET_CHAN_RX_POLL
                if t1 == t0 then
                    addr @t0, net_chan_poll_armed
                    t1 = 0
                    mem32[t0] = t1:32

                    addr @t0, net_is_channel
                    t1:32 = mem32[t0]
                    if t1:32 == 0 then
                        goto .r0_loop
                    end

                    invoke has_active_net_io
                    if r0 == 0 then
                        goto .r0_loop
                    end

                    idx = 0
                    while idx <u NET_CHAN_RX_BURST do
                        a0 = drv.DRV_NET_OP_RX_POLL
                        a1 = 0
                        a2 = 0
                        invoke net_chan_rpc
                        if r1 ~= err.OK then
                            break
                        end
                        acts := r0
                        if acts >=u NET_CHAN_MIN_FRAME then
                            if acts <=u NET_CHAN_MAX_FRAME then
                                addr @a0, rx_copy_buf
                                addr @a1, net_chan_rx_buf
                                a1 += drv.DrvNetResp.SIZE
                                a2 := acts
                                invoke mem.copy

                                a0 := acts
                                invoke process_rx_frame
                            end
                        end
                        idx += 1
                    end

                    // Re-arm poll ONLY if active TCP sockets, UDP requests, or DHCPv4 handshake remain in flight!
                    invoke has_active_net_io
                    if r0 ~= 0 then
                        invoke arm_net_chan_rx_poll
                    end
                    goto .r0_loop
                end

                // ---- Event 4c: One-Shot DHCPv4 Retry / Lease Renewal Timer (KEY_DHCP_TIMER == 502) ----
                movi @t0, KEY_DHCP_TIMER
                if t1 == t0 then
                    addr @t0, ev_buf
                    a0 = mem64[t0 + ipc.PortEvent.req_id]
                    addr @t1, dhcp_timer_req
                    a1 = mem64[t1]
                    if a0 ~= 0 then
                        if a0 == a1 then
                            a2 = 0
                            mem64[t1] = a2
                            a2:32 = mem32[t0 + ipc.PortEvent.status]
                            if a2:32 == err.OK then
                                invoke dhcp_on_timer
                            end
                        end
                    end
                end

                goto .r0_loop
            end
            ret
        end

_start:
    do
        let role @ abi.s0, rx @ abi.s1, tx @ abi.s2, stage @ abi.s3, retries @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        role = a0                                       // 0 = Prod Client Service, 1 = Guest A Server, 2 = Guest B Client, 100 = Standby

        // 1. Create Port (capacity 64 == PORT_MAX_CQ) + 32 KiB VmObj + RW map packet pool (7 RX + 1 TX page)!
        a0 = sc.SYS_PORT_CREATE
        movi @a1, H_SELF_JOB
        a2 = 64
        a3 = 0
        invoke usys.u_syscall5
        addr @t0, port_h
        mem64[t0] = r0

        a0 = sc.SYS_VMOBJ_CREATE
        movi @a1, H_SELF_JOB
        movi @a2, 32768
        a3 = 0
        invoke usys.u_syscall5
        stage := r0                                     // vmo_h
        addr @t0, pkt_vmo_h
        mem64[t0] = stage

        movi @a0, H_SELF_SPACE
        a1 = 0
        a2 := stage
        a3 = 0
        movi @a4, 32768
        a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
        invoke usys.u_sys_vm_map
        rx := r0
        tx = rx
        movi @t0, 4096
        tx += t0
        addr @t0, pkt_va
        mem64[t0] = rx

        // Role 0: Production Client Service (auto-detects OBJ_DEVICE vs NET1 OBJ_CHANNEL_END inside role0_service!)
        if role == 0 then
            a0 = 0
            invoke role0_service
            a0 = sc.SYS_PROC_EXIT
            a1 = 0
            invoke usys.u_syscall5
        end

        // Role 100: Standby v(N+1) Live Handover Activation Mode (auto-detects Slot 3 backend after HO_OP_ACTIVATE!)
        if role == ROLE_STANDBY then
            invoke standby_activate
            a0 = sc.SYS_PROC_EXIT
            a1 = 0
            invoke usys.u_syscall5
        end

        // M6 Roles (1 = Guest A Server, 2 = Guest B Client): 100% untouched kernel DEV_KIND_NET + DmaBuf path!
        a0 = sc.SYS_DEV_CONTROL
        movi @a1, H_NET_DEV
        a2 = devt.DEV_OP_NET_MAC
        a3 = 0
        a4 = 0
        invoke usys.u_syscall5
        addr @t0, my_mac
        mem64[t0] = r0

        a0 = sc.SYS_DMABUF_CREATE
        a1 := stage
        a2 = 0
        movi @a3, 32768
        a4 = devt.DMA_DIR_BIDIR
        movi @a5, H_NET_DEV
        invoke usys.u_syscall5
        addr @t0, dma_h
        mem64[t0] = r0

        if role == 1 then
            // =================================================================
            // GUEST A SERVER (IP 10.0.2.1): ARP Responder + UDP/TCP Echo + ByteStream (M6)
            // =================================================================
            invoke post_rx
        .srv_loop:
            a0 = sc.SYS_PORT_WAIT
            addr @t0, port_h
            a1 = mem64[t0]
            addr @a2, ev_buf
            a3 = 1
            a4 = 0
            invoke usys.u_syscall5
            addr @t0, ev_buf
            t1 = mem64[t0 + ipc.PortEvent.user_key]
            if t1 ~= 100 then
                goto .srv_loop                          // ignore TX completion (key 200)
            end
            // Check EtherType [12..13]
            t0 = mem8[rx + 12]
            t1 = mem8[rx + 13]
            if t0 == 0x08 then
                if t1 == 0x06 then
                    // ARP packet! Check op == 1 (Request: rx[21] == 1) & target IP == 10.0.2.1
                    t0 = mem8[rx + 21]
                    if t0 == 1 then
                        t0:32 = mem32[rx + 38]
                        movi @t1, IP_GUEST_A_LE
                        if t0:32 == t1:32 then
                            // Build 42-byte ARP Reply in tx[0..42)
                            a0 := tx
                            a1 = rx
                            a1 += 6                     // dst = requester MAC
                            invoke copy_mac
                            a0 = tx
                            a0 += 6
                            addr @a1, my_mac            // src = our MAC
                            invoke copy_mac
                            t0 = 0x08
                            mem8[tx + 12] = t0
                            t0 = 0x06
                            mem8[tx + 13] = t0
                            // Copy ARP fixed header [14..20), set op=2 (Reply)
                            a0 := tx
                            a0 += 14
                            a1 := rx
                            a1 += 14
                            a2 = 6
                            invoke mem.copy
                            t0 = 0
                            mem8[tx + 20] = t0
                            t0 = 2
                            mem8[tx + 21] = t0
                            // SHA = my_mac, SPA = 10.0.2.1, THA = rx[22..28], TPA = rx[28..32]
                            a0 = tx
                            a0 += 22
                            addr @a1, my_mac
                            invoke copy_mac
                            movi @t0, IP_GUEST_A_LE
                            mem32[tx + 28] = t0:32
                            a0 = tx
                            a0 += 32
                            a1 = rx
                            a1 += 22
                            invoke copy_mac
                            t0:32 = mem32[rx + 28]
                            mem32[tx + 38] = t0:32
                            a0 = 42
                            invoke send_tx
                        end
                    end
                elseif t1 == 0x00 then
                    // IPv4 packet! Check dst IP == 10.0.2.1
                    t0:32 = mem32[rx + 30]
                    movi @t1, IP_GUEST_A_LE
                    if t0:32 == t1:32 then
                        // Forward 15-byte payload rx[42..57) to Slot 4 App ByteStream!
                        a0 = sc.SYS_STREAM_WRITE
                        movi @a1, H_APP_STREAM
                        a2 = rx
                        a2 += 42
                        a3 = 15
                        invoke usys.u_syscall5

                        // Build echoed reply in tx[0..58): swap MACs, swap IPs, prefix 'E' + 15B payload!
                        a0 := tx
                        a1 = rx
                        a1 += 6
                        invoke copy_mac
                        a0 = tx
                        a0 += 6
                        addr @a1, my_mac
                        invoke copy_mac
                        a0 := tx
                        a0 += 12
                        a1 := rx
                        a1 += 12
                        a2 = 30
                        invoke mem.copy
                        t0:32 = mem32[rx + 26]          // orig src IP -> dst IP
                        mem32[tx + 30] = t0:32
                        movi @t0, IP_GUEST_A_LE
                        mem32[tx + 26] = t0:32
                        t0 = 'E'
                        mem8[tx + 42] = t0
                        a0 := tx
                        a0 += 43
                        a1 := rx
                        a1 += 42
                        a2 = 15
                        invoke mem.copy
                        a0 = 58
                        invoke send_tx
                    end
                end
            end
            invoke post_rx
            goto .srv_loop
        end

        // =====================================================================
        // GUEST B CLIENT (IP 10.0.2.2): ARP -> Round-Trip #1 (UDP) -> Round-Trip #2 (TCP post-restart!) (M6)
        // =====================================================================
        // Phase 1: Broadcast ARP Request for 10.0.2.1 until ARP Reply arrives!
        invoke post_rx
        retries = 0
    .cli_arp_send:
        if retries >=u 100 then
            a0 = sc.SYS_PROC_EXIT
            a1 = 1
            invoke usys.u_syscall5
        end
        retries += 1
        // Build 42B ARP Request in tx[0..42)
        a0 := tx
        a1 = 0xff
        a2 = 6
        invoke mem.set
        a0 = tx
        a0 += 6
        addr @a1, my_mac
        invoke copy_mac
        t0 = 0x08
        mem8[tx + 12] = t0
        t0 = 0x06
        mem8[tx + 13] = t0
        t0 = 0
        mem8[tx + 14] = t0
        t0 = 1
        mem8[tx + 15] = t0                              // HTYPE=1 (Ethernet)
        t0 = 0x08
        mem8[tx + 16] = t0
        t0 = 0x00
        mem8[tx + 17] = t0                              // PTYPE=0x0800
        t0 = 6
        mem8[tx + 18] = t0
        t0 = 4
        mem8[tx + 19] = t0
        t0 = 0
        mem8[tx + 20] = t0
        t0 = 1
        mem8[tx + 21] = t0                              // OP=1 (Request)
        a0 = tx
        a0 += 22
        addr @a1, my_mac
        invoke copy_mac
        movi @t0, IP_GUEST_B_LE
        mem32[tx + 28] = t0:32
        a0 := tx
        a0 += 32
        a1 = 6
        invoke mem.zero
        movi @t0, IP_GUEST_A_LE
        mem32[tx + 38] = t0:32
        a0 = 42
        invoke send_tx

        // Arm 50 ms retry timer on Port
        a0 = sc.SYS_CLOCK_MONOTONIC
        invoke usys.u_syscall5
        movi @t0, 50000000
        a2 = r0
        a2 += t0
        a0 = sc.SYS_PORT_TIMER
        addr @t0, port_h
        a1 = mem64[t0]
        a3 = 300
        a4 = 0
        invoke usys.u_syscall5

    .cli_arp_wait:
        a0 = sc.SYS_PORT_WAIT
        addr @t0, port_h
        a1 = mem64[t0]
        addr @a2, ev_buf
        a3 = 1
        a4 = 0
        invoke usys.u_syscall5
        addr @t0, ev_buf
        t1 = mem64[t0 + ipc.PortEvent.user_key]
        if t1 == 300 then
            goto .cli_arp_send
        end
        if t1 ~= 100 then
            goto .cli_arp_wait
        end
        // Check if ARP Reply (0x0806, op==2) from 10.0.2.1!
        t0 = mem8[rx + 12]
        t1 = mem8[rx + 13]
        if t0 == 0x08 then
            if t1 == 0x06 then
                t0 = mem8[rx + 21]
                if t0 == 2 then
                    addr @a0, peer_mac
                    a1 = rx
                    a1 += 22
                    invoke copy_mac
                    invoke post_rx
                    goto .cli_rt1
                end
            end
        end
        invoke post_rx
        goto .cli_arp_wait

        // Phase 2: Round-Trip #1 (IPv4 UDP "RUBY-OS-NETD-1!" -> expect "ERUBY-OS-NETD-1!")
    .cli_rt1:
        retries = 0
    .cli_rt1_send:
        if retries >=u 100 then
            a0 = sc.SYS_PROC_EXIT
            a1 = 2
            invoke usys.u_syscall5
        end
        retries += 1
        a0 = 17                                         // UDP
        addr @a1, msg_pkt1
        a2 = 15
        invoke build_ipv4_pkt
        a0 := r0
        invoke send_tx

        a0 = sc.SYS_CLOCK_MONOTONIC
        invoke usys.u_syscall5
        movi @t0, 50000000
        a2 = r0
        a2 += t0
        a0 = sc.SYS_PORT_TIMER
        addr @t0, port_h
        a1 = mem64[t0]
        a3 = 301
        a4 = 0
        invoke usys.u_syscall5

    .cli_rt1_wait:
        a0 = sc.SYS_PORT_WAIT
        addr @t0, port_h
        a1 = mem64[t0]
        addr @a2, ev_buf
        a3 = 1
        a4 = 0
        invoke usys.u_syscall5
        addr @t0, ev_buf
        t1 = mem64[t0 + ipc.PortEvent.user_key]
        if t1 == 301 then
            goto .cli_rt1_send
        end
        if t1 ~= 100 then
            goto .cli_rt1_wait
        end
        t0 = mem8[rx + 42]
        if t0 == 'E' then
            t0 = mem8[rx + 56]                          // '1' in "ERUBY-OS-NETD-1!" -> index 43+13 = 56!
            if t0 == '1' then
                invoke post_rx
                goto .cli_rt2
            end
        end
        invoke post_rx
        goto .cli_rt1_wait

        // Phase 3: Wait 150 ms for Guest A to proc_kill & respawn netd, then Round-Trip #2 (TCP "RUBY-OS-NETD-2!")!
    .cli_rt2:
        a0 = sc.SYS_CLOCK_MONOTONIC
        invoke usys.u_syscall5
        movi @t0, 150000000
        a2 = r0
        a2 += t0
        a0 = sc.SYS_PORT_TIMER
        addr @t0, port_h
        a1 = mem64[t0]
        a3 = 302
        a4 = 0
        invoke usys.u_syscall5
    .cli_pause:
        a0 = sc.SYS_PORT_WAIT
        addr @t0, port_h
        a1 = mem64[t0]
        addr @a2, ev_buf
        a3 = 1
        a4 = 0
        invoke usys.u_syscall5
        addr @t0, ev_buf
        t1 = mem64[t0 + ipc.PortEvent.user_key]
        if t1 == 100 then
            invoke post_rx
            goto .cli_pause
        end
        if t1 ~= 302 then
            goto .cli_pause
        end

        retries = 0
    .cli_rt2_send:
        if retries >=u 100 then
            a0 = sc.SYS_PROC_EXIT
            a1 = 3
            invoke usys.u_syscall5
        end
        retries += 1
        a0 = 6                                          // TCP
        addr @a1, msg_pkt2
        a2 = 15
        invoke build_ipv4_pkt
        a0 := r0
        invoke send_tx

        a0 = sc.SYS_CLOCK_MONOTONIC
        invoke usys.u_syscall5
        movi @t0, 50000000
        a2 = r0
        a2 += t0
        a0 = sc.SYS_PORT_TIMER
        addr @t0, port_h
        a1 = mem64[t0]
        a3 = 303
        a4 = 0
        invoke usys.u_syscall5

    .cli_rt2_wait:
        a0 = sc.SYS_PORT_WAIT
        addr @t0, port_h
        a1 = mem64[t0]
        addr @a2, ev_buf
        a3 = 1
        a4 = 0
        invoke usys.u_syscall5
        addr @t0, ev_buf
        t1 = mem64[t0 + ipc.PortEvent.user_key]
        if t1 == 303 then
            goto .cli_rt2_send
        end
        if t1 ~= 100 then
            goto .cli_rt2_wait
        end
        t0 = mem8[rx + 42]
        if t0 == 'E' then
            t0 = mem8[rx + 56]                          // '2' in "ERUBY-OS-NETD-2!"
            if t0 == '2' then
                a0 = sc.SYS_PROC_EXIT
                a1 = 0
                a2 = 0
                invoke usys.u_syscall5
            end
        end
        invoke post_rx
        goto .cli_rt2_wait
    end

emit mem.text
emit crc.text
emit dhcp4.text
emit handover.text
emit tcp.text
emit usys.text
end
