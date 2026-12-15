// user/lib/network_messages.asm — Frozen netd v2 Client Service Control Protocol (0 bytes emitted)
// Spoken over per-client ChannelEnds granted by overseer (Slots 4/5/7) or minted via OPEN_CLIENT.
// Every request echoes (version, op, req_id) in NetRespHdr; CONNECT moves 1 ByteStream, OPEN_CLIENT moves 1 ChannelEnd.

NETD_PROTO_MAGIC    = 0x4E455444            // "NETD"
NETD_PROTO_VERSION  = 2

// Request opcodes (NetReqHdr.op):
NETD_OP_CONNECT     = 1                     // connect TCP IPv4 (ipv4_be, port) -> moves 1 ByteStream handle
NETD_OP_DNS_A       = 2                     // resolve ASCII hostname payload -> ipv4_be in aux0
NETD_OP_SNTP_TIME   = 3                     // query Unix epoch seconds via UDP SNTP (ipv4_be/port override if nonzero) -> aux0
NETD_OP_STATUS      = 4                     // query netd link/MAC/IP -> 16B NetStatusPayload follows NetRespHdr
NETD_OP_CANCEL      = 5                     // cancel pending req_id (in arg0) for requesting client
NETD_OP_OPEN_CLIENT = 6                     // mint dynamic client ChannelEnd (arg0=max_sockets: 0->4, clamped 1..8; flags bit0=CAN_LISTEN) -> moves 1 ChannelEnd, aux0=cli_idx
NETD_OP_LISTEN      = 7                     // bind inbound TCP listener on port (arg0=backlog: 0->4, clamped 1..4) -> aux0=listener_idx (requires CLI_FLAG_CAN_LISTEN)
NETD_OP_ACCEPT      = 8                     // wait asynchronously for next Established child on arg0=listener_idx -> moves 1 ByteStream, aux0=(remote_port<<32)|remote_ip_be
NETD_OP_UNLISTEN    = 9                     // close listener arg0=listener_idx and abort any half-open SynRcvd children
NETD_OP_UDP_BIND    = 10                    // bind userspace UDP socket (port: 0=ephemeral, ipv4_be: 0=any, flags: NETD_UDP_FLAG_*, arg0: ring cap hint) -> aux0=(bound_port<<32)|sock_id (+ optional VmObj handle)
NETD_OP_UDP_SENDTO  = 11                    // send UDP datagram (arg0=sock_id, ipv4_be=dst_ip, port=dst_port) + inline payload [24..24+plen) -> aux0=plen
NETD_OP_UDP_RECVFROM = 12                   // recv UDP datagram (arg0=sock_id, flags: NETD_UDP_FLAG_NONBLOCK) -> aux0=(src_port<<32)|src_ip_be + inline payload
NETD_OP_UDP_CLOSE   = 13                    // close UDP socket arg0=sock_id, free queued RX, cancel parked RECVFROM with ERR_CANCELED
NETD_OP_UDP_KICK    = 14                    // drain per-client lock-free TX datagram ring (arg0=sock_id or 0 for all) -> aux0=drained_count

// NetReqHdr.flags bits (for NETD_OP_OPEN_CLIENT):
NETD_FLAG_CAN_LISTEN = 1                    // grant CLI_FLAG_CAN_LISTEN to minted dynamic client (privileged caller only)

// NetReqHdr.flags bits (for NETD_OP_UDP_BIND / NETD_OP_UDP_RECVFROM):
NETD_UDP_FLAG_RING          = 1             // BIND: attach to per-client shared datagram ring & move duped RW VmObj handle in reply
NETD_UDP_FLAG_RING_ATTACHED = 2             // BIND: attach to client's already-created shared datagram ring without moving a handle
NETD_UDP_FLAG_NONBLOCK      = 4             // BIND / RECVFROM: non-blocking receive (returns ERR_AGAIN if RX queue empty)

// Userspace UDP Datagram & Lock-Free Shared Ring Constants (per-client multiplexed VmObj):
NETD_UDP_MAX_PAYLOAD       = 1472           // 1500 MTU - 20 IPv4 - 8 UDP
NETD_UDP_LOOPBACK_IP       = 0x0100007F     // 127.0.0.1 in network byte order (LE u32)
NETD_UDP_RING_MAGIC        = 0x52504455     // "UDPR"
NETD_UDP_RING_VERSION      = 1
NETD_UDP_RING_DEFAULT_CAP  = 32             // 32 TX slots + 32 RX slots (power of 2)
NETD_UDP_RING_F_CLOSED     = 1              // set by netd on HO_OP_RETIRE / handover close
NETD_UDP_RING_SLOT_STRIDE  = 1536           // NetUdpRingSlot.SIZE (24 * 64B cache lines)
NETD_UDP_RING_TX_OFF       = 128            // NetUdpRingHdr.SIZE
NETD_UDP_RING_RX_OFF       = 49280          // 128 + 32 * 1536
NETD_UDP_RING_VMO_SIZE     = 102400         // 25 * 4096 B (>= 128 + 64 * 1536 = 98432 B)

struct NetReqHdr, layout=c
    magic:      u32                         // +0x00  NETD_PROTO_MAGIC
    version:    u16                         // +0x04  NETD_PROTO_VERSION (2)
    op:         u16                         // +0x06  NETD_OP_*
    req_id:     u32                         // +0x08  caller correlation ID
    port:       u16                         // +0x0C  TCP/UDP destination port (host byte order)
    flags:      u16                         // +0x0E  reserved (0)
    ipv4_be:    u32                         // +0x10  IPv4 address in network byte order (0=default)
    arg0:       u32                         // +0x14  target req_id (CANCEL) / max_sockets (OPEN_CLIENT) / aux
end
assert NetReqHdr.SIZE == 24

struct NetRespHdr, layout=c
    magic:      u32                         // +0x00  NETD_PROTO_MAGIC
    version:    u16                         // +0x04  NETD_PROTO_VERSION (2)
    op:         u16                         // +0x06  echoed NETD_OP_*
    req_id:     u32                         // +0x08  echoed caller req_id
    status:     i32                         // +0x0C  canonical Ruby error code (0=OK, <0=ERR_*)
    aux0:       u64                         // +0x10  ipv4_be / unix_epoch_sec / sock_idx / cli_idx
end
assert NetRespHdr.SIZE == 24

struct NetStatusPayload, layout=c
    mac:        u8[6]                       // +0x00  NIC 6-byte MAC address
    link_up:    u8                          // +0x06  1=up, 0=down
    active_tcp: u8                          // +0x07  active TCP socket count (0..TCP_MAX_SOCKS)
    local_ip:   u32                         // +0x08  local IPv4 (network byte order, e.g. 10.0.2.15)
    gw_ip:      u32                         // +0x0C  gateway IPv4 (network byte order, e.g. 10.0.2.2)
end
assert NetStatusPayload.SIZE == 16

// Per-client multiplexed lock-free UDP datagram ring header (2 cache lines = 128 B).
// Cache line 0 (+0x00..+0x3F): metadata + client-written producer/consumer indices.
// Cache line 1 (+0x40..+0x7F): netd-written consumer/producer indices + drop counters.
struct NetUdpRingHdr, layout=c
    magic:        u32                       // +0x00  NETD_UDP_RING_MAGIC ("UDPR")
    version:      u32                       // +0x04  NETD_UDP_RING_VERSION (1)
    tx_cap:       u32                       // +0x08  TX ring slot capacity (default 32, power of 2)
    rx_cap:       u32                       // +0x0C  RX ring slot capacity (default 32, power of 2)
    slot_stride:  u32                       // +0x10  1536 (NetUdpRingSlot.SIZE)
    flags:        u32                       // +0x14  NETD_UDP_RING_F_*
    tx_write_idx: u32                       // +0x18  client producer monotonic index
    rx_read_idx:  u32                       // +0x1C  client consumer monotonic index
    reserved0:    u8[32]                    // +0x20..+0x3F
    tx_read_idx:  u32                       // +0x40  netd consumer monotonic index
    rx_write_idx: u32                       // +0x44  netd producer monotonic index
    tx_drops:     u32                       // +0x48  invalid/unowned TX slot drops
    rx_drops:     u32                       // +0x4C  RX ring full drops
    reserved1:    u8[48]                    // +0x50..+0x7F
end
assert NetUdpRingHdr.SIZE == 128
assert NetUdpRingHdr.tx_read_idx == 64

// Single TX or RX UDP datagram ring slot (1536 B = 24 cache lines; supports full 1472 B MTU payload).
struct NetUdpRingSlot, layout=c
    sock_id:    u32                         // +0x00  1-based UDP socket ID
    peer_ip_be: u32                         // +0x04  dst_ip (TX) or src_ip (RX) in network byte order
    peer_port:  u16                         // +0x08  dst_port (TX) or src_port (RX) in host byte order
    pay_len:    u16                         // +0x0A  payload byte length (0..NETD_UDP_MAX_PAYLOAD)
    flags:      u32                         // +0x0C  reserved (0)
    payload:    u8[1472]                    // +0x10..+0x5CF  datagram payload
    pad:        u8[48]                      // +0x5D0..+0x5FF  align to 1536 B
end
assert NetUdpRingSlot.SIZE == 1536
assert NetUdpRingSlot.payload == 16
