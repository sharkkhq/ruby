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

// NetReqHdr.flags bits (for NETD_OP_OPEN_CLIENT):
NETD_FLAG_CAN_LISTEN = 1                    // grant CLI_FLAG_CAN_LISTEN to minted dynamic client (privileged caller only)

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
