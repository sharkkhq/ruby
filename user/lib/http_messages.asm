// user/lib/http_messages.asm — Frozen HTTP/HTTPS Client Service Control Protocol (0 bytes emitted)
// Spoken over per-client ChannelEnds granted by emerald.exe (Slot 4 broker) or minted via HTTP_OP_OPEN_CLIENT.
// Every request echoes req_id in HttpRespHdr; large response bodies move 1 sealed RO VmObj,
// HTTP_OP_OPEN_CLIENT moves 1 attenuated per-app ChannelEnd.

HTTP_MSG_MAGIC          = 0x50545448        // "HTTP"
HTTP_PROTO_VERSION      = 1

// Request opcodes (HttpReqHdr.op):
HTTP_OP_FETCH           = 1                 // fetch URL (inline URL + headers + optional body or moved RO VmObj)
HTTP_OP_CANCEL          = 2                 // cancel in-flight req_id for requesting client
HTTP_OP_OPEN_CLIENT     = 3                 // privileged broker -> mint attenuated per-app ChannelEnd

// Client & request policy flags (HttpReqHdr.flags):
CLIENT_FLAG_PUBLIC_ONLY = 0                 // block RFC 1918 / loopback / link-local / CGNAT / multicast / reserved
CLIENT_FLAG_ALLOW_LAN   = 1 << 0            // bit0: permit private/LAN IPv4 targets (broker-attenuated!)
HTTP_REQ_FLAG_ALLOW_LAN = 1 << 0            // alias for bit0 in HttpReqHdr.flags

// HTTP method encoding in HttpReqHdr.flags bits 8..11:
HTTP_METHOD_SHIFT       = 8
HTTP_METHOD_MASK        = 0x0F
HTTP_METHOD_GET         = 0
HTTP_METHOD_POST        = 1
HTTP_METHOD_PUT         = 2
HTTP_METHOD_DELETE      = 3
HTTP_METHOD_HEAD        = 4

// Wire & resource limits:
HTTP_MAX_INLINE_HDRS    = 1024              // response headers inline cap (safely truncated if larger)
HTTP_MAX_INLINE_TOTAL   = 3072              // inline body used iff body_len <= 3072 - headers_len
HTTP_MAX_BODY_BYTES     = 8388608           // 8 MiB hard response body ceiling
HTTP_DEFAULT_BODY_BYTES = 1048576           // 1 MiB default when max_body_bytes == 0
HTTP_DEFAULT_TIMEOUT_MS = 15000             // 15 s default request timeout
HTTP_MAX_TIMEOUT_MS     = 60000             // 60 s maximum request timeout

struct HttpReqHdr, layout=c
    magic:          u32                     // +0x00  HTTP_MSG_MAGIC ("HTTP")
    version:        u16                     // +0x04  HTTP_PROTO_VERSION (1)
    op:             u16                     // +0x06  HTTP_OP_*
    req_id:         u32                     // +0x08  caller correlation ID
    flags:          u32                     // +0x0C  bit0=ALLOW_LAN, bits 8..11=method (0=GET..4=HEAD)
    timeout_ms:     u32                     // +0x10  request timeout in ms (0 -> default)
    url_len:        u16                     // +0x14  inline URL byte length
    headers_len:    u16                     // +0x16  inline extra headers byte length
    body_len:       u32                     // +0x18  request body byte length (inline or moved RO VmObj)
    max_body_bytes: u32                     // +0x1C  max response body bytes (0 -> default, clamped <= 8 MiB)
end
assert HttpReqHdr.SIZE == 32

struct HttpRespHdr, layout=c
    magic:          u32                     // +0x00  HTTP_MSG_MAGIC ("HTTP")
    version:        u16                     // +0x04  HTTP_PROTO_VERSION (1)
    http_status:    u16                     // +0x06  HTTP status code (e.g. 200, 301, 404; 0 on error/open_client)
    req_id:         u32                     // +0x08  echoed caller req_id
    err_code:       i32                     // +0x0C  0=OK, negative Ruby err.* on transport/TLS/SSRF/limit error
    headers_len:    u32                     // +0x10  inline response headers byte length (<= 1024)
    body_len:       u32                     // +0x14  decoded response body byte length (inline or moved RO VmObj)
end
assert HttpRespHdr.SIZE == 24
