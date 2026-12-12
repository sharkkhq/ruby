// user/remote/rdes_proto.asm — Frozen RDES1 Remote Desktop, Agent & Fuzz Wire Protocol (0 bytes emitted)
// Shared by user/remote/remote.asm (Ruby server) and user/remote/cli/remote_host.asm (cross-OS host CLI/viewer/fuzzer).
// Transport: Noise_IK_25519_ChaChaPoly_SHA256 (1-RTT paired/dev) or Noise_XX_25519_ChaChaPoly_SHA256 (PIN pairing).
// Zero plaintext fallback; every post-handshake record is AEAD-framed:
//   [cipher_len: u32 LE] [AEAD_ciphertext(RdesFrameHdr + payload) + 16B Poly1305 tag]

RDES_MAGIC_LO        = 0x53454452            // "RDES" (LE)
RDES_MAGIC_HI        = 0x00010031            // "1\0\x01\0" (LE) -> full 8B prologue = "RDES1\0\x01\0"
RDES_VERSION         = 1
RDES_DEFAULT_PORT    = 7070

// Cleartext handshake hello modes (RdesHelloHdr.mode)
RDES_MODE_IK         = 1                     // Noise_IK (1-RTT paired or --remote-dev)
RDES_MODE_XX         = 2                     // Noise_XX (PIN pairing)

// Maximum record / tile bounds (fixed BSS arena, zero heap allocations)
RDES_MAX_CIPHER_LEN  = 327680                // 320 KiB max encrypted frame
RDES_MAX_PLAIN_LEN   = 327664                // 320 KiB - 16 B tag
RDES_TILE_MAX_DIM    = 256                   // 256x256 RGBA8 = 262,144 B raw max per tile
RDES_FRAME_CREDITS   = 2                     // 2-credit client frame-ack flow control
RDES_HANDSHAKE_MS    = 3000                  // 3s hard handshake deadline

// Tile pixel codecs (RdesTileHdr.codec)
RDES_CODEC_RAW_RGBA  = 0                     // uncompressed [R,G,B,A]
RDES_CODEC_QOI       = 1                     // lossless QOI (std/gfx/qoi.asm)
RDES_CODEC_LZ4_RGBA  = 2                     // LZ4-compressed RGBA8 (std/compress/lz4.asm)

// Post-handshake encrypted opcodes (RdesFrameHdr.opcode)
// Server -> Client (0x01..0x7F)
RDES_OP_SERVER_HELLO = 0x01                  // RdesServerHello
RDES_OP_FRAME_BEGIN  = 0x02                  // RdesFrameBegin
RDES_OP_FRAME_TILE   = 0x03                  // RdesTileHdr + encoded pixel bytes
RDES_OP_FRAME_END    = 0x04                  // RdesFrameEnd
RDES_OP_SNAP_RESP    = 0x05                  // proto.RemoteSnapshotHeader + RemoteWindowEntry[N]
RDES_OP_HIT_RESP     = 0x06                  // proto.RemoteHitTestResp
RDES_OP_CLIP_PUSH    = 0x07                  // UTF-8 clipboard bytes (server -> client)
RDES_OP_WAIT_IDLE_R  = 0x08                  // RdesWaitIdleResp
RDES_OP_ERROR        = 0x7F                  // RdesErrorMsg

// Client -> Server (0x80..0xFF)
RDES_OP_FRAME_ACK    = 0x81                  // RdesFrameAck (replenishes 2-credit window)
RDES_OP_INPUT        = 0x82                  // RdesInputPayload (maps 1:1 to proto.RemoteInputMsg)
RDES_OP_SNAP_REQ     = 0x83                  // empty payload -> RDES_OP_SNAP_RESP
RDES_OP_HIT_REQ      = 0x84                  // RdesHitReq -> RDES_OP_HIT_RESP
RDES_OP_CLIP_SET     = 0x85                  // UTF-8 clipboard bytes (client -> server)
RDES_OP_WAIT_IDLE    = 0x86                  // RdesWaitIdleReq -> RDES_OP_WAIT_IDLE_R
RDES_OP_CLIP_GET     = 0x87                  // empty payload -> RDES_OP_CLIP_PUSH
RDES_OP_PING         = 0x88                  // empty payload -> RDES_OP_WAIT_IDLE_R (liveness)

// Cleartext handshake preamble (12 bytes + msg1[msg1_len])
struct RdesHelloHdr, layout=c
    magic_lo:    u32                         // +0x00  RDES_MAGIC_LO ("RDES")
    magic_hi:    u32                         // +0x04  RDES_MAGIC_HI ("1\0\x01\0")
    mode:        u8                          // +0x08  RDES_MODE_IK or RDES_MODE_XX
    flags:       u8                          // +0x09  reserved (0)
    msg_len:     u16                         // +0x0A  Noise handshake message byte length
end
assert RdesHelloHdr.SIZE == 12

// Encrypted frame header (4 bytes inside every AEAD record)
struct RdesFrameHdr, layout=c
    opcode:      u8                          // +0x00  RDES_OP_*
    flags:       u8                          // +0x01  opcode-specific flags
    seq:         u16                         // +0x02  caller correlation seq
end
assert RdesFrameHdr.SIZE == 4

struct RdesServerHello, layout=c
    width:       u32                         // +0x00  native scanout width px
    height:      u32                         // +0x04  native scanout height px
    scale_q16:   u32                         // +0x08  display Retina scale_q16
    granted_caps: u32                        // +0x0C  REMOTE_CAP_* bitmask
    session_flags: u32                       // +0x10  bit0=dev_mode, bit1=locked
    scanout_gen: u32                         // +0x14  current scanout generation
end
assert RdesServerHello.SIZE == 24

struct RdesFrameBegin, layout=c
    frame_seq:   u32                         // +0x00
    scanout_gen: u32                         // +0x04
    width:       u32                         // +0x08
    height:      u32                         // +0x0C
    cursor_x_pt: i16                         // +0x10
    cursor_y_pt: i16                         // +0x12
    cursor_kind: u16                         // +0x14
    tile_count:  u16                         // +0x16
    flags:       u32                         // +0x18  REMOTE_DMG_* (bit0=locked, bit2=full)
end
assert RdesFrameBegin.SIZE == 28

struct RdesTileHdr, layout=c
    x:           u16                         // +0x00  pixel X in scanout
    y:           u16                         // +0x02  pixel Y in scanout
    w:           u16                         // +0x04  tile width px (1..256)
    h:           u16                         // +0x06  tile height px (1..256)
    codec:       u8                          // +0x08  RDES_CODEC_*
    pad0:        u8                          // +0x09
    pad1:        u16                         // +0x0A
    data_len:    u32                         // +0x0C  encoded payload byte length following header
end
assert RdesTileHdr.SIZE == 16

struct RdesFrameEnd, layout=c
    frame_seq:   u32                         // +0x00
end
assert RdesFrameEnd.SIZE == 4

struct RdesFrameAck, layout=c
    frame_seq:   u32                         // +0x00
end
assert RdesFrameAck.SIZE == 4

struct RdesInputPayload, layout=c
    kind:           u8                       // +0x00  proto.REMOTE_IN_* (1..6)
    button_or_mods: u8                       // +0x01
    keycode:        u16                      // +0x02
    x_or_dx:        i32                      // +0x04
    y_or_dy:        i32                      // +0x08
    utf32:          u32                      // +0x0C
end
assert RdesInputPayload.SIZE == 16

struct RdesHitReq, layout=c
    x_pt:        i32                         // +0x00
    y_pt:        i32                         // +0x04
end
assert RdesHitReq.SIZE == 8

struct RdesWaitIdleReq, layout=c
    timeout_ms:  u32                         // +0x00
end
assert RdesWaitIdleReq.SIZE == 4

struct RdesWaitIdleResp, layout=c
    idle:        u32                         // +0x00  1=quiescent, 0=timed out
    frame_seq:   u32                         // +0x04
end
assert RdesWaitIdleResp.SIZE == 8

struct RdesErrorMsg, layout=c
    code:        i32                         // +0x00  canonical Ruby error code
    detail_len:  u32                         // +0x04
end
assert RdesErrorMsg.SIZE == 8

// Deterministic dev-only X25519 private keys (used ONLY when --remote-dev is explicitly enabled;
// bare metal always generates random CSPRNG host keys and defaults to [remote] enabled = false).
// Public keys are derived at runtime via x25519.pubkey() / noise.init() so server & client always match.
RDES_DEV_SRV_KEY_SEED = 0x52444553           // "RDES" deterministic fill pattern tag
RDES_DEV_CLI_KEY_SEED = 0x434C4931           // "CLI1" deterministic fill pattern tag
