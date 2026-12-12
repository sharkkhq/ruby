// user/lib/audio_messages.asm — Frozen AUD1 Audio Service Wire Protocol & Handle Slots (0 bytes emitted)
// Dual-Arch (`sysv_x64` + `aapcs64`), layout=c, compile-time size proofs.

module_version 1, 0, 0

// ============================================================================
// Pre-Wired Handle Slots for audio.exe
// ============================================================================

H_AUD_SELF_PROC         = (1 << 16) | 0
H_AUD_SELF_SPACE        = (1 << 16) | 1
H_AUD_SELF_JOB          = (1 << 16) | 2
H_AUD_PCI               = (1 << 16) | 3         // DEV_KIND_PCI_RAW (RIGHT_INSPECT | RIGHT_CONTROL | RIGHT_DMA)
H_AUD_CTL               = (1 << 16) | 4         // OBJ_CHANNEL_END privileged broker channel (CAN_MINT)
H_AUD_LOG               = (1 << 16) | 5         // optional serial log ByteStream

// ============================================================================
// AUD1 Protocol Magic, Version, Opcodes & Flags
// ============================================================================

AUD_MAGIC               = 0x31445541            // "AUD1" LE
AUD_RING_MAGIC          = 0x52445541            // "AUDR" LE
AUD_PROTO_VERSION       = 1

AUD_OP_GET_STATE        = 1                     // -> AudStateResp (volume, mute, active streams, backend, format)
AUD_OP_SET_VOLUME       = 2                     // arg0=volume_pct(0..100), arg1=muted(0|1) -> AudStateResp
AUD_OP_OPEN_STREAM      = 3                     // -> AudOpenResp + moved 64 KiB shared PCM ring VmObj handle
AUD_OP_CLOSE_STREAM     = 4                     // arg0=stream_id -> AudResp
AUD_OP_KICK             = 5                     // arg0=stream_id -> wakes DMA engine from 0%-idle-CPU stop
AUD_OP_OPEN_CLIENT      = 6                     // broker-only: arg0=client_flags -> AudResp + attenuated ChannelEnd

// Hardware backend kinds
AUD_BACKEND_NONE        = 0
AUD_BACKEND_VIRTIO      = 1                     // VirtIO-Sound PCI (1AF4:1059)
AUD_BACKEND_HDA         = 2                     // Intel High Definition Audio (Class 04:03)

// Per-client privilege flags (enforced by audio.exe on every request)
CLIENT_FLAG_VOLUME_ONLY = 1 << 0                // Wingull / Klink: GET_STATE, SET_VOLUME
CLIENT_FLAG_STREAM      = 1 << 1                // Media apps: GET_STATE, OPEN_STREAM, CLOSE_STREAM, KICK
CLIENT_FLAG_BROKER      = 1 << 2                // Privileged broker (H_AUD_CTL / emerald.exe): CAN_MINT + all ops

// ============================================================================
// Stream Limits & Lock-Free 64 KiB Shared PCM Ring Geometry
// ============================================================================

MAX_AUD_STREAMS         = 8
MAX_AUD_CLIENTS         = 16

AUD_SAMPLE_RATE         = 48000                 // 48 kHz fixed hardware rate
AUD_CHANNELS            = 2                     // Stereo interleaved S16_LE
AUD_BYTES_PER_FRAME     = 4                     // 2 channels * 2 bytes (i16)

AUD_RING_VMO_BYTES      = 65536                 // 64 KiB shared VmObj
AUD_RING_HEADER_BYTES   = 64                    // 1 cache line header at +0x00
AUD_RING_CAP_FRAMES     = 16368                 // (65536 - 64) / 4 = 16368 stereo frames (~341 ms @ 48 kHz)
AUD_PERIOD_FRAMES       = 1024                  // 1024 frames = 4096 bytes (~21.33 ms @ 48 kHz)
AUD_PERIOD_BYTES        = 4096

assert (AUD_RING_HEADER_BYTES + (AUD_RING_CAP_FRAMES * AUD_BYTES_PER_FRAME)) == AUD_RING_VMO_BYTES

// ============================================================================
// Frozen Wire Structs (layout=c, Compile-Time Size Proofs)
// ============================================================================

// ---- Client -> audio.exe Request (32 bytes) ----
struct AudReq, layout=c
    magic:      u32                             // +0x00 AUD_MAGIC ("AUD1")
    version:    u16                             // +0x04 AUD_PROTO_VERSION (1)
    op:         u16                             // +0x06 AUD_OP_*
    seq:        u64                             // +0x08 caller sequence number
    arg0:       u32                             // +0x10 volume_pct / stream_id / client_flags
    arg1:       u32                             // +0x14 muted (0|1) / stream_flags
    arg2:       u32                             // +0x18 reserved (0)
    arg3:       u32                             // +0x1C reserved (0)
end
assert AudReq.SIZE == 32

// ---- audio.exe -> Client Generic / Unified Response (48 bytes) ----
struct AudResp, layout=c
    magic:           u32                        // +0x00 AUD_MAGIC ("AUD1")
    status:          i32                        // +0x04 err.OK or negative error
    seq:             u64                        // +0x08 echoed sequence number
    volume_pct:      u32                        // +0x10 master volume 0..100
    muted:           u32                        // +0x14 master mute 0|1
    active_streams:  u32                        // +0x18 currently open streams (0..8)
    backend_kind:    u32                        // +0x1C AUD_BACKEND_VIRTIO (1) or AUD_BACKEND_HDA (2)
    sample_rate:     u32                        // +0x20 48000
    channels:        u32                        // +0x24 2
    stream_id:       u32                        // +0x28 allocated stream ID (OPEN_STREAM) or 0
    ring_cap_frames: u32                        // +0x2C AUD_RING_CAP_FRAMES (OPEN_STREAM) or 0
end
assert AudResp.SIZE == 48

// ---- Typed State Response View (48 bytes, exact AudResp layout) ----
struct AudStateResp, layout=c
    magic:           u32                        // +0x00 AUD_MAGIC ("AUD1")
    status:          i32                        // +0x04 err.OK or negative error
    seq:             u64                        // +0x08 echoed sequence number
    volume_pct:      u32                        // +0x10 0..100
    muted:           u32                        // +0x14 0|1
    active_streams:  u32                        // +0x18 0..8
    backend_kind:    u32                        // +0x1C 1=VirtIO-Sound, 2=Intel-HDA
    sample_rate:     u32                        // +0x20 48000
    channels:        u32                        // +0x24 2
    reserved0:       u32                        // +0x28 0
    reserved1:       u32                        // +0x2C 0
end
assert AudStateResp.SIZE == 48

// ---- Typed Open-Stream Response View (48 bytes, exact AudResp layout; moves 64 KiB VmObj handle) ----
struct AudOpenResp, layout=c
    magic:           u32                        // +0x00 AUD_MAGIC ("AUD1")
    status:          i32                        // +0x04 err.OK or negative error
    seq:             u64                        // +0x08 echoed sequence number
    volume_pct:      u32                        // +0x10 0..100
    muted:           u32                        // +0x14 0|1
    active_streams:  u32                        // +0x18 1..8
    backend_kind:    u32                        // +0x1C 1=VirtIO-Sound, 2=Intel-HDA
    sample_rate:     u32                        // +0x20 48000
    channels:        u32                        // +0x24 2
    stream_id:       u32                        // +0x28 1..8
    ring_cap_frames: u32                        // +0x2C 16368
end
assert AudOpenResp.SIZE == 48

// ---- Lock-Free 64 KiB Shared PCM Ring Header (64 bytes at VmObj +0x00) ----
// Frames begin at +0x40: S16_LE stereo [left: i16, right: i16] * 16368 frames = 65472 bytes.
// Security invariant: audio.exe snapshots write_idx ONCE and clamps (write_idx - server_read_idx) <= 16368;
// audio.exe NEVER trusts client-mutated cap_frames or read_idx.
struct AudRingHeader, layout=c
    magic:          u32                         // +0x00 AUD_RING_MAGIC ("AUDR")
    version:        u32                         // +0x04 AUD_PROTO_VERSION (1)
    cap_frames:     u32                         // +0x08 advisory capacity (16368)
    sample_rate:    u32                         // +0x0C 48000
    channels:       u32                         // +0x10 2
    flags:          u32                         // +0x14 stream flags
    write_idx:      u32                         // +0x18 client producer monotonic frame index (release-stored)
    read_idx:       u32                         // +0x1C server consumer monotonic frame index (release-stored)
    underruns:      u32                         // +0x20 server-incremented underrun counter
    reserved:       u8[28]                      // +0x24 zero padding to 64-byte cache line
end
assert AudRingHeader.SIZE == 64
assert AudRingHeader.write_idx == 0x18
assert AudRingHeader.read_idx == 0x1C
assert AudRingHeader.underruns == 0x20
