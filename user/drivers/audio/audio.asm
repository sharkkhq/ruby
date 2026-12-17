// user/drivers/audio/audio.asm — Standalone Dual-Arch Bare-Metal Userspace Audio Driver (`audio.exe`)
// Serves AUD1 over Slot 4 (H_AUD_CTL broker + up to 15 attenuated clients) using raw PCIe handle Slot 3 (H_AUD_PCI).
// Supports BOTH:
//   1. VirtIO-Sound PCI (1AF4:1059, QEMU virtio-sound-pci): controlq (0) + 2-desc chained txq (2), 48 kHz S16_LE stereo.
//   2. Intel High Definition Audio (Class 04:03, bare-metal laptops & QEMU intel-hda): GCTL.CRST reset + SDI wake delay,
//      single 4 KiB 128B-aligned CORB/RIRB/BDL control DmaBuf, RINTCNT=1 + UNSOL filtering, dynamic OSD0 = 0x80 + ISS*0x20,
//      bounded cycle-safe codec BFS via audio_core.hda_find_output_path.
// 0% idle CPU: stops DMA automatically when all streams drain + 1 silence period, parked in SYS_PORT_WAIT!
// 100% PIC, 0 RWX, --no-simd, --contracts proven on sysv_x64 & aapcs64.

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/dev_types.asm" as devt
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "std/hash/crc32c.asm" as crc
import "user/lib/system_calls.asm" as usys
import "user/lib/handover.asm" as handover
import "user/lib/driver.asm" as drv
import "user/lib/audio_messages.asm" as aud
import "user/drivers/audio/audio_core.asm" as core

if_arch x86
    bits 64
    AUD_IS_ARM64 = 0
elseif_arch aarch64
    AUD_IS_ARM64 = 1
end

export _start

// ============================================================================
// PCI & Port Correlation Constants
// ============================================================================

PCI_VENDOR_VIRTIO           = 0x1af4
PCI_DEV_VIRTIO_SND          = 0x1059
PCI_CLASS_MULTIMEDIA        = 0x04
PCI_SUBCLASS_HDA            = 0x03

AUD_KEY_PCI_IRQ             = 1
AUD_KEY_CLI_BASE            = 100               // 100..115 -> client slots 0..15

// ============================================================================
// VirtIO-Sound v1.2 Wire Constants
// ============================================================================

VIRTIO_SND_VQ_CONTROL       = 0
VIRTIO_SND_VQ_TX            = 2

VIRTIO_SND_R_PCM_SET_PARAMS = 0x0101
VIRTIO_SND_R_PCM_PREPARE    = 0x0102
VIRTIO_SND_R_PCM_RELEASE    = 0x0103
VIRTIO_SND_R_PCM_START      = 0x0104
VIRTIO_SND_R_PCM_STOP       = 0x0105
VIRTIO_SND_S_OK             = 0x8000

VIRTIO_SND_PCM_FMT_S16      = 5
VIRTIO_SND_PCM_RATE_48000   = 7

// VirtIO TX DMA slot layout (each slot = 2-page 8 KiB DmaBuf)
VSND_TX_HDR_BYTES           = 4                 // virtio_snd_pcm_xfer { stream_id: u32 }
VSND_TX_XFER_BYTES          = 4 + aud.AUD_PERIOD_BYTES // 4100 bytes
VSND_TX_STATUS_OFF          = 0x1100            // 8-byte virtio_snd_pcm_status { status, latency_bytes }
VSND_TX_BUF_BYTES           = 8192              // 2 pages per TX slot

// ============================================================================
// Intel HDA MMIO Register & Verb Constants
// ============================================================================

HDA_REG_GCAP                = 0x00              // u16: [15:12]=OSS, [11:8]=ISS
HDA_REG_GCTL                = 0x08              // u32: bit 0 = CRST
HDA_REG_STATESTS            = 0x0E              // u16: bits [14:0] = codec SDI wake
HDA_REG_INTCTL              = 0x20              // u32: bit 31 = GIE, bit 30 = CIE, bits [29:0] = SIE
HDA_REG_INTSTS              = 0x24              // u32: interrupt status
HDA_REG_CORBLBASE           = 0x40              // u32
HDA_REG_CORBUBASE           = 0x44              // u32
HDA_REG_CORBWP              = 0x48              // u16
HDA_REG_CORBRP              = 0x4A              // u16: bit 15 = CORBRPRST
HDA_REG_CORBCTL             = 0x4C              // u8: bit 1 = CORBRUN
HDA_REG_CORBSIZE            = 0x4E              // u8: [1:0]=size (2=256), [7:4]=cap
HDA_REG_RIRBLBASE           = 0x50              // u32
HDA_REG_RIRBUBASE           = 0x54              // u32
HDA_REG_RIRBWP              = 0x58              // u16: bit 15 = RIRBWPRST
HDA_REG_RINTCNT             = 0x5A              // u16: response interrupt count
HDA_REG_RIRBCTL             = 0x5C              // u8: bit 1 = RIRBDMAEN, bit 0 = RINTCTL
HDA_REG_RIRBSTS             = 0x5D              // u8: bit 0 = RINTFL
HDA_REG_RIRBSIZE            = 0x5E              // u8: [1:0]=size (2=256), [7:4]=cap

// HDA Stream Descriptor Offsets (relative to OSD0 = 0x80 + ISS * 0x20)
HDA_SD_CTL                  = 0x00              // 24-bit: bit0=SRST, bit1=RUN, bit2=IOCE, [23:20]=STRM
HDA_SD_STS                  = 0x03              // u8 W1C: bit2=BCIS, bit3=FIFOE, bit4=DESE
HDA_SD_LPIB                 = 0x04              // u32: Link Position in Buffer
HDA_SD_CBL                  = 0x08              // u32: Cyclic Buffer Length
HDA_SD_LVI                  = 0x0C              // u16: Last Valid Index
HDA_SD_FMT                  = 0x12              // u16: Stream Format (0x0011 = 48kHz, 16-bit, 2ch)
HDA_SD_BDPL                 = 0x18              // u32: BDL Pointer Low
HDA_SD_BDPU                 = 0x1C              // u32: BDL Pointer High

// Single 4 KiB 128B-aligned HDA Control DmaBuf layout
HDA_CTRL_CORB_OFF           = 0x000             // 256 * 4 B = 1024 B
HDA_CTRL_RIRB_OFF           = 0x400             // 256 * 8 B = 2048 B
HDA_CTRL_BDL_OFF            = 0xC00             // 2 * 16 B = 32 B (128B aligned!)

HDA_FMT_48K_S16_STEREO      = 0x0011            // Base=48kHz(0), Mult=1(0), Div=1(0), Bits=16(1), Chan=2(1)
HDA_VERB_GET_PARAM          = 0xF00
HDA_VERB_GET_CONN_ENTRY     = 0xF02
HDA_VERB_GET_DEF_CFG        = 0xF1C
HDA_VERB_SET_STREAM_FMT     = 0x200             // 4-bit verb 0x2 + 16-bit payload
HDA_VERB_SET_AMP_GAIN       = 0x300             // 4-bit verb 0x3 + 16-bit payload
HDA_VERB_SET_POWER_STATE    = 0x705
HDA_VERB_SET_CONV_STREAM    = 0x706
HDA_VERB_SET_PIN_CTL        = 0x707
HDA_VERB_SET_EAPD           = 0x70C

HDA_PARAM_NODE_COUNT        = 0x04
HDA_PARAM_FN_GROUP_TYPE     = 0x05
HDA_PARAM_WIDGET_CAPS       = 0x09
HDA_PARAM_PIN_CAPS          = 0x0C
HDA_PARAM_CONN_LIST_LEN     = 0x0E

// ============================================================================
// Internal Tracking Structs (layout=c)
// ============================================================================

struct AudClient, layout=c
    active:     u32                             // +0x00 1 if connected
    flags:      u32                             // +0x04 CLIENT_FLAG_*
    chan_h:     u64                             // +0x08 server ChannelEnd handle
end
assert AudClient.SIZE == 16

struct DmaSgEntry, layout=c
    iova:       u64                             // +0x00
    len:        u64                             // +0x08
end
assert DmaSgEntry.SIZE == 16

struct HdaBdlEntry, layout=c
    addr:       u64                             // +0x00 128B-aligned buffer physical/IOVA address
    len:        u32                             // +0x08 byte length (4096)
    ioc:        u32                             // +0x0C bit 0 = Interrupt on Completion (1)
end
assert HdaBdlEntry.SIZE == 16

// ============================================================================
// BSS State
// ============================================================================

region bss, write, nobits, align=16
    g_port_h:           reserve u64
    g_sleep_port:       reserve u64
    g_backend:          reserve u64             // AUD_BACKEND_VIRTIO (1) or AUD_BACKEND_HDA (2)
    g_volume_pct:       reserve u32             // 0..100 (default 80)
    g_muted:            reserve u32             // 0|1
    g_dma_running:      reserve u32             // 1 while hardware DMA is active, 0 when stopped (0% idle CPU)
    g_silence_periods:  reserve u32             // consecutive silent periods mixed
    g_next_stream_id:   reserve u32             // monotonic 1-based stream ID
    g_active_streams:   reserve u32             // count of open streams

    // Multi-client & stream tables
    g_clients:          reserve u8[256]         // 16 * AudClient (16 B)
    g_streams:          reserve u8[256]         // 8 * core.StreamSlot (32 B)

    // VirtIO-Sound state
    g_caps:             reserve u8[drv.VirtioPciCaps.SIZE]
    g_vq_ctl:           reserve u8[drv.VirtioQueue.SIZE]
    g_vq_tx:            reserve u8[drv.VirtioQueue.SIZE]
    g_vsnd_ctl_vmo:     reserve u64
    g_vsnd_ctl_dma:     reserve u64
    g_vsnd_ctl_va:      reserve u64
    g_vsnd_ctl_iova:    reserve u64
    g_vsnd_tx_vmo:      reserve u64[2]
    g_vsnd_tx_dma:      reserve u64[2]
    g_vsnd_tx_va:       reserve u64[2]
    g_vsnd_tx_iova0:    reserve u64[2]
    g_vsnd_tx_len0:     reserve u64[2]
    g_vsnd_tx_iova1:    reserve u64[2]
    g_vsnd_tx_inflight: reserve u32[2]
    g_sg_tmp:           reserve u8[64]          // 4 * DmaSgEntry

    // Intel HDA state
    g_hda_bar_va:       reserve u64
    g_hda_bar_vmo:      reserve u64
    g_hda_bar_sz:       reserve u64
    g_hda_iss:          reserve u32
    g_hda_osd0_off:     reserve u32             // 0x80 + (ISS * 0x20), NEVER hardcoded!
    g_hda_cad:          reserve u32
    g_hda_corb_wp:      reserve u32
    g_hda_rirb_rp:      reserve u32
    g_hda_corb_mask:    reserve u32
    g_hda_rirb_mask:    reserve u32
    g_hda_last_half:    reserve u32
    g_hda_ctrl_vmo:     reserve u64
    g_hda_ctrl_dma:     reserve u64
    g_hda_ctrl_va:      reserve u64
    g_hda_ctrl_iova:    reserve u64
    g_hda_pcm_vmo:      reserve u64[2]
    g_hda_pcm_dma:      reserve u64[2]
    g_hda_pcm_va:       reserve u64[2]
    g_hda_pcm_iova:     reserve u64[2]
    g_hda_widgets:      reserve u8[1536]        // 64 * core.HdaWidget (24 B)
    g_hda_path:         reserve u8[core.HdaPathResult.SIZE]

    // IPC scratch buffers
    g_ev:               reserve u8[ipc.PortEvent.SIZE]
    g_req_buf:          reserve u8[64]
    g_resp_buf:         reserve u8[64]
    g_chan_pair:        reserve u64[2]
end

// ============================================================================
// Machine-Checked Contracts
// ============================================================================

contract aud_sleep_ns
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract aud_log
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 64
    stack_net 0
end

contract vsnd_ctl_cmd
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 384
    stack_net 0
end

contract vsnd_pcm_simple
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 448
    stack_net 0
end

contract vsnd_submit_slot
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

contract vsnd_init
    inputs    none
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

contract vsnd_start_dma
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 768
    stack_net 0
end

contract vsnd_stop_dma
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract vsnd_on_irq
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 768
    stack_net 0
end

contract hda_verb
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 384
    stack_net 0
end

contract hda_init
    inputs    none
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 1024
    stack_net 0
end

contract hda_fill_half
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

contract hda_start_dma
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 768
    stack_net 0
end

contract hda_stop_dma
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract hda_on_irq
    inputs    none
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 768
    stack_net 0
end

contract aud_close_stream_slot
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

contract aud_close_client
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 320
    stack_net 0
end

contract aud_fill_state_resp
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.t0, abi.t1, flags
    stack_max 64
    stack_net 0
end

contract aud_handle_client
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 1024
    stack_net 0
end

contract _start
    inputs    abi.arg0
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 1536
    stack_net 0
end

// ============================================================================
// Read-Only Data
// ============================================================================

region rodata, alloc, align=16
    msg_virtio_up:
        byte "[audio] VirtIO-Sound 1AF4:1059 ready (48kHz S16_LE stereo, 0%-idle DMA)\n"
    msg_virtio_up_end:

    msg_hda_up:
        byte "[audio] Intel HDA 04:03 ready (48kHz S16_LE stereo, 0%-idle DMA)\n"
    msg_hda_up_end:

    msg_no_dev:
        byte "[audio] unsupported PCI audio device\n"
    msg_no_dev_end:

    align 16
    emit crc.rodata
end

// ============================================================================
// Text Implementation
// ============================================================================

region text, exec, align=16

    // aud_sleep_ns(arg0=delay_ns) — Port-blocked sleep (zero busy-wait!)
    align 4
    aud_sleep_ns:
        do
            let dur_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, locals(ev: u8[64]), align 16
                dur_s := a0
                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                a4 := r0
                a4 += dur_s
                a0 = sc.SYS_PORT_WAIT
                addr @t0, g_sleep_port
                a1 = mem64[t0]
                addr_stack @a2, frame.ev
                a3 = 1
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // aud_log(arg0=msg_ptr, arg1=msg_len) — optional serial log to H_AUD_LOG (Slot 5)
    align 4
    aud_log:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            frame save abi.lr, align 16
                a3 := a1
                a2 := a0
                a0 = sc.SYS_STREAM_WRITE
                movi @a1, aud.H_AUD_LOG
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    // ========================================================================
    // Backend 1: VirtIO-Sound (1AF4:1059)
    // ========================================================================

    // vsnd_ctl_cmd(arg0=req_len) -> ret0=err
    // Submits controlq (0) 2-descriptor chain (req at ctl+0x000, 4B resp at ctl+0x100) and waits for VIRTIO_SND_S_OK.
    align 4
    vsnd_ctl_cmd:
        do
            let rlen_s @ abi.s0, cva_s @ abi.s1, ciova_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                rlen_s := a0
                addr @t0, g_vsnd_ctl_va
                cva_s = mem64[t0]
                addr @t0, g_vsnd_ctl_iova
                ciova_s = mem64[t0]

                // Clear response code before issuing
                t0 = 0
                mem32[cva_s + 0x100] = t0:32

                // Sync control request FOR_DEV
                addr @t0, g_vsnd_ctl_dma
                a0 = mem64[t0]
                a1 = 0
                a2 = 512
                a3 = devt.DMA_SYNC_FOR_DEV
                invoke drv.dmabuf_sync

                // Descriptor 0: device-readable request
                addr @t0, g_vq_ctl
                a0 = mem64[t0 + drv.VirtioQueue.va]
                a1 = 0
                a2 := ciova_s
                a3 := rlen_s
                a4 = drv.VIRTQ_DESC_F_NEXT
                a5 = 1
                invoke drv.virtio_desc_set

                // Descriptor 1: device-writable 4-byte virtio_snd_hdr response
                addr @t0, g_vq_ctl
                a0 = mem64[t0 + drv.VirtioQueue.va]
                a1 = 1
                a2 := ciova_s
                a2 += 0x100
                a3 = 4
                a4 = drv.VIRTQ_DESC_F_WRITE
                a5 = 0
                invoke drv.virtio_desc_set

                // Kick controlq & wait on Port for completion
                addr @a0, g_caps
                addr @a1, g_vq_ctl
                a2 = 0
                invoke drv.virtio_kick

                movi @a0, aud.H_AUD_PCI
                addr @t0, g_sleep_port
                a1 = mem64[t0]
                addr @a2, g_caps
                addr @a3, g_vq_ctl
                invoke drv.virtio_wait_used
                if r0 ~= err.OK then
                    goto .done
                end

                // Sync response FOR_CPU & verify VIRTIO_SND_S_OK (0x8000)
                addr @t0, g_vsnd_ctl_dma
                a0 = mem64[t0]
                a1 = 0x100
                a2 = 64
                a3 = devt.DMA_SYNC_FOR_CPU
                invoke drv.dmabuf_sync

                t0:32 = mem32[cva_s + 0x100]
                movi @t1, VIRTIO_SND_S_OK
                if t0:32 ~= t1:32 then
                    r0 = err.ERR_IO
                    goto .done
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // vsnd_pcm_simple(arg0=code: PREPARE/RELEASE/START/STOP) -> ret0=err
    align 4
    vsnd_pcm_simple:
        do
            let a0 @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, g_vsnd_ctl_va
                t0 = mem64[t0]
                mem32[t0 + 0] = a0:32                   // hdr.code
                t1 = 0
                mem32[t0 + 4] = t1:32                   // stream_id = 0
                a0 = 8
                invoke vsnd_ctl_cmd
            end
            ret
        end

    // vsnd_submit_slot(arg0=slot 0|1) -> ret0=any_audio (0|1)
    // Mixes 1 period into TX slot, syncs DMA FOR_DEV, submits 2-desc chained buffer to txq (2).
    align 4
    vsnd_submit_slot:
        do
            let slot_s @ abi.s0, va_s @ abi.s1, any_s @ abi.s2, qva_s @ abi.s3, dbase_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                slot_s := a0
                addr @t0, g_vsnd_tx_va
                va_s = mem64[t0 + slot_s * 8]

                // Write 4-byte virtio_snd_pcm_xfer header { stream_id = 0 } at +0x0000
                t0 = 0
                mem32[va_s + 0] = t0:32

                // Acquire barrier before snapshotting client write_idx in mix_period
                invoke drv.mmio_barrier

                // Mix 1024 stereo frames (4096 B) directly at va_s + 4
                addr @a0, g_streams
                a1 = aud.MAX_AUD_STREAMS
                a2 := va_s
                a2 += VSND_TX_HDR_BYTES
                movi @a3, aud.AUD_PERIOD_FRAMES
                addr @t0, g_volume_pct
                a4:32 = mem32[t0]
                addr @t0, g_muted
                a5:32 = mem32[t0]
                invoke core.mix_period
                any_s := r0

                // Release barrier after publishing read_idx
                invoke drv.mmio_barrier

                // Clear 8-byte status at +0x1100
                t0 = 0
                mem64[va_s + VSND_TX_STATUS_OFF] = t0

                // Sync entire 8 KiB slot FOR_DEV
                addr @t0, g_vsnd_tx_dma
                a0 = mem64[t0 + slot_s * 8]
                a1 = 0
                movi @a2, VSND_TX_BUF_BYTES
                a3 = devt.DMA_SYNC_FOR_DEV
                invoke drv.dmabuf_sync

                // Descriptor base: slot 0 -> descs 0..2, slot 1 -> descs 4..6
                dbase_s := slot_s
                dbase_s <<= 2
                addr @t0, g_vq_tx
                qva_s = mem64[t0 + drv.VirtioQueue.va]

                // Check SG contiguity: if sg[0].len >= 4100 -> 2-descriptor chain!
                addr @t0, g_vsnd_tx_len0
                t1 = mem64[t0 + slot_s * 8]
                movi @t0, VSND_TX_XFER_BYTES
                if t1 >=u t0 then
                    // Fast 2-descriptor chain:
                    //   desc[dbase+0]: device-readable xfer(4B) + PCM(4096B) = 4100B
                    //   desc[dbase+1]: device-writable VRING_DESC_F_WRITE 8B virtio_snd_pcm_status
                    a0 := qva_s
                    a1 := dbase_s
                    addr @t0, g_vsnd_tx_iova0
                    a2 = mem64[t0 + slot_s * 8]
                    movi @a3, VSND_TX_XFER_BYTES
                    a4 = drv.VIRTQ_DESC_F_NEXT
                    a5 := dbase_s
                    a5 += 1
                    invoke drv.virtio_desc_set

                    a0 := qva_s
                    a1 := dbase_s
                    a1 += 1
                    addr @t0, g_vsnd_tx_iova0
                    a2 = mem64[t0 + slot_s * 8]
                    movi @t0, VSND_TX_STATUS_OFF
                    a2 += t0
                    a3 = 8
                    a4 = drv.VIRTQ_DESC_F_WRITE
                    a5 = 0
                    invoke drv.virtio_desc_set
                else
                    // Scatter-gather fallback for non-contiguous 2-page DmaBuf on bare metal:
                    //   desc[dbase+0]: page 0 (4096B: 4B hdr + 4092B PCM)
                    //   desc[dbase+1]: page 1 (4B remaining PCM)
                    //   desc[dbase+2]: page 1 + 0x100 (8B status, WRITE)
                    a0 := qva_s
                    a1 := dbase_s
                    addr @t0, g_vsnd_tx_iova0
                    a2 = mem64[t0 + slot_s * 8]
                    movi @a3, typ.PAGE_SIZE
                    a4 = drv.VIRTQ_DESC_F_NEXT
                    a5 := dbase_s
                    a5 += 1
                    invoke drv.virtio_desc_set

                    a0 := qva_s
                    a1 := dbase_s
                    a1 += 1
                    addr @t0, g_vsnd_tx_iova1
                    a2 = mem64[t0 + slot_s * 8]
                    a3 = VSND_TX_HDR_BYTES
                    a4 = drv.VIRTQ_DESC_F_NEXT
                    a5 := dbase_s
                    a5 += 2
                    invoke drv.virtio_desc_set

                    a0 := qva_s
                    a1 := dbase_s
                    a1 += 2
                    addr @t0, g_vsnd_tx_iova1
                    a2 = mem64[t0 + slot_s * 8]
                    a2 += 0x100
                    a3 = 8
                    a4 = drv.VIRTQ_DESC_F_WRITE
                    a5 = 0
                    invoke drv.virtio_desc_set
                end

                // Mark slot in-flight & kick txq (2)
                addr @t0, g_vsnd_tx_inflight
                t1 = 1
                mem32[t0 + slot_s * 4] = t1:32

                addr @a0, g_caps
                addr @a1, g_vq_tx
                a2 := dbase_s
                invoke drv.virtio_kick

                r0 := any_s
            end
            ret
        end

    // vsnd_init() -> ret0=err
    align 4
    vsnd_init:
        do
            let i_s @ abi.s0, cva_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, align 16
                // 1. Discover Modern VirtIO PCI capabilities (COMMON, NOTIFY, ISR, DEVICE_CFG)
                movi @a0, aud.H_AUD_PCI
                addr @a1, g_caps
                invoke drv.virtio_discover_caps
                if r0 ~= err.OK then
                    goto .done
                end

                // 2. Reset & negotiate VIRTIO_F_VERSION_1 (no extra word-0 feature bits needed)
                movi @a0, aud.H_AUD_PCI
                addr @a1, g_caps
                a2 = 0
                invoke drv.virtio_reset_and_init
                if r0 ~= err.OK then
                    goto .done
                end

                // 3. Setup controlq (0) and txq (2)
                movi @a0, aud.H_AUD_PCI
                addr @a1, g_caps
                a2 = VIRTIO_SND_VQ_CONTROL
                addr @a3, g_vq_ctl
                invoke drv.virtio_setup_queue
                if r0 ~= err.OK then
                    goto .done
                end

                movi @a0, aud.H_AUD_PCI
                addr @a1, g_caps
                a2 = VIRTIO_SND_VQ_TX
                addr @a3, g_vq_tx
                invoke drv.virtio_setup_queue
                if r0 ~= err.OK then
                    goto .done
                end

                // 4. Allocate 1-page control DmaBuf
                movi @a0, aud.H_AUD_PCI
                movi @a1, typ.PAGE_SIZE
                a2 = devt.DMA_DIR_BIDIR
                addr @a3, g_vsnd_ctl_vmo
                addr @a4, g_vsnd_ctl_dma
                addr @a5, g_vsnd_ctl_iova
                invoke drv.dmabuf_alloc
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                addr @t0, g_vsnd_ctl_va
                mem64[t0] = r0
                cva_s := r0

                // 5. Allocate 2 double-buffered 8 KiB TX DmaBufs & query SG runs via DEV_OP_DMABUF_GET_SG
                i_s = 0
                while i_s <u 2 do
                    movi @a0, aud.H_AUD_PCI
                    movi @a1, VSND_TX_BUF_BYTES
                    a2 = devt.DMA_DIR_BIDIR
                    addr @a3, g_vsnd_tx_vmo
                    t0 := i_s
                    t0 <<= 3
                    a3 += t0
                    addr @a4, g_vsnd_tx_dma
                    a4 += t0
                    addr @a5, g_vsnd_tx_iova0
                    a5 += t0
                    invoke drv.dmabuf_alloc
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    addr @t0, g_vsnd_tx_va
                    mem64[t0 + i_s * 8] = r0

                    // Query SG list to check physical contiguity for 2-descriptor chain
                    movi @a0, aud.H_AUD_PCI
                    addr @t0, g_vsnd_tx_dma
                    a1 = mem64[t0 + i_s * 8]
                    addr @a2, g_sg_tmp
                    a3 = 4
                    invoke drv.dmabuf_get_sg
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    a3 := r0                            // save sg_count before touching a0 (x0 on arm64!)
                    addr @t0, g_sg_tmp
                    t1 = mem64[t0 + DmaSgEntry.iova]
                    addr @a0, g_vsnd_tx_iova0
                    mem64[a0 + i_s * 8] = t1
                    t1 = mem64[t0 + DmaSgEntry.len]
                    addr @a0, g_vsnd_tx_len0
                    mem64[a0 + i_s * 8] = t1
                    if a3 >=u 2 then
                        t1 = mem64[t0 + 16 + DmaSgEntry.iova]
                        addr @a0, g_vsnd_tx_iova1
                        mem64[a0 + i_s * 8] = t1
                    end
                    i_s += 1
                end

                // 6. Assert DRIVER_OK
                addr @a0, g_caps
                invoke drv.virtio_driver_ok

                // 7. Issue VIRTIO_SND_R_PCM_SET_PARAMS (48000 Hz, S16_LE, stereo, 4096 B period, 8192 B buffer)
                movi @t0, VIRTIO_SND_R_PCM_SET_PARAMS
                mem32[cva_s + 0] = t0:32                // hdr.code
                t0 = 0
                mem32[cva_s + 4] = t0:32                // stream_id = 0
                movi @t0, 8192
                mem32[cva_s + 8] = t0:32                // buffer_bytes = 2 * 4096
                movi @t0, aud.AUD_PERIOD_BYTES
                mem32[cva_s + 12] = t0:32               // period_bytes = 4096
                t0 = 0
                mem32[cva_s + 16] = t0:32               // features = 0
                t0 = aud.AUD_CHANNELS
                mem8[cva_s + 20] = t0                   // channels = 2
                t0 = VIRTIO_SND_PCM_FMT_S16
                mem8[cva_s + 21] = t0                   // format = S16 (5)
                t0 = VIRTIO_SND_PCM_RATE_48000
                mem8[cva_s + 22] = t0                   // rate = 48000 (7)
                t0 = 0
                mem8[cva_s + 23] = t0                   // padding = 0
                a0 = 24
                invoke vsnd_ctl_cmd
                // Note: stream remains in SET_PARAMS (stopped) until AUD_OP_KICK -> 0% idle CPU!
            .done:
            end
            ret
        end

    // vsnd_start_dma() — transitions VirtIO-Sound PCM stream SET_PARAMS -> PREPARE -> START & primes 2 TX slots
    // Re-issues SET_PARAMS every start because PCM_RELEASE returns stream to IDLE per VirtIO-Sound v1.2 spec!
    align 4
    vsnd_start_dma:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, g_dma_running
                t1:32 = mem32[t0]
                if t1 ~= 0 then
                    goto .done
                end

                addr @t0, g_vsnd_ctl_va
                t0 = mem64[t0]
                movi @t1, VIRTIO_SND_R_PCM_SET_PARAMS
                mem32[t0 + 0] = t1:32
                t1 = 0
                mem32[t0 + 4] = t1:32
                movi @t1, 8192
                mem32[t0 + 8] = t1:32
                movi @t1, aud.AUD_PERIOD_BYTES
                mem32[t0 + 12] = t1:32
                t1 = 0
                mem32[t0 + 16] = t1:32
                t1 = aud.AUD_CHANNELS
                mem8[t0 + 20] = t1
                t1 = VIRTIO_SND_PCM_FMT_S16
                mem8[t0 + 21] = t1
                t1 = VIRTIO_SND_PCM_RATE_48000
                mem8[t0 + 22] = t1
                t1 = 0
                mem8[t0 + 23] = t1
                a0 = 24
                invoke vsnd_ctl_cmd
                if r0 ~= err.OK then
                    goto .done
                end

                movi @a0, VIRTIO_SND_R_PCM_PREPARE
                invoke vsnd_pcm_simple
                if r0 ~= err.OK then
                    goto .done
                end

                movi @a0, VIRTIO_SND_R_PCM_START
                invoke vsnd_pcm_simple
                if r0 ~= err.OK then
                    goto .done
                end

                addr @t0, g_dma_running
                t1 = 1
                mem32[t0] = t1:32
                addr @t0, g_silence_periods
                t1 = 0
                mem32[t0] = t1:32

                // Prime both double-buffered TX period slots
                a0 = 0
                invoke vsnd_submit_slot
                a0 = 1
                invoke vsnd_submit_slot
            .done:
            end
            ret
        end

    // vsnd_stop_dma() — stops & releases VirtIO-Sound PCM stream (0% idle CPU!)
    align 4
    vsnd_stop_dma:
        do
            let a0 @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, g_dma_running
                t1:32 = mem32[t0]
                if t1 == 0 then
                    goto .done
                end

                movi @a0, VIRTIO_SND_R_PCM_STOP
                invoke vsnd_pcm_simple
                movi @a0, VIRTIO_SND_R_PCM_RELEASE
                invoke vsnd_pcm_simple

                addr @t0, g_dma_running
                t1 = 0
                mem32[t0] = t1:32
                addr @t0, g_vsnd_tx_inflight
                mem32[t0 + 0] = t1:32
                mem32[t0 + 4] = t1:32
            .done:
            end
            ret
        end

    // vsnd_on_irq() — drains txq used ring, mixes next period, or stops DMA on idle drain
    align 4
    vsnd_on_irq:
        do
            let qva_s @ abi.s0, uidx_s @ abi.s1, lidx_s @ abi.s2, slot_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                movi @a0, aud.H_AUD_PCI
                addr @a1, g_caps
                invoke drv.virtio_ack_isr

                addr @t0, g_dma_running
                t0:32 = mem32[t0]
                if t0 == 0 then
                    goto .done
                end

                // Sync txq used ring FOR_CPU
                addr @t0, g_vq_tx
                a0 = mem64[t0 + drv.VirtioQueue.dma_h]
                movi @a1, drv.VIRTQ_USED_OFF
                a2 = 512
                a3 = devt.DMA_SYNC_FOR_CPU
                invoke drv.dmabuf_sync
                invoke drv.mmio_barrier

                addr @t0, g_vq_tx
                qva_s = mem64[t0 + drv.VirtioQueue.va]
                uidx_s = mem16[qva_s + drv.VIRTQ_USED_IDX_OFF]
                lidx_s = mem16[t0 + drv.VirtioQueue.last_used]

                while lidx_s ~= uidx_s do
                    // Read completed head descriptor id from used.ring[lidx & (size-1)]
                    addr @t0, g_vq_tx
                    t1 = mem16[t0 + drv.VirtioQueue.size]
                    t1 -= 1
                    t0 := lidx_s
                    t0 &= t1
                    t0 <<= 3                            // 8 bytes per virtq_used_elem
                    movi @t1, drv.VIRTQ_USED_RING_OFF
                    t0 += t1
                    slot_s:32 = mem32[qva_s + t0]       // head descriptor id (0 -> slot 0, 4 -> slot 1)
                    slot_s >>= 2
                    slot_s &= 1

                    lidx_s += 1
                    lidx_s &= 0xffff
                    addr @t0, g_vq_tx
                    mem16[t0 + drv.VirtioQueue.last_used] = lidx_s

                    addr @t0, g_vsnd_tx_inflight
                    t1 = 0
                    mem32[t0 + slot_s * 4] = t1:32

                    // Mix next period into completed slot
                    a0 := slot_s
                    invoke vsnd_submit_slot
                    if r0 ~= 0 then
                        addr @t0, g_silence_periods
                        t1 = 0
                        mem32[t0] = t1:32
                    else
                        addr @t0, g_silence_periods
                        t1:32 = mem32[t0]
                        t1 += 1
                        mem32[t0] = t1:32
                        if t1 >=u 2 then
                            // All streams drained + 1 silence period -> STOP & RELEASE (0% idle CPU!)
                            invoke vsnd_stop_dma
                            goto .done
                        end
                    end
                end
            .done:
            end
            ret
        end

    // ========================================================================
    // Backend 2: Intel High Definition Audio (Class 04:03)
    // ========================================================================

    // hda_verb(arg0=cad, arg1=nid, arg2=verb12, arg3=param8_or_16) -> (ret0=resp, ret1=err)
    // Sends a 32-bit HDA codec command via CORB, syncs DmaBufs, and reads RIRB filtering UNSOL (resp_ex & 0x10)!
    // Note: for 4-bit verbs (0x200 SET_STREAM_FMT, 0x300 SET_AMP_GAIN), arg2 = 0x200/0x300 and arg3 = 16-bit payload.
    align 4
    hda_verb:
        do
            let cmd_s @ abi.s0, bva_s @ abi.s1, cva_s @ abi.s2, tries_s @ abi.s3, wp_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                // Build 32-bit verb word: (cad<<28) | (nid<<20) | ((verb12<<8) | param)
                cmd_s := a0
                cmd_s &= 0x0f
                cmd_s <<= 28
                t0 := a1
                t0 &= 0x7f
                t0 <<= 20
                cmd_s |= t0
                if a2 == HDA_VERB_SET_STREAM_FMT then
                    // 4-bit verb 0x2 in bits [19:16], 16-bit payload in [15:0]
                    t0 = 2
                    t0 <<= 16
                    cmd_s |= t0
                    t0 := a3
                    t0 &= 0xffff
                    cmd_s |= t0
                elseif a2 == HDA_VERB_SET_AMP_GAIN then
                    // 4-bit verb 0x3 in bits [19:16], 16-bit payload in [15:0]
                    t0 = 3
                    t0 <<= 16
                    cmd_s |= t0
                    t0 := a3
                    t0 &= 0xffff
                    cmd_s |= t0
                else
                    // 12-bit verb in bits [19:8], 8-bit param in [7:0]
                    t0 := a2
                    t0 &= 0xfff
                    t0 <<= 8
                    cmd_s |= t0
                    t0 := a3
                    t0 &= 0xff
                    cmd_s |= t0
                end

                addr @t0, g_hda_bar_va
                bva_s = mem64[t0]
                addr @t0, g_hda_ctrl_va
                cva_s = mem64[t0]

                // Advance CORBWP = (g_hda_corb_wp + 1) & g_hda_corb_mask
                addr @t0, g_hda_corb_wp
                wp_s:32 = mem32[t0]
                wp_s += 1
                addr @t1, g_hda_corb_mask
                t1:32 = mem32[t1]
                wp_s &= t1
                mem32[t0] = wp_s:32

                // Write verb into CORB[wp] & sync FOR_DEV
                t0 := wp_s
                t0 <<= 2
                mem32[cva_s + t0] = cmd_s:32

                addr @t0, g_hda_ctrl_dma
                a0 = mem64[t0]
                a1 = HDA_CTRL_CORB_OFF
                a2 = 1024
                a3 = devt.DMA_SYNC_FOR_DEV
                invoke drv.dmabuf_sync
                invoke drv.mmio_barrier

                // Ring CORBWP doorbell
                mem16[bva_s + HDA_REG_CORBWP] = wp_s
                invoke drv.mmio_barrier

                // Poll RIRBWP != g_hda_rirb_rp, filtering out UNSOL responses (resp_ex & (1 << 4))!
                tries_s = 0
                while tries_s <u 200 do
                    t0 = mem16[bva_s + HDA_REG_RIRBWP]
                    t0 &= 0xff
                    addr @t1, g_hda_rirb_rp
                    t1:32 = mem32[t1]
                    if t0 ~= t1 then
                        // Clear RIRBSTS.RINTFL (W1C)
                        t0 = 1
                        mem8[bva_s + HDA_REG_RIRBSTS] = t0

                        // Sync RIRB FOR_CPU
                        addr @t0, g_hda_ctrl_dma
                        a0 = mem64[t0]
                        a1 = HDA_CTRL_RIRB_OFF
                        a2 = 2048
                        a3 = devt.DMA_SYNC_FOR_CPU
                        invoke drv.dmabuf_sync
                        invoke drv.mmio_barrier

                        // Consume all newly arrived RIRB entries until a solicited response matches
                        .drain_rirb:
                        t0 = mem16[bva_s + HDA_REG_RIRBWP]
                        t0 &= 0xff
                        addr @a0, g_hda_rirb_rp
                        a1:32 = mem32[a0]
                        if a1 ~= t0 then
                            a1 += 1
                            addr @t1, g_hda_rirb_mask
                            t1:32 = mem32[t1]
                            a1 &= t1
                            mem32[a0] = a1:32

                            t1 := a1
                            t1 <<= 3
                            t1 += HDA_CTRL_RIRB_OFF
                            t1 += cva_s
                            r0:32 = mem32[t1 + 0]       // resp
                            a2:32 = mem32[t1 + 4]       // resp_ex

                            // Filter out UNSOL (bit 4 of resp_ex)!
                            a3 := a2
                            a3 &= (1 << 4)
                            if a3 ~= 0 then
                                goto .drain_rirb
                            end

                            r1 = err.OK
                            goto .done
                        end
                    end

                    // 250 us bounded Port sleep per retry
                    movi @a0, 250000
                    invoke aud_sleep_ns
                    tries_s += 1
                end

                r0 = 0
                r1 = err.ERR_TIMED_OUT
            .done:
            end
            ret
        end

    // hda_init() -> ret0=err
    // Performs full HDA controller reset (GCTL.CRST + >=100us + >=521us SDI wake), sets up single 4 KiB
    // 128B-aligned CORB/RIRB/BDL DmaBuf, discovers codec widget graph, runs audio_core.hda_find_output_path,
    // powers & unmutes DAC -> [Mixer/Selector] -> Pin, and prepares dynamic OSD0 (0x80 + ISS*0x20).
    align 4
    hda_init:
        do
            let bva_s @ abi.s0, cva_s @ abi.s1, cad_s @ abi.s2, afg_s @ abi.s3, i_s @ abi.s4, cnt_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(start_nid: u64, wptr: u64, clen: u64, ci: u64, osd_va: u64), align 16
                // 1. Enable PCI MEM_SPACE | BUS_MASTER (and clear INTX_DISABLE on ARM64)
                movi @a0, aud.H_AUD_PCI
                a1 = 0x04
                invoke drv.pci_cfg_read32
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                a2 := r0
                a2 &= 0xffff
                a2 |= 0x06
                t0 = AUD_IS_ARM64
                if t0 ~= 0 then
                    movi @t1, 0xfffffbff
                    a2 &= t1
                end
                movi @a0, aud.H_AUD_PCI
                a1 = 0x04
                invoke drv.pci_cfg_write32
                if r0 ~= err.OK then
                    goto .done
                end

                // 2. Map HDA BAR0 (UC)
                movi @a0, aud.H_AUD_PCI
                a1 = 0
                a2 = 0
                addr @a3, g_hda_bar_vmo
                addr @a4, g_hda_bar_sz
                invoke drv.pci_map_bar
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                bva_s := r0
                addr @t0, g_hda_bar_va
                mem64[t0] = bva_s

                // 3. Read GCAP (+0x00) and compute dynamic Output Stream 0 offset = 0x80 + (ISS * 0x20)!
                t0 = mem16[bva_s + HDA_REG_GCAP]
                t1 := t0
                t1 >>= 12
                t1 &= 0x0f                              // OSS
                if t1 == 0 then
                    r0 = err.ERR_UNSUPPORTED
                    goto .done
                end
                t0 >>= 8
                t0 &= 0x0f                              // ISS
                addr @a0, g_hda_iss
                mem32[a0] = t0:32
                t0 <<= 5                                // ISS * 0x20
                t0 += 0x80
                addr @a0, g_hda_osd0_off
                mem32[a0] = t0:32

                // 4. Controller Reset: clear GCTL.CRST -> wait 0 -> sleep >=100us -> set 1 -> wait 1 -> sleep >=521us
                t0:32 = mem32[bva_s + HDA_REG_GCTL]
                movi @t1, 0xfffffffe
                t0 &= t1
                mem32[bva_s + HDA_REG_GCTL] = t0:32
                invoke drv.mmio_barrier

                i_s = 0
                while i_s <u 100 do
                    t0:32 = mem32[bva_s + HDA_REG_GCTL]
                    t0 &= 1
                    if t0 == 0 then
                        break
                    end
                    movi @a0, 100000                    // 100 us
                    invoke aud_sleep_ns
                    i_s += 1
                end

                // Hold reset >= 100 us (200 us margin)
                movi @a0, 200000
                invoke aud_sleep_ns

                // De-assert GCTL.CRST = 1
                t0:32 = mem32[bva_s + HDA_REG_GCTL]
                t0 |= 1
                mem32[bva_s + HDA_REG_GCTL] = t0:32
                invoke drv.mmio_barrier

                i_s = 0
                while i_s <u 100 do
                    t0:32 = mem32[bva_s + HDA_REG_GCTL]
                    t0 &= 1
                    if t0 ~= 0 then
                        break
                    end
                    movi @a0, 100000
                    invoke aud_sleep_ns
                    i_s += 1
                end

                // Wait >= 521 us (1000 us margin) for codec SDI wake before reading STATESTS!
                movi @a0, 1000000
                invoke aud_sleep_ns

                // 5. Find first present codec in STATESTS (+0x0E, bits 0..14)
                t0 = mem16[bva_s + HDA_REG_STATESTS]
                if t0 == 0 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end
                cad_s = 0
                while cad_s <u 15 do
                    t1 := t0
                    t1 &= 1
                    if t1 ~= 0 then
                        break
                    end
                    t0 >>= 1
                    cad_s += 1
                end
                addr @a0, g_hda_cad
                mem32[a0] = cad_s:32

                // 6. Allocate single 4 KiB 128B-aligned Control DmaBuf (CORB@+0x000, RIRB@+0x400, BDL@+0xC00)
                movi @a0, aud.H_AUD_PCI
                movi @a1, typ.PAGE_SIZE
                a2 = devt.DMA_DIR_BIDIR
                addr @a3, g_hda_ctrl_vmo
                addr @a4, g_hda_ctrl_dma
                addr @a5, g_hda_ctrl_iova
                invoke drv.dmabuf_alloc
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                cva_s := r0
                addr @t0, g_hda_ctrl_va
                mem64[t0] = cva_s

                // Stop CORB & RIRB before reprogramming
                t0 = 0
                mem8[bva_s + HDA_REG_CORBCTL] = t0
                mem8[bva_s + HDA_REG_RIRBCTL] = t0
                invoke drv.mmio_barrier

                // Program CORB base (+0x000), size, reset CORBRP, enable CORB
                addr @t0, g_hda_ctrl_iova
                t0 = mem64[t0]
                mem32[bva_s + HDA_REG_CORBLBASE] = t0:32
                t1 := t0
                t1 >>= 32
                mem32[bva_s + HDA_REG_CORBUBASE] = t1:32

                t0 = mem8[bva_s + HDA_REG_CORBSIZE]
                t1 := t0
                t1 &= 0x40                              // 256-entry cap?
                if t1 ~= 0 then
                    t0 = 2
                    mem8[bva_s + HDA_REG_CORBSIZE] = t0
                    t1 = 255
                else
                    t1 := t0
                    t1 &= 0x20                          // 16-entry cap?
                    if t1 ~= 0 then
                        t0 = 1
                        mem8[bva_s + HDA_REG_CORBSIZE] = t0
                        t1 = 15
                    else
                        t0 = 0
                        mem8[bva_s + HDA_REG_CORBSIZE] = t0
                        t1 = 1
                    end
                end
                addr @a0, g_hda_corb_mask
                mem32[a0] = t1:32

                // Reset CORBRP (bit 15 set -> poll -> clear -> poll)
                movi @t0, 0x8000
                mem16[bva_s + HDA_REG_CORBRP] = t0
                invoke drv.mmio_barrier
                i_s = 0
                while i_s <u 50 do
                    t0 = mem16[bva_s + HDA_REG_CORBRP]
                    t0 &= 0x8000
                    if t0 ~= 0 then
                        break
                    end
                    movi @a0, 50000
                    invoke aud_sleep_ns
                    i_s += 1
                end
                t0 = 0
                mem16[bva_s + HDA_REG_CORBRP] = t0
                invoke drv.mmio_barrier
                i_s = 0
                while i_s <u 50 do
                    t0 = mem16[bva_s + HDA_REG_CORBRP]
                    t0 &= 0x8000
                    if t0 == 0 then
                        break
                    end
                    movi @a0, 50000
                    invoke aud_sleep_ns
                    i_s += 1
                end

                t0 = 0
                mem16[bva_s + HDA_REG_CORBWP] = t0
                addr @a0, g_hda_corb_wp
                mem32[a0] = t0:32
                t0 = 0x02                               // CORBRUN
                mem8[bva_s + HDA_REG_CORBCTL] = t0
                invoke drv.mmio_barrier

                // Program RIRB base (+0x400), size, reset RIRBWP, set RINTCNT=1 BEFORE enabling RIRB!
                addr @t0, g_hda_ctrl_iova
                t0 = mem64[t0]
                t0 += HDA_CTRL_RIRB_OFF
                mem32[bva_s + HDA_REG_RIRBLBASE] = t0:32
                t1 := t0
                t1 >>= 32
                mem32[bva_s + HDA_REG_RIRBUBASE] = t1:32

                t0 = mem8[bva_s + HDA_REG_RIRBSIZE]
                t1 := t0
                t1 &= 0x40
                if t1 ~= 0 then
                    t0 = 2
                    mem8[bva_s + HDA_REG_RIRBSIZE] = t0
                    t1 = 255
                else
                    t1 := t0
                    t1 &= 0x20
                    if t1 ~= 0 then
                        t0 = 1
                        mem8[bva_s + HDA_REG_RIRBSIZE] = t0
                        t1 = 15
                    else
                        t0 = 0
                        mem8[bva_s + HDA_REG_RIRBSIZE] = t0
                        t1 = 1
                    end
                end
                addr @a0, g_hda_rirb_mask
                mem32[a0] = t1:32

                movi @t0, 0x8000                        // RIRBWPRST
                mem16[bva_s + HDA_REG_RIRBWP] = t0
                t0 = 0
                addr @a0, g_hda_rirb_rp
                mem32[a0] = t0:32
                t0 = 1
                mem16[bva_s + HDA_REG_RINTCNT] = t0     // RINTCNT = 1 BEFORE enabling RIRB!
                invoke drv.mmio_barrier
                t0 = 0x03                               // RIRBDMAEN | RINTCTL
                mem8[bva_s + HDA_REG_RIRBCTL] = t0
                invoke drv.mmio_barrier

                // 7. Discover Audio Function Group (AFG) from Root Node (NID=0)
                a0 := cad_s
                a1 = 0
                a2 = HDA_VERB_GET_PARAM
                a3 = HDA_PARAM_NODE_COUNT
                invoke hda_verb
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                i_s := r0
                i_s >>= 16
                i_s &= 0xff                             // start_fg_nid
                cnt_s := r0
                cnt_s &= 0xff                           // fg_count
                afg_s = 0

                while cnt_s ~= 0 do
                    a0 := cad_s
                    a1 := i_s
                    a2 = HDA_VERB_GET_PARAM
                    a3 = HDA_PARAM_FN_GROUP_TYPE
                    invoke hda_verb
                    if r1 == err.OK then
                        t0 := r0
                        t0 &= 0xff
                        if t0 == 1 then                 // Audio Function Group!
                            afg_s := i_s
                            break
                        end
                    end
                    i_s += 1
                    cnt_s -= 1
                end
                if afg_s == 0 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end

                // Power AFG to D0
                a0 := cad_s
                a1 := afg_s
                a2 = HDA_VERB_SET_POWER_STATE
                a3 = 0
                invoke hda_verb

                // 8. Enumerate AFG widgets (clamped to <= 64) into g_hda_widgets
                a0 := cad_s
                a1 := afg_s
                a2 = HDA_VERB_GET_PARAM
                a3 = HDA_PARAM_NODE_COUNT
                invoke hda_verb
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                t0 := r0
                t0 >>= 16
                t0 &= 0xff
                mem64[stack + frame.start_nid] = t0
                cnt_s := r0
                cnt_s &= 0xff
                if cnt_s >u core.HDA_MAX_WIDGETS then
                    cnt_s = core.HDA_MAX_WIDGETS
                end

                addr @a0, g_hda_widgets
                a1 = 1536
                invoke mem.zero

                i_s = 0
                while i_s <u cnt_s do
                    t0 = mem64[stack + frame.start_nid]
                    t0 += i_s                           // cur_nid
                    t1 := i_s
                    a0 = core.HdaWidget.SIZE
                    t1 *= a0
                    addr @a0, g_hda_widgets
                    a0 += t1
                    mem64[stack + frame.wptr] = a0
                    mem8[a0 + core.HdaWidget.nid] = t0

                    // Audio Widget Capabilities (param 0x09)
                    a0 := cad_s
                    a1 := t0
                    a2 = HDA_VERB_GET_PARAM
                    a3 = HDA_PARAM_WIDGET_CAPS
                    invoke hda_verb
                    if r1 == err.OK then
                        t0 = mem64[stack + frame.wptr]
                        mem32[t0 + core.HdaWidget.widget_caps] = r0:32
                        t1 := r0
                        t1 >>= 20
                        t1 &= 0x0f                      // wtype
                        mem8[t0 + core.HdaWidget.wtype] = t1

                        // If Pin Complex (type 4), query Pin Capabilities (0x0C) and Default Config (0xF1C)
                        if t1 == core.HDA_WTYPE_PIN then
                            a0 := cad_s
                            a1 = mem64[stack + frame.start_nid]
                            a1 += i_s
                            a2 = HDA_VERB_GET_PARAM
                            a3 = HDA_PARAM_PIN_CAPS
                            invoke hda_verb
                            if r1 == err.OK then
                                t0 = mem64[stack + frame.wptr]
                                mem32[t0 + core.HdaWidget.pin_caps] = r0:32
                            end

                            a0 := cad_s
                            a1 = mem64[stack + frame.start_nid]
                            a1 += i_s
                            a2 = HDA_VERB_GET_DEF_CFG
                            a3 = 0
                            invoke hda_verb
                            if r1 == err.OK then
                                t1 := r0
                                t1 >>= 30
                                t1 &= 0x03              // pin_conn
                                t0 = mem64[stack + frame.wptr]
                                mem8[t0 + core.HdaWidget.pin_conn] = t1
                            end
                        end

                        // Query Connection List Length (0x0E) & entries (0xF02, up to 8 short entries)
                        a0 := cad_s
                        a1 = mem64[stack + frame.start_nid]
                        a1 += i_s
                        a2 = HDA_VERB_GET_PARAM
                        a3 = HDA_PARAM_CONN_LIST_LEN
                        invoke hda_verb
                        if r1 == err.OK then
                            t1 := r0
                            t1 &= 0x7f
                            if t1 >u core.HDA_MAX_CONNS then
                                t1 = core.HDA_MAX_CONNS
                            end
                            mem64[stack + frame.clen] = t1
                            t0 = mem64[stack + frame.wptr]
                            mem8[t0 + core.HdaWidget.conn_count] = t1

                            t0 = 0
                            mem64[stack + frame.ci] = t0
                            while t0 <u t1 do
                                a0 := cad_s
                                a1 = mem64[stack + frame.start_nid]
                                a1 += i_s
                                a2 = HDA_VERB_GET_CONN_ENTRY
                                a3 := t0
                                invoke hda_verb
                                if r1 == err.OK then
                                    a1 := r0            // save 32-bit conn word before touching a0!
                                    a0 = mem64[stack + frame.wptr]
                                    t0 = mem64[stack + frame.ci]
                                    t1 = mem64[stack + frame.clen]
                                    // Unpack up to 4 8-bit NIDs from 32-bit response
                                    a2 = 0
                                    while a2 <u 4 do
                                        a3 := t0
                                        a3 += a2
                                        if a3 >=u t1 then
                                            break
                                        end
                                        a4 := a1
                                        a4 &= 0xff
                                        a5 := a0
                                        a5 += core.HdaWidget.conns
                                        mem8[a5 + a3] = a4
                                        a1 >>= 8
                                        a2 += 1
                                    end
                                end
                                t0 = mem64[stack + frame.ci]
                                t0 += 4
                                mem64[stack + frame.ci] = t0
                                t1 = mem64[stack + frame.clen]
                            end
                        end
                    end
                    i_s += 1
                end

                // 9. Run bounded cycle-safe BFS via audio_core.hda_find_output_path
                addr @a0, g_hda_widgets
                a1 := cnt_s
                addr @a2, g_hda_path
                invoke core.hda_find_output_path
                if r0 == 0 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end

                // 10. Configure every widget on the path: D0 power, unmute amps, EAPD + PIN_CTL on Pin, stream+fmt on DAC
                addr @t0, g_hda_path
                cnt_s:32 = mem32[t0 + core.HdaPathResult.path_len]
                i_s = 0
                while i_s <u cnt_s do
                    addr @t0, g_hda_path
                    t0 += core.HdaPathResult.nids
                    t1 = mem8[t0 + i_s]

                    // Power state D0 (0x705, 0x00)
                    a0 := cad_s
                    a1 := t1
                    a2 = HDA_VERB_SET_POWER_STATE
                    a3 = 0
                    invoke hda_verb

                    // Unmute output & input amplifiers (verb 0x3: set out+in, L+R, unmute, gain=0x7F -> 0xB07F)
                    addr @t0, g_hda_path
                    t0 += core.HdaPathResult.nids
                    t1 = mem8[t0 + i_s]
                    a0 := cad_s
                    a1 := t1
                    a2 = HDA_VERB_SET_AMP_GAIN
                    movi @a3, 0xb07f
                    invoke hda_verb

                    if i_s == 0 then
                        // DAC node [0]: program stream tag 1, channel 0 (0x10) & format 48kHz S16 stereo (0x0011)
                        addr @t0, g_hda_path
                        t1 = mem8[t0 + core.HdaPathResult.nids]
                        a0 := cad_s
                        a1 := t1
                        a2 = HDA_VERB_SET_CONV_STREAM
                        a3 = 0x10
                        invoke hda_verb

                        addr @t0, g_hda_path
                        t1 = mem8[t0 + core.HdaPathResult.nids]
                        a0 := cad_s
                        a1 := t1
                        a2 = HDA_VERB_SET_STREAM_FMT
                        a3 = HDA_FMT_48K_S16_STEREO
                        invoke hda_verb
                    end

                    t0 := cnt_s
                    t0 -= 1
                    if i_s == t0 then
                        // Output Pin node [path_len - 1]: enable EAPD (0x70C, 0x02) & PIN_WIDGET_CTL OUT_EN (0x707, 0x40)
                        addr @t0, g_hda_path
                        t0 += core.HdaPathResult.nids
                        t1 = mem8[t0 + i_s]
                        a0 := cad_s
                        a1 := t1
                        a2 = HDA_VERB_SET_EAPD
                        a3 = 0x02
                        invoke hda_verb

                        addr @t0, g_hda_path
                        t0 += core.HdaPathResult.nids
                        t1 = mem8[t0 + i_s]
                        a0 := cad_s
                        a1 := t1
                        a2 = HDA_VERB_SET_PIN_CTL
                        a3 = 0x40
                        invoke hda_verb
                    end
                    i_s += 1
                end

                // 11. Allocate 2 separate 1-page (4 KiB) PCM period DmaBufs & build 2-entry BDL at ctrl+0xC00
                i_s = 0
                while i_s <u 2 do
                    movi @a0, aud.H_AUD_PCI
                    movi @a1, typ.PAGE_SIZE
                    a2 = devt.DMA_DIR_TO_DEV
                    addr @a3, g_hda_pcm_vmo
                    t0 := i_s
                    t0 <<= 3
                    a3 += t0
                    addr @a4, g_hda_pcm_dma
                    a4 += t0
                    addr @a5, g_hda_pcm_iova
                    a5 += t0
                    invoke drv.dmabuf_alloc
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    addr @t0, g_hda_pcm_va
                    mem64[t0 + i_s * 8] = r0

                    // Populate BDL[i_s] at cva_s + 0xC00 + i_s * 16
                    t0 := i_s
                    t0 <<= 4
                    t0 += HDA_CTRL_BDL_OFF
                    t0 += cva_s
                    addr @a0, g_hda_pcm_iova
                    a1 = mem64[a0 + i_s * 8]
                    mem64[t0 + HdaBdlEntry.addr] = a1
                    movi @a1, aud.AUD_PERIOD_BYTES
                    mem32[t0 + HdaBdlEntry.len] = a1:32
                    a1 = 1                              // IOC = 1
                    mem32[t0 + HdaBdlEntry.ioc] = a1:32
                    i_s += 1
                end

                // Sync BDL FOR_DEV
                addr @t0, g_hda_ctrl_dma
                a0 = mem64[t0]
                a1 = HDA_CTRL_BDL_OFF
                a2 = 128
                a3 = devt.DMA_SYNC_FOR_DEV
                invoke drv.dmabuf_sync
                invoke drv.mmio_barrier

                // 12. Reset & program Output Stream 0 Descriptor at dynamic offset g_hda_osd0_off!
                addr @t0, g_hda_osd0_off
                t0:32 = mem32[t0]
                t0 += bva_s
                mem64[stack + frame.osd_va] = t0

                // SRST = 1 -> poll -> SRST = 0 -> poll
                t1 = 1
                mem8[t0 + HDA_SD_CTL] = t1
                invoke drv.mmio_barrier
                i_s = 0
                while i_s <u 50 do
                    t0 = mem64[stack + frame.osd_va]
                    t1 = mem8[t0 + HDA_SD_CTL]
                    t1 &= 1
                    if t1 ~= 0 then
                        break
                    end
                    movi @a0, 50000
                    invoke aud_sleep_ns
                    i_s += 1
                end
                t0 = mem64[stack + frame.osd_va]
                t1 = 0
                mem8[t0 + HDA_SD_CTL] = t1
                invoke drv.mmio_barrier
                i_s = 0
                while i_s <u 50 do
                    t0 = mem64[stack + frame.osd_va]
                    t1 = mem8[t0 + HDA_SD_CTL]
                    t1 &= 1
                    if t1 == 0 then
                        break
                    end
                    movi @a0, 50000
                    invoke aud_sleep_ns
                    i_s += 1
                end

                // Clear SDnSTS W1C, program CBL=8192, LVI=1, FMT=0x0011, BDPL/BDPU
                t0 = mem64[stack + frame.osd_va]
                t1 = 0x1c
                mem8[t0 + HDA_SD_STS] = t1
                movi @t1, 8192
                mem32[t0 + HDA_SD_CBL] = t1:32
                t1 = 1
                mem16[t0 + HDA_SD_LVI] = t1
                t1 = HDA_FMT_48K_S16_STEREO
                mem16[t0 + HDA_SD_FMT] = t1
                addr @a0, g_hda_ctrl_iova
                a0 = mem64[a0]
                a0 += HDA_CTRL_BDL_OFF
                mem32[t0 + HDA_SD_BDPL] = a0:32
                a0 >>= 32
                mem32[t0 + HDA_SD_BDPU] = a0:32

                // Enable global GIE (bit 31) + Output Stream 0 SIE (bit ISS)
                addr @a0, g_hda_iss
                a0:32 = mem32[a0]
                t1 = 1
                while a0 ~= 0 do
                    t1 <<= 1
                    a0 -= 1
                end
                movi @a1, 0x80000000
                t1 |= a1
                mem32[bva_s + HDA_REG_INTCTL] = t1:32
                invoke drv.mmio_barrier

                // Note: SDnCTL.RUN stays 0 until AUD_OP_KICK -> 0% idle CPU!
                r0 = err.OK
            .done:
            end
            ret
        end

    // hda_fill_half(arg0=half 0|1) -> ret0=any_audio (0|1)
    align 4
    hda_fill_half:
        do
            let half_s @ abi.s0, any_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, align 16
                half_s := a0
                invoke drv.mmio_barrier

                addr @a0, g_streams
                a1 = aud.MAX_AUD_STREAMS
                addr @t0, g_hda_pcm_va
                a2 = mem64[t0 + half_s * 8]
                movi @a3, aud.AUD_PERIOD_FRAMES
                addr @t0, g_volume_pct
                a4:32 = mem32[t0]
                addr @t0, g_muted
                a5:32 = mem32[t0]
                invoke core.mix_period
                any_s := r0

                invoke drv.mmio_barrier

                addr @t0, g_hda_pcm_dma
                a0 = mem64[t0 + half_s * 8]
                a1 = 0
                movi @a2, aud.AUD_PERIOD_BYTES
                a3 = devt.DMA_SYNC_FOR_DEV
                invoke drv.dmabuf_sync

                r0 := any_s
            end
            ret
        end

    // hda_start_dma() — mixes both halves & sets SDnCTL.RUN = 1 | IOCE | STRM=1
    align 4
    hda_start_dma:
        do
            let a0 @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, g_dma_running
                t1:32 = mem32[t0]
                if t1 ~= 0 then
                    goto .done
                end

                a0 = 0
                invoke hda_fill_half
                a0 = 1
                invoke hda_fill_half

                addr @t0, g_dma_running
                t1 = 1
                mem32[t0] = t1:32
                addr @t0, g_silence_periods
                t1 = 0
                mem32[t0] = t1:32
                addr @t0, g_hda_last_half
                mem32[t0] = t1:32

                addr @t0, g_hda_bar_va
                t0 = mem64[t0]
                addr @t1, g_hda_osd0_off
                t1:32 = mem32[t1]
                t0 += t1

                t1 = 0x1c
                mem8[t0 + HDA_SD_STS] = t1              // clear stale W1C bits
                // Stream tag 1 (bit 20) | IOCE (bit 2) | RUN (bit 1) = 0x00100006
                movi @t1, 0x00100006
                mem32[t0 + HDA_SD_CTL] = t1:32
                invoke drv.mmio_barrier
            .done:
            end
            ret
        end

    // hda_stop_dma() — clears SDnCTL.RUN = 0 -> 0% idle CPU!
    align 4
    hda_stop_dma:
        do
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @t0, g_dma_running
                t1:32 = mem32[t0]
                if t1 == 0 then
                    goto .done
                end

                addr @t0, g_hda_bar_va
                t0 = mem64[t0]
                addr @t1, g_hda_osd0_off
                t1:32 = mem32[t1]
                t0 += t1

                t1 = 0
                mem32[t0 + HDA_SD_CTL] = t1:32          // RUN = 0, IOCE = 0
                t1 = 0x1c
                mem8[t0 + HDA_SD_STS] = t1              // clear W1C status
                invoke drv.mmio_barrier

                addr @t0, g_dma_running
                t1 = 0
                mem32[t0] = t1:32
            .done:
            end
            ret
        end

    // hda_on_irq() — clears SDnSTS, acks PCI IRQ, refills completed BDL half or stops DMA on idle drain
    align 4
    hda_on_irq:
        do
            let osd_s @ abi.s0, half_s @ abi.s1
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, align 16
                addr @t0, g_hda_bar_va
                osd_s = mem64[t0]
                addr @t1, g_hda_osd0_off
                t1:32 = mem32[t1]
                osd_s += t1

                // Acknowledge stream interrupt status (W1C) & PCI IRQ
                t0 = 0x1c
                mem8[osd_s + HDA_SD_STS] = t0
                invoke drv.mmio_barrier
                movi @a0, aud.H_AUD_PCI
                invoke drv.pci_irq_ack

                addr @t0, g_dma_running
                t0:32 = mem32[t0]
                if t0 == 0 then
                    goto .done
                end

                // Determine which half just finished from LPIB (if LPIB >= 4096, HW is playing half 1 -> refill half 0!)
                t0:32 = mem32[osd_s + HDA_SD_LPIB]
                movi @t1, aud.AUD_PERIOD_BYTES
                if t0 >=u t1 then
                    half_s = 0
                else
                    half_s = 1
                end

                a0 := half_s
                invoke hda_fill_half
                if r0 ~= 0 then
                    addr @t0, g_silence_periods
                    t1 = 0
                    mem32[t0] = t1:32
                else
                    addr @t0, g_silence_periods
                    t1:32 = mem32[t0]
                    t1 += 1
                    mem32[t0] = t1:32
                    if t1 >=u 2 then
                        invoke hda_stop_dma
                    end
                end
            .done:
            end
            ret
        end

    // ========================================================================
    // AUD1 Client & Stream Management
    // ========================================================================

    // aud_close_stream_slot(arg0=stream_idx 0..7)
    align 4
    aud_close_stream_slot:
        do
            let sptr_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, align 16
                t0 := a0
                t0 <<= 5                                // * 32 (StreamSlot.SIZE)
                addr @sptr_s, g_streams
                sptr_s += t0

                t0:32 = mem32[sptr_s + core.StreamSlot.active]
                if t0 == 0 then
                    goto .done
                end

                // Unmap 64 KiB ring VA
                t0 = mem64[sptr_s + core.StreamSlot.ring_va]
                if t0 ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, aud.H_AUD_SELF_SPACE
                    a2 := t0
                    movi @a3, aud.AUD_RING_VMO_BYTES
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                // Close VmObj handle
                t0 = mem64[sptr_s + core.StreamSlot.vmo_h]
                if t0 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := t0
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                // Zero slot & decrement active stream count
                a0 := sptr_s
                a1 = core.StreamSlot.SIZE
                invoke mem.zero

                addr @t0, g_active_streams
                t1:32 = mem32[t0]
                if t1 ~= 0 then
                    t1 -= 1
                    mem32[t0] = t1:32
                end
            .done:
            end
            ret
        end

    // aud_close_client(arg0=cli_idx 1..15) — closes all owned streams, unbinds & closes ChannelEnd
    align 4
    aud_close_client:
        do
            let cidx_s @ abi.s0, i_s @ abi.s1, cptr_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cidx_s := a0
                if cidx_s == 0 then
                    goto .done                          // never close pre-wired broker slot 0
                end

                // Close all streams owned by this client
                i_s = 0
                while i_s <u aud.MAX_AUD_STREAMS do
                    t0 := i_s
                    t0 <<= 5
                    addr @t1, g_streams
                    t1 += t0
                    t0:32 = mem32[t1 + core.StreamSlot.active]
                    if t0 ~= 0 then
                        t0:32 = mem32[t1 + core.StreamSlot.owner_client]
                        if t0:32 == cidx_s:32 then
                            a0 := i_s
                            invoke aud_close_stream_slot
                        end
                    end
                    i_s += 1
                end

                // Unbind & close client ChannelEnd
                t0 := cidx_s
                t0 <<= 4                                // * 16 (AudClient.SIZE)
                addr @cptr_s, g_clients
                cptr_s += t0
                t0 = mem64[cptr_s + AudClient.chan_h]
                if t0 ~= 0 then
                    addr @a0, g_port_h
                    a0 = mem64[a0]
                    a1 := t0
                    a2 = 0
                    a3 = 0
                    a4 = ipc.PORT_BIND_UNBIND
                    invoke drv.port_bind_sig

                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 = mem64[cptr_s + AudClient.chan_h]
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                t0 = 0
                mem32[cptr_s + AudClient.active] = t0:32
                mem32[cptr_s + AudClient.flags] = t0:32
                mem64[cptr_s + AudClient.chan_h] = t0
            .done:
            end
            ret
        end

    // aud_fill_state_resp(arg0=resp_ptr, arg1=status, arg2=seq)
    align 4
    aud_fill_state_resp:
        do
            let rp @ abi.arg0, st_v @ abi.arg1, sq_v @ abi.arg2
            let t0 @ abi.t0, t1 @ abi.t1

            movi @t0, aud.AUD_MAGIC
            mem32[rp + aud.AudResp.magic] = t0:32
            mem32[rp + aud.AudResp.status] = st_v:32
            mem64[rp + aud.AudResp.seq] = sq_v

            addr @t0, g_volume_pct
            t1:32 = mem32[t0]
            mem32[rp + aud.AudResp.volume_pct] = t1:32
            addr @t0, g_muted
            t1:32 = mem32[t0]
            mem32[rp + aud.AudResp.muted] = t1:32
            addr @t0, g_active_streams
            t1:32 = mem32[t0]
            mem32[rp + aud.AudResp.active_streams] = t1:32
            addr @t0, g_backend
            t1 = mem64[t0]
            mem32[rp + aud.AudResp.backend_kind] = t1:32
            movi @t1, aud.AUD_SAMPLE_RATE
            mem32[rp + aud.AudResp.sample_rate] = t1:32
            t1 = aud.AUD_CHANNELS
            mem32[rp + aud.AudResp.channels] = t1:32
            t1 = 0
            mem32[rp + aud.AudResp.stream_id] = t1:32
            mem32[rp + aud.AudResp.ring_cap_frames] = t1:32
            ret
        end

    // aud_handle_client(arg0=cli_idx 0..15) — serves one AUD1 request from client channel
    align 4
    aud_handle_client:
        do
            let cidx_s @ abi.s0, cflags_s @ abi.s1, ch_s @ abi.s2, op_s @ abi.s3, seq_s @ abi.s4, slot_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(grant: u8[24], grant_cnt: u64, vmo_h: u64, ring_va: u64, new_sid: u64), align 16
                cidx_s := a0
                t0 := cidx_s
                t0 <<= 4
                addr @t1, g_clients
                t1 += t0
                t0:32 = mem32[t1 + AudClient.active]
                if t0 == 0 then
                    goto .done
                end
                cflags_s:32 = mem32[t1 + AudClient.flags]
                ch_s = mem64[t1 + AudClient.chan_h]

                // Receive AUD1 request
                a0 := ch_s
                addr @a1, g_req_buf
                a2 = 64
                a3 = 0
                a4 = 0
                invoke drv.chan_recv_msg
                if r1 ~= err.OK then
                    goto .done
                end
                t0 := r0
                movi @t1, 0xffffffff
                t0 &= t1
                if t0 <u aud.AudReq.SIZE then
                    goto .done
                end

                addr @t0, g_req_buf
                t1:32 = mem32[t0 + aud.AudReq.magic]
                movi @a0, aud.AUD_MAGIC
                if t1:32 ~= a0:32 then
                    goto .done
                end
                op_s = mem16[t0 + aud.AudReq.op]
                seq_s = mem64[t0 + aud.AudReq.seq]

                t0 = 0
                mem64[stack + frame.grant_cnt] = t0

                // Default response = ERR_UNSUPPORTED
                addr @a0, g_resp_buf
                a1 = err.ERR_UNSUPPORTED
                a2 := seq_s
                invoke aud_fill_state_resp

                // ---- AUD_OP_GET_STATE (allowed for any client) ----
                if op_s == aud.AUD_OP_GET_STATE then
                    addr @a0, g_resp_buf
                    a1 = err.OK
                    a2 := seq_s
                    invoke aud_fill_state_resp
                    goto .send_reply
                end

                // ---- AUD_OP_SET_VOLUME (requires CLIENT_FLAG_VOLUME_ONLY or CLIENT_FLAG_BROKER) ----
                if op_s == aud.AUD_OP_SET_VOLUME then
                    t0 := cflags_s
                    t1 = aud.CLIENT_FLAG_VOLUME_ONLY | aud.CLIENT_FLAG_BROKER
                    t0 &= t1
                    if t0 == 0 then
                        addr @a0, g_resp_buf
                        a1 = err.ERR_ACCESS
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    addr @t0, g_req_buf
                    t1:32 = mem32[t0 + aud.AudReq.arg0] // volume_pct
                    if t1 >u 100 then
                        t1 = 100
                    end
                    addr @a0, g_volume_pct
                    mem32[a0] = t1:32

                    t1:32 = mem32[t0 + aud.AudReq.arg1] // muted
                    if t1 ~= 0 then
                        t1 = 1
                    end
                    addr @a0, g_muted
                    mem32[a0] = t1:32

                    addr @a0, g_resp_buf
                    a1 = err.OK
                    a2 := seq_s
                    invoke aud_fill_state_resp
                    goto .send_reply
                end

                // ---- AUD_OP_OPEN_STREAM (requires CLIENT_FLAG_STREAM or CLIENT_FLAG_BROKER) ----
                if op_s == aud.AUD_OP_OPEN_STREAM then
                    t0 := cflags_s
                    t0 &= (aud.CLIENT_FLAG_STREAM | aud.CLIENT_FLAG_BROKER)
                    if t0 == 0 then
                        addr @a0, g_resp_buf
                        a1 = err.ERR_ACCESS
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    // Find free StreamSlot (0..7)
                    slot_s = 0
                    while slot_s <u aud.MAX_AUD_STREAMS do
                        t0 := slot_s
                        t0 <<= 5
                        addr @t1, g_streams
                        t1 += t0
                        t0:32 = mem32[t1 + core.StreamSlot.active]
                        if t0 == 0 then
                            break
                        end
                        slot_s += 1
                    end
                    if slot_s >=u aud.MAX_AUD_STREAMS then
                        addr @a0, g_resp_buf
                        a1 = err.ERR_OOM
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    // Allocate 64 KiB shared PCM ring VmObj
                    a0 = sc.SYS_VMOBJ_CREATE
                    movi @a1, aud.H_AUD_SELF_JOB
                    movi @a2, aud.AUD_RING_VMO_BYTES
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        addr @a0, g_resp_buf
                        a1 := r1
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end
                    mem64[stack + frame.vmo_h] = r0

                    // Map RW into audio.exe VmSpace
                    movi @a0, aud.H_AUD_SELF_SPACE
                    a1 = 0
                    a2 = mem64[stack + frame.vmo_h]
                    a3 = 0
                    movi @a4, aud.AUD_RING_VMO_BYTES
                    a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 = mem64[stack + frame.vmo_h]
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        addr @a0, g_resp_buf
                        a1 = err.ERR_OOM
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end
                    mem64[stack + frame.ring_va] = r0

                    // Zero 64 KiB ring & initialize AudRingHeader
                    a0 := r0
                    movi @a1, aud.AUD_RING_VMO_BYTES
                    invoke mem.zero
                    t0 = mem64[stack + frame.ring_va]
                    movi @t1, aud.AUD_RING_MAGIC
                    mem32[t0 + aud.AudRingHeader.magic] = t1:32
                    t1 = aud.AUD_PROTO_VERSION
                    mem32[t0 + aud.AudRingHeader.version] = t1:32
                    movi @t1, aud.AUD_RING_CAP_FRAMES
                    mem32[t0 + aud.AudRingHeader.cap_frames] = t1:32
                    movi @t1, aud.AUD_SAMPLE_RATE
                    mem32[t0 + aud.AudRingHeader.sample_rate] = t1:32
                    t1 = aud.AUD_CHANNELS
                    mem32[t0 + aud.AudRingHeader.channels] = t1:32

                    // Populate StreamSlot
                    addr @t0, g_next_stream_id
                    t1:32 = mem32[t0]
                    t1 += 1
                    mem32[t0] = t1:32
                    mem64[stack + frame.new_sid] = t1

                    a0 := slot_s
                    a0 <<= 5
                    addr @a1, g_streams
                    a1 += a0
                    a2 = 1
                    mem32[a1 + core.StreamSlot.active] = a2:32
                    mem32[a1 + core.StreamSlot.owner_client] = cidx_s:32
                    a2 = mem64[stack + frame.ring_va]
                    mem64[a1 + core.StreamSlot.ring_va] = a2
                    a2 = mem64[stack + frame.vmo_h]
                    mem64[a1 + core.StreamSlot.vmo_h] = a2
                    a2 = 0
                    mem32[a1 + core.StreamSlot.read_idx] = a2:32
                    mem32[a1 + core.StreamSlot.stream_id] = t1:32

                    addr @a0, g_active_streams
                    a2:32 = mem32[a0]
                    a2 += 1
                    mem32[a0] = a2:32

                    // Dup ring VmObj with RIGHT_TRANSFER so we can send via GRANT_MOVE (SYS_CHAN_SEND requires GRANT_MOVE!)
                    a0 = sc.SYS_HANDLE_DUP
                    a1 = mem64[stack + frame.vmo_h]
                    movi @a2, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_MAP | typ.RIGHT_INSPECT | typ.RIGHT_TRANSFER
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        a0 := slot_s
                        invoke aud_close_stream_slot
                        addr @a0, g_resp_buf
                        a1 = err.ERR_OOM
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    // Prepare attenuated HandleGrant (GRANT_MOVE of dup handle; audio.exe keeps its own vmo_h)
                    addr_stack @t0, frame.grant
                    mem64[t0 + st.HandleGrant.src_handle] = r0
                    a2 = 0
                    mem32[t0 + st.HandleGrant.dst_slot] = a2:32
                    movi @a2, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_MAP | typ.RIGHT_INSPECT
                    mem32[t0 + st.HandleGrant.rights_mask] = a2:32
                    a2 = st.GRANT_MOVE
                    mem32[t0 + st.HandleGrant.flags] = a2:32
                    a2 = 0
                    mem32[t0 + st.HandleGrant.pad] = a2:32
                    a2 = 1
                    mem64[stack + frame.grant_cnt] = a2

                    addr @a0, g_resp_buf
                    a1 = err.OK
                    a2 := seq_s
                    invoke aud_fill_state_resp
                    addr @a0, g_resp_buf
                    t1 = mem64[stack + frame.new_sid]
                    mem32[a0 + aud.AudResp.stream_id] = t1:32
                    movi @t1, aud.AUD_RING_CAP_FRAMES
                    mem32[a0 + aud.AudResp.ring_cap_frames] = t1:32
                    goto .send_reply
                end

                // ---- AUD_OP_CLOSE_STREAM (requires CLIENT_FLAG_STREAM or CLIENT_FLAG_BROKER) ----
                if op_s == aud.AUD_OP_CLOSE_STREAM then
                    t0 := cflags_s
                    t0 &= (aud.CLIENT_FLAG_STREAM | aud.CLIENT_FLAG_BROKER)
                    if t0 == 0 then
                        addr @a0, g_resp_buf
                        a1 = err.ERR_ACCESS
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    addr @t0, g_req_buf
                    a3:32 = mem32[t0 + aud.AudReq.arg0] // target stream_id
                    slot_s = 0
                    while slot_s <u aud.MAX_AUD_STREAMS do
                        t0 := slot_s
                        t0 <<= 5
                        addr @t1, g_streams
                        t1 += t0
                        t0:32 = mem32[t1 + core.StreamSlot.active]
                        if t0 ~= 0 then
                            t0:32 = mem32[t1 + core.StreamSlot.stream_id]
                            if t0:32 == a3:32 then
                                // Verify owner (or broker)
                                t0:32 = mem32[t1 + core.StreamSlot.owner_client]
                                a4 := cflags_s
                                a4 &= aud.CLIENT_FLAG_BROKER
                                if t0:32 == cidx_s:32 then
                                    a0 := slot_s
                                    invoke aud_close_stream_slot
                                    addr @a0, g_resp_buf
                                    a1 = err.OK
                                    a2 := seq_s
                                    invoke aud_fill_state_resp
                                    goto .send_reply
                                elseif a4 ~= 0 then
                                    a0 := slot_s
                                    invoke aud_close_stream_slot
                                    addr @a0, g_resp_buf
                                    a1 = err.OK
                                    a2 := seq_s
                                    invoke aud_fill_state_resp
                                    goto .send_reply
                                else
                                    addr @a0, g_resp_buf
                                    a1 = err.ERR_ACCESS
                                    a2 := seq_s
                                    invoke aud_fill_state_resp
                                    goto .send_reply
                                end
                            end
                        end
                        slot_s += 1
                    end
                    addr @a0, g_resp_buf
                    a1 = err.ERR_NOT_FOUND
                    a2 := seq_s
                    invoke aud_fill_state_resp
                    goto .send_reply
                end

                // ---- AUD_OP_KICK (wakes DMA from 0%-idle-CPU stopped state!) ----
                if op_s == aud.AUD_OP_KICK then
                    t0 := cflags_s
                    t0 &= (aud.CLIENT_FLAG_STREAM | aud.CLIENT_FLAG_BROKER)
                    if t0 == 0 then
                        addr @a0, g_resp_buf
                        a1 = err.ERR_ACCESS
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    addr @t0, g_backend
                    t0 = mem64[t0]
                    if t0 == aud.AUD_BACKEND_VIRTIO then
                        invoke vsnd_start_dma
                    elseif t0 == aud.AUD_BACKEND_HDA then
                        invoke hda_start_dma
                    end

                    addr @a0, g_resp_buf
                    a1 = err.OK
                    a2 := seq_s
                    invoke aud_fill_state_resp
                    goto .send_reply
                end

                // ---- AUD_OP_OPEN_CLIENT (broker-only: mints attenuated ChannelEnd!) ----
                if op_s == aud.AUD_OP_OPEN_CLIENT then
                    t0 := cflags_s
                    t0 &= aud.CLIENT_FLAG_BROKER
                    if t0 == 0 then
                        addr @a0, g_resp_buf
                        a1 = err.ERR_ACCESS
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    // Find free AudClient slot (1..15)
                    slot_s = 1
                    while slot_s <u aud.MAX_AUD_CLIENTS do
                        t0 := slot_s
                        t0 <<= 4
                        addr @t1, g_clients
                        t1 += t0
                        t0:32 = mem32[t1 + AudClient.active]
                        if t0 == 0 then
                            break
                        end
                        slot_s += 1
                    end
                    if slot_s >=u aud.MAX_AUD_CLIENTS then
                        addr @a0, g_resp_buf
                        a1 = err.ERR_OOM
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    // Create ChannelEnd pair
                    a0 = sc.SYS_CHAN_CREATE
                    movi @a1, aud.H_AUD_SELF_JOB
                    a2 = 16
                    a3 = 0
                    addr @a4, g_chan_pair
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        addr @a0, g_resp_buf
                        a1 := r1
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    // Bind server end (g_chan_pair[0]) to g_port_h
                    addr @a0, g_port_h
                    a0 = mem64[a0]
                    addr @t0, g_chan_pair
                    a1 = mem64[t0 + 0]
                    a2 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                    a3 = AUD_KEY_CLI_BASE
                    a3 += slot_s
                    a4 = 0
                    invoke drv.port_bind_sig
                    if r0 ~= err.OK then
                        a0 = sc.SYS_HANDLE_CLOSE
                        addr @t0, g_chan_pair
                        a1 = mem64[t0 + 0]
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        a0 = sc.SYS_HANDLE_CLOSE
                        addr @t0, g_chan_pair
                        a1 = mem64[t0 + 8]
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        addr @a0, g_resp_buf
                        a1 = err.ERR_OOM
                        a2 := seq_s
                        invoke aud_fill_state_resp
                        goto .send_reply
                    end

                    // Record attenuated client slot (strip CLIENT_FLAG_BROKER!)
                    addr @t0, g_req_buf
                    t1:32 = mem32[t0 + aud.AudReq.arg0]
                    t1 &= (aud.CLIENT_FLAG_VOLUME_ONLY | aud.CLIENT_FLAG_STREAM)

                    a0 := slot_s
                    a0 <<= 4
                    addr @a1, g_clients
                    a1 += a0
                    a2 = 1
                    mem32[a1 + AudClient.active] = a2:32
                    mem32[a1 + AudClient.flags] = t1:32
                    addr @t0, g_chan_pair
                    a2 = mem64[t0 + 0]
                    mem64[a1 + AudClient.chan_h] = a2

                    // Move peer end (g_chan_pair[1]) to broker via HandleGrant (GRANT_MOVE)
                    // Include RIGHT_INSPECT so milotic.exe's audio_probe_startup can inspect Slot 13!
                    addr_stack @a0, frame.grant
                    addr @t0, g_chan_pair
                    a2 = mem64[t0 + 8]
                    mem64[a0 + st.HandleGrant.src_handle] = a2
                    a2 = 0
                    mem32[a0 + st.HandleGrant.dst_slot] = a2:32
                    movi @a2, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_WAIT | typ.RIGHT_INSPECT | typ.RIGHT_TRANSFER
                    mem32[a0 + st.HandleGrant.rights_mask] = a2:32
                    a2 = st.GRANT_MOVE
                    mem32[a0 + st.HandleGrant.flags] = a2:32
                    a2 = 0
                    mem32[a0 + st.HandleGrant.pad] = a2:32
                    a2 = 1
                    mem64[stack + frame.grant_cnt] = a2

                    addr @a0, g_resp_buf
                    a1 = err.OK
                    a2 := seq_s
                    invoke aud_fill_state_resp
                end

            .send_reply:
                a0 := ch_s
                addr @a1, g_resp_buf
                a2 = aud.AudResp.SIZE
                a4 = mem64[stack + frame.grant_cnt]
                if a4 ~= 0 then
                    addr_stack @a3, frame.grant
                else
                    a3 = 0
                end
                invoke drv.chan_send_msg
                if r0 ~= err.OK then
                    t0 = mem64[stack + frame.grant_cnt]
                    if t0 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        addr_stack @t1, frame.grant
                        a1 = mem64[t1 + st.HandleGrant.src_handle]
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end
            .done:
            end
            ret
        end

    // ========================================================================
    // Entry Point & Port-Blocked Event Loop (0% Idle CPU!)
    // ========================================================================

    align 4
    _start:
        do
            let vid_s @ abi.s0, did_s @ abi.s1, cls_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                // Default master volume = 80%, unmuted
                addr @t0, g_volume_pct
                t1 = 80
                mem32[t0] = t1:32
                addr @t0, g_muted
                t1 = 0
                mem32[t0] = t1:32

                // 1. Create main event Port & dedicated timer/sleep Port
                a0 = sc.SYS_PORT_CREATE
                movi @a1, aud.H_AUD_SELF_JOB
                a2 = 64
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .exit_fail
                end
                addr @t0, g_port_h
                mem64[t0] = r0

                a0 = sc.SYS_PORT_CREATE
                movi @a1, aud.H_AUD_SELF_JOB
                a2 = 16
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .exit_fail
                end
                addr @t0, g_sleep_port
                mem64[t0] = r0

                // 2. Claim raw PCIe ownership & probe vendor/device/class
                movi @a0, aud.H_AUD_PCI
                invoke drv.pci_claim_raw
                if r0 ~= err.OK then
                    goto .exit_fail
                end

                movi @a0, aud.H_AUD_PCI
                a1 = 0x00
                invoke drv.pci_cfg_read32
                if r1 ~= err.OK then
                    goto .exit_fail
                end
                vid_s := r0
                vid_s &= 0xffff
                did_s := r0
                did_s >>= 16
                did_s &= 0xffff

                movi @a0, aud.H_AUD_PCI
                a1 = 0x08
                invoke drv.pci_cfg_read32
                if r1 ~= err.OK then
                    goto .exit_fail
                end
                cls_s := r0
                cls_s >>= 16
                cls_s &= 0xffff                         // (class << 8) | subclass

                // Bind PCI IRQ to sleep_port during init (for VirtIO controlq wait)
                addr @a0, g_sleep_port
                a0 = mem64[a0]
                movi @a1, aud.H_AUD_PCI
                a2 = ipc.SIG_READABLE
                a3 = AUD_KEY_PCI_IRQ
                a4 = 0
                invoke drv.port_bind_sig

                // 3. Dispatch to VirtIO-Sound (1AF4:1059) or Intel HDA (Class 04:03)
                movi @t0, PCI_VENDOR_VIRTIO
                movi @t1, PCI_DEV_VIRTIO_SND
                if vid_s == t0 then
                    if did_s == t1 then
                        addr @t0, g_backend
                        t1 = aud.AUD_BACKEND_VIRTIO
                        mem64[t0] = t1
                        invoke vsnd_init
                        if r0 ~= err.OK then
                            goto .exit_fail
                        end
                        addr @a0, msg_virtio_up
                        addr @a1, msg_virtio_up_end
                        a1 -= a0
                        invoke aud_log
                        goto .bind_loop
                    end
                end

                movi @t0, (PCI_CLASS_MULTIMEDIA << 8) | PCI_SUBCLASS_HDA
                if cls_s == t0 then
                    addr @t0, g_backend
                    t1 = aud.AUD_BACKEND_HDA
                    mem64[t0] = t1
                    invoke hda_init
                    if r0 ~= err.OK then
                        goto .exit_fail
                    end
                    addr @a0, msg_hda_up
                    addr @a1, msg_hda_up_end
                    a1 -= a0
                    invoke aud_log
                    goto .bind_loop
                end

                addr @a0, msg_no_dev
                addr @a1, msg_no_dev_end
                a1 -= a0
                invoke aud_log
                goto .exit_fail

            .bind_loop:
                // Move PCI IRQ binding from g_sleep_port to main g_port_h
                addr @a0, g_sleep_port
                a0 = mem64[a0]
                movi @a1, aud.H_AUD_PCI
                a2 = 0
                a3 = 0
                a4 = ipc.PORT_BIND_UNBIND
                invoke drv.port_bind_sig

                addr @a0, g_port_h
                a0 = mem64[a0]
                movi @a1, aud.H_AUD_PCI
                a2 = ipc.SIG_READABLE
                a3 = AUD_KEY_PCI_IRQ
                a4 = 0
                invoke drv.port_bind_sig

                // Register pre-wired broker client slot 0 (H_AUD_CTL, CAN_MINT + all ops)
                addr @t0, g_clients
                t1 = 1
                mem32[t0 + AudClient.active] = t1:32
                t1 = aud.CLIENT_FLAG_BROKER | aud.CLIENT_FLAG_VOLUME_ONLY | aud.CLIENT_FLAG_STREAM
                mem32[t0 + AudClient.flags] = t1:32
                movi @t1, aud.H_AUD_CTL
                mem64[t0 + AudClient.chan_h] = t1

                addr @a0, g_port_h
                a0 = mem64[a0]
                movi @a1, aud.H_AUD_CTL
                a2 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a3 = AUD_KEY_CLI_BASE
                a4 = 0
                invoke drv.port_bind_sig

                // 4. Single Port-Blocked Event Loop (0% Idle CPU!)
                .main_loop:
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, g_port_h
                    a1 = mem64[t0]
                    addr @a2, g_ev
                    a3 = 1
                    movi @a4, 0xffffffffffffffff        // infinite block when idle!
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        goto .main_loop
                    end
                    if r0 == 0 then
                        goto .main_loop
                    end

                    addr @t0, g_ev
                    t1 = mem64[t0 + ipc.PortEvent.user_key]
                    if t1 == AUD_KEY_PCI_IRQ then
                        addr @a0, g_backend
                        a0 = mem64[a0]
                        if a0 == aud.AUD_BACKEND_VIRTIO then
                            invoke vsnd_on_irq
                        elseif a0 == aud.AUD_BACKEND_HDA then
                            invoke hda_on_irq
                        end
                        goto .main_loop
                    end

                    if t1 >=u AUD_KEY_CLI_BASE then
                        t1 -= AUD_KEY_CLI_BASE
                        if t1 <u aud.MAX_AUD_CLIENTS then
                            // Check for peer disconnect first
                            addr @a0, g_ev
                            a1 = mem64[a0 + ipc.PortEvent.result0]
                            a2 := a1
                            a2 &= ipc.SIG_READABLE
                            if a2 ~= 0 then
                                a0 := t1
                                invoke aud_handle_client
                            end

                            addr @a0, g_ev
                            a1 = mem64[a0 + ipc.PortEvent.result0]
                            a1 &= ipc.SIG_PEER_CLOSED
                            if a1 ~= 0 then
                                t1 = mem64[a0 + ipc.PortEvent.user_key]
                                t1 -= AUD_KEY_CLI_BASE
                                a0 := t1
                                invoke aud_close_client
                            end
                        end
                    end
                    goto .main_loop

            .exit_fail:
                a0 = sc.SYS_PROC_EXIT
                a1 = 1
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            end
            ret
        end

    emit core.text
    emit drv.text
    emit handover.text
    emit crc.text
    emit usys.text
    emit mem.text
end
