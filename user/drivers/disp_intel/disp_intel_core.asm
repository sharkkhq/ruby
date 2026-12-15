// user/drivers/disp_intel/disp_intel_core.asm — Shared Dual-Arch Intel Display Engine Core
// Covers Intel Gen9 (Skylake–Comet Lake / Apollo / Gemini Lake), Gen11 (Ice Lake),
// Gen12 (Tiger / Rocket / Alder / Raptor Lake), and Xe (Arc Alchemist / Meteor / Lunar / Arrow Lake).
// Implements zero-modeset UEFI GOP pipe/plane discovery, atomic VBlank page-flip,
// PCH GMBUS I2C EDID read, DisplayPort AUX I2C-over-AUX EDID read (with DEFER retry),
// and DPCD native read, feeding Sapphire's `std/display/edid.asm` & `std/display/dpcd.asm`.
//
// Dependencies: l0/errors.asm, std/abi/pci.asm, std/mem.asm, std/display/edid.asm, std/display/dpcd.asm.
// Emits 0 bytes on import; zero hidden mutable globals; 100% PIC, --no-simd, --contracts proven.
// Callers emitting `disp_intel_core.text` must also emit `edid.rodata`, `edid.text`, `dpcd.text`, and `mem.text`.

module_version 1, 0, 0

import "l0/errors.asm" as err
import "l0/dev_types.asm" as devt
import "std/abi/pci.asm" as pci
import "std/mem.asm" as mem
import "std/display/edid.asm" as edid
import "std/display/dpcd.asm" as dpcd
import "std/gpu/intel/mi_regs.asm" as mi
import "user/lib/gfx/gpu_submit.asm" as gcmd

if_arch x86
    bits 64
end

// ============================================================================
// Intel PCI Identification & Display Generations
// ============================================================================

PCI_VENDOR_INTEL        = 0x8086

INTEL_DISP_UNKNOWN      = 0
INTEL_DISP_GEN9         = 1                     // Skylake, Kaby Lake, Coffee/Comet Lake, Apollo/Gemini Lake
INTEL_DISP_GEN11        = 2                     // Ice Lake
INTEL_DISP_GEN12        = 3                     // Tiger Lake, Rocket Lake, Alder Lake, Raptor Lake
INTEL_DISP_XE           = 4                     // Arc Alchemist, Meteor Lake, Lunar Lake, Arrow Lake

// ============================================================================
// Intel Display MMIO Register Offsets (within BAR0 GTTMMADR first 2 MiB)
// ============================================================================

GTTMMADR_MAP_BYTES      = 0x00200000            // 2 MiB display register window

// Pipe & Primary Plane 1 Registers (Pipes A=0, B=1, C=2; stride 0x1000)
PIPE_COUNT              = 3
PIPE_STRIDE             = 0x1000

REG_PIPESRC_BASE        = 0x6001c               // (h_active - 1) << 16 | (v_active - 1)
REG_PIPECONF_BASE       = 0x70008               // bit 31 = PIPECONF_ENABLE
REG_PIPE_FRMCOUNT_BASE  = 0x70040               // PIPE_FRMCOUNT_G4X VBlank frame counter
REG_PLANE_CTL_BASE      = 0x70180               // Universal Primary Plane 1 control
REG_PLANE_STRIDE_BASE   = 0x70188               // Primary Plane 1 stride (64B chunks when linear)
REG_PLANE_SURF_BASE     = 0x7019c               // Primary Plane 1 GGTT surface address (arms flip)
REG_PLANE_SURFLIVE_BASE = 0x701ac               // Primary Plane 1 live latched GGTT surface address

PIPECONF_ENABLE         = 0x80000000            // bit 31
PIPECONF_STATE          = 0x40000000            // bit 30
PLANE_CTL_ENABLE        = 0x80000000            // bit 31
PLANE_SURF_ADDR_MASK    = 0xfffff000            // 4 KiB-aligned 32-bit GGTT surface address

// PCH GMBUS I2C Registers (0xC5100..0xC5120)
REG_GMBUS0              = 0xc5100               // Clock / Pin Pair Select
REG_GMBUS1              = 0xc5104               // Command / Status
REG_GMBUS2              = 0xc5108               // Status
REG_GMBUS3              = 0xc510c               // Data Buffer (4 bytes LE)
REG_GMBUS4              = 0xc5110               // Interrupt Mask
REG_GMBUS5              = 0xc5120               // 2-Byte Index

GMBUS_PIN_MASK          = 0x1f
GMBUS_SW_CLR_INT        = 0x80000000            // bit 31
GMBUS_SW_RDY            = 0x40000000            // bit 30
GMBUS_CYCLE_WAIT        = 0x02000000            // bit 25 (1 << 25)
GMBUS_CYCLE_INDEX       = 0x04000000            // bit 26 (2 << 25)
GMBUS_CYCLE_STOP        = 0x08000000            // bit 27 (4 << 25)
GMBUS_SLAVE_READ        = 0x00000001            // bit 0

GMBUS_HW_WAIT_PHASE     = 0x00004000            // bit 14
GMBUS_HW_RDY            = 0x00000800            // bit 11
GMBUS_SATOER            = 0x00000400            // bit 10 (NAK / Slave Address Timeout Error)
GMBUS_ACTIVE            = 0x00000200            // bit 9

// DisplayPort AUX Channel Registers (DDI A..E: 0x64010 + port * 0x100)
REG_DP_AUX_CTL_BASE     = 0x64010
REG_DP_AUX_DATA1_BASE   = 0x64014
DP_AUX_PORT_STRIDE      = 0x100
DP_AUX_MAX_PORTS        = 5

DP_AUX_CTL_SEND_BUSY    = 0x80000000            // bit 31
DP_AUX_CTL_DONE         = 0x40000000            // bit 30 (W1C)
DP_AUX_CTL_TIMEOUT_ERR  = 0x10000000            // bit 28 (W1C)
DP_AUX_CTL_TIMEOUT_MAX  = 0x0c000000            // bits 27:26 = 3 (max timeout)
DP_AUX_CTL_RX_ERR       = 0x02000000            // bit 25 (W1C)
DP_AUX_CTL_MSG_SZ_SHIFT = 20
DP_AUX_CTL_MSG_SZ_MASK  = 0x01f00000            // bits 24:20
DP_AUX_CTL_PRECHARGE    = 0x00050020            // 5*2us precharge + 32 sync pulses
DP_AUX_CTL_W1C_MASK     = DP_AUX_CTL_DONE | DP_AUX_CTL_TIMEOUT_ERR | DP_AUX_CTL_RX_ERR

// EDID Source Tags
EDID_SRC_NONE           = 0
EDID_SRC_DP_AUX         = 1
EDID_SRC_GMBUS          = 2

// Panel Power Sequencer (PPS) & PCH Backlight PWM Registers (0xC7204, 0xC8250..0xC8258)
REG_PP_CONTROL          = 0xc7204               // Panel Power Sequencer Control
PP_CTRL_POWER_TARGET    = 0x00000001            // bit 0: VDD Power State Target (NEVER drop in zero-modeset!)
PP_CTRL_BACKLIGHT_EN    = 0x00000004            // bit 2: Backlight Enable

REG_BLC_PWM_PCH_CTL1    = 0xc8250               // PCH Backlight PWM Control (bit 31 = PWM_ENABLE)
REG_BLC_PWM_PCH_CTL2    = 0xc8254               // Gen9 SKL-CML packed: (period << 16) | duty
REG_BLC_PWM_FREQ        = 0xc8254               // Gen11+/Gen12/Xe/BXT/GLK split: 32-bit PWM period (NEVER clobber!)
REG_BLC_PWM_DUTY        = 0xc8258               // Gen11+/Gen12/Xe/BXT/GLK split: 32-bit PWM duty
BLC_PWM_ENABLE          = 0x80000000            // bit 31

// eDP DPCD Backlight Capability & Control Offsets (VESA eDP 1.4b)
DPCD_EDP_DPCD_REV       = 0x00700               // >= 0x01 for eDP 1.2+
DPCD_EDP_GENERAL_CAP_1  = 0x00701               // bit 0: TCON_BACKLIGHT_ADJUSTMENT_CAP
DPCD_EDP_BL_ADJ_CAP     = 0x00702               // bit 1: AUX_SET_CAP, bit 2: BRIGHTNESS_BYTE_COUNT (0=8b, 1=16b)
EDP_CAP1_TCON_BL_ADJ    = 0x01
EDP_BL_CAP_AUX_SET      = 0x02
EDP_BL_CAP_16BIT        = 0x04
EDP_BL_MODE_MASK        = 0x03
EDP_BL_MODE_AUX         = 0x02                  // 0b10 = DPCD AUX brightness control active

// Backlight Backend Kinds
BL_KIND_NONE                = 0
BL_KIND_EDP_AUX_DPCD        = 1                 // eDP AUX DPCD (0x722 / 0x722..0x723 BE)
BL_KIND_PCH_PWM_GEN9_PACKED = 2                 // Gen9 SKL/KBL/CFL/WHL/CML packed 16:16 in 0xC8254
BL_KIND_PCH_PWM_SPLIT_32    = 3                 // BXT/GLK + Gen11/Gen12/Xe split 32-bit 0xC8254/0xC8258

BACKLIGHT_QUERY         = 0xffffffff            // Query current 0..100 brightness without modifying HW

// GGTT (Global Graphics Translation Table) BAR0 +8 MiB Window & PTE Bitfields
GGTT_BAR_OFFSET         = 0x00800000            // GTTMMADR + 8 MiB
GGTT_BAR_BYTES          = 0x00800000            // 8 MiB = 1,048,576 64-bit PTEs (4 GiB aperture)
GGTT_PTE_COUNT          = 0x00100000            // 1,048,576 entries
GGTT_ALLOC_MIN          = 0x04000000            // 64 MiB floor above UEFI GOP low stolen region
GGTT_ALIGN_GOP          = 0x00100000            // 1 MiB alignment above UEFI GOP scanout FB
GGTT_MAX_SLOTS          = 36                    // 32 imported surfaces + cursor + headroom
GGTT_PTE_VALID          = 0x0000000000000001    // bit 0: Present/Valid
GGTT_PTE_ADDR_MASK      = 0x0000fffffffff000    // bits 47:12: 4 KiB-aligned IOVA/PA
GGTT_PTE_XE_PAT_UC      = 0x0020000000000000    // Xe/MTL+ PAT_INDEX=2 (UC display scanout, bit 53)

// Hardware Cursor Plane Registers (Pipes A=0, B=1, C=2; stride 0x1000)
REG_CUR_CTL_BASE        = 0x70080               // Cursor Control
REG_CUR_BASE_BASE       = 0x70084               // Cursor GGTT Surface Base (4 KiB aligned; arms latch)
REG_CUR_POS_BASE        = 0x70088               // Cursor Position (sign_y<<31 | abs_y<<16 | sign_x<<15 | abs_x)
REG_CUR_WM_0_BASE       = 0x70140               // Cursor Watermark Level 0
REG_CUR_BUF_CFG_BASE    = 0x7017c               // Cursor DDB Buffer Allocation ((end<<16) | start)
REG_PLANE_BUF_CFG_BASE  = 0x7027c               // Primary Plane 1 DDB Buffer Allocation ((end<<16) | start)

CUR_MODE_DISABLE        = 0x00                  // Cursor disabled
CUR_MODE_64X64_ARGB     = 0x27                  // 64x64 32bpp ARGB8888 (MCURSOR_MODE_64_ARGB_AX)
CUR_DDB_BLOCKS          = 32                    // Safe 32-block DDB slice for 64x64 cursor
MIN_PLANE_DDB_BLOCKS    = 64                    // Never shrink PLANE_BUF_CFG below 64 blocks!
CUR_WM_0_SAFE           = 0x80004008            // Enable(31) | Lines=1(14) | Blocks=8
CUR_POS_SIGN_Y          = 0x80000000            // bit 31: Y negative
CUR_POS_SIGN_X          = 0x00008000            // bit 15: X negative
CUR_POS_COORD_MASK      = 0x1fff                // 13-bit magnitude (0..8191)
CUR_FB_BYTES            = 16384                 // 64 * 64 * 4 = 16 KiB (4 pages)

// Display Pipe Legacy 8-bit Gamma LUT (Night Light — 0% CPU in display hardware!)
REG_LGC_PALETTE_BASE    = 0x4a000               // Pipe A=0x4A000, B=0x4A800, C=0x4B000
LGC_PALETTE_PIPE_STRIDE = 0x800                 // 2 KiB per pipe
LGC_PALETTE_ENTRIES     = 256                   // 256 RGB dwords: (r<<16) | (g<<8) | b
NIGHT_LIGHT_SCALE_ONE   = 256                   // Q8 fixed-point 1.0 (exact identity)

// Bounded Polling & Retry Limits (0% busy-spin; tickless sleep between polls)
FLIP_MAX_POLLS          = 64
FLIP_POLL_NS            = 1000000               // 1 ms
GMBUS_MAX_POLLS         = 200
GMBUS_POLL_NS           = 250000                // 250 us
DP_AUX_MAX_POLLS        = 100
DP_AUX_POLL_NS          = 100000                // 100 us
DP_AUX_MAX_RETRIES      = 8
DP_AUX_DEFER_NS         = 400000                // 400 us

// Intel Gen9/Gen12/Xe Render Command Streamer (RCS0) Ringbuffer MMIO Registers
RCS_RING_BASE           = 0x02030               // RCS0 ringbase
RCS_RING_TAIL           = 0x02030               // Ring Tail byte offset (8B aligned)
RCS_RING_HEAD           = 0x02034               // Ring Head byte offset
RCS_RING_START          = 0x02038               // Ring GGTT base address (4 KiB aligned)
RCS_RING_CTL            = 0x0203c               // bit0=ENABLE, bits[20:12]=((ring_bytes - 4096) & 0x1FF000)
RCS_RING_CTL_ENABLE     = 0x00000001
RCS_RING_BYTES          = 16384                 // 16 KiB driver-owned RCS0 ringbuffer (4 pages)
RCS_RING_MASK           = RCS_RING_BYTES - 1    // 0x3FFF ring wrap mask
RCS_HWSP_BYTES          = 4096                  // 4 KiB driver-owned Hardware Status Page (u64 fence at +0)
RCS_FENCE_MAX_POLLS     = 200                   // Bounded wait polls (200 * 500 us = 100 ms hang timeout!)
RCS_FENCE_POLL_NS       = 500000                // 500 us tickless sleep between fence polls

// GPU Capability Bitmask (DRV_DSP_OP_QUERY_GPU param0)
GPU_CAP_RCS0            = 1 << 0                // RCS0 ringbuffer submission active/supported
GPU_CAP_FORWARD_PLUS    = 1 << 1                // Forward+ bindless multi-SSBO compute+render supported
GPU_CAP_RGBA16F         = 1 << 2                // Linear RGBA16F HDR color targets supported

// ============================================================================
// Platform MMIO / Sleep Callback Vtable & Caller-Owned Controller State
// ============================================================================

struct IntelOps, layout=c
    read32:     u64                             // +0x00 (io_ctx, reg_off) -> u32
    write32:    u64                             // +0x08 (io_ctx, reg_off, val32)
    sleep_ns:   u64                             // +0x10 (io_ctx, delta_ns)
    barrier:    u64                             // +0x18 (io_ctx)
end
assert IntelOps.SIZE == 32

struct GgttSlot, layout=c
    addr:       u32                             // +0x00 4 KiB-aligned GGTT start address (0 = free)
    pages:      u32                             // +0x04 number of 4 KiB pages allocated
end
assert GgttSlot.SIZE == 8

struct IntelState, layout=c
    ops:             u64                        // +0x00 const IntelOps*
    io_ctx:          u64                        // +0x08 opaque context passed to all callbacks
    vendor_id:       u16                        // +0x10 PCI vendor ID (0x8086)
    device_id:       u16                        // +0x12 PCI device ID
    gen:             u32                        // +0x14 INTEL_DISP_*
    active_pipe:     u32                        // +0x18 0=Pipe A, 1=Pipe B, 2=Pipe C
    pipe_active:     u32                        // +0x1C 1 if active GOP pipe discovered
    width:           u32                        // +0x20 active pipe width (pixels)
    height:          u32                        // +0x24 active pipe height (pixels)
    plane_ctl:       u32                        // +0x28 raw PLANE_CTL
    plane_stride:    u32                        // +0x2C raw PLANE_STRIDE
    stride_bytes:    u32                        // +0x30 decoded linear byte stride
    surf_addr:       u32                        // +0x34 live 4 KiB-aligned GGTT surface address
    frame_count:     u32                        // +0x38 last observed PIPE_FRMCOUNT_G4X
    flip_count:      u32                        // +0x3C total completed atomic VBlank page flips
    edid_source:     u32                        // +0x40 EDID_SRC_*
    edid_port:       u32                        // +0x44 DP port (0..4) or GMBUS pin pair
    edid_len:        u32                        // +0x48 valid raw EDID bytes (0, 128, or 256)
    has_edid:        u32                        // +0x4C 1 if edid_info parsed validly
    has_dpcd:        u32                        // +0x50 1 if dpcd_raw populated
    dpcd_link_kbps:  u32                        // +0x54 decoded DPCD max link rate in kbps
    aux_defer_count: u32                        // +0x58 total DP AUX DEFER retries observed
    _pad_5c:         u32                        // +0x5C
    dpcd_raw:        u8[16]                     // +0x60 DPCD 0x0000..0x000F
    edid_info:       u8[edid.EdidInfo.SIZE]     // +0x70 parsed 88-byte EdidInfo
    edid_raw:        u8[256]                    // +0xC8 raw EDID bytes (Block 0 + optional Ext 1)
    bl_kind:         u32                        // +0x1C8 BL_KIND_* (0=NONE, 1=DPCD, 2=GEN9_PACKED, 3=SPLIT_32)
    bl_port:         u32                        // +0x1CC DP AUX port for BL_KIND_EDP_AUX_DPCD
    bl_16bit:        u32                        // +0x1D0 1 if 16-bit BE DPCD brightness, 0 if 8-bit
    bl_max:          u32                        // +0x1D4 max raw value (PWM period, 255, or 65535)
    bl_cur_raw:      u32                        // +0x1D8 current raw brightness duty/level
    bl_cur_pct:      u32                        // +0x1DC current brightness percentage (0..100)
    bl_saved_pct:    u32                        // +0x1E0 saved percentage before DPMS OFF (>= 1)
    dpms_blanked:    u32                        // +0x1E4 1 if DPMS OFF (plane blanked), 0 if ON
    dpms_saved_pp:   u32                        // +0x1E8 saved PP_CONTROL before DPMS OFF
    dpms_saved_ctl:  u32                        // +0x1EC saved PLANE_CTL before DPMS OFF
    ggtt_va:         u64                        // +0x1F0 mapped GGTT PTE table VA (0 if unavailable)
    ggtt_pte_count:  u32                        // +0x1F8 number of 64-bit PTEs mapped (up to 1,048,576)
    gop_surf_addr:   u32                        // +0x1FC original UEFI GOP scanout GGTT addr (crash recovery)
    ggtt_alloc_base: u32                        // +0x200 first allocatable GGTT addr (strictly above GOP!)
    cur_ddb_cfg:     u32                        // +0x204 active CUR_BUF_CFG value
    cur_ggtt_addr:   u32                        // +0x208 active cursor GGTT surface addr
    cur_enabled:     u32                        // +0x20C 1 if hardware cursor plane enabled
    nl_g_scale_q8:   u32                        // +0x210 Night Light green scale (0..256; 256=identity)
    nl_b_scale_q8:   u32                        // +0x214 Night Light blue scale (0..256; 256=identity)
    ggtt_slots:      u8[GgttSlot.SIZE * GGTT_MAX_SLOTS] // +0x218 active GGTT aperture allocations
    // Render Command Streamer (RCS0) Forward+ GPU Submission State (APPEND-ONLY)
    rcs_ring_va:     u64                        // +0x338 CPU VA of driver-owned 16 KiB RCS0 ringbuffer
    rcs_hwsp_va:     u64                        // +0x340 CPU VA of driver-owned 4 KiB HWSP (u64 fence at +0)
    rcs_ring_ggtt:   u32                        // +0x348 4 KiB-aligned GGTT base of RCS0 ringbuffer
    rcs_hwsp_ggtt:   u32                        // +0x34C 4 KiB-aligned GGTT base of HWSP
    rcs_tail:        u32                        // +0x350 software RCS0 ring tail byte offset (8B aligned)
    rcs_ready:       u32                        // +0x354 1 once RCS0 ringbuffer + HWSP initialized
    rcs_fence_seq:   u64                        // +0x358 monotonic last submitted fence sequence
    rcs_submits:     u64                        // +0x360 total validated GPU1 submissions emitted
end
assert IntelState.edid_info == 0x70
assert IntelState.edid_raw == 0xc8
assert IntelState.bl_kind == 0x1c8
assert IntelState.ggtt_va == 0x1f0
assert IntelState.ggtt_slots == 0x218
assert IntelState.rcs_ring_va == 0x338
assert IntelState.rcs_fence_seq == 0x358
assert IntelState.SIZE == 872

// ============================================================================
// Typed Callback Contracts & Public Engine Contracts
// ============================================================================

contract cb_read32
    callback
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract cb_write32
    callback
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract cb_sleep
    callback
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract cb_barrier
    callback
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract _op_rd32
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 160
    stack_net 0
end

contract _op_wr32
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 160
    stack_net 0
end

contract _op_sleep
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 224
    stack_net 0
end

contract _op_barrier
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 96
    stack_net 0
end

contract classify_device
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract is_supported_device
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

contract discover_gop_pipe
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 320
    stack_net 0
end

contract flip_surface
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 384
    stack_net 0
end

contract _gmbus_reset
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract _gmbus_read_block
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 384
    stack_net 0
end

contract gmbus_read_edid
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 448
    stack_net 0
end

contract dp_aux_xfer
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 448
    stack_net 0
end

contract _dp_aux_read_block
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 576
    stack_net 0
end

contract dp_aux_read_edid
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 640
    stack_net 0
end

contract dp_aux_read_dpcd
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 576
    stack_net 0
end

contract probe_edid
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 832
    stack_net 0
end

contract _udiv64
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract is_bxt_glk_device
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract dp_aux_native_read
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 576
    stack_net 0
end

contract dp_aux_native_write
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 576
    stack_net 0
end

contract probe_backlight
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 768
    stack_net 0
end

contract backlight_set_raw
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 704
    stack_net 0
end

contract intel_set_backlight
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 832
    stack_net 0
end

contract intel_set_dpms
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 960
    stack_net 0
end

contract ggtt_encode_pte
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract ggtt_alloc
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract ggtt_free
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract ggtt_bind_sg
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract ggtt_unbind
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract intel_cursor_ensure_ddb
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 384
    stack_net 0
end

contract intel_set_cursor
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract intel_move_cursor
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract intel_set_night_light
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 320
    stack_net 0
end

contract _rcs_emit_dw
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.arg0, abi.arg1, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _rcs_emit_pipe_control
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract rcs_init
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 320
    stack_net 0
end

contract rcs_submit_gpu1
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract rcs_wait_fence
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 384
    stack_net 0
end

// ============================================================================
// Portable Dual-Arch Implementation (region text)
// ============================================================================

region text, align=16

    // ---- Internal Vtable Dispatch Helpers ----

    align 4
    _op_rd32:
        do
            let st @ abi.arg0, ops @ abi.t0, fn_p @ abi.t1
            frame save abi.lr, align 16
                ops = mem64[st + IntelState.ops]
                fn_p = mem64[ops + IntelOps.read32]
                st = mem64[st + IntelState.io_ctx]
                if_arch x86_64
                    call r11                    // advise:contract cb_read32
                elseif_arch aarch64
                    blr x10                     // advise:contract cb_read32
                end
            end
            ret
        end

    align 4
    _op_wr32:
        do
            let st @ abi.arg0, ops @ abi.t0, fn_p @ abi.t1
            frame save abi.lr, align 16
                ops = mem64[st + IntelState.ops]
                fn_p = mem64[ops + IntelOps.write32]
                st = mem64[st + IntelState.io_ctx]
                if_arch x86_64
                    call r11                    // advise:contract cb_write32
                elseif_arch aarch64
                    blr x10                     // advise:contract cb_write32
                end
            end
            ret
        end

    align 4
    _op_sleep:
        do
            let st @ abi.arg0, ops @ abi.t0, fn_p @ abi.t1
            frame save abi.lr, align 16
                ops = mem64[st + IntelState.ops]
                fn_p = mem64[ops + IntelOps.sleep_ns]
                if fn_p ~= 0 then
                    st = mem64[st + IntelState.io_ctx]
                    if_arch x86_64
                        call r11                // advise:contract cb_sleep
                    elseif_arch aarch64
                        blr x10                 // advise:contract cb_sleep
                    end
                end
            end
            ret
        end

    align 4
    _op_barrier:
        do
            let st @ abi.arg0, ops @ abi.t0, fn_p @ abi.t1
            frame save abi.lr, align 16
                ops = mem64[st + IntelState.ops]
                fn_p = mem64[ops + IntelOps.barrier]
                if fn_p ~= 0 then
                    st = mem64[st + IntelState.io_ctx]
                    if_arch x86_64
                        call r11                // advise:contract cb_barrier
                    elseif_arch aarch64
                        blr x10                 // advise:contract cb_barrier
                    end
                end
            end
            ret
        end

    // ---- 1. classify_device(arg0=vendor_id, arg1=device_id) -> ret0=INTEL_DISP_* ----
    align 4
    classify_device:
        do
            let ven @ abi.arg0, dev @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            ven &= 0xffff
            dev &= 0xffff
            movi @t0, PCI_VENDOR_INTEL
            if ven ~= t0 then
                r0 = INTEL_DISP_UNKNOWN
                ret
            end

            // Check 12-bit prefix matches first (Apollo Lake 0x5A8x, Gemini Lake 0x318x)
            t1 := dev
            movi @t0, 0xfff0
            t1 &= t0
            movi @t0, 0x5a80
            if t1 == t0 then
                r0 = INTEL_DISP_GEN9
                ret
            end
            movi @t0, 0x3180
            if t1 == t0 then
                r0 = INTEL_DISP_GEN9
                ret
            end

            // Check 8-bit family prefix (dev & 0xFF00)
            t1 := dev
            movi @t0, 0xff00
            t1 &= t0

            // Gen9: Skylake 0x19xx, Kaby Lake 0x59xx, Coffee Lake 0x3Exx, Comet Lake 0x9Bxx
            movi @t0, 0x1900
            if t1 == t0 then
                r0 = INTEL_DISP_GEN9
                ret
            end
            movi @t0, 0x5900
            if t1 == t0 then
                r0 = INTEL_DISP_GEN9
                ret
            end
            movi @t0, 0x3e00
            if t1 == t0 then
                r0 = INTEL_DISP_GEN9
                ret
            end
            movi @t0, 0x9b00
            if t1 == t0 then
                r0 = INTEL_DISP_GEN9
                ret
            end

            // Gen11: Ice Lake 0x8Axx
            movi @t0, 0x8a00
            if t1 == t0 then
                r0 = INTEL_DISP_GEN11
                ret
            end

            // Gen12: Tiger Lake 0x9Axx, Rocket Lake 0x4Cxx, Alder Lake 0x46xx, Raptor Lake 0xA7xx
            movi @t0, 0x9a00
            if t1 == t0 then
                r0 = INTEL_DISP_GEN12
                ret
            end
            movi @t0, 0x4c00
            if t1 == t0 then
                r0 = INTEL_DISP_GEN12
                ret
            end
            movi @t0, 0x4600
            if t1 == t0 then
                r0 = INTEL_DISP_GEN12
                ret
            end
            movi @t0, 0xa700
            if t1 == t0 then
                r0 = INTEL_DISP_GEN12
                ret
            end

            // Xe: Arc Alchemist 0x56xx, Meteor/Arrow Lake 0x7Dxx, Lunar Lake 0x64xx
            movi @t0, 0x5600
            if t1 == t0 then
                r0 = INTEL_DISP_XE
                ret
            end
            movi @t0, 0x7d00
            if t1 == t0 then
                r0 = INTEL_DISP_XE
                ret
            end
            movi @t0, 0x6400
            if t1 == t0 then
                r0 = INTEL_DISP_XE
                ret
            end

            r0 = INTEL_DISP_UNKNOWN
            ret
        end

    // ---- 2. is_supported_device(arg0=vendor_id, arg1=device_id, arg2=class_code) -> ret0=1/0 ----
    align 4
    is_supported_device:
        do
            let cls @ abi.arg2, r0 @ abi.ret0
            cls &= 0xff
            if cls ~= pci.CLASS_DISPLAY then
                r0 = 0
                ret
            end
            frame save abi.lr, align 16
                invoke classify_device
                if r0 ~= INTEL_DISP_UNKNOWN then
                    r0 = 1
                else
                    r0 = 0
                end
            end
            ret
        end

    // ---- 3. discover_gop_pipe(arg0=state*) -> ret0=err ----
    // Probes Pipes A (0), B (1), C (2) left active by UEFI GOP without disturbing PLLs or links.
    align 4
    discover_gop_pipe:
        do
            let st_s @ abi.s0, pipe_s @ abi.s1, poff_s @ abi.s2, w_s @ abi.s3, h_s @ abi.s4
            let found_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                st_s := a0
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0 = mem64[st_s + IntelState.ops]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                t0 = 0
                mem32[st_s + IntelState.pipe_active] = t0:32
                found_s = 0

                pipe_s = 0
                while pipe_s <u PIPE_COUNT do
                    poff_s := pipe_s
                    poff_s <<= 12               // pipe * 0x1000

                    // Read PIPECONF (0x70008 + pipe * 0x1000)
                    a0 := st_s
                    movi @a1, REG_PIPECONF_BASE
                    a1 += poff_s
                    invoke _op_rd32

                    // Reject all-ones bus abort (0xFFFFFFFF)
                    movi @t0, 0xffffffff
                    if r0:32 == t0:32 then
                        pipe_s += 1
                        continue
                    end

                    movi @t0, PIPECONF_ENABLE
                    t0 &= r0
                    if t0 == 0 then
                        pipe_s += 1
                        continue
                    end

                    // Read PIPESRC (0x6001C + pipe * 0x1000): w = ((v>>16)&0x1FFF)+1, h = (v&0x1FFF)+1
                    a0 := st_s
                    movi @a1, REG_PIPESRC_BASE
                    a1 += poff_s
                    invoke _op_rd32

                    w_s := r0
                    w_s >>= 16
                    movi @t0, 0x1fff
                    w_s &= t0
                    w_s += 1

                    h_s := r0
                    movi @t0, 0x1fff
                    h_s &= t0
                    h_s += 1

                    if w_s <u 64 then
                        pipe_s += 1
                        continue
                    end
                    if h_s <u 64 then
                        pipe_s += 1
                        continue
                    end

                    // Read Primary Plane 1 control (0x70180 + pipe * 0x1000)
                    a0 := st_s
                    movi @a1, REG_PLANE_CTL_BASE
                    a1 += poff_s
                    invoke _op_rd32

                    // Record active pipe (prefer pipe with PLANE_CTL_ENABLE set; keep first active fallback)
                    movi @t0, PLANE_CTL_ENABLE
                    t0 &= r0
                    if found_s ~= 0 then
                        if t0 == 0 then
                            pipe_s += 1
                            continue
                        end
                    end

                    mem32[st_s + IntelState.active_pipe] = pipe_s:32
                    t1 = 1
                    mem32[st_s + IntelState.pipe_active] = t1:32
                    mem32[st_s + IntelState.width] = w_s:32
                    mem32[st_s + IntelState.height] = h_s:32
                    mem32[st_s + IntelState.plane_ctl] = r0:32

                    // Read PLANE_STRIDE (0x70188 + pipe * 0x1000): linear stride is in 64-byte chunks
                    a0 := st_s
                    movi @a1, REG_PLANE_STRIDE_BASE
                    a1 += poff_s
                    invoke _op_rd32
                    mem32[st_s + IntelState.plane_stride] = r0:32
                    t1 := r0
                    movi @t0, 0x7ff
                    t1 &= t0
                    t1 <<= 6                    // * 64 bytes
                    mem32[st_s + IntelState.stride_bytes] = t1:32

                    // Read PLANE_SURFLIVE (0x701AC) and fall back to PLANE_SURF (0x7019C)
                    a0 := st_s
                    movi @a1, REG_PLANE_SURFLIVE_BASE
                    a1 += poff_s
                    invoke _op_rd32
                    movi @t0, PLANE_SURF_ADDR_MASK
                    r0 &= t0
                    if r0 == 0 then
                        a0 := st_s
                        movi @a1, REG_PLANE_SURF_BASE
                        a1 += poff_s
                        invoke _op_rd32
                        movi @t0, PLANE_SURF_ADDR_MASK
                        r0 &= t0
                    end
                    mem32[st_s + IntelState.surf_addr] = r0:32
                    mem32[st_s + IntelState.gop_surf_addr] = r0:32

                    // Compute GGTT_ALLOC_BASE = max(0x04000000, align_up(gop_surf_addr + gop_fb_bytes, 0x00100000))
                    // Never overwrite UEFI GOP's active scanout PTEs so crash recovery can always restore gop_surf_addr!
                    t0:32 = mem32[st_s + IntelState.stride_bytes]
                    if t0 == 0 then
                        t0 := w_s
                        t0 <<= 2
                    end
                    t0 *= h_s                           // gop_fb_bytes (64-bit, overflow-safe)
                    t0 += r0                            // gop_surf_addr + gop_fb_bytes
                    movi @t1, GGTT_ALIGN_GOP - 1
                    t0 += t1
                    movi @t1, 0xfffffffffff00000        // align_up to 1 MiB
                    t0 &= t1
                    movi @t1, GGTT_ALLOC_MIN
                    if t0 <u t1 then
                        t0 := t1
                    end
                    // Cap to 32-bit aperture guard (if GOP end wrapped >= 4 GiB, fall back to 0xF0000000)
                    movi @t1, 0xf0000000
                    if t0 >u t1 then
                        t0 := t1
                    end
                    mem32[st_s + IntelState.ggtt_alloc_base] = t0:32

                    // Read initial PIPE_FRMCOUNT_G4X (0x70040 + pipe * 0x1000)
                    a0 := st_s
                    movi @a1, REG_PIPE_FRMCOUNT_BASE
                    a1 += poff_s
                    invoke _op_rd32
                    mem32[st_s + IntelState.frame_count] = r0:32

                    found_s = 1
                    // If PLANE_CTL_ENABLE was set, this is definitively UEFI GOP's live scanout pipe!
                    t0:32 = mem32[st_s + IntelState.plane_ctl]
                    movi @t1, PLANE_CTL_ENABLE
                    t0 &= t1
                    if t0 ~= 0 then
                        break
                    end
                    pipe_s += 1
                end

                if found_s ~= 0 then
                    r0 = err.OK
                else
                    r0 = err.ERR_NOT_FOUND
                end
            .done:
            end
            ret
        end

    // ---- 4. flip_surface(arg0=state*, arg1=ggtt_surf_addr) -> ret0=err ----
    // Arms an atomic VBlank-synchronized flip by writing PLANE_SURF and waits for PLANE_SURFLIVE latch.
    align 4
    flip_surface:
        do
            let st_s @ abi.s0, tgt_s @ abi.s1, poff_s @ abi.s2, prev_s @ abi.s3, f0_s @ abi.s4
            let polls_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(live_surf: u64), align 16
                st_s := a0
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[st_s + IntelState.pipe_active]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s:32 = mem32[st_s + IntelState.active_pipe]
                if poff_s >=u PIPE_COUNT then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s <<= 12

                // GGTT surface address must fit in 32 bits and be 4 KiB-aligned
                t0 := a1
                t0 >>= 32
                if t0 ~= 0 then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                tgt_s := a1
                movi @t0, PLANE_SURF_ADDR_MASK
                tgt_s &= t0

                prev_s:32 = mem32[st_s + IntelState.surf_addr]

                // Snapshot PIPE_FRMCOUNT_G4X before arming flip
                a0 := st_s
                movi @a1, REG_PIPE_FRMCOUNT_BASE
                a1 += poff_s
                invoke _op_rd32
                f0_s := r0

                // Memory barrier before MMIO doorbell write
                a0 := st_s
                invoke _op_barrier

                // Write PLANE_SURF (0x7019C + pipe * 0x1000) to arm atomic VBlank flip
                a0 := st_s
                movi @a1, REG_PLANE_SURF_BASE
                a1 += poff_s
                a2 := tgt_s
                invoke _op_wr32

                // Poll PLANE_SURFLIVE == tgt_s (or PIPE_FRMCOUNT_G4X advance) with bounded sleep
                polls_s = FLIP_MAX_POLLS
                while polls_s ~= 0 do
                    a0 := st_s
                    movi @a1, REG_PLANE_SURFLIVE_BASE
                    a1 += poff_s
                    invoke _op_rd32
                    movi @t0, PLANE_SURF_ADDR_MASK
                    t1 := r0
                    t1 &= t0
                    mem64[stack + frame.live_surf] = t1

                    a0 := st_s
                    movi @a1, REG_PIPE_FRMCOUNT_BASE
                    a1 += poff_s
                    invoke _op_rd32

                    t1 = mem64[stack + frame.live_surf]
                    if t1 == tgt_s then
                        if tgt_s ~= prev_s then
                            mem32[st_s + IntelState.surf_addr] = tgt_s:32
                            mem32[st_s + IntelState.frame_count] = r0:32
                            t0:32 = mem32[st_s + IntelState.flip_count]
                            t0 += 1
                            mem32[st_s + IntelState.flip_count] = t0:32
                            r0 = err.OK
                            goto .done
                        elseif r0 ~= f0_s then
                            mem32[st_s + IntelState.surf_addr] = tgt_s:32
                            mem32[st_s + IntelState.frame_count] = r0:32
                            t0:32 = mem32[st_s + IntelState.flip_count]
                            t0 += 1
                            mem32[st_s + IntelState.flip_count] = t0:32
                            r0 = err.OK
                            goto .done
                        end
                    end

                    a0 := st_s
                    movi @a1, FLIP_POLL_NS
                    invoke _op_sleep
                    polls_s -= 1
                end

                r0 = err.ERR_TIMED_OUT
            .done:
            end
            ret
        end

    // ---- 5. GMBUS I2C Engine (0xC5100..0xC5120) ----

    align 4
    _gmbus_reset:
        do
            let st_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            frame save abi.lr, abi.s0, align 16
                st_s := a0
                a0 := st_s
                movi @a1, REG_GMBUS1
                movi @a2, GMBUS_SW_CLR_INT
                invoke _op_wr32

                a0 := st_s
                movi @a1, REG_GMBUS1
                a2 = 0
                invoke _op_wr32

                a0 := st_s
                movi @a1, REG_GMBUS0
                a2 = 0
                invoke _op_wr32
            end
            ret
        end

    // _gmbus_read_block(arg0=state*, arg1=pin_pair, arg2=offset8, arg3=out_buf*, arg4=len) -> ret0=err
    align 4
    _gmbus_read_block:
        do
            let st_s @ abi.s0, pin_s @ abi.s1, off_s @ abi.s2, buf_s @ abi.s3, len_s @ abi.s4
            let pos_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(polls: u64), align 16
                st_s := a0
                pin_s := a1
                pin_s &= GMBUS_PIN_MASK
                off_s := a2
                off_s &= 0xff
                buf_s := a3
                len_s := a4

                if pin_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if len_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if len_s >u 256 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                // Select GMBUS pin pair (100 kHz), disable GMBUS IRQs & 2-byte index
                a0 := st_s
                movi @a1, REG_GMBUS4
                a2 = 0
                invoke _op_wr32

                a0 := st_s
                movi @a1, REG_GMBUS5
                a2 = 0
                invoke _op_wr32

                a0 := st_s
                movi @a1, REG_GMBUS0
                a2 := pin_s
                invoke _op_wr32

                // Issue GMBUS1: SW_RDY | CYCLE_INDEX | CYCLE_WAIT | (len<<16) | (offset<<8) | (0x50<<1) | READ
                movi @a2, GMBUS_SW_RDY | GMBUS_CYCLE_INDEX | GMBUS_CYCLE_WAIT | (dpcd.DDC_EDID_ADDR << 1) | GMBUS_SLAVE_READ
                t0 := len_s
                t0 <<= 16
                a2 |= t0
                t0 := off_s
                t0 <<= 8
                a2 |= t0

                a0 := st_s
                movi @a1, REG_GMBUS1
                invoke _op_wr32

                // Stream 4-byte LE chunks from GMBUS3 while polling GMBUS2.HW_RDY / NAK
                pos_s = 0
                while pos_s <u len_s do
                    t0 = GMBUS_MAX_POLLS
                    mem64[stack + frame.polls] = t0
                    t1 = 0                      // ready flag
                    while t1 == 0 do
                        a0 := st_s
                        movi @a1, REG_GMBUS2
                        invoke _op_rd32

                        // Check NAK (SATOER bit 10)
                        t0 := r0
                        movi @t1, GMBUS_SATOER
                        t0 &= t1
                        if t0 ~= 0 then
                            a0 := st_s
                            invoke _gmbus_reset
                            r0 = err.ERR_IO
                            goto .done
                        end

                        // Check HW_RDY (bit 11)
                        t0 := r0
                        movi @t1, GMBUS_HW_RDY
                        t0 &= t1
                        if t0 ~= 0 then
                            t1 = 1
                            break
                        end

                        t0 = mem64[stack + frame.polls]
                        if t0 == 0 then
                            a0 := st_s
                            invoke _gmbus_reset
                            r0 = err.ERR_TIMED_OUT
                            goto .done
                        end
                        t0 -= 1
                        mem64[stack + frame.polls] = t0

                        a0 := st_s
                        movi @a1, GMBUS_POLL_NS
                        invoke _op_sleep
                        t1 = 0
                    end

                    // Read 32-bit LE data word from GMBUS3
                    a0 := st_s
                    movi @a1, REG_GMBUS3
                    invoke _op_rd32

                    // Unpack up to 4 bytes into out_buf[pos_s..]
                    t0 = 0
                    while t0 <u 4 do
                        if pos_s >=u len_s then
                            break
                        end
                        mem8[buf_s + pos_s] = r0
                        r0 >>= 8
                        pos_s += 1
                        t0 += 1
                    end
                end

                // Issue GMBUS STOP cycle
                a0 := st_s
                movi @a1, REG_GMBUS1
                movi @a2, GMBUS_SW_RDY | GMBUS_CYCLE_STOP
                invoke _op_wr32

                // Wait briefly for GMBUS2.ACTIVE to clear
                t0 = 32
                mem64[stack + frame.polls] = t0
                while t0 ~= 0 do
                    a0 := st_s
                    movi @a1, REG_GMBUS2
                    invoke _op_rd32
                    movi @t1, GMBUS_ACTIVE
                    r0 &= t1
                    if r0 == 0 then
                        break
                    end
                    t0 = mem64[stack + frame.polls]
                    t0 -= 1
                    mem64[stack + frame.polls] = t0
                    if t0 ~= 0 then
                        a0 := st_s
                        movi @a1, GMBUS_POLL_NS
                        invoke _op_sleep
                        t0 = mem64[stack + frame.polls]
                    end
                end

                // Release GMBUS pin pair
                a0 := st_s
                movi @a1, REG_GMBUS0
                a2 = 0
                invoke _op_wr32

                r0 = err.OK
            .done:
            end
            ret
        end

    // gmbus_read_edid(arg0=state*, arg1=pin_pair, arg2=out_edid_buf*, arg3=max_len) -> (ret0=bytes_read, ret1=err)
    align 4
    gmbus_read_edid:
        do
            let st_s @ abi.s0, pin_s @ abi.s1, buf_s @ abi.s2, max_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                st_s := a0
                pin_s := a1
                buf_s := a2
                max_s := a3

                if st_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if buf_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if max_s <u 128 then
                    r0 = 0
                    r1 = err.ERR_RANGE
                    goto .done
                end

                // Read 128-byte Base EDID Block 0 from I2C 0x50 offset 0
                a0 := st_s
                a1 := pin_s
                a2 = 0
                a3 := buf_s
                a4 = 128
                invoke _gmbus_read_block
                if r0 ~= err.OK then
                    r1 := r0
                    r0 = 0
                    goto .done
                end

                // Verify Block 0 checksum via Sapphire's std/display/edid.asm
                a0 := buf_s
                invoke edid.verify_block
                if r0 == 0 then
                    r0 = 0
                    r1 = err.ERR_IO
                    goto .done
                end

                // Optional 128-byte Extension Block 1 if edid[126] > 0 and max_len >= 256
                t0 = mem8[buf_s + 126]
                if t0 ~= 0 then
                    if max_s >=u 256 then
                        a0 := st_s
                        a1 := pin_s
                        a2 = 128
                        a3 := buf_s
                        a3 += 128
                        a4 = 128
                        invoke _gmbus_read_block
                        if r0 == err.OK then
                            a0 := buf_s
                            a0 += 128
                            invoke edid.verify_block
                            if r0 ~= 0 then
                                r0 = 256
                                r1 = err.OK
                                goto .done
                            end
                        end
                    end
                end

                r0 = 128
                r1 = err.OK
            .done:
            end
            ret
        end

    // ---- 6. DisplayPort AUX Channel (0x64010 + port * 0x100) ----

    // dp_aux_xfer(arg0=state*, arg1=port, arg2=cmd_addr, arg3=data_ptr, arg4=len, arg5=is_read) -> (ret0=bytes_done, ret1=err)
    // cmd_addr packs ((dpcd.AUX_* << 20) | (addr20 & 0xFFFFF)).
    // Handles DP_AUX_I2C_REPLY_DEFER / AUX_DEFER retries automatically.
    align 4
    dp_aux_xfer:
        do
            let st_s @ abi.s0, ctl_reg @ abi.s1, dat_reg @ abi.s2, retries @ abi.s3, tx_len @ abi.s4
            let cmd_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(tx_buf: u8[24], rx_buf: u8[24], data_p: u64, req_len: u64, is_rd: u64, polls: u64, rx_len: u64), align 16
                st_s := a0
                mem64[stack + frame.data_p] = a3
                mem64[stack + frame.req_len] = a4
                mem64[stack + frame.is_rd] = a5

                if st_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if a1 >=u DP_AUX_MAX_PORTS then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if a4 >u 16 then
                    r0 = 0
                    r1 = err.ERR_RANGE
                    goto .done
                end
                if a4 ~= 0 then
                    if a3 == 0 then
                        r0 = 0
                        r1 = err.ERR_INVAL
                        goto .done
                    end
                end

                // Compute port MMIO offsets: ctl = 0x64010 + port*0x100, data1 = ctl + 4
                t0 := a1
                t0 <<= 8
                movi @ctl_reg, REG_DP_AUX_CTL_BASE
                ctl_reg += t0
                dat_reg := ctl_reg
                dat_reg += 4

                // Extract 4-bit AUX command & 20-bit address, encode via std/display/dpcd.asm
                cmd_s := a2
                cmd_s >>= 20
                cmd_s &= 0x0f

                a0 := cmd_s
                a1 := a2
                movi @t0, 0xfffff
                a1 &= t0
                a2 = mem64[stack + frame.req_len]
                addr_stack @a3, frame.tx_buf
                invoke dpcd.aux_encode_hdr
                if r0 == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                tx_len := r0

                // Zero trailing tx_buf padding bytes [tx_len..20)
                addr_stack @t0, frame.tx_buf
                t1 := tx_len
                while t1 <u 20 do
                    a0 = 0
                    mem8[t0 + t1] = a0
                    t1 += 1
                end

                // If write with payload, copy data_ptr[0..req_len-1] after 4-byte header
                t0 = mem64[stack + frame.is_rd]
                if t0 == 0 then
                    a2 = mem64[stack + frame.req_len]
                    if a2 ~= 0 then
                        addr_stack @a0, frame.tx_buf
                        a0 += tx_len
                        a1 = mem64[stack + frame.data_p]
                        invoke mem.copy
                        a2 = mem64[stack + frame.req_len]
                        tx_len += a2
                    end
                end

                // Retry loop for AUX DEFER and transient timeouts
                retries = DP_AUX_MAX_RETRIES
                while retries ~= 0 do
                    // 1. Wait for SEND_BUSY to be idle
                    t0 = DP_AUX_MAX_POLLS
                    mem64[stack + frame.polls] = t0
                    t1 = 0
                    while t1 == 0 do
                        a0 := st_s
                        a1 := ctl_reg
                        invoke _op_rd32
                        movi @t0, DP_AUX_CTL_SEND_BUSY
                        r0 &= t0
                        if r0 == 0 then
                            t1 = 1
                            break
                        end
                        t0 = mem64[stack + frame.polls]
                        if t0 == 0 then
                            r0 = 0
                            r1 = err.ERR_BUSY
                            goto .done
                        end
                        t0 -= 1
                        mem64[stack + frame.polls] = t0
                        a0 := st_s
                        movi @a1, DP_AUX_POLL_NS
                        invoke _op_sleep
                        t1 = 0
                    end

                    // 2. Pack tx_buf big-endian into DATA1..DATA5
                    t0 = 0                      // byte offset 0, 4, 8, 12, 16
                    while t0 <u tx_len do
                        addr_stack @t1, frame.tx_buf
                        t1 += t0
                        a2 = mem8[t1 + 0]
                        a2 <<= 24
                        a3 = mem8[t1 + 1]
                        a3 <<= 16
                        a2 |= a3
                        a3 = mem8[t1 + 2]
                        a3 <<= 8
                        a2 |= a3
                        a3 = mem8[t1 + 3]
                        a2 |= a3

                        a0 := st_s
                        a1 := dat_reg
                        a1 += t0
                        mem64[stack + frame.polls] = t0
                        invoke _op_wr32
                        t0 = mem64[stack + frame.polls]
                        t0 += 4
                    end

                    // 3. Kick DPA_AUX_CH_CTL (clears old W1C status bits and sets SEND_BUSY + tx_len)
                    movi @a2, DP_AUX_CTL_SEND_BUSY | DP_AUX_CTL_W1C_MASK | DP_AUX_CTL_TIMEOUT_MAX | DP_AUX_CTL_PRECHARGE
                    t0 := tx_len
                    t0 <<= DP_AUX_CTL_MSG_SZ_SHIFT
                    a2 |= t0
                    a0 := st_s
                    a1 := ctl_reg
                    invoke _op_wr32

                    // 4. Poll SEND_BUSY clear
                    t0 = DP_AUX_MAX_POLLS
                    mem64[stack + frame.polls] = t0
                    t1 = 0
                    while t1 == 0 do
                        a0 := st_s
                        a1 := ctl_reg
                        invoke _op_rd32
                        movi @t0, DP_AUX_CTL_SEND_BUSY
                        t0 &= r0
                        if t0 == 0 then
                            mem64[stack + frame.polls] = r0
                            t1 = 1
                            break
                        end
                        t0 = mem64[stack + frame.polls]
                        if t0 == 0 then
                            r0 = 0
                            r1 = err.ERR_TIMED_OUT
                            goto .done
                        end
                        t0 -= 1
                        mem64[stack + frame.polls] = t0
                        a0 := st_s
                        movi @a1, DP_AUX_POLL_NS
                        invoke _op_sleep
                        t1 = 0
                    end

                    // Clear W1C status bits using saved status dword from frame.polls
                    t0 = mem64[stack + frame.polls]
                    movi @a2, DP_AUX_CTL_W1C_MASK
                    a2 &= t0
                    a0 := st_s
                    a1 := ctl_reg
                    invoke _op_wr32

                    // 5. Check hardware timeout / RX error
                    t0 = mem64[stack + frame.polls]
                    movi @t1, DP_AUX_CTL_TIMEOUT_ERR | DP_AUX_CTL_RX_ERR
                    t1 &= t0
                    if t1 ~= 0 then
                        a0 := st_s
                        movi @a1, DP_AUX_DEFER_NS
                        invoke _op_sleep
                        retries -= 1
                        continue
                    end

                    // 6. Extract reply message size (1..20 bytes)
                    movi @t1, DP_AUX_CTL_MSG_SZ_MASK
                    t0 &= t1
                    t0 >>= DP_AUX_CTL_MSG_SZ_SHIFT
                    if t0 == 0 then
                        r0 = 0
                        r1 = err.ERR_IO
                        goto .done
                    end
                    if t0 >u 20 then
                        r0 = 0
                        r1 = err.ERR_IO
                        goto .done
                    end
                    mem64[stack + frame.rx_len] = t0

                    // 7. Unpack DATA1..DATA5 big-endian into rx_buf[0..rx_len-1]
                    t0 = 0
                    t1 = mem64[stack + frame.rx_len]
                    while t0 <u t1 do
                        mem64[stack + frame.polls] = t0
                        a0 := st_s
                        a1 := dat_reg
                        a1 += t0
                        invoke _op_rd32
                        t0 = mem64[stack + frame.polls]

                        addr_stack @t1, frame.rx_buf
                        t1 += t0
                        a2 := r0
                        a2 >>= 24
                        mem8[t1 + 0] = a2
                        a2 := r0
                        a2 >>= 16
                        mem8[t1 + 1] = a2
                        a2 := r0
                        a2 >>= 8
                        mem8[t1 + 2] = a2
                        mem8[t1 + 3] = r0

                        t0 += 4
                        t1 = mem64[stack + frame.rx_len]
                    end

                    // 8. Decode AUX reply header byte rx_buf[0]
                    // Native reply = (rx[0] >> 4) & 3; I2C reply = (rx[0] >> 6) & 3
                    addr_stack @t1, frame.rx_buf
                    a2 = mem8[t1 + 0]
                    t0 := a2
                    t0 >>= 4
                    t0 &= 3                     // native_reply

                    t1 := cmd_s
                    t1 &= 0x08                  // bit 3 = 1 for Native, 0 for I2C-over-AUX
                    if t1 == 0 then
                        if t0 == dpcd.AUX_ACK then
                            t0 := a2
                            t0 >>= 6
                            t0 &= 3             // i2c_reply
                        end
                    end

                    if t0 == dpcd.AUX_DEFER then
                        t1:32 = mem32[st_s + IntelState.aux_defer_count]
                        t1 += 1
                        mem32[st_s + IntelState.aux_defer_count] = t1:32
                        a0 := st_s
                        movi @a1, DP_AUX_DEFER_NS
                        invoke _op_sleep
                        retries -= 1
                        continue
                    end

                    if t0 ~= dpcd.AUX_ACK then
                        r0 = 0
                        r1 = err.ERR_IO
                        goto .done
                    end

                    // 9. Success! Copy received payload bytes if read
                    t0 = mem64[stack + frame.is_rd]
                    if t0 ~= 0 then
                        t1 = mem64[stack + frame.rx_len]
                        t1 -= 1                 // strip 1-byte AUX reply header
                        a2 = mem64[stack + frame.req_len]
                        if t1 >u a2 then
                            t1 := a2
                        end
                        mem64[stack + frame.rx_len] = t1
                        if t1 ~= 0 then
                            a0 = mem64[stack + frame.data_p]
                            addr_stack @a1, frame.rx_buf
                            a1 += 1
                            a2 := t1
                            invoke mem.copy
                        end
                        r0 = mem64[stack + frame.rx_len]
                        r1 = err.OK
                        goto .done
                    else
                        r0 = mem64[stack + frame.req_len]
                        r1 = err.OK
                        goto .done
                    end
                end

                r0 = 0
                r1 = err.ERR_TIMED_OUT
            .done:
            end
            ret
        end

    // _dp_aux_read_block(arg0=state*, arg1=port, arg2=offset8, arg3=out_128*) -> ret0=err
    // Writes 1-byte I2C offset to 0x50 with MOT, reads 128 bytes in <=16B chunks, sends I2C STOP.
    align 4
    _dp_aux_read_block:
        do
            let st_s @ abi.s0, port_s @ abi.s1, buf_s @ abi.s2, pos_s @ abi.s3, chk_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(off_b: u8[8]), align 16
                st_s := a0
                port_s := a1
                buf_s := a3

                // Step 1: Write 1-byte DDC offset to I2C 0x50 with MOT
                addr_stack @a3, frame.off_b
                mem8[a3 + 0] = a2
                a0 := st_s
                a1 := port_s
                movi @a2, ((dpcd.AUX_I2C_WRITE | dpcd.AUX_I2C_MOT) << 20) | dpcd.DDC_EDID_ADDR
                a4 = 1
                a5 = 0
                invoke dp_aux_xfer
                if r1 ~= err.OK then
                    // Best-effort I2C STOP before returning error
                    chk_s := r1
                    a0 := st_s
                    a1 := port_s
                    movi @a2, (dpcd.AUX_I2C_WRITE << 20) | dpcd.DDC_EDID_ADDR
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke dp_aux_xfer
                    r0 := chk_s
                    goto .done
                end

                // Step 2: Read 128 bytes in 16-byte I2C-over-AUX chunks with MOT
                pos_s = 0
                while pos_s <u 128 do
                    chk_s = 128
                    chk_s -= pos_s
                    if chk_s >u 16 then
                        chk_s = 16
                    end

                    a0 := st_s
                    a1 := port_s
                    movi @a2, ((dpcd.AUX_I2C_READ | dpcd.AUX_I2C_MOT) << 20) | dpcd.DDC_EDID_ADDR
                    a3 := buf_s
                    a3 += pos_s
                    a4 := chk_s
                    a5 = 1
                    invoke dp_aux_xfer
                    if r1 ~= err.OK then
                        chk_s := r1
                        a0 := st_s
                        a1 := port_s
                        movi @a2, (dpcd.AUX_I2C_READ << 20) | dpcd.DDC_EDID_ADDR
                        a3 = 0
                        a4 = 0
                        a5 = 1
                        invoke dp_aux_xfer
                        r0 := chk_s
                        goto .done
                    end
                    if r0 == 0 then
                        r0 = err.ERR_IO
                        goto .done
                    end
                    pos_s += r0
                end

                // Step 3: Address-only I2C STOP (MOT = 0, len = 0)
                a0 := st_s
                a1 := port_s
                movi @a2, (dpcd.AUX_I2C_READ << 20) | dpcd.DDC_EDID_ADDR
                a3 = 0
                a4 = 0
                a5 = 1
                invoke dp_aux_xfer
                r0 = err.OK
            .done:
            end
            ret
        end

    // dp_aux_read_edid(arg0=state*, arg1=port, arg2=out_edid_buf*, arg3=max_len) -> (ret0=bytes_read, ret1=err)
    align 4
    dp_aux_read_edid:
        do
            let st_s @ abi.s0, port_s @ abi.s1, buf_s @ abi.s2, max_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                st_s := a0
                port_s := a1
                buf_s := a2
                max_s := a3

                if st_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if port_s >=u DP_AUX_MAX_PORTS then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if buf_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if max_s <u 128 then
                    r0 = 0
                    r1 = err.ERR_RANGE
                    goto .done
                end

                // Read 128-byte Base EDID Block 0
                a0 := st_s
                a1 := port_s
                a2 = 0
                a3 := buf_s
                invoke _dp_aux_read_block
                if r0 ~= err.OK then
                    r1 := r0
                    r0 = 0
                    goto .done
                end

                // Verify Block 0 checksum via std/display/edid.asm
                a0 := buf_s
                invoke edid.verify_block
                if r0 == 0 then
                    r0 = 0
                    r1 = err.ERR_IO
                    goto .done
                end

                // Optional 128-byte Extension Block 1 if edid[126] > 0 and max_len >= 256
                t0 = mem8[buf_s + 126]
                if t0 ~= 0 then
                    if max_s >=u 256 then
                        a0 := st_s
                        a1 := port_s
                        a2 = 128
                        a3 := buf_s
                        a3 += 128
                        invoke _dp_aux_read_block
                        if r0 == err.OK then
                            a0 := buf_s
                            a0 += 128
                            invoke edid.verify_block
                            if r0 ~= 0 then
                                r0 = 256
                                r1 = err.OK
                                goto .done
                            end
                        end
                    end
                end

                r0 = 128
                r1 = err.OK
            .done:
            end
            ret
        end

    // dp_aux_read_dpcd(arg0=state*, arg1=port, arg2=out_dpcd_16*) -> ret0=err
    // Reads DPCD 0x0000..0x000F via native DP AUX and populates state DPCD summary fields.
    align 4
    dp_aux_read_dpcd:
        do
            let st_s @ abi.s0, out_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, align 16
                st_s := a0
                out_s := a2

                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if out_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                a0 := st_s
                // a1 = port already in place
                movi @a2, (dpcd.AUX_NATIVE_READ << 20) | dpcd.DPCD_REV
                a3 := out_s
                a4 = 16
                a5 = 1
                invoke dp_aux_xfer
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                if r0 <u 16 then
                    r0 = err.ERR_IO
                    goto .done
                end

                // Mirror into state.dpcd_raw and decode link rate via std/display/dpcd.asm
                a0 := st_s
                a0 += IntelState.dpcd_raw
                a1 := out_s
                a2 = 16
                invoke mem.copy

                a0 = mem8[out_s + dpcd.MAX_LINK_RATE]
                invoke dpcd.link_rate_kbps
                mem32[st_s + IntelState.dpcd_link_kbps] = r0:32
                t0 = 1
                mem32[st_s + IntelState.has_dpcd] = t0:32
                r0 = err.OK
            .done:
            end
            ret
        end

    // ---- 7. probe_edid(arg0=state*) -> ret0=err ----
    // Probes DP AUX ports (0..4) first (eDP/DP), then PCH GMBUS pin pairs (5, 4, 6, 1, 2, 3),
    // parses harvested EDID with Sapphire's `std/display/edid.asm` into `state.edid_info`.
    align 4
    probe_edid:
        do
            let st_s @ abi.s0, idx_s @ abi.s1, pin_s @ abi.s2, elen_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(dpcd_tmp: u8[16]), align 16
                st_s := a0
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                t0 = 0
                mem32[st_s + IntelState.has_edid] = t0:32
                mem32[st_s + IntelState.edid_len] = t0:32
                mem32[st_s + IntelState.edid_source] = t0:32

                // Phase 1: Probe DisplayPort / eDP AUX channels 0..4
                idx_s = 0
                while idx_s <u DP_AUX_MAX_PORTS do
                    a0 := st_s
                    a1 := idx_s
                    addr_stack @a2, frame.dpcd_tmp
                    invoke dp_aux_read_dpcd

                    a0 := st_s
                    a1 := idx_s
                    a2 := st_s
                    movi @t0, IntelState.edid_raw
                    a2 += t0
                    a3 = 256
                    invoke dp_aux_read_edid
                    if r1 == err.OK then
                        elen_s := r0
                        a0 := st_s
                        movi @t0, IntelState.edid_raw
                        a0 += t0
                        a1 := elen_s
                        a2 := st_s
                        a2 += IntelState.edid_info
                        a3 = 0
                        a4 = 0
                        invoke edid.parse
                        if r0 ~= 0 then
                            t0 = EDID_SRC_DP_AUX
                            mem32[st_s + IntelState.edid_source] = t0:32
                            mem32[st_s + IntelState.edid_port] = idx_s:32
                            mem32[st_s + IntelState.edid_len] = elen_s:32
                            t0 = 1
                            mem32[st_s + IntelState.has_edid] = t0:32
                            r0 = err.OK
                            goto .done
                        end
                    end
                    idx_s += 1
                end

                // Phase 2: Probe Intel PCH GMBUS HDMI/DVI pin pairs (5=DDIB, 4=DDIC, 6=DDID, 1, 2, 3)
                idx_s = 0
                while idx_s <u 6 do
                    if idx_s == 0 then
                        pin_s = 5
                    elseif idx_s == 1 then
                        pin_s = 4
                    elseif idx_s == 2 then
                        pin_s = 6
                    elseif idx_s == 3 then
                        pin_s = 1
                    elseif idx_s == 4 then
                        pin_s = 2
                    else
                        pin_s = 3
                    end

                    a0 := st_s
                    a1 := pin_s
                    a2 := st_s
                    movi @t0, IntelState.edid_raw
                    a2 += t0
                    a3 = 256
                    invoke gmbus_read_edid
                    if r1 == err.OK then
                        elen_s := r0
                        a0 := st_s
                        movi @t0, IntelState.edid_raw
                        a0 += t0
                        a1 := elen_s
                        a2 := st_s
                        a2 += IntelState.edid_info
                        a3 = 0
                        a4 = 0
                        invoke edid.parse
                        if r0 ~= 0 then
                            t0 = EDID_SRC_GMBUS
                            mem32[st_s + IntelState.edid_source] = t0:32
                            mem32[st_s + IntelState.edid_port] = pin_s:32
                            mem32[st_s + IntelState.edid_len] = elen_s:32
                            t0 = 1
                            mem32[st_s + IntelState.has_edid] = t0:32
                            r0 = err.OK
                            goto .done
                        end
                    end
                    idx_s += 1
                end

                r0 = err.ERR_NOT_FOUND
            .done:
            end
            ret
        end

    // ---- 8. Backlight & Safe Zero-Modeset DPMS Helpers ----

    // _udiv64(arg0=num, arg1=den) -> ret0=quot (0 if den == 0)
    align 4
    _udiv64:
        do
            let num @ abi.arg0, den @ abi.arg1, res @ abi.ret0
            if den == 0 then
                res = 0
                ret
            end
            if_arch aarch64
                udiv @res, @num, @den
            elseif_arch x86_64
                mov @res, @num
                xor edx, edx
                div @den
            end
            ret
        end

    // is_bxt_glk_device(arg0=device_id) -> ret0=1 if Broxton/Apollo Lake/Gemini Lake, else 0
    // Distinguishes BXT/GLK (split 32-bit 0xC8254/0xC8258 PWM) from SKL/KBL/CFL/CML (packed 16:16).
    align 4
    is_bxt_glk_device:
        do
            let dev @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            dev &= 0xffff
            movi @t0, 0x5a84
            if dev == t0 then
                r0 = 1
                ret
            end
            movi @t0, 0x5a85
            if dev == t0 then
                r0 = 1
                ret
            end
            movi @t0, 0x3184
            if dev == t0 then
                r0 = 1
                ret
            end
            movi @t0, 0x3185
            if dev == t0 then
                r0 = 1
                ret
            end
            r0 = 0
            ret
        end

    // dp_aux_native_read(arg0=state*, arg1=port, arg2=dpcd_addr, arg3=out_buf*, arg4=len) -> ret0=err
    align 4
    dp_aux_native_read:
        do
            let len_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, align 16
                if a0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if a3 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if a4 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if a4 >u 16 then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                len_s := a4
                movi @t0, 0xfffff
                a2 &= t0
                movi @t0, dpcd.AUX_NATIVE_READ << 20
                a2 |= t0
                a5 = 1
                invoke dp_aux_xfer
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                if r0 <u len_s then
                    r0 = err.ERR_IO
                    goto .done
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // dp_aux_native_write(arg0=state*, arg1=port, arg2=dpcd_addr, arg3=val_ptr*, arg4=len) -> ret0=err
    align 4
    dp_aux_native_write:
        do
            let len_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, align 16
                if a0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if a3 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if a4 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if a4 >u 16 then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                len_s := a4
                movi @t0, 0xfffff
                a2 &= t0
                movi @t0, dpcd.AUX_NATIVE_WRITE << 20
                a2 |= t0
                a5 = 0
                invoke dp_aux_xfer
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                if r0 <u len_s then
                    r0 = err.ERR_IO
                    goto .done
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // ---- 9. probe_backlight(arg0=state*) -> ret0=err ----
    // Auto-probes backlight backend without disturbing UEFI's active mode:
    //   1. eDP AUX DPCD (bl_kind=1): DPCD 0x700..0x702 caps + 0x721 mode == 0b10 (AUX active)
    //   2. PCH PWM Gen9 Packed (bl_kind=2): SKL/KBL/CFL/WHL/CML 0xC8254 (period<<16 | duty)
    //   3. PCH PWM Split 32-bit (bl_kind=3): BXT/GLK + Gen11/Gen12/Xe 0xC8254 freq / 0xC8258 duty
    align 4
    probe_backlight:
        do
            let st_s @ abi.s0, port_s @ abi.s1, max_s @ abi.s2, raw_s @ abi.s3, b16_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(buf: u8[8]), align 16
                st_s := a0
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0 = mem64[st_s + IntelState.ops]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                // Reset backlight state
                t0 = 0
                mem32[st_s + IntelState.bl_kind] = t0:32
                mem32[st_s + IntelState.bl_port] = t0:32
                mem32[st_s + IntelState.bl_16bit] = t0:32
                mem32[st_s + IntelState.bl_max] = t0:32
                mem32[st_s + IntelState.bl_cur_raw] = t0:32
                mem32[st_s + IntelState.bl_cur_pct] = t0:32
                mem32[st_s + IntelState.bl_saved_pct] = t0:32

                // Phase 1: Probe eDP AUX DPCD backlight if display is DP AUX or unprobed (DDI A = port 0)
                t0:32 = mem32[st_s + IntelState.edid_source]
                if t0 ~= EDID_SRC_GMBUS then
                    if t0 == EDID_SRC_DP_AUX then
                        port_s:32 = mem32[st_s + IntelState.edid_port]
                    else
                        port_s = 0
                    end

                    if port_s <u DP_AUX_MAX_PORTS then
                        // Read DPCD 0x700 (EDP_DPCD_REV), 0x701 (GENERAL_CAP_1), 0x702 (BL_ADJ_CAP)
                        a0 := st_s
                        a1 := port_s
                        movi @a2, DPCD_EDP_DPCD_REV
                        addr_stack @a3, frame.buf
                        a4 = 3
                        invoke dp_aux_native_read
                        if r0 == err.OK then
                            addr_stack @t1, frame.buf
                            t0 = mem8[t1 + 0]       // 0x700 EDP_DPCD_REV >= 0x01
                            if t0 >=u 1 then
                                t0 = mem8[t1 + 1]   // 0x701 bit 0: TCON_BACKLIGHT_ADJUSTMENT_CAP
                                t0 &= EDP_CAP1_TCON_BL_ADJ
                                if t0 ~= 0 then
                                    t0 = mem8[t1 + 2] // 0x702 bit 1: AUX_SET_CAP
                                    t0 &= EDP_BL_CAP_AUX_SET
                                    if t0 ~= 0 then
                                        b16_s = mem8[t1 + 2]
                                        b16_s &= EDP_BL_CAP_16BIT
                                        if b16_s ~= 0 then
                                            b16_s = 1
                                        end

                                        // Verify UEFI already activated AUX mode in EDP_BACKLIGHT_MODE_SET (0x721)
                                        // bits 1:0 == 0b10 (do NOT blindly flip UEFI's active PWM/AUX mode!)
                                        a0 := st_s
                                        a1 := port_s
                                        movi @a2, dpcd.EDP_BACKLIGHT_MODE_SET
                                        addr_stack @a3, frame.buf
                                        a4 = 1
                                        invoke dp_aux_native_read
                                        if r0 == err.OK then
                                            addr_stack @t1, frame.buf
                                            t0 = mem8[t1 + 0]
                                            t0 &= EDP_BL_MODE_MASK
                                            if t0 == EDP_BL_MODE_AUX then
                                                // Read current brightness from 0x722 (8-bit) or 0x722..0x723 BE (16-bit)
                                                a0 := st_s
                                                a1 := port_s
                                                movi @a2, dpcd.EDP_BACKLIGHT_BRIGHTNESS_MSB
                                                addr_stack @a3, frame.buf
                                                if b16_s ~= 0 then
                                                    a4 = 2
                                                else
                                                    a4 = 1
                                                end
                                                invoke dp_aux_native_read
                                                if r0 == err.OK then
                                                    addr_stack @t1, frame.buf
                                                    if b16_s ~= 0 then
                                                        raw_s = mem8[t1 + 0]
                                                        raw_s <<= 8
                                                        t0 = mem8[t1 + 1]
                                                        raw_s |= t0
                                                        movi @max_s, 0xffff
                                                    else
                                                        raw_s = mem8[t1 + 0]
                                                        max_s = 0xff
                                                    end

                                                    t0 = BL_KIND_EDP_AUX_DPCD
                                                    mem32[st_s + IntelState.bl_kind] = t0:32
                                                    mem32[st_s + IntelState.bl_port] = port_s:32
                                                    mem32[st_s + IntelState.bl_16bit] = b16_s:32
                                                    mem32[st_s + IntelState.bl_max] = max_s:32
                                                    mem32[st_s + IntelState.bl_cur_raw] = raw_s:32
                                                    goto .compute_pct
                                                end
                                            end
                                        end
                                    end
                                end
                            end
                        end
                    end
                end

                // Phase 2: PCH PWM Backlight (check BLC_PWM_PCH_CTL1 bit 31 PWM_ENABLE)
                a0 := st_s
                movi @a1, REG_BLC_PWM_PCH_CTL1
                invoke _op_rd32
                movi @t0, 0xffffffff
                if r0:32 == t0:32 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end
                movi @t0, BLC_PWM_ENABLE
                t0 &= r0
                if t0 == 0 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end

                // Silicon split: Gen9 SKL/KBL/CFL/WHL/CML packed 16:16 vs BXT/GLK + Gen11+/Gen12/Xe split 32-bit
                t0:32 = mem32[st_s + IntelState.gen]
                if t0 == INTEL_DISP_GEN9 then
                    a0 = mem16[st_s + IntelState.device_id]
                    invoke is_bxt_glk_device
                    if r0 == 0 then
                        // Gen9 Packed: 0xC8254 = (period << 16) | duty
                        a0 := st_s
                        movi @a1, REG_BLC_PWM_PCH_CTL2
                        invoke _op_rd32
                        movi @t0, 0xffffffff
                        if r0:32 == t0:32 then
                            r0 = err.ERR_NOT_FOUND
                            goto .done
                        end
                        max_s := r0
                        max_s >>= 16
                        max_s &= 0xffff
                        if max_s == 0 then
                            r0 = err.ERR_NOT_FOUND
                            goto .done
                        end
                        raw_s := r0
                        raw_s &= 0xffff
                        if raw_s >u max_s then
                            raw_s := max_s
                        end
                        t0 = BL_KIND_PCH_PWM_GEN9_PACKED
                        mem32[st_s + IntelState.bl_kind] = t0:32
                        mem32[st_s + IntelState.bl_max] = max_s:32
                        mem32[st_s + IntelState.bl_cur_raw] = raw_s:32
                        goto .compute_pct
                    end
                end

                // Gen11+/Gen12/Xe/BXT/GLK Split 32-bit: 0xC8254 = BLC_PWM_FREQ, 0xC8258 = BLC_PWM_DUTY
                a0 := st_s
                movi @a1, REG_BLC_PWM_FREQ
                invoke _op_rd32
                movi @t0, 0xffffffff
                if r0:32 == t0:32 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end
                if r0 == 0 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end
                max_s := r0

                a0 := st_s
                movi @a1, REG_BLC_PWM_DUTY
                invoke _op_rd32
                raw_s := r0
                if raw_s >u max_s then
                    raw_s := max_s
                end
                t0 = BL_KIND_PCH_PWM_SPLIT_32
                mem32[st_s + IntelState.bl_kind] = t0:32
                mem32[st_s + IntelState.bl_max] = max_s:32
                mem32[st_s + IntelState.bl_cur_raw] = raw_s:32

            .compute_pct:
                // pct = clamp((raw * 100 + max / 2) / max, 0, 100)
                a0 := raw_s
                a1 = 100
                a0 *= a1
                t0 := max_s
                t0 >>= 1
                a0 += t0
                a1 := max_s
                invoke _udiv64
                if r0 >u 100 then
                    r0 = 100
                end
                mem32[st_s + IntelState.bl_cur_pct] = r0:32
                if r0 == 0 then
                    r0 = 1
                end
                mem32[st_s + IntelState.bl_saved_pct] = r0:32
                r0 = err.OK
            .done:
            end
            ret
        end

    // ---- 10. backlight_set_raw(arg0=state*, arg1=raw_val) -> ret0=err ----
    // Writes raw hardware brightness/duty directly (allows raw_val == 0 for internal DPMS OFF).
    align 4
    backlight_set_raw:
        do
            let st_s @ abi.s0, raw_s @ abi.s1, kind_s @ abi.s2, max_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(buf: u8[8]), align 16
                st_s := a0
                raw_s := a1
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                kind_s:32 = mem32[st_s + IntelState.bl_kind]
                max_s:32 = mem32[st_s + IntelState.bl_max]
                if kind_s == BL_KIND_NONE then
                    r0 = err.ERR_UNSUPPORTED
                    goto .done
                end
                if max_s == 0 then
                    r0 = err.ERR_UNSUPPORTED
                    goto .done
                end
                if raw_s >u max_s then
                    raw_s := max_s
                end

                if kind_s == BL_KIND_EDP_AUX_DPCD then
                    t0:32 = mem32[st_s + IntelState.bl_16bit]
                    addr_stack @a3, frame.buf
                    if t0 ~= 0 then
                        // 16-bit big-endian: MSB at 0x722, LSB at 0x723
                        t0 := raw_s
                        t0 >>= 8
                        mem8[a3 + 0] = t0
                        mem8[a3 + 1] = raw_s
                        a4 = 2
                    else
                        // 8-bit at 0x722
                        mem8[a3 + 0] = raw_s
                        a4 = 1
                    end
                    a0 := st_s
                    a1:32 = mem32[st_s + IntelState.bl_port]
                    movi @a2, dpcd.EDP_BACKLIGHT_BRIGHTNESS_MSB
                    invoke dp_aux_native_write
                    if r0 ~= err.OK then
                        goto .done
                    end
                    mem32[st_s + IntelState.bl_cur_raw] = raw_s:32
                    r0 = err.OK
                elseif kind_s == BL_KIND_PCH_PWM_GEN9_PACKED then
                    // Preserve upper 16-bit period; update lower 16-bit duty in 0xC8254
                    a2 := max_s
                    a2 <<= 16
                    t0 := raw_s
                    t0 &= 0xffff
                    a2 |= t0
                    a0 := st_s
                    movi @a1, REG_BLC_PWM_PCH_CTL2
                    invoke _op_wr32
                    mem32[st_s + IntelState.bl_cur_raw] = raw_s:32
                    r0 = err.OK
                elseif kind_s == BL_KIND_PCH_PWM_SPLIT_32 then
                    // Write ONLY 0xC8258 BLC_PWM_DUTY; NEVER clobber 0xC8254 BLC_PWM_FREQ!
                    a0 := st_s
                    movi @a1, REG_BLC_PWM_DUTY
                    a2 := raw_s
                    invoke _op_wr32
                    mem32[st_s + IntelState.bl_cur_raw] = raw_s:32
                    r0 = err.OK
                else
                    r0 = err.ERR_UNSUPPORTED
                end
            .done:
            end
            ret
        end

    // ---- 11. intel_set_backlight(arg0=state*, arg1=pct) -> (ret0=cur_pct, ret1=err) ----
    // pct == BACKLIGHT_QUERY (0xFFFFFFFF): returns current 0..100 percentage without touching HW.
    // pct == 0..100: clamps to safe >= 1% floor (duty >= max(1, period / 100)) so users can NEVER
    // brick an LCD to 0% black!
    align 4
    intel_set_backlight:
        do
            let st_s @ abi.s0, pct_s @ abi.s1, max_s @ abi.s2, min_s @ abi.s3, duty_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                st_s := a0
                pct_s := a1
                if st_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end

                t0:32 = mem32[st_s + IntelState.bl_kind]
                max_s:32 = mem32[st_s + IntelState.bl_max]
                if t0 == BL_KIND_NONE then
                    r0 = 0
                    r1 = err.ERR_UNSUPPORTED
                    goto .done
                end
                if max_s == 0 then
                    r0 = 0
                    r1 = err.ERR_UNSUPPORTED
                    goto .done
                end

                // Query sentinel: 0xFFFFFFFF returns current percentage
                movi @t0, BACKLIGHT_QUERY
                if pct_s:32 == t0:32 then
                    r0:32 = mem32[st_s + IntelState.bl_cur_pct]
                    r1 = err.OK
                    goto .done
                end

                // Clamp user percentage to safe [1..100] floor
                if pct_s == 0 then
                    pct_s = 1
                elseif pct_s >u 100 then
                    pct_s = 100
                end

                // Compute safe minimum duty = max(1, bl_max / 100)
                a0 := max_s
                a1 = 100
                invoke _udiv64
                min_s := r0
                if min_s == 0 then
                    min_s = 1
                end

                // Compute duty = clamp((pct * bl_max) / 100, min_duty, bl_max)
                a0 := pct_s
                a0 *= max_s
                a1 = 100
                invoke _udiv64
                duty_s := r0
                if duty_s <u min_s then
                    duty_s := min_s
                end
                if duty_s >u max_s then
                    duty_s := max_s
                end

                // If currently DPMS-blanked, save target brightness for DPMS ON without unblanking
                t0:32 = mem32[st_s + IntelState.dpms_blanked]
                if t0 ~= 0 then
                    mem32[st_s + IntelState.bl_cur_pct] = pct_s:32
                    mem32[st_s + IntelState.bl_saved_pct] = pct_s:32
                    r0 := pct_s
                    r1 = err.OK
                    goto .done
                end

                a0 := st_s
                a1 := duty_s
                invoke backlight_set_raw
                if r0 ~= err.OK then
                    r1 := r0
                    r0:32 = mem32[st_s + IntelState.bl_cur_pct]
                    goto .done
                end

                mem32[st_s + IntelState.bl_cur_pct] = pct_s:32
                mem32[st_s + IntelState.bl_saved_pct] = pct_s:32
                r0 := pct_s
                r1 = err.OK
            .done:
            end
            ret
        end

    // ---- 12. intel_set_dpms(arg0=state*, arg1=enable: 0=OFF, 1=ON) -> ret0=err ----
    // Safe Zero-Modeset DPMS:
    //   - NEVER clears PP_CONTROL (0xC7204) bit 0 (POWER_STATE_TARGET) so eDP link training stays alive!
    //   - Toggles PP_CONTROL bit 2 (BACKLIGHT_ENABLE), raw backlight duty, and Primary PLANE_CTL bit 31.
    //   - Idempotent: calling OFF twice or ON twice is a clean no-op.
    align 4
    intel_set_dpms:
        do
            let st_s @ abi.s0, en_s @ abi.s1, poff_s @ abi.s2, pp_s @ abi.s3, pctl_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                st_s := a0
                en_s := a1
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[st_s + IntelState.pipe_active]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s:32 = mem32[st_s + IntelState.active_pipe]
                if poff_s >=u PIPE_COUNT then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s <<= 12

                if en_s == 0 then
                    // ---- DPMS OFF (Idempotent) ----
                    t0:32 = mem32[st_s + IntelState.dpms_blanked]
                    if t0 ~= 0 then
                        r0 = err.OK
                        goto .done
                    end

                    // 1. Save current backlight level (>= 1% floor) & PP_CONTROL & PLANE_CTL
                    t0:32 = mem32[st_s + IntelState.bl_cur_pct]
                    if t0 == 0 then
                        t0 = 1
                    end
                    mem32[st_s + IntelState.bl_saved_pct] = t0:32

                    a0 := st_s
                    movi @a1, REG_PP_CONTROL
                    invoke _op_rd32
                    pp_s := r0
                    mem32[st_s + IntelState.dpms_saved_pp] = pp_s:32

                    a0 := st_s
                    movi @a1, REG_PLANE_CTL_BASE
                    a1 += poff_s
                    invoke _op_rd32
                    pctl_s := r0
                    mem32[st_s + IntelState.dpms_saved_ctl] = pctl_s:32

                    // 2. Disable backlight cleanly (raw 0 + clear ONLY PP_CONTROL bit 2 BACKLIGHT_ENABLE,
                    //    strictly preserving bit 0 POWER_STATE_TARGET and upper unlock bits!)
                    t0:32 = mem32[st_s + IntelState.bl_kind]
                    if t0 ~= BL_KIND_NONE then
                        a0 := st_s
                        a1 = 0
                        invoke backlight_set_raw
                    end

                    movi @t0, 0xffffffff
                    if pp_s:32 ~= t0:32 then
                        t0 := pp_s
                        t0 &= PP_CTRL_BACKLIGHT_EN
                        if t0 ~= 0 then
                            a2 := pp_s
                            movi @t0, 0xfffffffb    // ~PP_CTRL_BACKLIGHT_EN (bit 2 cleared, bit 0 preserved!)
                            a2 &= t0
                            a0 := st_s
                            movi @a1, REG_PP_CONTROL
                            invoke _op_wr32
                        end
                    end

                    // 3. Blank primary plane (PLANE_CTL bit 31 = 0) + latch via PLANE_SURF
                    a0 := st_s
                    invoke _op_barrier

                    movi @t0, 0x7fffffff            // ~PLANE_CTL_ENABLE
                    pctl_s &= t0
                    a0 := st_s
                    movi @a1, REG_PLANE_CTL_BASE
                    a1 += poff_s
                    a2 := pctl_s
                    invoke _op_wr32

                    a0 := st_s
                    movi @a1, REG_PLANE_SURF_BASE
                    a1 += poff_s
                    a2:32 = mem32[st_s + IntelState.surf_addr]
                    invoke _op_wr32

                    mem32[st_s + IntelState.plane_ctl] = pctl_s:32
                    t0 = 1
                    mem32[st_s + IntelState.dpms_blanked] = t0:32
                    r0 = err.OK
                else
                    // ---- DPMS ON (Idempotent) ----
                    t0:32 = mem32[st_s + IntelState.dpms_blanked]
                    if t0 == 0 then
                        r0 = err.OK
                        goto .done
                    end

                    // 1. Re-enable primary plane (PLANE_CTL bit 31 = 1) + trigger PLANE_SURF latch
                    a0 := st_s
                    invoke _op_barrier

                    pctl_s:32 = mem32[st_s + IntelState.dpms_saved_ctl]
                    movi @t0, PLANE_CTL_ENABLE
                    pctl_s |= t0
                    a0 := st_s
                    movi @a1, REG_PLANE_CTL_BASE
                    a1 += poff_s
                    a2 := pctl_s
                    invoke _op_wr32

                    a0 := st_s
                    movi @a1, REG_PLANE_SURF_BASE
                    a1 += poff_s
                    a2:32 = mem32[st_s + IntelState.surf_addr]
                    invoke _op_wr32
                    mem32[st_s + IntelState.plane_ctl] = pctl_s:32

                    // 2. Restore PP_CONTROL bit 2 (BACKLIGHT_ENABLE) if previously set
                    pp_s:32 = mem32[st_s + IntelState.dpms_saved_pp]
                    movi @t0, 0xffffffff
                    if pp_s:32 ~= t0:32 then
                        t0 := pp_s
                        t0 &= PP_CTRL_BACKLIGHT_EN
                        if t0 ~= 0 then
                            a0 := st_s
                            movi @a1, REG_PP_CONTROL
                            invoke _op_rd32
                            a2 := r0
                            a2 |= PP_CTRL_BACKLIGHT_EN
                            a0 := st_s
                            movi @a1, REG_PP_CONTROL
                            invoke _op_wr32
                        end
                    end

                    // 3. Clear blanked flag and restore saved backlight level (>= 1% floor!)
                    t0 = 0
                    mem32[st_s + IntelState.dpms_blanked] = t0:32

                    t0:32 = mem32[st_s + IntelState.bl_kind]
                    if t0 ~= BL_KIND_NONE then
                        a1:32 = mem32[st_s + IntelState.bl_saved_pct]
                        if a1 == 0 then
                            a1 = 1
                        end
                        a0 := st_s
                        invoke intel_set_backlight
                    end
                    r0 = err.OK
                end
            .done:
            end
            ret
        end

    // ---- 13. GGTT PTE Encoding, Aperture Allocator & SG Binding ----

    // ggtt_encode_pte(arg0=intel_gen, arg1=iova) -> ret0=pte64
    // Encodes 64-bit GGTT PTE for Gen9-Gen12 LP (VALID) and Xe/MTL+ (PAT_INDEX=2 UC | VALID).
    align 4
    ggtt_encode_pte:
        do
            let gen @ abi.arg0, iova @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t1 := gen
            movi @t0, GGTT_PTE_ADDR_MASK
            r0 := iova
            r0 &= t0
            r0 |= GGTT_PTE_VALID
            if t1 == INTEL_DISP_XE then
                movi @t0, GGTT_PTE_XE_PAT_UC
                r0 |= t0
            end
            ret
        end

    // ggtt_alloc(arg0=state*, arg1=num_pages) -> (ret0=ggtt_addr, ret1=err)
    // Allocates a contiguous 4 KiB-page range strictly above UEFI GOP's active scanout aperture.
    align 4
    ggtt_alloc:
        do
            let st_s @ abi.s0, pages_s @ abi.s1, cand_s @ abi.s2, size_s @ abi.s3, free_s @ abi.s4
            let pass_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                st_s := a0
                pages_s := a1
                if st_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if pages_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                movi @t0, GGTT_PTE_COUNT
                if pages_s >u t0 then
                    r0 = 0
                    r1 = err.ERR_RANGE
                    goto .done
                end

                // Find first free GgttSlot
                movi @free_s, GGTT_MAX_SLOTS
                a2 = 0
                while a2 <u GGTT_MAX_SLOTS do
                    t0 := a2
                    t0 <<= 3
                    movi @t1, IntelState.ggtt_slots
                    t0 += t1
                    t0 += st_s
                    t1:32 = mem32[t0 + GgttSlot.pages]
                    if t1 == 0 then
                        free_s := a2
                        break
                    end
                    a2 += 1
                end
                if free_s >=u GGTT_MAX_SLOTS then
                    r0 = 0
                    r1 = err.ERR_OOM
                    goto .done
                end

                // Start strictly above UEFI GOP's active scanout framebuffer
                cand_s:32 = mem32[st_s + IntelState.ggtt_alloc_base]
                if cand_s == 0 then
                    movi @cand_s, GGTT_ALLOC_MIN
                end
                size_s := pages_s
                size_s <<= 12

                // First-fit non-overlapping range search (bounded by GGTT_MAX_SLOTS bumps)
                pass_s = 0
                while pass_s <=u GGTT_MAX_SLOTS do
                    a3 = 0                      // bumped flag
                    a2 = 0
                    while a2 <u GGTT_MAX_SLOTS do
                        t0 := a2
                        t0 <<= 3
                        movi @t1, IntelState.ggtt_slots
                        t0 += t1
                        t0 += st_s
                        t1:32 = mem32[t0 + GgttSlot.pages]
                        if t1 ~= 0 then
                            a0:32 = mem32[t0 + GgttSlot.addr]   // s_start
                            t1 <<= 12
                            t1 += a0                            // s_end
                            a1 := cand_s
                            a1 += size_s                        // c_end
                            if cand_s <u t1 then
                                if a1 >u a0 then
                                    cand_s := t1
                                    a3 = 1
                                    break
                                end
                            end
                        end
                        a2 += 1
                    end
                    if a3 == 0 then
                        break
                    end
                    pass_s += 1
                end

                // Bounds check against mapped GGTT PTE count & 32-bit aperture ceiling (4 GiB)
                t0:32 = mem32[st_s + IntelState.ggtt_pte_count]
                if t0 == 0 then
                    movi @t0, GGTT_PTE_COUNT
                end
                t0 <<= 12
                movi @t1, 0x100000000
                if t0 >u t1 then
                    t0 := t1
                end
                a1 := cand_s
                a1 += size_s
                if a1 <u cand_s then
                    r0 = 0
                    r1 = err.ERR_OOM
                    goto .done
                end
                if a1 >u t0 then
                    r0 = 0
                    r1 = err.ERR_OOM
                    goto .done
                end

                // Record allocation in free_s
                t0 := free_s
                t0 <<= 3
                movi @t1, IntelState.ggtt_slots
                t0 += t1
                t0 += st_s
                mem32[t0 + GgttSlot.addr] = cand_s:32
                mem32[t0 + GgttSlot.pages] = pages_s:32

                r0 := cand_s
                r1 = err.OK
            .done:
            end
            ret
        end

    // ggtt_free(arg0=state*, arg1=ggtt_addr) -> ret0=err
    align 4
    ggtt_free:
        do
            let st @ abi.arg0, addr_v @ abi.arg1, i @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            if st == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if addr_v == 0 then
                r0 = err.ERR_INVAL
                ret
            end

            i = 0
            while i <u GGTT_MAX_SLOTS do
                t0 := i
                t0 <<= 3
                movi @t1, IntelState.ggtt_slots
                t0 += t1
                t0 += st
                t1:32 = mem32[t0 + GgttSlot.pages]
                if t1 ~= 0 then
                    t1:32 = mem32[t0 + GgttSlot.addr]
                    if t1 == addr_v then
                        t1 = 0
                        mem32[t0 + GgttSlot.addr] = t1:32
                        mem32[t0 + GgttSlot.pages] = t1:32
                        r0 = err.OK
                        ret
                    end
                end
                i += 1
            end
            r0 = err.ERR_NOT_FOUND
            ret
        end

    // ggtt_bind_sg(arg0=state*, arg1=ggtt_addr, arg2=sg_entries*, arg3=sg_count) -> (ret0=pages_bound, ret1=err)
    // Walks DmaSgEntry[] from DEV_OP_DMABUF_GET_SG, writes 64-bit GGTT PTEs, and flushes WC posted writes.
    align 4
    ggtt_bind_sg:
        do
            let st_s @ abi.s0, gva_s @ abi.s1, pte_i @ abi.s2, sg_p @ abi.s3, sg_n @ abi.s4
            let bound_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(lim: u64, gen_v: u64, cur_iova: u64, cur_rem: u64), align 16
                st_s := a0
                sg_p := a2
                sg_n := a3
                bound_s = 0

                if st_s == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if sg_p == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                if sg_n == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                gva_s = mem64[st_s + IntelState.ggtt_va]
                if gva_s == 0 then
                    r0 = 0
                    r1 = err.ERR_UNSUPPORTED
                    goto .done
                end
                t0 := a1
                t0 &= 0xfff
                if t0 ~= 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end

                pte_i := a1
                pte_i >>= 12
                t0:32 = mem32[st_s + IntelState.ggtt_pte_count]
                mem64[stack + frame.lim] = t0
                t0:32 = mem32[st_s + IntelState.gen]
                mem64[stack + frame.gen_v] = t0

                while sg_n ~= 0 do
                    t0 = mem64[sg_p + devt.DmaSgEntry.iova]
                    t1 = mem64[sg_p + devt.DmaSgEntry.len]
                    mem64[stack + frame.cur_iova] = t0
                    mem64[stack + frame.cur_rem] = t1

                    while t1 ~= 0 do
                        t0 = mem64[stack + frame.lim]
                        if pte_i >=u t0 then
                            r0 := bound_s
                            r1 = err.ERR_RANGE
                            goto .done
                        end

                        a0 = mem64[stack + frame.gen_v]
                        a1 = mem64[stack + frame.cur_iova]
                        invoke ggtt_encode_pte

                        t0 := pte_i
                        t0 <<= 3
                        mem64[gva_s + t0] = r0

                        pte_i += 1
                        bound_s += 1

                        t0 = mem64[stack + frame.cur_iova]
                        movi @t1, 4096
                        t0 += t1
                        mem64[stack + frame.cur_iova] = t0

                        t1 = mem64[stack + frame.cur_rem]
                        movi @t0, 4096
                        if t1 <=u t0 then
                            t1 = 0
                        else
                            t1 -= t0
                        end
                        mem64[stack + frame.cur_rem] = t1
                    end

                    sg_p += devt.DmaSgEntry.SIZE
                    sg_n -= 1
                end

                // Flush posted WC writes: read back last written PTE + memory barrier
                if bound_s ~= 0 then
                    t0 := pte_i
                    t0 -= 1
                    t0 <<= 3
                    t1 = mem64[gva_s + t0]
                    a0 := st_s
                    invoke _op_barrier
                end

                r0 := bound_s
                r1 = err.OK
            .done:
            end
            ret
        end

    // ggtt_unbind(arg0=state*, arg1=ggtt_addr, arg2=num_pages) -> ret0=err
    // Unbinds GGTT PTEs (writes 0 + readback flush of last PTE + barrier) and frees GGTT range.
    align 4
    ggtt_unbind:
        do
            let st_s @ abi.s0, gva_s @ abi.s1, pte_i @ abi.s2, cnt_s @ abi.s3, gaddr_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                st_s := a0
                gaddr_s := a1
                cnt_s := a2

                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if cnt_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                gva_s = mem64[st_s + IntelState.ggtt_va]
                if gva_s == 0 then
                    r0 = err.ERR_UNSUPPORTED
                    goto .done
                end
                t0 := gaddr_s
                t0 &= 0xfff
                if t0 ~= 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                pte_i := gaddr_s
                pte_i >>= 12
                t0 := pte_i
                t0 += cnt_s
                if t0 <u pte_i then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                t1:32 = mem32[st_s + IntelState.ggtt_pte_count]
                if t0 >u t1 then
                    r0 = err.ERR_RANGE
                    goto .done
                end

                // Clear all num_pages PTEs to 0
                t1 = 0
                while cnt_s ~= 0 do
                    t0 := pte_i
                    t0 <<= 3
                    mem64[gva_s + t0] = t1
                    pte_i += 1
                    cnt_s -= 1
                end

                // Flush posted WC writes by reading back last PTE + barrier!
                t0 := pte_i
                t0 -= 1
                t0 <<= 3
                t1 = mem64[gva_s + t0]
                a0 := st_s
                invoke _op_barrier

                // Free GGTT range from aperture allocator
                a0 := st_s
                a1 := gaddr_s
                invoke ggtt_free

                r0 = err.OK
            .done:
            end
            ret
        end

    // ---- 14. Hardware Cursor Plane (CUR_BUF_CFG DDB + CUR_CTL / CUR_BASE / CUR_POS) ----

    // intel_cursor_ensure_ddb(arg0=state*) -> ret0=err
    // UEFI GOP leaves CUR_BUF_CFG == 0. Safely carves a 32-block DDB slice from the top of the
    // pipe's DDB without ever shrinking PLANE_BUF_CFG below MIN_PLANE_DDB_BLOCKS (64 blocks).
    align 4
    intel_cursor_ensure_ddb:
        do
            let st_s @ abi.s0, poff_s @ abi.s1, pstart_s @ abi.s2, pend_s @ abi.s3, cddb_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                st_s := a0
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[st_s + IntelState.pipe_active]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s:32 = mem32[st_s + IntelState.active_pipe]
                if poff_s >=u PIPE_COUNT then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s <<= 12

                // Check existing CUR_BUF_CFG (0x7017C + pipe*0x1000)
                a0 := st_s
                movi @a1, REG_CUR_BUF_CFG_BASE
                a1 += poff_s
                invoke _op_rd32

                movi @t0, 0xffffffff
                if r0:32 ~= t0:32 then
                    if r0:32 ~= 0 then
                        mem32[st_s + IntelState.cur_ddb_cfg] = r0:32
                        r0 = err.OK
                        goto .done
                    end
                end

                // CUR_BUF_CFG == 0: inspect Primary Plane 1 DDB (PLANE_BUF_CFG = 0x7027C + pipe*0x1000)
                a0 := st_s
                movi @a1, REG_PLANE_BUF_CFG_BASE
                a1 += poff_s
                invoke _op_rd32

                movi @t0, 0xffffffff
                if r0:32 == 0 then
                    // Unprogrammed DDB (e.g. simulator default): assign safe top slice [480..511] (32 blocks)
                    movi @cddb_s, (511 << 16) | 480
                    a0 := st_s
                    movi @a1, REG_CUR_BUF_CFG_BASE
                    a1 += poff_s
                    a2 := cddb_s
                    invoke _op_wr32

                    a0 := st_s
                    movi @a1, REG_CUR_WM_0_BASE
                    a1 += poff_s
                    movi @a2, CUR_WM_0_SAFE
                    invoke _op_wr32

                    mem32[st_s + IntelState.cur_ddb_cfg] = cddb_s:32
                    r0 = err.OK
                    goto .done
                elseif r0:32 == t0:32 then
                    r0 = err.ERR_IO
                    goto .done
                end

                // Extract Primary Plane DDB [p_start..p_end] (inclusive)
                pstart_s := r0
                pstart_s &= 0xfff
                pend_s := r0
                pend_s >>= 16
                pend_s &= 0xfff
                if pend_s <u pstart_s then
                    r0 = err.ERR_OOM
                    goto .done
                end

                // Guard: NEVER shrink PLANE_BUF_CFG below MIN_PLANE_DDB_BLOCKS (64) active scanout blocks!
                t0 := pend_s
                t0 -= pstart_s
                t0 += 1                         // p_size
                if t0 <u (MIN_PLANE_DDB_BLOCKS + CUR_DDB_BLOCKS) then
                    r0 = err.ERR_OOM
                    goto .done
                end

                // Carve 32 blocks from the top of Primary Plane 1 DDB:
                //   cur_start = pend_s - 31, cur_end = pend_s
                //   new_p_end = cur_start - 1
                t0 := pend_s
                t0 -= (CUR_DDB_BLOCKS - 1)      // cur_start
                cddb_s := pend_s
                cddb_s <<= 16
                cddb_s |= t0                    // (cur_end << 16) | cur_start

                t1 := t0
                t1 -= 1                         // new_p_end
                t1 <<= 16
                t1 |= pstart_s                  // (new_p_end << 16) | p_start

                // 1. Shrink PLANE_BUF_CFG first so slices never overlap
                a0 := st_s
                movi @a1, REG_PLANE_BUF_CFG_BASE
                a1 += poff_s
                a2 := t1
                invoke _op_wr32

                // 2. Program CUR_BUF_CFG + CUR_WM_0
                a0 := st_s
                movi @a1, REG_CUR_BUF_CFG_BASE
                a1 += poff_s
                a2 := cddb_s
                invoke _op_wr32

                a0 := st_s
                movi @a1, REG_CUR_WM_0_BASE
                a1 += poff_s
                movi @a2, CUR_WM_0_SAFE
                invoke _op_wr32

                // 3. Arm primary plane latch via PLANE_SURF so DDB split takes effect atomically
                a0 := st_s
                invoke _op_barrier

                a0 := st_s
                movi @a1, REG_PLANE_SURF_BASE
                a1 += poff_s
                a2:32 = mem32[st_s + IntelState.surf_addr]
                invoke _op_wr32

                mem32[st_s + IntelState.cur_ddb_cfg] = cddb_s:32
                r0 = err.OK
            .done:
            end
            ret
        end

    // intel_set_cursor(arg0=state*, arg1=ggtt_addr, arg2=enable) -> ret0=err
    // Enables 64x64 ARGB8888 hardware cursor (ensuring CUR_BUF_CFG DDB first) or disables it.
    align 4
    intel_set_cursor:
        do
            let st_s @ abi.s0, gaddr_s @ abi.s1, en_s @ abi.s2, poff_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                st_s := a0
                gaddr_s := a1
                en_s := a2

                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[st_s + IntelState.pipe_active]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s:32 = mem32[st_s + IntelState.active_pipe]
                if poff_s >=u PIPE_COUNT then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s <<= 12

                if en_s == 0 then
                    a0 := st_s
                    movi @a1, REG_CUR_CTL_BASE
                    a1 += poff_s
                    a2 = CUR_MODE_DISABLE
                    invoke _op_wr32

                    a0 := st_s
                    movi @a1, REG_CUR_BASE_BASE
                    a1 += poff_s
                    a2 = 0
                    invoke _op_wr32

                    a0 := st_s
                    invoke _op_barrier

                    t0 = 0
                    mem32[st_s + IntelState.cur_enabled] = t0:32
                    mem32[st_s + IntelState.cur_ggtt_addr] = t0:32
                    r0 = err.OK
                    goto .done
                end

                // Validate 32-bit 4 KiB-aligned GGTT address
                t0 := gaddr_s
                t0 >>= 32
                if t0 ~= 0 then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                movi @t0, PLANE_SURF_ADDR_MASK
                gaddr_s &= t0

                // CRITICAL: Ensure CUR_BUF_CFG DDB allocation before enabling CUR_CTL!
                a0 := st_s
                invoke intel_cursor_ensure_ddb
                if r0 ~= err.OK then
                    goto .done
                end

                // Program CUR_CTL (64x64 ARGB8888) and arm latch with CUR_BASE
                a0 := st_s
                movi @a1, REG_CUR_CTL_BASE
                a1 += poff_s
                a2 = CUR_MODE_64X64_ARGB
                invoke _op_wr32

                a0 := st_s
                invoke _op_barrier

                a0 := st_s
                movi @a1, REG_CUR_BASE_BASE
                a1 += poff_s
                a2 := gaddr_s
                invoke _op_wr32

                mem32[st_s + IntelState.cur_ggtt_addr] = gaddr_s:32
                t0 = 1
                mem32[st_s + IntelState.cur_enabled] = t0:32
                r0 = err.OK
            .done:
            end
            ret
        end

    // intel_move_cursor(arg0=state*, arg1=x_i32, arg2=y_i32) -> ret0=err
    // Encodes CUR_POS = (sign_y<<31 | abs_y<<16 | sign_x<<15 | abs_x) — 1 MMIO write, 0% CPU!
    align 4
    intel_move_cursor:
        do
            let st_s @ abi.s0, poff_s @ abi.s1, pos_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                st_s := a0
                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[st_s + IntelState.pipe_active]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s:32 = mem32[st_s + IntelState.active_pipe]
                if poff_s >=u PIPE_COUNT then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                poff_s <<= 12

                // Encode signed 32-bit X -> (sign_x << 15) | clamp(|x|, 0x1FFF)
                pos_s = 0
                movi @t0, 0x80000000
                t1 := a1
                t1 &= t0
                if t1 ~= 0 then
                    t1 = 0
                    t1 -= a1
                    movi @t0, 0xffffffff
                    t1 &= t0
                    movi @t0, CUR_POS_COORD_MASK
                    if t1 >u t0 then
                        t1 := t0
                    end
                    movi @t0, CUR_POS_SIGN_X
                    pos_s |= t0
                    pos_s |= t1
                else
                    t1 := a1
                    movi @t0, 0xffffffff
                    t1 &= t0
                    movi @t0, CUR_POS_COORD_MASK
                    if t1 >u t0 then
                        t1 := t0
                    end
                    pos_s |= t1
                end

                // Encode signed 32-bit Y -> (sign_y << 31) | (clamp(|y|, 0x1FFF) << 16)
                movi @t0, 0x80000000
                t1 := a2
                t1 &= t0
                if t1 ~= 0 then
                    t1 = 0
                    t1 -= a2
                    movi @t0, 0xffffffff
                    t1 &= t0
                    movi @t0, CUR_POS_COORD_MASK
                    if t1 >u t0 then
                        t1 := t0
                    end
                    t1 <<= 16
                    movi @t0, CUR_POS_SIGN_Y
                    pos_s |= t0
                    pos_s |= t1
                else
                    t1 := a2
                    movi @t0, 0xffffffff
                    t1 &= t0
                    movi @t0, CUR_POS_COORD_MASK
                    if t1 >u t0 then
                        t1 := t0
                    end
                    t1 <<= 16
                    pos_s |= t1
                end

                // Single MMIO write to CUR_POS (0x70088 + pipe*0x1000)
                a0 := st_s
                movi @a1, REG_CUR_POS_BASE
                a1 += poff_s
                a2 := pos_s
                invoke _op_wr32

                r0 = err.OK
            .done:
            end
            ret
        end

    // ---- 15. Display Pipe Gamma LUT / Night Light (0% CPU in Display Hardware!) ----

    // intel_set_night_light(arg0=state*, arg1=g_scale_q8, arg2=b_scale_q8) -> ret0=err
    // Programs legacy 256-entry 8-bit pipe gamma LUT (LGC_PALETTE = 0x4A000 + pipe*0x800).
    // g_scale_q8 / b_scale_q8 are Q8 fixed-point in [0..256] (256 = 1.0 identity).
    align 4
    intel_set_night_light:
        do
            let st_s @ abi.s0, gs_s @ abi.s1, bs_s @ abi.s2, reg_s @ abi.s3, idx_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                st_s := a0
                gs_s := a1
                bs_s := a2

                if st_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[st_s + IntelState.pipe_active]
                if t0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                t0:32 = mem32[st_s + IntelState.active_pipe]
                if t0 >=u PIPE_COUNT then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                // Clamp scales to [0..256]
                movi @t1, NIGHT_LIGHT_SCALE_ONE
                if gs_s >u t1 then
                    gs_s := t1
                end
                if bs_s >u t1 then
                    bs_s := t1
                end

                // Base LUT register: REG_LGC_PALETTE_BASE + active_pipe * 0x800
                t0 <<= 11
                movi @reg_s, REG_LGC_PALETTE_BASE
                reg_s += t0

                idx_s = 0
                while idx_s <u LGC_PALETTE_ENTRIES do
                    // r = idx_s (100%)
                    a2 := idx_s
                    a2 <<= 16

                    // g = clamp((idx_s * gs_s) >> 8, 0, 255)
                    t0 := idx_s
                    t0 *= gs_s
                    t0 >>= 8
                    if t0 >u 255 then
                        t0 = 255
                    end
                    t0 <<= 8
                    a2 |= t0

                    // b = clamp((idx_s * bs_s) >> 8, 0, 255)
                    t0 := idx_s
                    t0 *= bs_s
                    t0 >>= 8
                    if t0 >u 255 then
                        t0 = 255
                    end
                    a2 |= t0

                    a0 := st_s
                    a1 := idx_s
                    a1 <<= 2
                    a1 += reg_s
                    invoke _op_wr32

                    idx_s += 1
                end

                mem32[st_s + IntelState.nl_g_scale_q8] = gs_s:32
                mem32[st_s + IntelState.nl_b_scale_q8] = bs_s:32

                a0 := st_s
                invoke _op_barrier

                r0 = err.OK
            .done:
            end
            ret
        end

    // ---- 16. Intel Gen9/Gen12/Xe RCS0 Ringbuffer & Zero-Trust Forward+ GPU1 Submission ----

    // _rcs_emit_dw(state*, dword) — appends 1 dword to driver-owned RCS0 ringbuffer with wrap mask
    align 4
    _rcs_emit_dw:
        do
            let st @ abi.arg0, dw @ abi.arg1, t0 @ abi.t0, t1 @ abi.t1
            t0 = mem64[st + IntelState.rcs_ring_va]
            t1:32 = mem32[st + IntelState.rcs_tail]
            mem32[t0 + t1] = dw:32
            t1 += 4
            movi @t0, RCS_RING_MASK
            t1 &= t0
            mem32[st + IntelState.rcs_tail] = t1:32
            ret
        end

    // _rcs_emit_pipe_control(state*, pc_flags) — emits 6-dword Intel Gen9/Gen12/Xe PIPE_CONTROL
    align 4
    _rcs_emit_pipe_control:
        do
            let st_s @ abi.s0, flg_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1
            frame save abi.lr, abi.s0, abi.s1, align 16
                st_s := a0
                flg_s:32 := a1:32

                a0 := st_s
                movi @a1, mi.CMD_PIPE_CONTROL_HDR
                invoke _rcs_emit_dw

                a0 := st_s
                a1 := flg_s
                invoke _rcs_emit_dw

                a0 := st_s
                a1 = 0
                invoke _rcs_emit_dw
                a0 := st_s
                a1 = 0
                invoke _rcs_emit_dw
                a0 := st_s
                a1 = 0
                invoke _rcs_emit_dw
                a0 := st_s
                a1 = 0
                invoke _rcs_emit_dw
            end
            ret
        end

    // rcs_init(state*, ring_va, ring_ggtt, hwsp_va, hwsp_ggtt) -> err
    // Initializes driver-owned 16 KiB RCS0 ringbuffer & 4 KiB Hardware Status Page via MMIO.
    align 4
    rcs_init:
        do
            let st_s @ abi.s0, rva_s @ abi.s1, rgg_s @ abi.s2, hva_s @ abi.s3, hgg_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0

            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a3 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            t0 := a2
            t0 &= 0xfff
            if t0 ~= 0 then
                r0 = err.ERR_INVAL
                ret
            end
            t0 := a4
            t0 &= 0xfff
            if t0 ~= 0 then
                r0 = err.ERR_INVAL
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                st_s := a0
                rva_s := a1
                rgg_s:32 := a2:32
                hva_s := a3
                hgg_s:32 := a4:32

                // Zero ringbuffer & HWSP cleanly
                a0 := rva_s
                movi @a1, RCS_RING_BYTES
                invoke mem.zero

                a0 := hva_s
                movi @a1, RCS_HWSP_BYTES
                invoke mem.zero

                // Program RCS0 ring MMIO sequence: disable -> HEAD=0 -> TAIL=0 -> START -> CTL(ENABLE)
                a0 := st_s
                movi @a1, RCS_RING_CTL
                a2 = 0
                invoke _op_wr32

                a0 := st_s
                movi @a1, RCS_RING_HEAD
                a2 = 0
                invoke _op_wr32

                a0 := st_s
                movi @a1, RCS_RING_TAIL
                a2 = 0
                invoke _op_wr32

                a0 := st_s
                movi @a1, RCS_RING_START
                a2 := rgg_s
                invoke _op_wr32

                a0 := st_s
                movi @a1, RCS_RING_CTL
                movi @a2, ((RCS_RING_BYTES - 4096) & 0x001ff000) | RCS_RING_CTL_ENABLE
                invoke _op_wr32

                a0 := st_s
                invoke _op_barrier

                mem64[st_s + IntelState.rcs_ring_va] = rva_s
                mem64[st_s + IntelState.rcs_hwsp_va] = hva_s
                mem32[st_s + IntelState.rcs_ring_ggtt] = rgg_s:32
                mem32[st_s + IntelState.rcs_hwsp_ggtt] = hgg_s:32
                t0 = 0
                mem32[st_s + IntelState.rcs_tail] = t0:32
                mem64[st_s + IntelState.rcs_fence_seq] = t0
                mem64[st_s + IntelState.rcs_submits] = t0
                t0 = 1
                mem32[st_s + IntelState.rcs_ready] = t0:32

                r0 = err.OK
            end
            ret
        end

    // rcs_submit_gpu1(state*, scratch_buf*, cmd_len, lookup_fn, lookup_ctx, out_fence_ptr*) -> err
    // Zero-trust submission:
    //   1. Runs `gcmd.validate_cmd_buf` over driver-private `scratch_buf` BEFORE touching a single
    //      word of `rcs_ring_va` or writing `RCS_RING_TAIL`!
    //   2. Emits real Intel Gen9/Gen12/Xe RCS0 MI packets (`MI_BATCH_BUFFER_START`, `PIPE_CONTROL`
    //      CS stall + DC flush, 64-bit `MI_STORE_DATA_IMM` writing monotonic `fence_seq` to
    //      driver-owned `rcs_hwsp_ggtt`), 8B-aligns tail, issues barrier, and writes `RCS_RING_TAIL`!
    align 4
    rcs_submit_gpu1:
        do
            let st_s @ abi.s0, buf_s @ abi.s1, cur_s @ abi.s2, rem_s @ abi.s3, pkt_s @ abi.s4
            let fseq_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(fn_lk: u64, ctx_lk: u64, out_fp: u64, req_bytes: u64, sum: u8[gcmd.GpuValidateSummary.SIZE], bind_ggtt: u32[gcmd.GPU_BINDLESS_MAX_SLOTS]), align 16
                st_s := a0
                buf_s := a1
                mem64[stack + frame.fn_lk] = a3
                mem64[stack + frame.ctx_lk] = a4
                mem64[stack + frame.out_fp] = a5

                t0:32 = mem32[st_s + IntelState.rcs_ready]
                if t0 == 0 then
                    r0 = err.ERR_UNSUPPORTED
                    goto .done
                end

                // Step 1: Adversarial zero-trust validation BEFORE emitting a single ring dword!
                a0 := buf_s
                a1 := a2                        // cmd_len
                a2 := a3                        // lookup_fn
                a3 := a4                        // lookup_ctx
                addr_stack @a4, frame.sum
                invoke gcmd.validate_cmd_buf
                if r0 ~= err.OK then
                    goto .done
                end

                // Step 1b: Exact RCS0 16 KiB ringbuffer free-space check (+ 64-byte head/tail guard).
                // Per-packet exact byte budget:
                //   compute_dispatch: MI_BATCH_BUFFER_START (12B) + PIPE_CONTROL (24B) = 36B
                //   render_pass:      MI_BATCH_BUFFER_START (12B) + PIPE_CONTROL (24B) = 36B
                //   barrier:          PIPE_CONTROL (24B)                               = 24B
                //   epilogue:         PIPE_CONTROL (24B) + MI_STORE_DATA_IMM (20B) + MI_NOOP (4B) = 48B
                addr_stack @a0, frame.sum
                t0:32 = mem32[a0 + gcmd.GpuValidateSummary.compute_count]
                t1:32 = mem32[a0 + gcmd.GpuValidateSummary.render_count]
                t0 += t1
                a1 = 36
                t0 *= a1
                t1:32 = mem32[a0 + gcmd.GpuValidateSummary.barrier_count]
                a1 = 24
                t1 *= a1
                t0 += t1
                t0 += 48 + 64                   // exact needed bytes + 64-byte head/tail guard
                mem64[stack + frame.req_bytes] = t0

                // Read RCS_RING_HEAD (0x2034) and compute free = (head - tail - 1) & (RCS_RING_BYTES - 1)
                a0 := st_s
                movi @a1, RCS_RING_HEAD
                invoke _op_rd32
                t0 := r0
                t1:32 = mem32[st_s + IntelState.rcs_tail]
                t0 -= t1
                t0 -= 1
                movi @a0, RCS_RING_MASK
                t0 &= a0
                t1 = mem64[stack + frame.req_bytes]
                if t0 <u t1 then
                    // Backpressure: wait bounded timeout on last submitted fence, then re-check RCS_RING_HEAD!
                    a1 = mem64[st_s + IntelState.rcs_fence_seq]
                    if a1 ~= 0 then
                        a0 := st_s
                        a2 = RCS_FENCE_MAX_POLLS
                        invoke rcs_wait_fence
                    end
                    a0 := st_s
                    movi @a1, RCS_RING_HEAD
                    invoke _op_rd32
                    t0 := r0
                    t1:32 = mem32[st_s + IntelState.rcs_tail]
                    t0 -= t1
                    t0 -= 1
                    movi @a0, RCS_RING_MASK
                    t0 &= a0
                    t1 = mem64[stack + frame.req_bytes]
                    if t0 <u t1 then
                        r0 = err.ERR_AGAIN
                        goto .done
                    end
                end

                // Zero local bindless GGTT table
                addr_stack @a0, frame.bind_ggtt
                movi @a1, gcmd.GPU_BINDLESS_MAX_SLOTS * 4
                invoke mem.zero

                // Step 2: Walk validated packets and emit real RCS0 MI commands
                rem_s:32 = mem32[buf_s + gcmd.GpuCmdHeader.packet_count]
                cur_s = gcmd.GpuCmdHeader.SIZE
                while rem_s ~= 0 do
                    pkt_s := buf_s
                    pkt_s += cur_s
                    t0 = mem16[pkt_s + gcmd.GpuPacketHdr.opcode]

                    if t0 == gcmd.GPU_CMD_BIND_TABLE then
                        a0 = mem64[stack + frame.fn_lk]
                        if a0 ~= 0 then
                            a1 = mem64[stack + frame.ctx_lk]
                            a2:32 = mem32[pkt_s + gcmd.GpuBindTableEntry.surface_id]
                            invoke gcmd._call_lookup
                            // Store validated (ggtt_addr + offset) & ~63 in bind_ggtt[bind_slot]
                            t0 = mem64[pkt_s + gcmd.GpuBindTableEntry.offset]
                            r1 += t0
                            movi @t0, ~63
                            r1 &= t0
                            t1:32 = mem32[pkt_s + gcmd.GpuBindTableEntry.bind_slot]
                            t1 <<= 2
                            addr_stack @a0, frame.bind_ggtt
                            mem32[a0 + t1] = r1:32
                        end

                    elseif t0 == gcmd.GPU_CMD_COMPUTE_DISPATCH then
                        // Resolve compute shader surface GGTT addr and emit MI_BATCH_BUFFER_START + PIPE_CONTROL
                        a2 = 0
                        a0 = mem64[stack + frame.fn_lk]
                        if a0 ~= 0 then
                            a1 = mem64[stack + frame.ctx_lk]
                            a2:32 = mem32[pkt_s + gcmd.GpuComputePacket.shader_sid]
                            invoke gcmd._call_lookup
                            a2 := r1
                        end
                        // Defensively mask batch address to 64-byte alignment (zero low privilege/PPGTT bits!)
                        movi @t0, ~63
                        a2 &= t0
                        a0 := st_s
                        movi @a1, mi.MI_BB_START_HDR
                        invoke _rcs_emit_dw
                        a0 := st_s
                        a1 := a2
                        invoke _rcs_emit_dw
                        a0 := st_s
                        a1 = 0
                        invoke _rcs_emit_dw

                        a0 := st_s
                        movi @a1, mi.PC_COMPUTE_FLUSH_FLAGS
                        invoke _rcs_emit_pipe_control

                    elseif t0 == gcmd.GPU_CMD_BARRIER then
                        a0 := st_s
                        movi @a1, mi.PC_COMPUTE_FLUSH_FLAGS | mi.PC_TEXTURE_CACHE_INV | mi.PC_RENDER_TARGET_FLUSH
                        invoke _rcs_emit_pipe_control

                    elseif t0 == gcmd.GPU_CMD_RENDER_PASS then
                        // Resolve validated VS shader GGTT batch address from bind_ggtt[vs_slot]
                        t1:32 = mem32[pkt_s + gcmd.GpuRenderPassPacket.vs_slot]
                        t1 <<= 2
                        addr_stack @a0, frame.bind_ggtt
                        a2:32 = mem32[a0 + t1]
                        // Defensively mask batch address to 64-byte alignment (zero low privilege/PPGTT bits!)
                        movi @t0, ~63
                        a2 &= t0

                        a0 := st_s
                        movi @a1, mi.MI_BB_START_HDR
                        invoke _rcs_emit_dw
                        a0 := st_s
                        a1 := a2
                        invoke _rcs_emit_dw
                        a0 := st_s
                        a1 = 0
                        invoke _rcs_emit_dw

                        a0 := st_s
                        movi @a1, mi.PC_GFX_FLUSH_FLAGS
                        invoke _rcs_emit_pipe_control
                    end

                    t0:32 = mem32[pkt_s + gcmd.GpuPacketHdr.byte_len]
                    cur_s += t0
                    rem_s -= 1
                end

                // Step 3: Compute strictly monotonic fence_seq and emit PIPE_CONTROL + MI_STORE_DATA_IMM
                // targeting DRIVER-OWNED rcs_hwsp_ggtt (never client-controlled!)
                fseq_s = mem64[st_s + IntelState.rcs_fence_seq]
                fseq_s += 1
                addr_stack @t0, frame.sum
                t1 = mem64[t0 + gcmd.GpuValidateSummary.last_fence_val]
                if t1 >u fseq_s then
                    fseq_s := t1
                end

                a0 := st_s
                movi @a1, mi.PC_CS_STALL | mi.PC_DC_FLUSH_ENABLE | mi.PC_RENDER_TARGET_FLUSH
                invoke _rcs_emit_pipe_control

                // 64-bit MI_STORE_DATA_IMM (5 dwords): HDR64|FORCE_WC, hwsp_ggtt_lo, 0, fence_lo, fence_hi
                a0 := st_s
                movi @a1, mi.MI_STORE_DATA_IMM_HDR64 | mi.MI_STORE_DATA_IMM_FORCE_WC
                invoke _rcs_emit_dw
                a0 := st_s
                a1:32 = mem32[st_s + IntelState.rcs_hwsp_ggtt]
                invoke _rcs_emit_dw
                a0 := st_s
                a1 = 0
                invoke _rcs_emit_dw
                a0 := st_s
                a1 := fseq_s
                movi @t0, 0xffffffff
                a1 &= t0
                invoke _rcs_emit_dw
                a0 := st_s
                a1 := fseq_s
                a1 >>= 32
                invoke _rcs_emit_dw

                // Enforce Intel 8-byte alignment on RCS_RING_TAIL (pad with MI_NOOP if odd dword)
                t0:32 = mem32[st_s + IntelState.rcs_tail]
                t0 &= 7
                if t0 ~= 0 then
                    a0 := st_s
                    movi @a1, mi.MI_NOOP_HDR
                    invoke _rcs_emit_dw
                end

                // Barrier + MMIO doorbell write to RCS_RING_TAIL (0x2030)
                a0 := st_s
                invoke _op_barrier

                a0 := st_s
                movi @a1, RCS_RING_TAIL
                a2:32 = mem32[st_s + IntelState.rcs_tail]
                invoke _op_wr32

                mem64[st_s + IntelState.rcs_fence_seq] = fseq_s
                t0 = mem64[st_s + IntelState.rcs_submits]
                t0 += 1
                mem64[st_s + IntelState.rcs_submits] = t0

                t0 = mem64[stack + frame.out_fp]
                if t0 ~= 0 then
                    mem64[t0] = fseq_s
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // rcs_wait_fence(state*, target_fence: u64, max_polls: u32) -> (ret0=completed_fence, ret1=err)
    // Bounded tickless wait on driver-owned HWSP fence with hang detection (never wedges Port/RHO1!).
    align 4
    rcs_wait_fence:
        do
            let st_s @ abi.s0, tgt_s @ abi.s1, polls_s @ abi.s2, hva_s @ abi.s3, comp_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            if a0 == 0 then
                r0 = 0
                r1 = err.ERR_INVAL
                ret
            end
            if a1 == 0 then
                r0 = 0
                r1 = err.ERR_INVAL
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                st_s := a0
                tgt_s := a1
                polls_s:32 := a2:32
                if polls_s == 0 then
                    polls_s = RCS_FENCE_MAX_POLLS
                end
                movi @t0, RCS_FENCE_MAX_POLLS * 4
                if polls_s >u t0 then
                    polls_s := t0
                end

                t0:32 = mem32[st_s + IntelState.rcs_ready]
                if t0 == 0 then
                    r0 = 0
                    r1 = err.ERR_UNSUPPORTED
                    goto .done
                end
                hva_s = mem64[st_s + IntelState.rcs_hwsp_va]
                if hva_s == 0 then
                    r0 = 0
                    r1 = err.ERR_UNSUPPORTED
                    goto .done
                end

                comp_s = 0
                while polls_s ~= 0 do
                    a0 := st_s
                    invoke _op_barrier

                    // Read RCS_RING_HEAD (0x2034) to observe hardware progress
                    a0 := st_s
                    movi @a1, RCS_RING_HEAD
                    invoke _op_rd32

                    comp_s = mem64[hva_s]
                    if comp_s >=u tgt_s then
                        r0 := comp_s
                        r1 = err.OK
                        goto .done
                    end

                    polls_s -= 1
                    if polls_s ~= 0 then
                        a0 := st_s
                        movi @a1, RCS_FENCE_POLL_NS
                        invoke _op_sleep
                    end
                end

                r0 := comp_s
                r1 = err.ERR_TIMED_OUT
            .done:
            end
            ret
        end

end
