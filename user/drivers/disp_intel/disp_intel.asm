// user/drivers/disp_intel/disp_intel.asm — Standalone Dual-Arch Bare-Metal Intel Display Microdriver
// Supports Intel Gen9 (Skylake–Comet Lake / Apollo / Gemini Lake), Gen11 (Ice Lake),
// Gen12 (Tiger / Rocket / Alder / Raptor Lake), and Xe (Arc Alchemist / Meteor / Lunar / Arrow Lake).
//
// Claims PCI Class 0x03 Vendor 0x8086 on Slot 3 (H_DRV_PCI), maps the first 2 MiB of BAR0
// (GTTMMADR) via `drv.pci_map_bar_range` without disturbing UEFI GOP's live PLL/pipe/link training,
// discovers active GOP pipe/plane state, probes EDID (DP AUX + GMBUS) + DPCD, serves `DSP1`
// (`INFO`, `GET_EDID`, `FLIP`) over Slot 4 (H_DRV_CLIENT), and supports flicker-free `RHO1`
// live handover over Slot 5 (H_DRV_HANDOVER) with 0% idle CPU (`SYS_PORT_WAIT`).
//
// 100% PIC, 0 RWX, --no-simd, --contracts proven on sysv_x64 & aapcs64.

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/dev_types.asm" as devt
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/abi/pci.asm" as pci
import "std/mem.asm" as mem
import "std/hash/crc32c.asm" as crc32c
import "std/display/edid.asm" as edid
import "std/display/dpcd.asm" as dpcd
import "user/lib/system_calls.asm" as usys
import "user/lib/handover.asm" as handover
import "user/lib/driver.asm" as drv
import "user/lib/gfx/math.asm" as math
import "user/lib/gfx/gpu_submit.asm" as gcmd
import "user/drivers/disp_intel/disp_intel_core.asm" as intel

if_arch x86
    bits 64
end

export _start

// ============================================================================
// DSP1 Display Microdriver Wire Protocol (layout=c, Compile-Time Size Proofs)
// ============================================================================

DRV_DSP_MAGIC           = 0x31505344            // "DSP1" LE
DRV_DSP_OP_INFO         = 1
DRV_DSP_OP_GET_EDID     = 2
DRV_DSP_OP_FLIP         = 3
DRV_DSP_OP_DPMS         = 4
DRV_DSP_OP_BACKLIGHT    = 5
DRV_DSP_OP_IMPORT_SURFACE  = 6
DRV_DSP_OP_RELEASE_SURFACE = 7
DRV_DSP_OP_SET_CURSOR      = 8
DRV_DSP_OP_MOVE_CURSOR     = 9
DRV_DSP_OP_SET_NIGHT_LIGHT = 10
DRV_DSP_OP_SUBMIT_GPU      = 11
DRV_DSP_OP_WAIT_FENCE      = 12
DRV_DSP_OP_QUERY_GPU       = 13

// DrvDspReq.flags bits
DSP_FLIP_F_SURFACE_ID   = 1 << 0                // FLIP: param is surface_id (syncs DmaBuf before PLANE_SURF!)
DSP_CUR_F_ENABLE        = 1 << 0                // SET_CURSOR: 1=enable 64x64 ARGB cursor, 0=hide
DSP_CUR_F_RAW_GGTT      = 1 << 1                // SET_CURSOR: param is raw 4 KiB-aligned GGTT addr
DSP_NL_F_SCALES_Q8      = 1 << 0                // SET_NIGHT_LIGHT: param=(b_q8<<16)|g_q8 instead of strength 0..100

DSP_MSG_MAX             = 512
MAX_SURFACES            = 32
SG_MAX_ENTRIES          = 16384                 // covers up to 64 MiB even at 100% 4 KiB fragmentation
MAX_IMPORT_BYTES        = 0x10000000            // 256 MiB max imported surface size

struct SurfaceEntry, layout=c
    vmo_h:       u64                            // +0x00 imported VmObj handle
    dmabuf_h:    u64                            // +0x08 pinned DmaBuf handle
    size_bytes:  u64                            // +0x10 page-aligned surface size in bytes
    surface_id:  u32                            // +0x18 1-based surface ID (0 = free slot)
    ggtt_addr:   u32                            // +0x1C 4 KiB-aligned GGTT base address
    num_pages:   u32                            // +0x20 number of 4 KiB pages bound
    _pad:        u32                            // +0x24
end
assert SurfaceEntry.SIZE == 40

struct DrvDspReq, layout=c
    magic:      u32                             // +0x00 DRV_DSP_MAGIC ("DSP1")
    op:         u16                             // +0x04 DRV_DSP_OP_*
    flags:      u16                             // +0x06 reserved (0)
    param:      u64                             // +0x08 FLIP: GGTT addr; DPMS: 0|1; BACKLIGHT: 0..100 or 0xFFFFFFFF
    seq:        u64                             // +0x10 caller sequence number
end
assert DrvDspReq.SIZE == 24

struct DrvDspResp, layout=c
    magic:        u32                           // +0x00 DRV_DSP_MAGIC ("DSP1")
    status:       i32                           // +0x04 err.OK or negative error
    width:        u32                           // +0x08 active GOP pipe width
    height:       u32                           // +0x0C active GOP pipe height
    stride_bytes: u32                           // +0x10 active primary plane stride in bytes
    surf_addr:    u32                           // +0x14 current live 4 KiB-aligned GGTT surface addr
    frame_count:  u32                           // +0x18 last observed PIPE_FRMCOUNT_G4X
    gen_pipe:     u32                           // +0x1C (gen << 16) | (pipe_active << 8) | active_pipe
    refresh_mhz:  u32                           // +0x20 preferred EDID refresh rate in mHz (0 if none)
    edid_bytes:   u32                           // +0x24 EDID bytes (for GET_EDID: trailing payload bytes)
    epoch:        u32                           // +0x28 RHO1 handover epoch
    vendor_dev:   u32                           // +0x2C (vendor_id << 16) | device_id
    seq:          u64                           // +0x30 echoed caller sequence number
    param0:       u32                           // +0x38 BACKLIGHT: current pct (0..100); DPMS: 1=ON / 0=OFF
    param1:       u32                           // +0x3C BACKLIGHT: bl_kind (0=NONE, 1=DPCD, 2=GEN9_PACKED, 3=SPLIT_32)
end
assert DrvDspResp.SIZE == 64

// ============================================================================
// Driver BSS State (Zero-Initialized RW)
// ============================================================================

region bss, write, nobits, align=16
    g_port_h:       reserve u64
    g_sleep_port:   reserve u64
    g_has_ho:       reserve u64
    g_epoch:        reserve u64
    g_reqs:         reserve u64
    g_bar_va:       reserve u64
    g_bar_vmo:      reserve u64
    g_ggtt_va:      reserve u64
    g_ggtt_vmo:     reserve u64
    g_next_surf_id: reserve u64
    g_cur_vmo:      reserve u64
    g_cur_dma:      reserve u64
    g_cur_va:       reserve u64
    g_cur_ggtt:     reserve u64
    g_rcs_ring_vmo: reserve u64
    g_rcs_ring_dma: reserve u64
    g_rcs_ring_va:  reserve u64
    g_rcs_ring_ggtt: reserve u64
    g_rcs_hwsp_vmo: reserve u64
    g_rcs_hwsp_dma: reserve u64
    g_rcs_hwsp_va:  reserve u64
    g_rcs_hwsp_ggtt: reserve u64
    g_ops:          reserve u8[intel.IntelOps.SIZE]
    g_intel:        reserve u8[intel.IntelState.SIZE]
    g_ev:           reserve u8[ipc.PortEvent.SIZE]
    g_req_buf:      reserve u8[DSP_MSG_MAX]
    g_resp_buf:     reserve u8[DSP_MSG_MAX]
    g_req_h:        reserve u64[4]
    g_ho_msg:       reserve u8[handover.HandoverControlMsg.SIZE]
    g_ho_h:         reserve u64[8]
    g_surfaces:     reserve u8[SurfaceEntry.SIZE * MAX_SURFACES]
    g_sg_buf:       reserve u8[devt.DmaSgEntry.SIZE * SG_MAX_ENTRIES]
    g_gpu_cmd_scratch: reserve u8[gcmd.GPU_CMD_MAX_BYTES]
end

// ============================================================================
// Machine-Checked Contracts
// ============================================================================

contract bm_read32
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

contract bm_write32
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

contract bm_sleep_ns
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract bm_barrier
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 32
    stack_net 0
end

contract init_ops_table
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract hw_init
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 960
    stack_net 0
end

contract bind_active
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract unbind_active
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract send_handover
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract find_surface
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract op_import_surface
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract op_release_surface
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract release_all_surfaces
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 640
    stack_net 0
end

contract op_set_cursor
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 768
    stack_net 0
end

contract lookup_surface_cb
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract ensure_rcs_ready
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract op_submit_gpu
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 1280
    stack_net 0
end

contract handle_client
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 1536
    stack_net 0
end

contract handle_handover
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 1088
    stack_net 0
end

contract wait_activate
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 1088
    stack_net 0
end

contract _start
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1664
    stack_net 0
end

// ============================================================================
// Read-Only Data
// ============================================================================

region rodata, alloc, align=8
    emit edid.rodata
    emit crc32c.rodata
    emit math.rodata
end

// ============================================================================
// Executable Code
// ============================================================================

region text, exec, align=16

    // ========================================================================
    // Bare-Metal Bounds-Checked MMIO & Tickless Sleep Callbacks
    // ========================================================================

    align 4
    bm_read32:
        do
            let a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            // Bounds-check 32-bit aligned offset within the mapped 2 MiB GTTMMADR window
            t0 := a1
            t0 &= 3
            if t0 ~= 0 then
                movi @r0, 0xffffffff
                ret
            end
            movi @t0, intel.GTTMMADR_MAP_BYTES - 4
            if a1 >u t0 then
                movi @r0, 0xffffffff
                ret
            end
            frame save abi.lr, align 16
                addr @t0, g_bar_va
                t0 = mem64[t0]
                if t0 == 0 then
                    movi @r0, 0xffffffff
                else
                    t0 += a1
                    invoke drv.mmio_barrier
                    r0:32 = mem32[t0]
                    invoke drv.mmio_barrier
                end
            end
            ret
        end

    align 4
    bm_write32:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, t0 @ abi.t0
            t0 := a1
            t0 &= 3
            if t0 ~= 0 then
                ret
            end
            movi @t0, intel.GTTMMADR_MAP_BYTES - 4
            if a1 >u t0 then
                ret
            end
            frame save abi.lr, align 16
                addr @t0, g_bar_va
                t0 = mem64[t0]
                if t0 ~= 0 then
                    t0 += a1
                    invoke drv.mmio_barrier
                    mem32[t0] = a2:32
                    invoke drv.mmio_barrier
                end
            end
            ret
        end

    // bm_sleep_ns(arg0=io_ctx, arg1=delta_ns) — 0%-CPU bounded tickless Port sleep
    align 4
    bm_sleep_ns:
        do
            let dt_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, locals(ev: u8[ipc.PortEvent.SIZE]), align 16
                dt_s := a1
                a0 = sc.SYS_CLOCK_MONOTONIC
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                a4 := r0
                a4 += dt_s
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

    align 4
    bm_barrier:
        do
            frame save abi.lr, align 16
                invoke drv.mmio_barrier
            end
            ret
        end

    // init_ops_table() — populates PIC IntelOps vtable at runtime (0 relocations in rodata)
    align 4
    init_ops_table:
        do
            let ops @ abi.t0, fn_p @ abi.t1
            addr @ops, g_ops
            addr @fn_p, bm_read32
            mem64[ops + intel.IntelOps.read32] = fn_p
            addr @fn_p, bm_write32
            mem64[ops + intel.IntelOps.write32] = fn_p
            addr @fn_p, bm_sleep_ns
            mem64[ops + intel.IntelOps.sleep_ns] = fn_p
            addr @fn_p, bm_barrier
            mem64[ops + intel.IntelOps.barrier] = fn_p
            ret
        end

    // ========================================================================
    // Hardware Discovery (Zero-Modeset UEFI GOP Handoff)
    // ========================================================================

    // hw_init() -> ret0=err
    // Claims PCI Class 0x03 Vendor 0x8086, maps BAR0 GTTMMADR [0..2 MiB) via pci_map_bar_range,
    // discovers active UEFI GOP pipe/plane without disturbing PLLs or link training, and probes EDID.
    align 4
    hw_init:
        do
            let ven_s @ abi.s0, dev_s @ abi.s1, gen_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                // 1. Verify PCI Vendor 0x8086 + supported Intel display generation
                movi @a0, drv.H_DRV_PCI
                a1 = pci.CFG_VENDOR_ID
                invoke drv.pci_cfg_read32
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                ven_s := r0
                ven_s &= 0xffff
                dev_s := r0
                dev_s >>= 16
                dev_s &= 0xffff

                // Verify PCI Base Class == 0x03 (Display Controller)
                movi @a0, drv.H_DRV_PCI
                a1 = pci.CFG_REVISION_ID
                invoke drv.pci_cfg_read32
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                a2 := r0
                a2 >>= 24
                a2 &= 0xff

                a0 := ven_s
                a1 := dev_s
                invoke intel.is_supported_device
                if r0 == 0 then
                    r0 = err.ERR_UNSUPPORTED
                    goto .done
                end

                a0 := ven_s
                a1 := dev_s
                invoke intel.classify_device
                gen_s := r0

                // 2. Claim exclusive raw PCIe ownership
                movi @a0, drv.H_DRV_PCI
                invoke drv.pci_claim_raw
                if r0 ~= err.OK then
                    goto .done
                end

                // 3. Ensure PCI MEM_SPACE is enabled without altering GOP/VGA routing
                movi @a0, drv.H_DRV_PCI
                a1 = pci.CFG_COMMAND
                invoke drv.pci_cfg_read32
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                t0 := r0
                t0 &= pci.CMD_MEM_SPACE
                if t0 == 0 then
                    a2 := r0
                    a2 &= 0xffff
                    a2 |= pci.CMD_MEM_SPACE
                    movi @a0, drv.H_DRV_PCI
                    a1 = pci.CFG_COMMAND
                    invoke drv.pci_cfg_write32
                    if r0 ~= err.OK then
                        goto .done
                    end
                end

                // 4. Map first 2 MiB of BAR0 (GTTMMADR) UC via Wave H1 `drv.pci_map_bar_range`
                addr @t0, g_bar_va
                t0 = mem64[t0]
                if t0 == 0 then
                    movi @a0, drv.H_DRV_PCI
                    a1 = 0                      // BAR0 = GTTMMADR
                    a2 = 0                      // UC MMIO
                    a3 = 0                      // offset 0
                    movi @a4, intel.GTTMMADR_MAP_BYTES
                    addr @a5, g_bar_vmo
                    invoke drv.pci_map_bar_range
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    addr @t0, g_bar_va
                    mem64[t0] = r0
                end

                // 4b. Map BAR0 +8 MiB (GGTT PTEs, 8 MiB = 1,048,576 64-bit PTEs covering 4 GiB aperture)
                // Try WC (flags=1) first, fall back to UC (flags=0); gracefully skip if BAR0 < 16 MiB!
                addr @t0, g_ggtt_va
                t0 = mem64[t0]
                if t0 == 0 then
                    movi @a0, drv.H_DRV_PCI
                    a1 = 0                      // BAR0 = GTTMMADR
                    a2 = 1                      // WC_HINT
                    movi @a3, intel.GGTT_BAR_OFFSET
                    movi @a4, intel.GGTT_BAR_BYTES
                    addr @a5, g_ggtt_vmo
                    invoke drv.pci_map_bar_range
                    if r1 ~= err.OK then
                        movi @a0, drv.H_DRV_PCI
                        a1 = 0
                        a2 = 0                  // UC fallback
                        movi @a3, intel.GGTT_BAR_OFFSET
                        movi @a4, intel.GGTT_BAR_BYTES
                        addr @a5, g_ggtt_vmo
                        invoke drv.pci_map_bar_range
                    end
                    if r1 == err.OK then
                        addr @t0, g_ggtt_va
                        mem64[t0] = r0
                    end
                end

                // 5. Populate IntelOps + IntelState & run zero-modeset GOP pipe + EDID discovery
                invoke init_ops_table
                addr @a0, g_intel
                movi @a1, intel.IntelState.SIZE
                invoke mem.zero

                addr @t0, g_intel
                addr @t1, g_ops
                mem64[t0 + intel.IntelState.ops] = t1
                a0 = 0
                mem64[t0 + intel.IntelState.io_ctx] = a0
                mem16[t0 + intel.IntelState.vendor_id] = ven_s
                mem16[t0 + intel.IntelState.device_id] = dev_s
                mem32[t0 + intel.IntelState.gen] = gen_s:32

                // Wire GGTT PTE table into IntelState if mapped
                addr @t1, g_ggtt_va
                a0 = mem64[t1]
                if a0 ~= 0 then
                    mem64[t0 + intel.IntelState.ggtt_va] = a0
                    movi @a1, intel.GGTT_PTE_COUNT
                    mem32[t0 + intel.IntelState.ggtt_pte_count] = a1:32
                end

                // Probe live GOP pipe & primary plane (non-destructive; never resets PLLs!)
                addr @a0, g_intel
                invoke intel.discover_gop_pipe

                // Harvest EDID + DPCD via DP AUX / GMBUS (non-fatal if display has no DDC/AUX)
                addr @a0, g_intel
                invoke intel.probe_edid

                // Auto-probe laptop backlight backend (eDP AUX DPCD or Gen9/Gen11+ PCH PWM; non-fatal)
                addr @a0, g_intel
                invoke intel.probe_backlight

                r0 = err.OK
            .done:
            end
            ret
        end

    // ========================================================================
    // Port Event Binding, DSP1 Server & Flicker-Free RHO1 Live Handover
    // ========================================================================

    align 4
    bind_active:
        do
            let pt_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, t0 @ abi.t0
            frame save abi.lr, abi.s0, align 16
                addr @t0, g_port_h
                pt_s = mem64[t0]

                a0 := pt_s
                movi @a1, drv.H_DRV_CLIENT
                a2 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a3 = drv.DRV_KEY_CLIENT
                a4 = 0
                invoke drv.port_bind_sig
            end
            ret
        end

    align 4
    unbind_active:
        do
            let pt_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, t0 @ abi.t0
            frame save abi.lr, abi.s0, align 16
                addr @t0, g_port_h
                pt_s = mem64[t0]

                a0 := pt_s
                movi @a1, drv.H_DRV_CLIENT
                a2 = 0
                a3 = drv.DRV_KEY_CLIENT
                a4 = ipc.PORT_BIND_UNBIND
                invoke drv.port_bind_sig
            end
            ret
        end

    // send_handover(arg0=op, arg1=epoch, arg2=aux, arg3=opt_vmo_h) -> ret0=err
    align 4
    send_handover:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, locals(msg: u8[handover.HandoverControlMsg.SIZE], gr: u8[st.HandleGrant.SIZE]), align 16
                addr_stack @t0, frame.msg
                movi @t1, handover.HANDOVER_MAGIC
                mem32[t0 + handover.HandoverControlMsg.magic] = t1:32
                t1 = handover.HANDOVER_VER_MAJOR
                mem16[t0 + handover.HandoverControlMsg.ver_major] = t1
                t1 = handover.HANDOVER_VER_MINOR
                mem16[t0 + handover.HandoverControlMsg.ver_minor] = t1
                mem32[t0 + handover.HandoverControlMsg.op] = a0:32
                t1 = 0
                mem32[t0 + handover.HandoverControlMsg.flags] = t1:32
                mem64[t0 + handover.HandoverControlMsg.epoch] = a1
                mem64[t0 + handover.HandoverControlMsg.aux] = a2

                if a3 ~= 0 then
                    addr_stack @t1, frame.gr
                    mem64[t1 + st.HandleGrant.src_handle] = a3
                    a0 = 0
                    mem32[t1 + st.HandleGrant.dst_slot] = a0:32
                    movi @a0, typ.RIGHT_ALL
                    mem32[t1 + st.HandleGrant.rights_mask] = a0:32
                    a0 = st.GRANT_MOVE
                    mem32[t1 + st.HandleGrant.flags] = a0:32
                    a0 = 0
                    mem32[t1 + st.HandleGrant.pad] = a0:32

                    movi @a0, drv.H_DRV_HANDOVER
                    a1 := t0
                    a2 = handover.HandoverControlMsg.SIZE
                    a3 := t1
                    a4 = 1
                else
                    movi @a0, drv.H_DRV_HANDOVER
                    a1 := t0
                    a2 = handover.HandoverControlMsg.SIZE
                    a3 = 0
                    a4 = 0
                end
                invoke drv.chan_send_msg
            end
            ret
        end

    // ========================================================================
    // G2A: Zero-Copy DmaBuf Surface Import / Release & Hardware Cursor Helpers
    // ========================================================================

    // find_surface(arg0=surface_id) -> ret0=SurfaceEntry* (0 if not found)
    align 4
    find_surface:
        do
            let sid @ abi.arg0, idx @ abi.arg1, ent @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0

            if sid == 0 then
                r0 = 0
                ret
            end
            addr @ent, g_surfaces
            idx = 0
            while idx <u MAX_SURFACES do
                t0:32 = mem32[ent + SurfaceEntry.surface_id]
                if t0 == sid then
                    r0 := ent
                    ret
                end
                ent += SurfaceEntry.SIZE
                idx += 1
            end
            r0 = 0
            ret
        end

    // op_import_surface(arg0=vmo_h, arg1=size_bytes, arg2=out_id_p, arg3=out_ggtt_p) -> ret0=err
    // Pins transferred VmObj as DmaBuf, walks DEV_OP_DMABUF_GET_SG, allocates GGTT range above GOP,
    // binds 64-bit GGTT PTEs, and records (surface_id, dmabuf_h, ggtt_addr, num_pages).
    // Takes ownership of vmo_h (closes it on error; retains until RELEASE_SURFACE on success).
    align 4
    op_import_surface:
        do
            let vmo_s @ abi.s0, sz_s @ abi.s1, dma_s @ abi.s2, ggtt_s @ abi.s3, slot_s @ abi.s4
            let pages_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(oid_p: u64, ogg_p: u64, err_s: u64), align 16
                vmo_s := a0
                sz_s := a1
                mem64[stack + frame.oid_p] = a2
                mem64[stack + frame.ogg_p] = a3
                dma_s = 0
                ggtt_s = 0

                if vmo_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if sz_s == 0 then
                    t0 = err.ERR_INVAL
                    mem64[stack + frame.err_s] = t0
                    goto .unwind
                end

                // Page-round size_bytes & enforce MAX_IMPORT_BYTES sanity ceiling
                movi @t0, typ.PAGE_OFFSET_MASK
                sz_s += t0
                movi @t0, typ.PAGE_MASK
                sz_s &= t0
                if sz_s == 0 then
                    t0 = err.ERR_RANGE
                    mem64[stack + frame.err_s] = t0
                    goto .unwind
                end
                movi @t0, MAX_IMPORT_BYTES
                if sz_s >u t0 then
                    t0 = err.ERR_RANGE
                    mem64[stack + frame.err_s] = t0
                    goto .unwind
                end
                pages_s := sz_s
                pages_s >>= 12

                // Verify GGTT aperture is mapped
                addr @t0, g_ggtt_va
                t0 = mem64[t0]
                if t0 == 0 then
                    t0 = err.ERR_UNSUPPORTED
                    mem64[stack + frame.err_s] = t0
                    goto .unwind
                end

                // Find free SurfaceEntry slot
                slot_s = 0
                addr @t0, g_surfaces
                a0 = 0
                while a0 <u MAX_SURFACES do
                    t1:32 = mem32[t0 + SurfaceEntry.surface_id]
                    if t1 == 0 then
                        slot_s := t0
                        break
                    end
                    t0 += SurfaceEntry.SIZE
                    a0 += 1
                end
                if slot_s == 0 then
                    t0 = err.ERR_OOM
                    mem64[stack + frame.err_s] = t0
                    goto .unwind
                end

                // 1. Pin VmObj via SYS_DMABUF_CREATE(vmo_h, 0, size_bytes, DMA_DIR_TO_DEV, H_DRV_PCI)
                a0 = sc.SYS_DMABUF_CREATE
                a1 := vmo_s
                a2 = 0
                a3 := sz_s
                a4 = devt.DMA_DIR_TO_DEV
                movi @a5, drv.H_DRV_PCI
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    mem64[stack + frame.err_s] = r1
                    goto .unwind
                end
                dma_s := r0

                // 2. Walk scatter-gather IOVA runs via DEV_OP_DMABUF_GET_SG
                movi @a0, drv.H_DRV_PCI
                a1 := dma_s
                addr @a2, g_sg_buf
                movi @a3, SG_MAX_ENTRIES
                invoke drv.dmabuf_get_sg
                if r1 ~= err.OK then
                    mem64[stack + frame.err_s] = r1
                    goto .unwind
                end
                if r0 == 0 then
                    t0 = err.ERR_IO
                    mem64[stack + frame.err_s] = t0
                    goto .unwind
                end
                mem64[stack + frame.err_s] = r0     // temporarily save sg_count

                // 3. Allocate contiguous GGTT aperture range strictly above UEFI GOP
                addr @a0, g_intel
                a1 := pages_s
                invoke intel.ggtt_alloc
                if r1 ~= err.OK then
                    mem64[stack + frame.err_s] = r1
                    goto .unwind
                end
                ggtt_s := r0

                // 4. Write 64-bit GGTT PTEs & flush WC posted writes
                a3 = mem64[stack + frame.err_s]     // sg_count
                addr @a0, g_intel
                a1 := ggtt_s
                addr @a2, g_sg_buf
                invoke intel.ggtt_bind_sg
                if r1 ~= err.OK then
                    mem64[stack + frame.err_s] = r1
                    goto .unwind_ggtt
                end

                // 5. Assign monotonically increasing non-zero 32-bit surface_id
                addr @t0, g_next_surf_id
                t1 = mem64[t0]
                t1 += 1
                movi @a0, 0xffffffff
                t1 &= a0
                if t1 == 0 then
                    t1 = 1
                end
                mem64[t0] = t1

                mem64[slot_s + SurfaceEntry.vmo_h] = vmo_s
                mem64[slot_s + SurfaceEntry.dmabuf_h] = dma_s
                mem64[slot_s + SurfaceEntry.size_bytes] = sz_s
                mem32[slot_s + SurfaceEntry.surface_id] = t1:32
                mem32[slot_s + SurfaceEntry.ggtt_addr] = ggtt_s:32
                mem32[slot_s + SurfaceEntry.num_pages] = pages_s:32

                t0 = mem64[stack + frame.oid_p]
                if t0 ~= 0 then
                    mem32[t0] = t1:32
                end
                t0 = mem64[stack + frame.ogg_p]
                if t0 ~= 0 then
                    mem32[t0] = ggtt_s:32
                end
                r0 = err.OK
                goto .done

            .unwind_ggtt:
                addr @a0, g_intel
                a1 := ggtt_s
                a2 := pages_s
                invoke intel.ggtt_unbind
            .unwind:
                if dma_s ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := dma_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if vmo_s ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                r0 = mem64[stack + frame.err_s]
            .done:
            end
            ret
        end

    // op_release_surface(arg0=surface_id) -> ret0=err
    // Drains any in-flight RCS0 GPU fence, unbinds GGTT PTEs (zero + readback flush + barrier),
    // frees GGTT range, and closes DmaBuf & VmObj (zero physical DMA UAF!).
    align 4
    op_release_surface:
        do
            let ent_s @ abi.s0, dma_s @ abi.s1, vmo_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                invoke find_surface
                if r0 == 0 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end
                ent_s := r0
                dma_s = mem64[ent_s + SurfaceEntry.dmabuf_h]
                vmo_s = mem64[ent_s + SurfaceEntry.vmo_h]

                // 0. Drain any in-flight RCS0 submission BEFORE unbinding GGTT or closing DmaBuf
                addr @t0, g_intel
                t1:32 = mem32[t0 + intel.IntelState.rcs_ready]
                if t1:32 ~= 0 then
                    a1 = mem64[t0 + intel.IntelState.rcs_fence_seq]
                    if a1 ~= 0 then
                        addr @t1, g_rcs_hwsp_dma
                        a0 = mem64[t1]
                        if a0 ~= 0 then
                            a1 = 0
                            movi @a2, intel.RCS_HWSP_BYTES
                            a3 = devt.DMA_SYNC_FOR_CPU
                            invoke drv.dmabuf_sync
                        end
                        addr @a0, g_intel
                        a1 = mem64[a0 + intel.IntelState.rcs_fence_seq]
                        a2 = 200
                        invoke intel.rcs_wait_fence
                    end
                end

                // 1. Unbind GGTT PTEs (zeros PTEs + readback flush + frees GGTT range)
                addr @a0, g_intel
                a1:32 = mem32[ent_s + SurfaceEntry.ggtt_addr]
                a2:32 = mem32[ent_s + SurfaceEntry.num_pages]
                invoke intel.ggtt_unbind

                // 2. Close pinned DmaBuf handle and imported VmObj handle
                if dma_s ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := dma_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if vmo_s ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                // 3. Clear surface table slot
                a0 := ent_s
                a1 = SurfaceEntry.SIZE
                invoke mem.zero
                r0 = err.OK
            .done:
            end
            ret
        end

    // release_all_surfaces() — drains GPU, releases every active SurfaceEntry plus cursor & RCS0
    // GGTT/DmaBuf/VMO allocations before hw_init zeroes g_intel.ggtt_slots on HO_OP_RESUME_LOCAL.
    align 4
    release_all_surfaces:
        do
            let idx_s @ abi.s0, ent_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, align 16
                // 1. Release all imported client surfaces (drains RCS0 fence, unbinds GGTT, closes handles)
                idx_s = 0
                addr @ent_s, g_surfaces
                while idx_s <u MAX_SURFACES do
                    a0:32 = mem32[ent_s + SurfaceEntry.surface_id]
                    if a0:32 ~= 0 then
                        invoke op_release_surface
                    end
                    ent_s += SurfaceEntry.SIZE
                    idx_s += 1
                end

                // 2. Drain any remaining RCS0 fence before tearing down driver-owned ring/HWSP/cursor GGTT
                addr @t0, g_intel
                t1:32 = mem32[t0 + intel.IntelState.rcs_ready]
                if t1:32 ~= 0 then
                    a1 = mem64[t0 + intel.IntelState.rcs_fence_seq]
                    if a1 ~= 0 then
                        addr @a0, g_intel
                        a2 = 200
                        invoke intel.rcs_wait_fence
                    end
                end

                // 3. Unbind & free dedicated cursor GGTT / VA / DmaBuf / VMO
                addr @t0, g_cur_ggtt
                a1 = mem64[t0]
                if a1 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    addr @a0, g_intel
                    a2 = 4
                    invoke intel.ggtt_unbind
                end
                addr @t0, g_cur_va
                a2 = mem64[t0]
                if a2 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, drv.H_DRV_SELF_SPACE
                    movi @a3, intel.CUR_FB_BYTES
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, g_cur_dma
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
                addr @t0, g_cur_vmo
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

                // 4. Unbind & free driver-owned RCS0 ringbuffer & HWSP GGTT / VA / DmaBuf / VMO
                addr @t0, g_rcs_ring_ggtt
                a1 = mem64[t0]
                if a1 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    addr @a0, g_intel
                    a2 = 4
                    invoke intel.ggtt_unbind
                end
                addr @t0, g_rcs_ring_va
                a2 = mem64[t0]
                if a2 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, drv.H_DRV_SELF_SPACE
                    movi @a3, intel.RCS_RING_BYTES
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, g_rcs_ring_dma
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
                addr @t0, g_rcs_ring_vmo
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

                addr @t0, g_rcs_hwsp_ggtt
                a1 = mem64[t0]
                if a1 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    addr @a0, g_intel
                    a2 = 1
                    invoke intel.ggtt_unbind
                end
                addr @t0, g_rcs_hwsp_va
                a2 = mem64[t0]
                if a2 ~= 0 then
                    t1 = 0
                    mem64[t0] = t1
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, drv.H_DRV_SELF_SPACE
                    movi @a3, intel.RCS_HWSP_BYTES
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, g_rcs_hwsp_dma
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
                addr @t0, g_rcs_hwsp_vmo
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
            end
            ret
        end

    // op_set_cursor(arg0=flags, arg1=param, arg2=opt_vmo_h, arg3=out_ggtt_p) -> ret0=err
    // Imports/copies 64x64 ARGB8888 cursor backing into a dedicated GGTT-bound DmaBuf (or uses
    // an imported surface_id / raw GGTT), syncs cache via SYS_DMABUF_SYNC, and programs CUR_CTL + CUR_BASE.
    align 4
    op_set_cursor:
        do
            let flg_s @ abi.s0, par_s @ abi.s1, vmo_s @ abi.s2, cgg_s @ abi.s3, map_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(ogg_p: u64, tmp_iova: u64), align 16
                flg_s := a0
                par_s := a1
                vmo_s := a2
                mem64[stack + frame.ogg_p] = a3
                cgg_s = 0
                map_s = 0

                // Check disable (DSP_CUR_F_ENABLE == 0)
                t0 := flg_s
                t0 &= DSP_CUR_F_ENABLE
                if t0 == 0 then
                    if vmo_s ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := vmo_s
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    addr @a0, g_intel
                    a1 = 0
                    a2 = 0
                    invoke intel.intel_set_cursor
                    t0 = mem64[stack + frame.ogg_p]
                    if t0 ~= 0 then
                        a1 = 0
                        mem32[t0] = a1:32
                    end
                    goto .done
                end

                // Case A: Raw GGTT address mode
                t0 := flg_s
                t0 &= DSP_CUR_F_RAW_GGTT
                if t0 ~= 0 then
                    if vmo_s ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := vmo_s
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    cgg_s := par_s
                    goto .enable_hw
                end

                // Case B: Transferred VmObj containing 64x64 ARGB8888 (16 KiB) cursor pixels
                if vmo_s ~= 0 then
                    // Lazily allocate dedicated 16 KiB GGTT-bound DmaBuf for cursor backing
                    addr @t0, g_cur_ggtt
                    cgg_s = mem64[t0]
                    if cgg_s == 0 then
                        addr @t0, g_ggtt_va
                        t0 = mem64[t0]
                        if t0 == 0 then
                            r0 = err.ERR_UNSUPPORTED
                            goto .close_vmo
                        end

                        movi @a0, drv.H_DRV_PCI
                        movi @a1, intel.CUR_FB_BYTES
                        a2 = devt.DMA_DIR_TO_DEV
                        addr @a3, g_cur_vmo
                        addr @a4, g_cur_dma
                        addr_stack @a5, frame.tmp_iova
                        invoke drv.dmabuf_alloc
                        if r1 ~= err.OK then
                            r0 := r1
                            goto .close_vmo
                        end
                        addr @t0, g_cur_va
                        mem64[t0] = r0

                        movi @a0, drv.H_DRV_PCI
                        addr @t0, g_cur_dma
                        a1 = mem64[t0]
                        addr @a2, g_sg_buf
                        a3 = 16
                        invoke drv.dmabuf_get_sg
                        if r1 ~= err.OK then
                            r0 := r1
                            goto .close_vmo
                        end
                        mem64[stack + frame.tmp_iova] = r0  // sg_count

                        addr @a0, g_intel
                        a1 = 4                              // 16 KiB = 4 pages
                        invoke intel.ggtt_alloc
                        if r1 ~= err.OK then
                            r0 := r1
                            goto .close_vmo
                        end
                        cgg_s := r0

                        addr @a0, g_intel
                        a1 := cgg_s
                        addr @a2, g_sg_buf
                        a3 = mem64[stack + frame.tmp_iova]
                        invoke intel.ggtt_bind_sg
                        if r1 ~= err.OK then
                            a0 = r1
                            mem64[stack + frame.tmp_iova] = a0
                            addr @a0, g_intel
                            a1 := cgg_s
                            a2 = 4
                            invoke intel.ggtt_unbind
                            r0 = mem64[stack + frame.tmp_iova]
                            goto .close_vmo
                        end
                        addr @t0, g_cur_ggtt
                        mem64[t0] = cgg_s
                    end

                    // Map transferred cursor VmObj RO, copy 16 KiB into g_cur_va, unmap & close
                    movi @a0, drv.H_DRV_SELF_SPACE
                    a1 = 0
                    a2 := vmo_s
                    a3 = 0
                    movi @a4, intel.CUR_FB_BYTES
                    a5 = mm.VM_PROT_READ
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .close_vmo
                    end
                    map_s := r0

                    addr @t0, g_cur_va
                    a0 = mem64[t0]
                    a1 := map_s
                    movi @a2, intel.CUR_FB_BYTES
                    invoke mem.copy

                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, drv.H_DRV_SELF_SPACE
                    a2 := map_s
                    movi @a3, intel.CUR_FB_BYTES
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    vmo_s = 0

                    // Sync cursor backing cachelines to PoC before Display Engine reads them!
                    addr @t0, g_cur_dma
                    a0 = mem64[t0]
                    a1 = 0
                    movi @a2, intel.CUR_FB_BYTES
                    a3 = devt.DMA_SYNC_FOR_DEV
                    invoke drv.dmabuf_sync
                    goto .enable_hw
                end

                // Case C: Imported surface_id in param
                if par_s ~= 0 then
                    a0 := par_s
                    invoke find_surface
                    if r0 == 0 then
                        r0 = err.ERR_NOT_FOUND
                        goto .done
                    end
                    map_s := r0
                    cgg_s:32 = mem32[map_s + SurfaceEntry.ggtt_addr]
                    a0 = mem64[map_s + SurfaceEntry.dmabuf_h]
                    a1 = 0
                    a2 = mem64[map_s + SurfaceEntry.size_bytes]
                    a3 = devt.DMA_SYNC_FOR_DEV
                    invoke drv.dmabuf_sync
                    goto .enable_hw
                end

                // Case D: Re-enable existing dedicated cursor buffer
                addr @t0, g_cur_ggtt
                cgg_s = mem64[t0]
                if cgg_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                addr @t0, g_cur_dma
                a0 = mem64[t0]
                a1 = 0
                movi @a2, intel.CUR_FB_BYTES
                a3 = devt.DMA_SYNC_FOR_DEV
                invoke drv.dmabuf_sync

            .enable_hw:
                addr @a0, g_intel
                a1 := cgg_s
                a2 = 1
                invoke intel.intel_set_cursor
                if r0 == err.OK then
                    t0 = mem64[stack + frame.ogg_p]
                    if t0 ~= 0 then
                        mem32[t0] = cgg_s:32
                    end
                end
                goto .done

            .close_vmo:
                mem64[stack + frame.tmp_iova] = r0
                if vmo_s ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                r0 = mem64[stack + frame.tmp_iova]
            .done:
            end
            ret
        end

    // ========================================================================
    // Forward+ / Bindless GPU1 Command-Buffer Submission (Zero-Trust, TOCTOU-Proof)
    // ========================================================================

    // lookup_surface_cb(ctx, surface_id) -> (ret0=size_bytes (0 if missing), ret1=ggtt_addr)
    // Used by gcmd.validate_cmd_buf and intel.rcs_submit_gpu1 to strictly isolate client
    // bindless accesses to imported SurfaceEntry entries (never Porygon's scanout/cursor!).
    align 4
    lookup_surface_cb:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, align 16
                a0 := a1
                invoke find_surface
                t0 := r0
                if t0 == 0 then
                    r0 = 0
                    r1 = 0
                else
                    r0 = mem64[t0 + SurfaceEntry.size_bytes]
                    r1:32 = mem32[t0 + SurfaceEntry.ggtt_addr]
                end
            end
            ret
        end

    // ensure_rcs_ready() -> ret0=err
    // Lazily allocates & GGTT-binds driver-owned 16 KiB RCS0 ringbuffer + 4 KiB HWSP and initializes RCS0.
    align 4
    ensure_rcs_ready:
        do
            let rva_s @ abi.s0, rgg_s @ abi.s1, hva_s @ abi.s2, hgg_s @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            addr @t0, g_intel
            t0:32 = mem32[t0 + intel.IntelState.rcs_ready]
            if t0:32 ~= 0 then
                r0 = err.OK
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(tmp_iova: u64, sg_cnt: u64), align 16
                addr @t0, g_ggtt_va
                t0 = mem64[t0]
                if t0 == 0 then
                    r0 = err.ERR_UNSUPPORTED
                    goto .done
                end

                // 1. Allocate 16 KiB driver-owned RCS0 ringbuffer DmaBuf & bind into GGTT
                movi @a0, drv.H_DRV_PCI
                movi @a1, intel.RCS_RING_BYTES
                a2 = devt.DMA_DIR_TO_DEV
                addr @a3, g_rcs_ring_vmo
                addr @a4, g_rcs_ring_dma
                addr_stack @a5, frame.tmp_iova
                invoke drv.dmabuf_alloc
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                rva_s := r0
                addr @t0, g_rcs_ring_va
                mem64[t0] = rva_s

                movi @a0, drv.H_DRV_PCI
                addr @t0, g_rcs_ring_dma
                a1 = mem64[t0]
                addr @a2, g_sg_buf
                a3 = 16
                invoke drv.dmabuf_get_sg
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                mem64[stack + frame.sg_cnt] = r0

                addr @a0, g_intel
                a1 = 4                              // 16 KiB = 4 pages
                invoke intel.ggtt_alloc
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                rgg_s := r0

                addr @a0, g_intel
                a1 := rgg_s
                addr @a2, g_sg_buf
                a3 = mem64[stack + frame.sg_cnt]
                invoke intel.ggtt_bind_sg
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                addr @t0, g_rcs_ring_ggtt
                mem64[t0] = rgg_s

                // 2. Allocate 4 KiB driver-owned Hardware Status Page (bidirectional for GPU write + CPU read)
                movi @a0, drv.H_DRV_PCI
                movi @a1, intel.RCS_HWSP_BYTES
                a2 = devt.DMA_DIR_BIDIR
                addr @a3, g_rcs_hwsp_vmo
                addr @a4, g_rcs_hwsp_dma
                addr_stack @a5, frame.tmp_iova
                invoke drv.dmabuf_alloc
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                hva_s := r0
                addr @t0, g_rcs_hwsp_va
                mem64[t0] = hva_s

                movi @a0, drv.H_DRV_PCI
                addr @t0, g_rcs_hwsp_dma
                a1 = mem64[t0]
                addr @a2, g_sg_buf
                a3 = 16
                invoke drv.dmabuf_get_sg
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                mem64[stack + frame.sg_cnt] = r0

                addr @a0, g_intel
                a1 = 1                              // 4 KiB = 1 page
                invoke intel.ggtt_alloc
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                hgg_s := r0

                addr @a0, g_intel
                a1 := hgg_s
                addr @a2, g_sg_buf
                a3 = mem64[stack + frame.sg_cnt]
                invoke intel.ggtt_bind_sg
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                addr @t0, g_rcs_hwsp_ggtt
                mem64[t0] = hgg_s

                // 3. Program RCS0 ringbuffer MMIO registers
                addr @a0, g_intel
                a1 := rva_s
                a2 := rgg_s
                a3 := hva_s
                a4 := hgg_s
                invoke intel.rcs_init
            .done:
            end
            ret
        end

    // op_submit_gpu(vmo_h, cmd_bytes, out_fence_ptr*) -> ret0=err
    // TOCTOU-proof zero-trust submission:
    //   1. Maps client VMO RO, copies cmd_bytes into driver-private g_gpu_cmd_scratch, unmaps & closes VMO!
    //   2. Validates every GPU1 packet against g_surfaces via lookup_surface_cb BEFORE touching RCS0 ring!
    //   3. Emits RCS0 MI packets, syncs ringbuffer cachelines FOR_DEV, and writes RCS_RING_TAIL!
    align 4
    op_submit_gpu:
        do
            let vmo_s @ abi.s0, len_s @ abi.s1, outf_s @ abi.s2, map_s @ abi.s3, mlen_s @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(err_s: u64), align 16
                vmo_s := a0
                len_s := a1
                outf_s := a2
                map_s = 0
                mlen_s = 0

                if vmo_s == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if len_s <u gcmd.GpuCmdHeader.SIZE then
                    r0 = err.ERR_INVAL
                    goto .close_vmo
                end
                movi @t0, gcmd.GPU_CMD_MAX_BYTES
                if len_s >u t0 then
                    r0 = err.ERR_RANGE
                    goto .close_vmo
                end

                invoke ensure_rcs_ready
                if r0 ~= err.OK then
                    goto .close_vmo
                end

                // Map client VMO RO with page-rounded byte length
                mlen_s := len_s
                mlen_s += typ.PAGE_OFFSET_MASK
                movi @t0, typ.PAGE_MASK
                mlen_s &= t0

                movi @a0, drv.H_DRV_SELF_SPACE
                a1 = 0
                a2 := vmo_s
                a3 = 0
                a4 := mlen_s
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    r0 := r1
                    goto .close_vmo
                end
                map_s := r0

                // Snapshot into driver-private g_gpu_cmd_scratch BEFORE validation (TOCTOU-proof!)
                addr @a0, g_gpu_cmd_scratch
                a1 := map_s
                a2 := len_s
                invoke mem.copy

                // Immediately unmap & close client VMO so client can never mutate scratch!
                a0 = sc.SYS_VM_UNMAP
                movi @a1, drv.H_DRV_SELF_SPACE
                a2 := map_s
                a3 := mlen_s
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5

                a0 = sc.SYS_HANDLE_CLOSE
                a1 := vmo_s
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                vmo_s = 0

                // Validate private scratch & emit real RCS0 MI ring packets + advance RCS_RING_TAIL
                addr @a0, g_intel
                addr @a1, g_gpu_cmd_scratch
                a2 := len_s
                addr @a3, lookup_surface_cb
                a4 = 0
                a5 := outf_s
                invoke intel.rcs_submit_gpu1
                if r0 == err.OK then
                    // Flush RCS0 ringbuffer cachelines to device PoC
                    addr @t0, g_rcs_ring_dma
                    a0 = mem64[t0]
                    if a0 ~= 0 then
                        a1 = 0
                        movi @a2, intel.RCS_RING_BYTES
                        a3 = devt.DMA_SYNC_FOR_DEV
                        invoke drv.dmabuf_sync
                    end
                    r0 = err.OK
                end
                goto .done

            .close_vmo:
                mem64[stack + frame.err_s] = r0
                if vmo_s ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_s
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                r0 = mem64[stack + frame.err_s]
            .done:
            end
            ret
        end

    // handle_client() -> ret0=1 if message handled, 0 if none pending
    // Serves DSP1 protocol: INFO (1), GET_EDID (2), FLIP (3), DPMS (4), BACKLIGHT (5),
    // IMPORT_SURFACE (6), RELEASE_SURFACE (7), SET_CURSOR (8), MOVE_CURSOR (9), SET_NIGHT_LIGHT (10).
    align 4
    handle_client:
        do
            let mlen_s @ abi.s0, op_s @ abi.s1, param_s @ abi.s2, rlen_s @ abi.s3, flags_s @ abi.s4
            let hcnt_s @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(out_id: u64, out_ggtt: u64), align 16
                hcnt_s = 0
                movi @a0, drv.H_DRV_CLIENT
                addr @a1, g_req_buf
                a2 = DSP_MSG_MAX
                addr @a3, g_req_h
                a4 = 4
                invoke drv.chan_recv_msg
                if r1 ~= err.OK then
                    r0 = 0
                    goto .done
                end

                hcnt_s := r0
                hcnt_s >>= 32
                if hcnt_s >u 4 then
                    hcnt_s = 4
                end
                mlen_s := r0
                movi @t1, 0xffffffff
                mlen_s &= t1
                if mlen_s <u DrvDspReq.SIZE then
                    r0 = 1
                    goto .cleanup_handles
                end

                addr @t0, g_req_buf
                t1:32 = mem32[t0 + DrvDspReq.magic]
                movi @a0, DRV_DSP_MAGIC
                if t1:32 ~= a0:32 then
                    r0 = 1
                    goto .cleanup_handles
                end

                op_s = mem16[t0 + DrvDspReq.op]
                flags_s = mem16[t0 + DrvDspReq.flags]
                param_s = mem64[t0 + DrvDspReq.param]
                rlen_s = DrvDspResp.SIZE

                addr @a0, g_resp_buf
                a1 = DrvDspResp.SIZE
                invoke mem.zero

                // Populate standard DSP1 response header fields
                addr @t0, g_resp_buf
                movi @t1, DRV_DSP_MAGIC
                mem32[t0 + DrvDspResp.magic] = t1:32
                addr @t1, g_req_buf
                a0 = mem64[t1 + DrvDspReq.seq]
                mem64[t0 + DrvDspResp.seq] = a0
                addr @t1, g_epoch
                a0 = mem64[t1]
                mem32[t0 + DrvDspResp.epoch] = a0:32

                // Snapshot live IntelState metadata into response
                addr @t1, g_intel
                a0:32 = mem32[t1 + intel.IntelState.width]
                mem32[t0 + DrvDspResp.width] = a0:32
                a0:32 = mem32[t1 + intel.IntelState.height]
                mem32[t0 + DrvDspResp.height] = a0:32
                a0:32 = mem32[t1 + intel.IntelState.stride_bytes]
                mem32[t0 + DrvDspResp.stride_bytes] = a0:32
                a0:32 = mem32[t1 + intel.IntelState.surf_addr]
                mem32[t0 + DrvDspResp.surf_addr] = a0:32
                a0:32 = mem32[t1 + intel.IntelState.frame_count]
                mem32[t0 + DrvDspResp.frame_count] = a0:32

                // Pack gen_pipe = (gen << 16) | (pipe_active << 8) | active_pipe
                a0:32 = mem32[t1 + intel.IntelState.gen]
                a0 <<= 16
                a1:32 = mem32[t1 + intel.IntelState.pipe_active]
                a1 &= 1
                a1 <<= 8
                a0 |= a1
                a1:32 = mem32[t1 + intel.IntelState.active_pipe]
                a1 &= 0xff
                a0 |= a1
                mem32[t0 + DrvDspResp.gen_pipe] = a0:32

                // Pack vendor_dev = (vendor_id << 16) | device_id
                a0 = mem16[t1 + intel.IntelState.vendor_id]
                a0 <<= 16
                a1 = mem16[t1 + intel.IntelState.device_id]
                a0 |= a1
                mem32[t0 + DrvDspResp.vendor_dev] = a0:32

                // Preferred EDID refresh_mhz & raw EDID length
                a0:32 = mem32[t1 + intel.IntelState.has_edid]
                if a0 ~= 0 then
                    a0:32 = mem32[t1 + intel.IntelState.edid_info + edid.EdidInfo.pref_mode + edid.EdidMode.refresh_mhz]
                    mem32[t0 + DrvDspResp.refresh_mhz] = a0:32
                    a0:32 = mem32[t1 + intel.IntelState.edid_len]
                    mem32[t0 + DrvDspResp.edid_bytes] = a0:32
                end

                // Dispatch DSP1 operation
                if op_s == DRV_DSP_OP_INFO then
                    a0 = err.OK
                    mem32[t0 + DrvDspResp.status] = a0:32
                    addr @t1, g_reqs
                    a0 = mem64[t1]
                    a0 += 1
                    mem64[t1] = a0
                elseif op_s == DRV_DSP_OP_GET_EDID then
                    addr @t1, g_intel
                    a0:32 = mem32[t1 + intel.IntelState.has_edid]
                    a2:32 = mem32[t1 + intel.IntelState.edid_len]
                    if a0 == 0 then
                        a0 = err.ERR_NOT_FOUND
                        mem32[t0 + DrvDspResp.status] = a0:32
                        a0 = 0
                        mem32[t0 + DrvDspResp.edid_bytes] = a0:32
                    elseif a2 == 0 then
                        a0 = err.ERR_NOT_FOUND
                        mem32[t0 + DrvDspResp.status] = a0:32
                        a0 = 0
                        mem32[t0 + DrvDspResp.edid_bytes] = a0:32
                    elseif a2 >u 256 then
                        a0 = err.ERR_RANGE
                        mem32[t0 + DrvDspResp.status] = a0:32
                        a0 = 0
                        mem32[t0 + DrvDspResp.edid_bytes] = a0:32
                    else
                        a0 = err.OK
                        mem32[t0 + DrvDspResp.status] = a0:32
                        mem32[t0 + DrvDspResp.edid_bytes] = a2:32
                        rlen_s = DrvDspResp.SIZE
                        rlen_s += a2
                        addr @a0, g_resp_buf
                        a0 += DrvDspResp.SIZE
                        addr @a1, g_intel
                        movi @t0, intel.IntelState.edid_raw
                        a1 += t0
                        invoke mem.copy
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_FLIP then
                    t1 := flags_s
                    t1 &= DSP_FLIP_F_SURFACE_ID
                    if t1 ~= 0 then
                        // Flip imported surface_id: sync DmaBuf cachelines FOR_DEV BEFORE writing PLANE_SURF!
                        a0 := param_s
                        invoke find_surface
                        if r0 == 0 then
                            r0 = err.ERR_NOT_FOUND
                        else
                            t0 := r0
                            mem64[stack + frame.out_id] = t0
                            a0 = mem64[t0 + SurfaceEntry.dmabuf_h]
                            a1 = 0
                            a2 = mem64[t0 + SurfaceEntry.size_bytes]
                            a3 = devt.DMA_SYNC_FOR_DEV
                            invoke drv.dmabuf_sync

                            t1 = mem64[stack + frame.out_id]
                            addr @a0, g_intel
                            a1:32 = mem32[t1 + SurfaceEntry.ggtt_addr]
                            invoke intel.flip_surface
                        end
                    else
                        addr @a0, g_intel
                        a1 := param_s
                        invoke intel.flip_surface
                    end
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r0:32
                    if r0 == err.OK then
                        addr @t1, g_intel
                        a0:32 = mem32[t1 + intel.IntelState.surf_addr]
                        mem32[t0 + DrvDspResp.surf_addr] = a0:32
                        a0:32 = mem32[t1 + intel.IntelState.frame_count]
                        mem32[t0 + DrvDspResp.frame_count] = a0:32
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_DPMS then
                    addr @a0, g_intel
                    a1 := param_s
                    invoke intel.intel_set_dpms
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r0:32
                    if r0 == err.OK then
                        addr @t1, g_intel
                        a0:32 = mem32[t1 + intel.IntelState.dpms_blanked]
                        if a0 == 0 then
                            a0 = 1
                        else
                            a0 = 0
                        end
                        mem32[t0 + DrvDspResp.param0] = a0:32
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_BACKLIGHT then
                    addr @a0, g_intel
                    a1 := param_s
                    invoke intel.intel_set_backlight
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r1:32
                    mem32[t0 + DrvDspResp.param0] = r0:32
                    addr @t1, g_intel
                    a0:32 = mem32[t1 + intel.IntelState.bl_kind]
                    mem32[t0 + DrvDspResp.param1] = a0:32
                    if r1 == err.OK then
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_IMPORT_SURFACE then
                    if hcnt_s == 0 then
                        a0 = err.ERR_INVAL
                        mem32[t0 + DrvDspResp.status] = a0:32
                    else
                        a0 = 0
                        mem64[stack + frame.out_id] = a0
                        mem64[stack + frame.out_ggtt] = a0
                        addr @t1, g_req_h
                        a0 = mem64[t1 + 0]
                        a1 = 0
                        mem64[t1 + 0] = a1          // consume handle[0]
                        a1 := param_s
                        addr_stack @a2, frame.out_id
                        addr_stack @a3, frame.out_ggtt
                        invoke op_import_surface
                        addr @t0, g_resp_buf
                        mem32[t0 + DrvDspResp.status] = r0:32
                        if r0 == err.OK then
                            a0 = mem64[stack + frame.out_id]
                            mem32[t0 + DrvDspResp.param0] = a0:32
                            a0 = mem64[stack + frame.out_ggtt]
                            mem32[t0 + DrvDspResp.param1] = a0:32
                            addr @t1, g_reqs
                            a0 = mem64[t1]
                            a0 += 1
                            mem64[t1] = a0
                        end
                    end
                elseif op_s == DRV_DSP_OP_RELEASE_SURFACE then
                    a0 := param_s
                    invoke op_release_surface
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r0:32
                    mem32[t0 + DrvDspResp.param0] = param_s:32
                    if r0 == err.OK then
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_SET_CURSOR then
                    a0 = 0
                    mem64[stack + frame.out_ggtt] = a0
                    a2 = 0
                    if hcnt_s >=u 1 then
                        addr @t1, g_req_h
                        a2 = mem64[t1 + 0]
                        mem64[t1 + 0] = a0          // consume handle[0]
                    end
                    a0 := flags_s
                    a1 := param_s
                    addr_stack @a3, frame.out_ggtt
                    invoke op_set_cursor
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r0:32
                    if r0 == err.OK then
                        a0 := flags_s
                        a0 &= DSP_CUR_F_ENABLE
                        mem32[t0 + DrvDspResp.param0] = a0:32
                        a0 = mem64[stack + frame.out_ggtt]
                        mem32[t0 + DrvDspResp.param1] = a0:32
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_MOVE_CURSOR then
                    addr @a0, g_intel
                    a1 := param_s
                    movi @t1, 0xffffffff
                    a1 &= t1
                    a2 := param_s
                    a2 >>= 32
                    a2 &= t1
                    invoke intel.intel_move_cursor
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r0:32
                    if r0 == err.OK then
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_SET_NIGHT_LIGHT then
                    t1 := flags_s
                    t1 &= DSP_NL_F_SCALES_Q8
                    if t1 ~= 0 then
                        a1 := param_s
                        a1 &= 0xffff
                        a2 := param_s
                        a2 >>= 16
                        a2 &= 0xffff
                    else
                        // Strength 0..100 -> g_scale_q8 = 256 - (s*64)/100, b_scale_q8 = 256 - (s*144)/100
                        a0 := param_s
                        if a0 >u 100 then
                            a0 = 100
                        end
                        mem64[stack + frame.out_id] = a0
                        a0 <<= 6
                        a1 = 100
                        invoke intel._udiv64
                        a1 = intel.NIGHT_LIGHT_SCALE_ONE
                        a1 -= r0
                        mem64[stack + frame.out_ggtt] = a1

                        a0 = mem64[stack + frame.out_id]
                        t0 = 144
                        a0 *= t0
                        a1 = 100
                        invoke intel._udiv64
                        a2 = intel.NIGHT_LIGHT_SCALE_ONE
                        a2 -= r0
                        a1 = mem64[stack + frame.out_ggtt]
                    end
                    mem64[stack + frame.out_id] = a1
                    mem64[stack + frame.out_ggtt] = a2
                    addr @a0, g_intel
                    invoke intel.intel_set_night_light
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r0:32
                    if r0 == err.OK then
                        a0 = mem64[stack + frame.out_id]
                        mem32[t0 + DrvDspResp.param0] = a0:32
                        a0 = mem64[stack + frame.out_ggtt]
                        mem32[t0 + DrvDspResp.param1] = a0:32
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_SUBMIT_GPU then
                    if hcnt_s == 0 then
                        a0 = err.ERR_INVAL
                        mem32[t0 + DrvDspResp.status] = a0:32
                    else
                        a0 = 0
                        mem64[stack + frame.out_id] = a0
                        addr @t1, g_req_h
                        a0 = mem64[t1 + 0]
                        a1 = 0
                        mem64[t1 + 0] = a1          // consume handle[0]
                        a1 := param_s               // cmd_bytes
                        addr_stack @a2, frame.out_id
                        invoke op_submit_gpu
                        addr @t0, g_resp_buf
                        mem32[t0 + DrvDspResp.status] = r0:32
                        if r0 == err.OK then
                            a0 = mem64[stack + frame.out_id]
                            mem32[t0 + DrvDspResp.param0] = a0:32
                            a0 >>= 32
                            mem32[t0 + DrvDspResp.param1] = a0:32
                            addr @t1, g_reqs
                            a0 = mem64[t1]
                            a0 += 1
                            mem64[t1] = a0
                        end
                    end
                elseif op_s == DRV_DSP_OP_WAIT_FENCE then
                    // Sync driver-owned HWSP FOR_CPU before polling fence completion
                    addr @t1, g_rcs_hwsp_dma
                    a0 = mem64[t1]
                    if a0 ~= 0 then
                        a1 = 0
                        movi @a2, intel.RCS_HWSP_BYTES
                        a3 = devt.DMA_SYNC_FOR_CPU
                        invoke drv.dmabuf_sync
                    end
                    addr @a0, g_intel
                    a1 := param_s                   // target fence_seq
                    a2 = intel.RCS_FENCE_MAX_POLLS  // bounded hang timeout (never wedges Port/RHO1!)
                    invoke intel.rcs_wait_fence
                    addr @t0, g_resp_buf
                    mem32[t0 + DrvDspResp.status] = r1:32
                    mem32[t0 + DrvDspResp.param0] = r0:32
                    a0 := r0
                    a0 >>= 32
                    mem32[t0 + DrvDspResp.param1] = a0:32
                    if r1 == err.OK then
                        addr @t1, g_reqs
                        a0 = mem64[t1]
                        a0 += 1
                        mem64[t1] = a0
                    end
                elseif op_s == DRV_DSP_OP_QUERY_GPU then
                    a0 = err.OK
                    mem32[t0 + DrvDspResp.status] = a0:32
                    a0 = intel.GPU_CAP_FORWARD_PLUS | intel.GPU_CAP_RGBA16F
                    addr @t1, g_ggtt_va
                    a1 = mem64[t1]
                    if a1 ~= 0 then
                        a0 |= intel.GPU_CAP_RCS0
                    end
                    mem32[t0 + DrvDspResp.param0] = a0:32
                    addr @t1, g_intel
                    a0 = mem64[t1 + intel.IntelState.rcs_submits]
                    mem32[t0 + DrvDspResp.param1] = a0:32
                    addr @t1, g_reqs
                    a0 = mem64[t1]
                    a0 += 1
                    mem64[t1] = a0
                else
                    a0 = err.ERR_UNSUPPORTED
                    mem32[t0 + DrvDspResp.status] = a0:32
                end

                movi @a0, drv.H_DRV_CLIENT
                addr @a1, g_resp_buf
                a2 := rlen_s
                a3 = 0
                a4 = 0
                invoke drv.chan_send_msg
                r0 = 1

            .cleanup_handles:
                // Close any unconsumed transferred handles so we never leak handle slots
                if hcnt_s ~= 0 then
                    mem64[stack + frame.out_id] = r0
                    mlen_s = 0
                    while mlen_s <u hcnt_s do
                        addr @t0, g_req_h
                        t1 := mlen_s
                        t1 <<= 3
                        a1 = mem64[t0 + t1]
                        if a1 ~= 0 then
                            a0 = 0
                            mem64[t0 + t1] = a0
                            a0 = sc.SYS_HANDLE_CLOSE
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                        mlen_s += 1
                    end
                    r0 = mem64[stack + frame.out_id]
                end
            .done:
            end
            ret
        end

    // handle_handover() -> ret0=0 none, 1 handled, 2 retire
    // Keeps live display pipe untouched during RHO1 checkpoint for 0-flicker upgrades!
    align 4
    handle_handover:
        do
            let op_s @ abi.s0, ep_s @ abi.s1, aux_s @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                addr @t0, g_has_ho
                t0 = mem64[t0]
                if t0 == 0 then
                    r0 = 0
                    goto .done
                end

                movi @a0, drv.H_DRV_HANDOVER
                addr @a1, g_ho_msg
                a2 = handover.HandoverControlMsg.SIZE
                addr @a3, g_ho_h
                a4 = 8
                invoke drv.chan_recv_msg
                if r1 ~= err.OK then
                    r0 = 0
                    goto .done
                end

                addr @t0, g_ho_msg
                t1:32 = mem32[t0 + handover.HandoverControlMsg.magic]
                movi @a0, handover.HANDOVER_MAGIC
                if t1:32 ~= a0:32 then
                    r0 = 1
                    goto .done
                end

                op_s:32 = mem32[t0 + handover.HandoverControlMsg.op]
                ep_s = mem64[t0 + handover.HandoverControlMsg.epoch]
                aux_s = mem64[t0 + handover.HandoverControlMsg.aux]

                if op_s:32 == handover.HO_OP_PING then
                    a0 = handover.HO_OP_PONG
                    a1 := ep_s
                    a2 := aux_s
                    a3 = 0
                    invoke send_handover
                    r0 = 1
                    goto .done
                end
                if op_s:32 == handover.HO_OP_RETIRE then
                    r0 = 2
                    goto .done
                end
                if op_s:32 ~= handover.HO_OP_PREPARE then
                    r0 = 1
                    goto .done
                end

                // ---- HO_OP_PREPARE: unbind client, leave live scanout active, seal blob ----
                invoke unbind_active

                a0 = handover.HO_SVC_DRV_GPU
                a1 := ep_s
                addr @t0, g_reqs
                a2 = mem64[t0]
                addr @t0, g_intel
                a3:32 = mem32[t0 + intel.IntelState.surf_addr]
                a4:32 = mem32[t0 + intel.IntelState.gen]
                a4 <<= 16
                t1:32 = mem32[t0 + intel.IntelState.active_pipe]
                t1 &= 0xff
                a4 |= t1
                invoke drv.handover_seal_blob
                if r1 ~= err.OK then
                    a2 := r1
                    a0 = handover.HO_OP_CHECKPOINT_FAIL
                    a1 := ep_s
                    a3 = 0
                    invoke send_handover
                    invoke bind_active
                    r0 = 1
                    goto .done
                end

                a3 := r0
                a0 = handover.HO_OP_CHECKPOINT_OK
                a1 := ep_s
                a2 = drv.DRV_HANDOVER_BLOB_BYTES
                invoke send_handover

            .quiesced_wait:
                movi @a0, drv.H_DRV_HANDOVER
                addr @a1, g_ho_msg
                a2 = handover.HandoverControlMsg.SIZE
                addr @a3, g_ho_h
                a4 = 8
                invoke drv.chan_recv_msg
                t0 = err.ERR_PEER_CLOSED
                if r1 == t0 then
                    r0 = 2
                    goto .done
                end
                if r1 ~= err.OK then
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, g_port_h
                    a1 = mem64[t0]
                    addr @a2, g_ev
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    goto .quiesced_wait
                end

                addr @t0, g_ho_msg
                t1:32 = mem32[t0 + handover.HandoverControlMsg.magic]
                movi @a0, handover.HANDOVER_MAGIC
                if t1:32 ~= a0:32 then
                    goto .quiesced_wait
                end

                op_s:32 = mem32[t0 + handover.HandoverControlMsg.op]
                ep_s = mem64[t0 + handover.HandoverControlMsg.epoch]
                aux_s = mem64[t0 + handover.HandoverControlMsg.aux]

                if op_s:32 == handover.HO_OP_PING then
                    a0 = handover.HO_OP_PONG
                    a1 := ep_s
                    a2 := aux_s
                    a3 = 0
                    invoke send_handover
                    goto .quiesced_wait
                end
                if op_s:32 == handover.HO_OP_RETIRE then
                    r0 = 2
                    goto .done
                end
                if op_s:32 == handover.HO_OP_RESUME_LOCAL then
                    // Release all stale surfaces & GGTT-bound allocations before hw_init zeroes g_intel.ggtt_slots
                    invoke release_all_surfaces
                    invoke hw_init
                    if r0 ~= err.OK then
                        a2 := r0
                        a0 = handover.HO_OP_CHECKPOINT_FAIL
                        a1 := ep_s
                        a3 = 0
                        invoke send_handover
                        r0 = 2
                        goto .done
                    end
                    invoke bind_active
                    a0 = handover.HO_OP_READY
                    a1 := ep_s
                    a2 = 0
                    a3 = 0
                    invoke send_handover
                    r0 = 1
                    goto .done
                end
                goto .quiesced_wait
            .done:
            end
            ret
        end

    // wait_activate() -> ret0=err (standby live handover activation path)
    align 4
    wait_activate:
        do
            let ep_s @ abi.s0, hcnt_s @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, locals(pl: u8[drv.DriverHandoverPayload.SIZE]), align 16
            .wait_loop:
                movi @a0, drv.H_DRV_HANDOVER
                addr @a1, g_ho_msg
                a2 = handover.HandoverControlMsg.SIZE
                addr @a3, g_ho_h
                a4 = 8
                invoke drv.chan_recv_msg
                t0 = err.ERR_PEER_CLOSED
                if r1 == t0 then
                    r0 = err.ERR_PEER_CLOSED
                    goto .done
                end
                if r1 ~= err.OK then
                    a0 = sc.SYS_PORT_WAIT
                    addr @t0, g_port_h
                    a1 = mem64[t0]
                    addr @a2, g_ev
                    a3 = 1
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    goto .wait_loop
                end

                hcnt_s := r0
                hcnt_s >>= 32
                addr @t0, g_ho_msg
                t1:32 = mem32[t0 + handover.HandoverControlMsg.magic]
                movi @a0, handover.HANDOVER_MAGIC
                if t1:32 ~= a0:32 then
                    goto .wait_loop
                end

                t1:32 = mem32[t0 + handover.HandoverControlMsg.op]
                ep_s = mem64[t0 + handover.HandoverControlMsg.epoch]
                if t1:32 == handover.HO_OP_PING then
                    a0 = handover.HO_OP_PONG
                    a1 := ep_s
                    a2 = mem64[t0 + handover.HandoverControlMsg.aux]
                    a3 = 0
                    invoke send_handover
                    goto .wait_loop
                end
                if t1:32 ~= handover.HO_OP_ACTIVATE then
                    goto .wait_loop
                end

                if hcnt_s >=u 1 then
                    addr @t0, g_ho_h
                    a0 = mem64[t0]
                    a1 = handover.HO_SVC_DRV_GPU
                    addr_stack @a2, frame.pl
                    invoke drv.handover_read_blob
                    ep_s := r0

                    a0 = sc.SYS_HANDLE_CLOSE
                    addr @t0, g_ho_h
                    a1 = mem64[t0]
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    if ep_s ~= err.OK then
                        a0 = handover.HO_OP_CHECKPOINT_FAIL
                        addr @t0, g_ho_msg
                        a1 = mem64[t0 + handover.HandoverControlMsg.epoch]
                        a2 := ep_s
                        a3 = 0
                        invoke send_handover
                        r0 := ep_s
                        goto .done
                    end
                    addr_stack @t0, frame.pl
                    a0 = mem64[t0 + drv.DriverHandoverPayload.epoch]
                    addr @t1, g_epoch
                    mem64[t1] = a0
                    a0 = mem64[t0 + drv.DriverHandoverPayload.requests_served]
                    addr @t1, g_reqs
                    mem64[t1] = a0
                else
                    addr @t1, g_epoch
                    mem64[t1] = ep_s
                end

                invoke hw_init
                if r0 ~= err.OK then
                    ep_s := r0
                    a0 = handover.HO_OP_CHECKPOINT_FAIL
                    addr @t0, g_epoch
                    a1 = mem64[t0]
                    a2 := ep_s
                    a3 = 0
                    invoke send_handover
                    r0 := ep_s
                    goto .done
                end

                invoke bind_active
                a0 = handover.HO_OP_READY
                addr @t0, g_epoch
                a1 = mem64[t0]
                a2 = 0
                a3 = 0
                invoke send_handover
                r0 = err.OK
            .done:
            end
            ret
        end

    // ========================================================================
    // Entry Point (0% Idle CPU Port-Blocked Event Loop)
    // ========================================================================

    align 4
    _start:
        do
            let mode_s @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, align 16
                mode_s := a0

                a0 = sc.SYS_PORT_CREATE
                movi @a1, drv.H_DRV_SELF_JOB
                a2 = 32
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .exit_err
                end
                addr @t0, g_port_h
                mem64[t0] = r0

                a0 = sc.SYS_PORT_CREATE
                movi @a1, drv.H_DRV_SELF_JOB
                a2 = 4
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .exit_err
                end
                addr @t0, g_sleep_port
                mem64[t0] = r0

                addr @t0, g_port_h
                a0 = mem64[t0]
                movi @a1, drv.H_DRV_HANDOVER
                a2 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a3 = drv.DRV_KEY_HANDOVER
                a4 = 0
                invoke drv.port_bind_sig
                if r0 == err.OK then
                    addr @t0, g_has_ho
                    a0 = 1
                    mem64[t0] = a0
                end

                if mode_s == drv.DRV_ENTRY_STANDBY then
                    invoke wait_activate
                    if r0 ~= err.OK then
                        goto .exit_err
                    end
                else
                    invoke hw_init
                    if r0 ~= err.OK then
                        goto .exit_err
                    end
                    invoke bind_active
                end

            .main_loop:
                invoke handle_handover
                if r0 == 2 then
                    goto .exit_ok
                end
                if r0 == 1 then
                    goto .main_loop
                end

                invoke handle_client
                if r0 ~= 0 then
                    goto .main_loop
                end

                a0 = sc.SYS_PORT_WAIT
                addr @t0, g_port_h
                a1 = mem64[t0]
                addr @a2, g_ev
                a3 = 1
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                goto .main_loop

            .exit_ok:
                a0 = sc.SYS_PROC_EXIT
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                goto .done

            .exit_err:
                a0 = sc.SYS_PROC_EXIT
                a1 = 1
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            .done:
            end
            ret
        end

    emit intel.text
    emit gcmd.text
    emit math.text
    emit edid.text
    emit dpcd.text
    emit drv.text
    emit handover.text
    emit crc32c.text
    emit usys.text
    emit mem.text
end
