// user/drivers/disp_intel/disp_intel_host_test.asm — Deterministic Native Host MMIO Simulator Test
// Exercises the EXACT shared hardware engine (`user/drivers/disp_intel/disp_intel_core.asm`) across:
//   Suite 0: PCI ID classification (Gen9 Skylake/Kaby/Coffee/Comet/Apollo/Gemini, Gen11 Ice Lake,
//            Gen12 Tiger/Rocket/Alder/Raptor, Xe Alchemist/Meteor/Lunar/Arrow, + non-Intel/class rejections)
//   Suite 1: Intel Gen9 (Skylake 0x1912) GOP Pipe A discovery (2560x1600, stride 10240) & atomic VBlank page-flip
//   Suite 2: Intel Gen12 (Alder Lake 0x46A6) Pipe B flip + GMBUS I2C EDID read (0x50, NAK recovery, "RUBY-GMBUS")
//   Suite 3: Intel Xe (Meteor Lake 0x7D55) Pipe C flip + DP AUX I2C-over-AUX EDID (DEFER retries, "RUBY-DPAUX")
//            + DPCD native read (DP 1.4 HBR3 4-lane, 8.1 Gbps) parsed via std/display/edid.asm & std/display/dpcd.asm
//
// Cross-OS standalone executable (zero libc, zero linker):
//   macOS ARM64 (`darwin_a64`): std/macho64_exe.asm (`hdr_minimal_bss` with S_ZEROFILL __DATA,__bss)
//   Linux x86-64 / ARM64 (`sysv_x64`, `aapcs64`): std/elf64_exe.asm (`wx`)

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
    import "std/abi/darwin.asm" as dsys
else
    org 0x400000
    import "std/elf64_exe.asm" as elf_exe
end

import "l0/errors.asm" as err
import "l0/dev_types.asm" as devt
import "std/abi/pci.asm" as pci
import "std/mem.asm" as mem
import "std/display/edid.asm" as edid
import "std/display/dpcd.asm" as dpcd
import "std/gpu/types.asm" as gtypes
import "std/gpu/intel/mi_regs.asm" as mi
import "user/lib/gfx/math.asm" as math
import "user/lib/gfx/gpu_submit.asm" as gcmd
import "user/drivers/disp_intel/disp_intel_core.asm" as intel

if_arch x86
    bits 64
end

// ============================================================================
// Simulated Intel Display Engine Register File & State
// ============================================================================

struct SimPipe, layout=c
    pipeconf:         u32                       // +0x00 PIPECONF (0x70008 + pipe*0x1000)
    pipesrc:          u32                       // +0x04 PIPESRC  (0x6001C + pipe*0x1000)
    frmcount:         u32                       // +0x08 PIPE_FRMCOUNT_G4X (0x70040 + pipe*0x1000)
    plane_ctl:        u32                       // +0x0C PLANE_CTL (0x70180 + pipe*0x1000)
    plane_stride:     u32                       // +0x10 PLANE_STRIDE (0x70188 + pipe*0x1000)
    plane_surf:       u32                       // +0x14 PLANE_SURF (0x7019C + pipe*0x1000)
    plane_surflive:   u32                       // +0x18 PLANE_SURFLIVE (0x701AC + pipe*0x1000)
    vblank_countdown: u32                       // +0x1C polls remaining until armed flip latches
    cur_ctl:          u32                       // +0x20 CUR_CTL (0x70080 + pipe*0x1000)
    cur_base:         u32                       // +0x24 CUR_BASE (0x70084 + pipe*0x1000)
    cur_pos:          u32                       // +0x28 CUR_POS (0x70088 + pipe*0x1000)
    cur_wm_0:         u32                       // +0x2C CUR_WM_0 (0x70140 + pipe*0x1000)
    cur_buf_cfg:      u32                       // +0x30 CUR_BUF_CFG (0x7017C + pipe*0x1000)
    plane_buf_cfg:    u32                       // +0x34 PLANE_BUF_CFG (0x7027C + pipe*0x1000)
    _pad_38:          u64                       // +0x38
end
assert SimPipe.SIZE == 64

SIM_GGTT_PTES = 32768                           // 32K 64-bit PTEs = 256 KiB (covers 128 MiB aperture 0..0x07FFFFFF)

struct SimDisp, layout=c
    pipes:              u8[SimPipe.SIZE * 3]    // +0x000 Pipes A, B, C (192 bytes)
    plane_surf_writes:  u32                     // +0x0C0 total PLANE_SURF writes observed
    sleep_cnt:          u32                     // +0x0C4 total sleep callbacks observed
    sleep_ns_total:     u64                     // +0x0C8 cumulative synthetic sleep ns

    // PCH GMBUS I2C Engine State
    gmbus0:             u32                     // +0x0D0 active pin pair
    gmbus1:             u32                     // +0x0D4 last command
    gmbus2:             u32                     // +0x0D8 live status
    gmbus4:             u32                     // +0x0DC IRQ mask
    gmbus5:             u32                     // +0x0E0 2-byte index
    gmbus_conn_pin:     u32                     // +0x0E4 connected pin pair (0 = none)
    gmbus_pos:          u32                     // +0x0E8 current EDID read offset
    gmbus_rem:          u32                     // +0x0EC remaining bytes in current transfer
    gmbus_stops:        u32                     // +0x0F0 GMBUS CYCLE_STOP count
    gmbus_naks:         u32                     // +0x0F4 GMBUS SATOER NAK count

    // DisplayPort AUX Channel State
    aux_conn_port:      u32                     // +0x0F8 connected DP port (0..4, 0xFF = none)
    aux_ctl:            u32                     // +0x0FC last DPA_AUX_CH_CTL status for connected port
    aux_data:           u32[5]                  // +0x100 DATA1..DATA5 big-endian dwords
    aux_i2c_off:        u32                     // +0x114 current I2C-over-AUX EDID byte cursor
    aux_native_defers:  u32                     // +0x118 remaining native DEFER injections
    aux_i2c_defers:     u32                     // +0x11C remaining I2C DEFER injections
    aux_i2c_stops:      u32                     // +0x120 I2C-over-AUX STOP count
    aux_xfers:          u32                     // +0x124 total DP AUX transactions processed
    barrier_cnt:        u32                     // +0x128 total barrier callbacks observed
    _pad_12c:           u32                     // +0x12C

    // Simulated Panel EDID & DPCD ROMs
    gmbus_edid:         u8[256]                 // +0x130 GMBUS HDMI/DVI EDID ROM
    aux_edid:           u8[256]                 // +0x230 DP AUX EDID ROM
    dpcd_rom:           u8[16]                  // +0x330 DPCD 0x0000..0x000F ROM

    // Panel Power Sequencer, PCH Backlight PWM & eDP DPCD 0x700..0x73F State
    pp_control:         u32                     // +0x340 PP_CONTROL (0xC7204)
    pp_writes:          u32                     // +0x344 PP_CONTROL write count
    blc_ctl1:           u32                     // +0x348 BLC_PWM_PCH_CTL1 (0xC8250)
    blc_ctl2:           u32                     // +0x34C BLC_PWM_PCH_CTL2 / BLC_PWM_FREQ (0xC8254)
    blc_duty:           u32                     // +0x350 BLC_PWM_DUTY (0xC8258)
    blc_freq_writes:    u32                     // +0x354 0xC8254 write count (must stay 0 on split PWM!)
    plane_ctl_writes:   u32                     // +0x358 PLANE_CTL write count
    _pad_35c:           u32                     // +0x35C
    dpcd_edp:           u8[64]                  // +0x360 eDP DPCD 0x00700..0x0073F

    // Legacy 8-bit Pipe Gamma LUTs (Pipes A, B, C: 256 dwords each = 3072 bytes)
    lgc_palette:        u32[768]                // +0x3A0 LGC_PALETTE_A/B/C (0x4A000 + pipe*0x800)

    // Simulated Intel Gen9/Gen12/Xe RCS0 Ringbuffer MMIO State
    rcs_tail:           u32                     // +0xFA0 RCS_RING_TAIL (0x2030)
    rcs_head:           u32                     // +0xFA4 RCS_RING_HEAD (0x2034)
    rcs_start:          u32                     // +0xFA8 RCS_RING_START (0x2038)
    rcs_ctl:            u32                     // +0xFAC RCS_RING_CTL (0x203C)
    rcs_tail_writes:    u32                     // +0xFB0 total RCS_RING_TAIL MMIO doorbell writes
    rcs_auto_complete:  u32                     // +0xFB4 1=execute ring MI packets on TAIL write, 0=simulate hang
    rcs_mi_bb_cnt:      u32                     // +0xFB8 count of MI_BATCH_BUFFER_START executed
    rcs_mi_pc_cnt:      u32                     // +0xFBC count of PIPE_CONTROL executed
    rcs_mi_sdi_cnt:     u32                     // +0xFC0 count of MI_STORE_DATA_IMM executed
    _pad_fc4:           u32                     // +0xFC4
    rcs_ring_va:        u64                     // +0xFC8 pointer to SimArena.sim_ring_buf
    rcs_hwsp_va:        u64                     // +0xFD0 pointer to SimArena.sim_hwsp_buf
end
assert SimDisp.SIZE == 0xfd8

struct SimArena, layout=c
    ops:                u8[intel.IntelOps.SIZE]     // +0x000
    state:              u8[intel.IntelState.SIZE]   // +0x020
    sim:                u8[SimDisp.SIZE]
    edid_buf:           u8[256]
    edid_info:          u8[edid.EdidInfo.SIZE]
    dpcd_buf:           u8[16]
    fail_buf:           u8[16]
    sg_entries:         u8[devt.DmaSgEntry.SIZE * 8]
    ggtt_ptes:          u64[SIM_GGTT_PTES]          // 256 KiB simulated GGTT PTE table
    sim_ring_buf:       u8[intel.RCS_RING_BYTES]    // 16 KiB simulated RCS0 ringbuffer
    sim_hwsp_buf:       u8[intel.RCS_HWSP_BYTES]    // 4 KiB simulated Hardware Status Page
    sim_cmd_buf:        u8[4096]                    // 4 KiB GPU1 command buffer scratch
end

BSS_SIZE = SimArena.SIZE
MSG_PASS_LEN = 184
MSG_FAIL_LEN = 36

// ============================================================================
// Executable Container Header (Mach-O 64 with S_ZEROFILL BSS / Linux ELF64 W^X)
// ============================================================================

if_abi darwin_a64
ehdr:
    emit mo_exe.hdr_minimal_bss(entry=_start, base=ehdr, text_end=text_end, file_end=file_end, bss_size=BSS_SIZE, uuid0=0x70736964, uuid1=0x65746e69, uuid2=0x6f685f6c, uuid3=0x34687473)
else
ehdr:
    emit elf_exe.wx(entry=_start, text_end=file_end, mem_end=file_end + BSS_SIZE)
end

// ============================================================================
// Contracts
// ============================================================================

contract host_write
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract host_exit
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract fail_step
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract sim_read32
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract sim_aux_execute
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract sim_write32
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract sim_sleep_ns
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract sim_barrier
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract finalize_edid_checksum
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract sim_init_arena
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract test_pci_classification
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 256
    stack_net 0
end

contract test_gen9_gop_and_flip
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 640
    stack_net 0
end

contract test_gen12_gmbus_edid
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract test_xe_dp_aux_and_dpcd
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract test_gen9_packed_pwm_backlight
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract test_split_pwm_tgl_and_bxt
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract test_edp_aux_dpcd_backlight
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract test_safe_zero_modeset_dpms
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1152
    stack_net 0
end

contract test_ggtt_pte_and_allocator
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract test_hw_cursor_plane
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract test_night_light_gamma_lut
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1024
    stack_net 0
end

contract sim_lookup_surface
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 0
    stack_net 0
end

contract test_forward_plus_rcs0_submission
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 1664
    stack_net 0
end

contract run_all_tests
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 1792
    stack_net 0
end

// ============================================================================
// Entry Point & Minimal Host Syscalls (Darwin ARM64 / Linux x86-64 & ARM64)
// ============================================================================

align 4
_start:
if_abi darwin_a64
    bl run_all_tests
    b host_exit
elseif_arch aarch64
    mov x9, sp
    and x9, x9, -16
    mov sp, x9
    bl run_all_tests
    b host_exit
else
    and rsp, -16
    call run_all_tests
    mov rdi, rax
    call host_exit
end

align 4
host_write:
if_abi darwin_a64
    mov x16, dsys.SYS_WRITE
    svc 0x80
    ret
elseif_arch aarch64
    mov x8, 64
    svc 0
    ret
else
    mov eax, 1
    syscall
    ret
end

align 4
host_exit:
if_abi darwin_a64
    mov x16, dsys.SYS_EXIT
    svc 0x80
    ret
elseif_arch aarch64
    mov x8, 94
    svc 0
    ret
else
    mov eax, 231
    syscall
    ret
end

// fail_step(arg0=u32 step_id 0..999) — prints failing step to stderr and exits 1
align 4
fail_step:
    do
        let code_s @ abi.s0
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, align 16
            code_s := a0
            a0 = 2
            addr @a1, msg_fail
            a2 = MSG_FAIL_LEN
            invoke host_write

            addr @t0, bss_base
            movi @t1, SimArena.fail_buf
            t0 += t1

            t1 = 0
            while code_s >=u 100 do
                code_s -= 100
                t1 += 1
            end
            t1 += '0'
            mem8[t0 + 0] = t1

            t1 = 0
            while code_s >=u 10 do
                code_s -= 10
                t1 += 1
            end
            t1 += '0'
            mem8[t0 + 1] = t1

            code_s += '0'
            mem8[t0 + 2] = code_s
            t1 = 10
            mem8[t0 + 3] = t1

            a0 = 2
            a1 := t0
            a2 = 4
            invoke host_write

            a0 = 1
            invoke host_exit
        end
        ret
    end

// ============================================================================
// Simulated Intel Display Engine MMIO (Pipes, Primary Planes, GMBUS, DP AUX)
// ============================================================================

align 4
sim_read32:
    do
        let sim @ abi.arg0, off @ abi.arg1, r0 @ abi.ret0
        let a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, t0 @ abi.t0, t1 @ abi.t1

        // ---- 1. Pipe & Primary Plane Registers (Pipes 0, 1, 2) ----
        a2 = 0
        while a2 <u 3 do
            a3 := a2
            a3 <<= 12                           // pipe * 0x1000
            t0 := a2
            t0 <<= 6                            // pipe * SimPipe.SIZE (64)
            t0 += sim                           // &sim.pipes[a2]

            movi @t1, intel.REG_PIPECONF_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.pipeconf]
                ret
            end

            movi @t1, intel.REG_PIPESRC_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.pipesrc]
                ret
            end

            movi @t1, intel.REG_PIPE_FRMCOUNT_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.frmcount]
                ret
            end

            movi @t1, intel.REG_PLANE_CTL_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.plane_ctl]
                ret
            end

            movi @t1, intel.REG_PLANE_STRIDE_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.plane_stride]
                ret
            end

            movi @t1, intel.REG_PLANE_SURF_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.plane_surf]
                ret
            end

            movi @t1, intel.REG_PLANE_SURFLIVE_BASE
            t1 += a3
            if off == t1 then
                // Model realistic VBlank latency: countdown decrements on each poll until latch!
                t1:32 = mem32[t0 + SimPipe.vblank_countdown]
                if t1 ~= 0 then
                    t1 -= 1
                    mem32[t0 + SimPipe.vblank_countdown] = t1:32
                    if t1 == 0 then
                        a3:32 = mem32[t0 + SimPipe.plane_surf]
                        mem32[t0 + SimPipe.plane_surflive] = a3:32
                        a3:32 = mem32[t0 + SimPipe.frmcount]
                        a3 += 1
                        mem32[t0 + SimPipe.frmcount] = a3:32
                    end
                end
                r0:32 = mem32[t0 + SimPipe.plane_surflive]
                ret
            end

            movi @t1, intel.REG_CUR_CTL_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.cur_ctl]
                ret
            end

            movi @t1, intel.REG_CUR_BASE_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.cur_base]
                ret
            end

            movi @t1, intel.REG_CUR_POS_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.cur_pos]
                ret
            end

            movi @t1, intel.REG_CUR_WM_0_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.cur_wm_0]
                ret
            end

            movi @t1, intel.REG_CUR_BUF_CFG_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.cur_buf_cfg]
                ret
            end

            movi @t1, intel.REG_PLANE_BUF_CFG_BASE
            t1 += a3
            if off == t1 then
                r0:32 = mem32[t0 + SimPipe.plane_buf_cfg]
                ret
            end

            a2 += 1
        end

        // ---- 2. PCH GMBUS Registers (0xC5100..0xC5120) ----
        movi @t0, intel.REG_GMBUS0
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.gmbus0]
            ret
        end
        movi @t0, intel.REG_GMBUS1
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.gmbus1]
            ret
        end
        movi @t0, intel.REG_GMBUS2
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.gmbus2]
            ret
        end
        movi @t0, intel.REG_GMBUS3
        if off == t0 then
            // Pack next 4 LE bytes from sim.gmbus_edid[gmbus_pos..] into a4 (preserving sim on aapcs64!)
            a2:32 = mem32[sim + SimDisp.gmbus_pos]
            a3:32 = mem32[sim + SimDisp.gmbus_rem]
            a4 = 0
            t0 = 0
            while t0 <u 4 do
                if a3 == 0 then
                    break
                end
                if a2 <u 256 then
                    movi @t1, SimDisp.gmbus_edid
                    t1 += sim
                    t1 = mem8[t1 + a2]
                    // Shift byte into position t0 * 8
                    if t0 == 1 then
                        t1 <<= 8
                    elseif t0 == 2 then
                        t1 <<= 16
                    elseif t0 == 3 then
                        t1 <<= 24
                    end
                    a4 |= t1
                end
                a2 += 1
                a3 -= 1
                t0 += 1
            end
            mem32[sim + SimDisp.gmbus_pos] = a2:32
            mem32[sim + SimDisp.gmbus_rem] = a3:32
            if a3 == 0 then
                // Transfer complete: clear HW_RDY, set HW_WAIT_PHASE
                movi @t0, intel.GMBUS_ACTIVE | intel.GMBUS_HW_WAIT_PHASE
                mem32[sim + SimDisp.gmbus2] = t0:32
            end
            r0 := a4
            ret
        end
        movi @t0, intel.REG_GMBUS4
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.gmbus4]
            ret
        end

        // ---- 3. DisplayPort AUX Registers (0x64010 + port * 0x100) ----
        a2:32 = mem32[sim + SimDisp.aux_conn_port]
        if a2 <u intel.DP_AUX_MAX_PORTS then
            a3 := a2
            a3 <<= 8
            movi @t0, intel.REG_DP_AUX_CTL_BASE
            t0 += a3
            if off == t0 then
                r0:32 = mem32[sim + SimDisp.aux_ctl]
                ret
            end
            // DATA1..DATA5 (offsets +4, +8, +12, +16, +20)
            t1 := t0
            t1 += 4
            if off >=u t1 then
                t0 := off
                t0 -= t1
                if t0 <u 20 then
                    t1 := sim
                    t1 += SimDisp.aux_data
                    r0:32 = mem32[t1 + t0]
                    ret
                end
            end
        end

        // Unconnected DP AUX port CTL reads back timeout error after send
        movi @t0, intel.REG_DP_AUX_CTL_BASE
        movi @t1, intel.REG_DP_AUX_CTL_BASE + 0x500
        if off >=u t0 then
            if off <u t1 then
                a2 := off
                a2 &= 0xff
                if a2 == 0x10 then
                    movi @r0, intel.DP_AUX_CTL_DONE | intel.DP_AUX_CTL_TIMEOUT_ERR
                    ret
                end
            end
        end

        // ---- 4. Panel Power Sequencer & PCH Backlight PWM Registers ----
        movi @t0, intel.REG_PP_CONTROL
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.pp_control]
            ret
        end
        movi @t0, intel.REG_BLC_PWM_PCH_CTL1
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.blc_ctl1]
            ret
        end
        movi @t0, intel.REG_BLC_PWM_PCH_CTL2
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.blc_ctl2]
            ret
        end
        movi @t0, intel.REG_BLC_PWM_DUTY
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.blc_duty]
            ret
        end

        // ---- 5. RCS0 Ringbuffer MMIO Registers (0x2030..0x203C) ----
        movi @t0, intel.RCS_RING_TAIL
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.rcs_tail]
            ret
        end
        movi @t0, intel.RCS_RING_HEAD
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.rcs_head]
            ret
        end
        movi @t0, intel.RCS_RING_START
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.rcs_start]
            ret
        end
        movi @t0, intel.RCS_RING_CTL
        if off == t0 then
            r0:32 = mem32[sim + SimDisp.rcs_ctl]
            ret
        end

        r0 = 0
        ret
    end

// sim_aux_execute(arg0=sim*, arg1=ctl_val) — processes a DP AUX transaction on connected port
align 4
sim_aux_execute:
    do
        let sim_s @ abi.s0, tx_len @ abi.s1, cmd_s @ abi.s2, addr_s @ abi.s3, req_len @ abi.s4
        let rx_len @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(tx: u8[24], rx: u8[24]), align 16
            sim_s := a0
            tx_len := a1
            movi @t0, intel.DP_AUX_CTL_MSG_SZ_MASK
            tx_len &= t0
            tx_len >>= intel.DP_AUX_CTL_MSG_SZ_SHIFT

            t0:32 = mem32[sim_s + SimDisp.aux_xfers]
            t0 += 1
            mem32[sim_s + SimDisp.aux_xfers] = t0:32

            // Unpack DATA1..DATA5 big-endian into frame.tx[0..19]
            t0 = 0
            while t0 <u 20 do
                t1 := sim_s
                t1 += SimDisp.aux_data
                a2:32 = mem32[t1 + t0]
                addr_stack @t1, frame.tx
                t1 += t0
                a0 := a2
                a0 >>= 24
                mem8[t1 + 0] = a0
                a0 := a2
                a0 >>= 16
                mem8[t1 + 1] = a0
                a0 := a2
                a0 >>= 8
                mem8[t1 + 2] = a0
                mem8[t1 + 3] = a2
                t0 += 4
            end

            // Zero frame.rx[0..23]
            addr_stack @a0, frame.rx
            a1 = 24
            invoke mem.zero

            // Decode request header: cmd = tx[0]>>4, addr20 = ((tx[0]&0xF)<<16)|(tx[1]<<8)|tx[2]
            addr_stack @t1, frame.tx
            cmd_s = mem8[t1 + 0]
            cmd_s >>= 4
            cmd_s &= 0x0f

            addr_s = mem8[t1 + 0]
            addr_s &= 0x0f
            addr_s <<= 16
            t0 = mem8[t1 + 1]
            t0 <<= 8
            addr_s |= t0
            t0 = mem8[t1 + 2]
            addr_s |= t0

            if tx_len >=u 4 then
                req_len = mem8[t1 + 3]
                req_len += 1
            else
                req_len = 0
            end

            // ---- Dispatch Native Read (DPCD) ----
            if cmd_s == dpcd.AUX_NATIVE_READ then
                // Inject native DEFER if armed!
                t0:32 = mem32[sim_s + SimDisp.aux_native_defers]
                if t0 ~= 0 then
                    t0 -= 1
                    mem32[sim_s + SimDisp.aux_native_defers] = t0:32
                    addr_stack @t1, frame.rx
                    t0 = dpcd.AUX_DEFER << 4
                    mem8[t1 + 0] = t0
                    rx_len = 1
                    goto .pack_reply
                end

                // Reply ACK + DPCD bytes from dpcd_rom[0..15] or dpcd_edp[0x700..0x73F]
                addr_stack @t1, frame.rx
                t0 = dpcd.AUX_ACK << 4
                mem8[t1 + 0] = t0
                t0 = 0
                while t0 <u req_len do
                    a0 := addr_s
                    a0 += t0
                    if a0 <u 16 then
                        movi @a1, SimDisp.dpcd_rom
                        a1 += sim_s
                        a2 = mem8[a1 + a0]
                    elseif a0 >=u 0x700 then
                        a0 -= 0x700
                        if a0 <u 64 then
                            movi @a1, SimDisp.dpcd_edp
                            a1 += sim_s
                            a2 = mem8[a1 + a0]
                        else
                            a2 = 0
                        end
                    else
                        a2 = 0
                    end
                    addr_stack @t1, frame.rx
                    a0 := t0
                    a0 += 1
                    mem8[t1 + a0] = a2
                    t0 += 1
                end
                rx_len := req_len
                rx_len += 1
                goto .pack_reply
            end

            // ---- Dispatch Native Write (eDP DPCD 0x700..0x73F) ----
            if cmd_s == dpcd.AUX_NATIVE_WRITE then
                t0 = 0
                while t0 <u req_len do
                    a0 := addr_s
                    a0 += t0
                    if a0 >=u 0x700 then
                        a0 -= 0x700
                        if a0 <u 64 then
                            addr_stack @t1, frame.tx
                            a1 := t0
                            a1 += 4
                            a2 = mem8[t1 + a1]
                            movi @a1, SimDisp.dpcd_edp
                            a1 += sim_s
                            mem8[a1 + a0] = a2
                        end
                    end
                    t0 += 1
                end
                addr_stack @t1, frame.rx
                t0 = dpcd.AUX_ACK << 4
                mem8[t1 + 0] = t0
                rx_len = 1
                goto .pack_reply
            end

            // ---- Dispatch I2C-over-AUX (DDC 0x50) ----
            if addr_s ~= dpcd.DDC_EDID_ADDR then
                // Unknown I2C address -> I2C NACK
                addr_stack @t1, frame.rx
                t0 = dpcd.AUX_NACK << 6
                mem8[t1 + 0] = t0
                rx_len = 1
                goto .pack_reply
            end

            // Address-only I2C STOP (tx_len == 3 / req_len == 0)
            if req_len == 0 then
                t0:32 = mem32[sim_s + SimDisp.aux_i2c_stops]
                t0 += 1
                mem32[sim_s + SimDisp.aux_i2c_stops] = t0:32
                addr_stack @t1, frame.rx
                t0 = 0                          // Native ACK | I2C ACK
                mem8[t1 + 0] = t0
                rx_len = 1
                goto .pack_reply
            end

            // Check read vs write (bit 0 of cmd_s: 0=write, 1=read)
            t0 := cmd_s
            t0 &= 1
            if t0 == 0 then
                // I2C-over-AUX Write: latch 1-byte EDID offset from tx[4]
                addr_stack @t1, frame.tx
                t0 = mem8[t1 + 4]
                mem32[sim_s + SimDisp.aux_i2c_off] = t0:32
                addr_stack @t1, frame.rx
                t0 = 0                          // Native ACK | I2C ACK
                mem8[t1 + 0] = t0
                rx_len = 1
                goto .pack_reply
            else
                // I2C-over-AUX Read: inject deterministic I2C DEFER if armed!
                t0:32 = mem32[sim_s + SimDisp.aux_i2c_defers]
                if t0 ~= 0 then
                    t0 -= 1
                    mem32[sim_s + SimDisp.aux_i2c_defers] = t0:32
                    addr_stack @t1, frame.rx
                    t0 = dpcd.AUX_DEFER << 6    // I2C DEFER (0x80)
                    mem8[t1 + 0] = t0
                    rx_len = 1
                    goto .pack_reply
                end

                // Return req_len bytes from sim.aux_edid[aux_i2c_off..] and advance cursor
                addr_stack @t1, frame.rx
                t0 = 0                          // Native ACK | I2C ACK
                mem8[t1 + 0] = t0

                a2:32 = mem32[sim_s + SimDisp.aux_i2c_off]
                t0 = 0
                while t0 <u req_len do
                    if a2 <u 256 then
                        movi @a1, SimDisp.aux_edid
                        a1 += sim_s
                        a0 = mem8[a1 + a2]
                    else
                        a0 = 0
                    end
                    addr_stack @t1, frame.rx
                    a1 := t0
                    a1 += 1
                    mem8[t1 + a1] = a0
                    a2 += 1
                    t0 += 1
                end
                mem32[sim_s + SimDisp.aux_i2c_off] = a2:32
                rx_len := req_len
                rx_len += 1
            end

        .pack_reply:
            // Pack frame.rx[0..19] big-endian into sim.aux_data[0..4]
            t0 = 0
            while t0 <u 20 do
                addr_stack @t1, frame.rx
                t1 += t0
                a2 = mem8[t1 + 0]
                a2 <<= 24
                a0 = mem8[t1 + 1]
                a0 <<= 16
                a2 |= a0
                a0 = mem8[t1 + 2]
                a0 <<= 8
                a2 |= a0
                a0 = mem8[t1 + 3]
                a2 |= a0

                t1 := sim_s
                t1 += SimDisp.aux_data
                mem32[t1 + t0] = a2:32
                t0 += 4
            end

            // Complete transaction: SEND_BUSY=0, DONE=1, msg_size=rx_len
            movi @t0, intel.DP_AUX_CTL_DONE
            t1 := rx_len
            t1 <<= intel.DP_AUX_CTL_MSG_SZ_SHIFT
            t0 |= t1
            mem32[sim_s + SimDisp.aux_ctl] = t0:32
        end
        ret
    end

align 4
sim_write32:
    do
        let sim_s @ abi.s0
        let sim @ abi.arg0, off @ abi.arg1, val @ abi.arg2
        let a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, align 16
            sim_s := sim
            movi @t0, 0xffffffff
            val &= t0

            // ---- 1. Pipe Primary Plane, Cursor Plane & DDB writes (Pipes 0, 1, 2) ----
            a3 = 0
            while a3 <u 3 do
                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_PLANE_CTL_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    mem32[t0 + SimPipe.plane_ctl] = val:32
                    t1:32 = mem32[sim_s + SimDisp.plane_ctl_writes]
                    t1 += 1
                    mem32[sim_s + SimDisp.plane_ctl_writes] = t1:32
                    goto .done
                end

                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_PLANE_SURF_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    movi @t1, intel.PLANE_SURF_ADDR_MASK
                    val &= t1
                    mem32[t0 + SimPipe.plane_surf] = val:32
                    // Arm 3-poll VBlank latency before SURFLIVE latches & FRMCOUNT increments!
                    t1 = 3
                    mem32[t0 + SimPipe.vblank_countdown] = t1:32
                    t1:32 = mem32[sim_s + SimDisp.plane_surf_writes]
                    t1 += 1
                    mem32[sim_s + SimDisp.plane_surf_writes] = t1:32
                    goto .done
                end

                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_CUR_CTL_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    mem32[t0 + SimPipe.cur_ctl] = val:32
                    goto .done
                end

                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_CUR_BASE_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    mem32[t0 + SimPipe.cur_base] = val:32
                    goto .done
                end

                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_CUR_POS_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    mem32[t0 + SimPipe.cur_pos] = val:32
                    goto .done
                end

                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_CUR_WM_0_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    mem32[t0 + SimPipe.cur_wm_0] = val:32
                    goto .done
                end

                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_CUR_BUF_CFG_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    mem32[t0 + SimPipe.cur_buf_cfg] = val:32
                    goto .done
                end

                t0 := a3
                t0 <<= 12
                movi @t1, intel.REG_PLANE_BUF_CFG_BASE
                t1 += t0
                if off == t1 then
                    t0 := a3
                    t0 <<= 6
                    t0 += sim_s
                    mem32[t0 + SimPipe.plane_buf_cfg] = val:32
                    goto .done
                end

                // Legacy 8-bit Pipe Gamma LUT: LGC_PALETTE = 0x4A000 + pipe*0x800 + idx*4
                t0 := a3
                t0 <<= 11
                movi @t1, intel.REG_LGC_PALETTE_BASE
                t1 += t0
                if off >=u t1 then
                    t0 := off
                    t0 -= t1
                    movi @t1, 1024
                    if t0 <u t1 then
                        // slot offset = pipe * 1024 + (off - base)
                        t1 := a3
                        t1 <<= 10
                        t1 += t0
                        movi @t0, SimDisp.lgc_palette
                        t1 += t0
                        t1 += sim_s
                        mem32[t1] = val:32
                        goto .done
                    end
                end

                a3 += 1
            end

            // ---- 1b. Panel Power Sequencer & PCH Backlight PWM Writes ----
            movi @t0, intel.REG_PP_CONTROL
            if off == t0 then
                mem32[sim_s + SimDisp.pp_control] = val:32
                t1:32 = mem32[sim_s + SimDisp.pp_writes]
                t1 += 1
                mem32[sim_s + SimDisp.pp_writes] = t1:32
                goto .done
            end
            movi @t0, intel.REG_BLC_PWM_PCH_CTL1
            if off == t0 then
                mem32[sim_s + SimDisp.blc_ctl1] = val:32
                goto .done
            end
            movi @t0, intel.REG_BLC_PWM_PCH_CTL2
            if off == t0 then
                mem32[sim_s + SimDisp.blc_ctl2] = val:32
                t1:32 = mem32[sim_s + SimDisp.blc_freq_writes]
                t1 += 1
                mem32[sim_s + SimDisp.blc_freq_writes] = t1:32
                goto .done
            end
            movi @t0, intel.REG_BLC_PWM_DUTY
            if off == t0 then
                mem32[sim_s + SimDisp.blc_duty] = val:32
                goto .done
            end

            // ---- 1c. RCS0 Ringbuffer MMIO Writes (0x2030..0x203C) ----
            movi @t0, intel.RCS_RING_CTL
            if off == t0 then
                mem32[sim_s + SimDisp.rcs_ctl] = val:32
                goto .done
            end
            movi @t0, intel.RCS_RING_START
            if off == t0 then
                mem32[sim_s + SimDisp.rcs_start] = val:32
                goto .done
            end
            movi @t0, intel.RCS_RING_HEAD
            if off == t0 then
                mem32[sim_s + SimDisp.rcs_head] = val:32
                goto .done
            end
            movi @t0, intel.RCS_RING_TAIL
            if off == t0 then
                mem32[sim_s + SimDisp.rcs_tail] = val:32
                t0:32 = mem32[sim_s + SimDisp.rcs_tail_writes]
                t0 += 1
                mem32[sim_s + SimDisp.rcs_tail_writes] = t0:32
                t0:32 = mem32[sim_s + SimDisp.rcs_auto_complete]
                if t0 ~= 0 then
                    a4 = mem64[sim_s + SimDisp.rcs_ring_va]
                    a5 = mem64[sim_s + SimDisp.rcs_hwsp_va]
                    if a4 ~= 0 then
                        a3:32 = mem32[sim_s + SimDisp.rcs_head]
                        while a3:32 ~= val:32 do
                            t0:32 = mem32[a4 + a3]
                            movi @t1, mi.MI_BB_START_HDR
                            if t0:32 == t1:32 then
                                t1:32 = mem32[sim_s + SimDisp.rcs_mi_bb_cnt]
                                t1 += 1
                                mem32[sim_s + SimDisp.rcs_mi_bb_cnt] = t1:32
                                a3 += 12
                            else
                                movi @t1, mi.CMD_PIPE_CONTROL_HDR
                                if t0:32 == t1:32 then
                                    t1:32 = mem32[sim_s + SimDisp.rcs_mi_pc_cnt]
                                    t1 += 1
                                    mem32[sim_s + SimDisp.rcs_mi_pc_cnt] = t1:32
                                    a3 += 24
                                else
                                    movi @t1, mi.MI_STORE_DATA_IMM_HDR64 | mi.MI_STORE_DATA_IMM_FORCE_WC
                                    if t0:32 == t1:32 then
                                        t1:32 = mem32[sim_s + SimDisp.rcs_mi_sdi_cnt]
                                        t1 += 1
                                        mem32[sim_s + SimDisp.rcs_mi_sdi_cnt] = t1:32
                                        // Execute 64-bit MI_STORE_DATA_IMM into sim_hwsp_buf[0]
                                        if a5 ~= 0 then
                                            off := a3
                                            off += 12
                                            movi @t1, intel.RCS_RING_MASK
                                            off &= t1
                                            t0:32 = mem32[a4 + off]
                                            off := a3
                                            off += 16
                                            off &= t1
                                            t1:32 = mem32[a4 + off]
                                            t1 <<= 32
                                            t0 |= t1
                                            mem64[a5] = t0
                                        end
                                        a3 += 20
                                    else
                                        a3 += 4
                                    end
                                end
                            end
                            movi @t1, intel.RCS_RING_MASK
                            a3 &= t1
                        end
                        mem32[sim_s + SimDisp.rcs_head] = a3:32
                    end
                end
                goto .done
            end

            // ---- 2. PCH GMBUS Registers ----
            movi @t0, intel.REG_GMBUS0
            if off == t0 then
                mem32[sim_s + SimDisp.gmbus0] = val:32
                if val == 0 then
                    t0 = 0
                    mem32[sim_s + SimDisp.gmbus2] = t0:32
                end
                goto .done
            end
            movi @t0, intel.REG_GMBUS4
            if off == t0 then
                mem32[sim_s + SimDisp.gmbus4] = val:32
                goto .done
            end
            movi @t0, intel.REG_GMBUS5
            if off == t0 then
                mem32[sim_s + SimDisp.gmbus5] = val:32
                goto .done
            end
            movi @t0, intel.REG_GMBUS1
            if off == t0 then
                mem32[sim_s + SimDisp.gmbus1] = val:32

                // SW_CLR_INT clears error/NAK status
                movi @t0, intel.GMBUS_SW_CLR_INT
                t0 &= val
                if t0 ~= 0 then
                    t0 = 0
                    mem32[sim_s + SimDisp.gmbus2] = t0:32
                    goto .done
                end

                // CYCLE_STOP terminates active transaction
                movi @t0, intel.GMBUS_CYCLE_STOP
                t0 &= val
                if t0 ~= 0 then
                    t0 = 0
                    mem32[sim_s + SimDisp.gmbus2] = t0:32
                    t0:32 = mem32[sim_s + SimDisp.gmbus_stops]
                    t0 += 1
                    mem32[sim_s + SimDisp.gmbus_stops] = t0:32
                    goto .done
                end

                // SW_RDY | CYCLE_INDEX starts EDID index-read
                movi @t0, intel.GMBUS_SW_RDY | intel.GMBUS_CYCLE_INDEX
                t1 := val
                t1 &= t0
                if t1 == t0 then
                    // Check connected pin pair and 7-bit I2C slave address == 0x50
                    t0:32 = mem32[sim_s + SimDisp.gmbus0]
                    t0 &= intel.GMBUS_PIN_MASK
                    t1:32 = mem32[sim_s + SimDisp.gmbus_conn_pin]
                    a3 := val
                    a3 >>= 1
                    a3 &= 0x7f
                    if t0 ~= t1 then
                        movi @t0, intel.GMBUS_SATOER
                        mem32[sim_s + SimDisp.gmbus2] = t0:32
                        t0:32 = mem32[sim_s + SimDisp.gmbus_naks]
                        t0 += 1
                        mem32[sim_s + SimDisp.gmbus_naks] = t0:32
                        goto .done
                    end
                    if a3 ~= dpcd.DDC_EDID_ADDR then
                        movi @t0, intel.GMBUS_SATOER
                        mem32[sim_s + SimDisp.gmbus2] = t0:32
                        t0:32 = mem32[sim_s + SimDisp.gmbus_naks]
                        t0 += 1
                        mem32[sim_s + SimDisp.gmbus_naks] = t0:32
                        goto .done
                    end

                    // Latch start offset (bits 15:8) & byte count (bits 24:16)
                    t0 := val
                    t0 >>= 8
                    t0 &= 0xff
                    mem32[sim_s + SimDisp.gmbus_pos] = t0:32

                    t0 := val
                    t0 >>= 16
                    t0 &= 0x1ff
                    mem32[sim_s + SimDisp.gmbus_rem] = t0:32

                    movi @t0, intel.GMBUS_ACTIVE | intel.GMBUS_HW_RDY
                    mem32[sim_s + SimDisp.gmbus2] = t0:32
                end
                goto .done
            end

            // ---- 3. DisplayPort AUX Channel Writes ----
            a3:32 = mem32[sim_s + SimDisp.aux_conn_port]
            if a3 <u intel.DP_AUX_MAX_PORTS then
                t0 := a3
                t0 <<= 8
                movi @t1, intel.REG_DP_AUX_CTL_BASE
                t1 += t0
                if off == t1 then
                    // Check SEND_BUSY kick vs W1C status clear
                    movi @t0, intel.DP_AUX_CTL_SEND_BUSY
                    t0 &= val
                    if t0 ~= 0 then
                        sim := sim_s
                        off := val
                        invoke sim_aux_execute
                    else
                        // Clear W1C bits
                        t0:32 = mem32[sim_s + SimDisp.aux_ctl]
                        t1 := val
                        t1:32 = ~t1:32
                        t0 &= t1
                        mem32[sim_s + SimDisp.aux_ctl] = t0:32
                    end
                    goto .done
                end

                // DATA1..DATA5 writes
                t1 += 4
                if off >=u t1 then
                    t0 := off
                    t0 -= t1
                    if t0 <u 20 then
                        t1 := sim_s
                        t1 += SimDisp.aux_data
                        mem32[t1 + t0] = val:32
                    end
                end
            end
        .done:
        end
        ret
    end

align 4
sim_sleep_ns:
    do
        let sim @ abi.arg0, dt @ abi.arg1, t0 @ abi.t0
        t0:32 = mem32[sim + SimDisp.sleep_cnt]
        t0 += 1
        mem32[sim + SimDisp.sleep_cnt] = t0:32
        t0 = mem64[sim + SimDisp.sleep_ns_total]
        t0 += dt
        mem64[sim + SimDisp.sleep_ns_total] = t0
        ret
    end

align 4
sim_barrier:
    do
        let sim @ abi.arg0, t0 @ abi.t0
        t0:32 = mem32[sim + SimDisp.barrier_cnt]
        t0 += 1
        mem32[sim + SimDisp.barrier_cnt] = t0:32
        ret
    end

// finalize_edid_checksum(arg0=blk128*) — computes & writes VESA EDID byte[127] checksum
align 4
finalize_edid_checksum:
    do
        let blk @ abi.arg0, i @ abi.arg1, sum @ abi.arg2, b @ abi.arg3
        sum = 0
        i = 0
        while i <u 127 do
            b = mem8[blk + i]
            sum += b
            i += 1
        end
        b = 0
        b -= sum
        b &= 0xff
        mem8[blk + 127] = b
        ret
    end

// sim_init_arena(arg0=arena*, arg1=pci_dev_id) — zeros arena and binds ops + IntelState + SimDisp
align 4
sim_init_arena:
    do
        let arena_s @ abi.s0, dev_s @ abi.s1
        let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, align 16
            arena_s := a0
            dev_s := a1

            a0 := arena_s
            movi @a1, SimArena.SIZE
            invoke mem.zero

            // Populate IntelOps vtable
            t0 := arena_s
            addr @t1, sim_read32
            mem64[t0 + intel.IntelOps.read32] = t1
            addr @t1, sim_write32
            mem64[t0 + intel.IntelOps.write32] = t1
            addr @t1, sim_sleep_ns
            mem64[t0 + intel.IntelOps.sleep_ns] = t1
            addr @t1, sim_barrier
            mem64[t0 + intel.IntelOps.barrier] = t1

            // Default: no DP AUX port connected (0xFF)
            t0 := arena_s
            movi @t1, SimArena.sim
            t0 += t1
            t1 = 0xff
            mem32[t0 + SimDisp.aux_conn_port] = t1:32

            // Bind IntelState -> ops, io_ctx=sim, vendor/device/gen
            t0 := arena_s
            movi @t1, SimArena.state
            t0 += t1
            mem64[t0 + intel.IntelState.ops] = arena_s
            t1 := arena_s
            movi @a0, SimArena.sim
            t1 += a0
            mem64[t0 + intel.IntelState.io_ctx] = t1
            movi @a0, intel.PCI_VENDOR_INTEL
            mem16[t0 + intel.IntelState.vendor_id] = a0
            mem16[t0 + intel.IntelState.device_id] = dev_s

            movi @a0, intel.PCI_VENDOR_INTEL
            a1 := dev_s
            invoke intel.classify_device
            t0 := arena_s
            movi @t1, SimArena.state
            t0 += t1
            mem32[t0 + intel.IntelState.gen] = r0:32

            // Bind simulated GGTT PTE table (SIM_GGTT_PTES = 32768 entries = 128 MiB aperture)
            t1 := arena_s
            movi @a0, SimArena.ggtt_ptes
            t1 += a0
            mem64[t0 + intel.IntelState.ggtt_va] = t1
            movi @a0, SIM_GGTT_PTES
            mem32[t0 + intel.IntelState.ggtt_pte_count] = a0:32
        end
        ret
    end

// ============================================================================
// Suite 0: PCI Device ID Generation Classification (Gen9 / Gen11 / Gen12 / Xe)
// ============================================================================

align 4
test_pci_classification:
    do
        let i_s @ abi.s0
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, align 16
            // Verify 15 canonical Intel PCI device IDs across Gen9, Gen11, Gen12, and Xe
            i_s = 0
            while i_s <u 15 do
                addr @t0, pci_test_vectors
                t1 := i_s
                t1 <<= 2                        // 4 bytes per entry: u16 dev_id, u16 expected_gen
                movi @a0, intel.PCI_VENDOR_INTEL
                a1 = mem16[t0 + t1]
                invoke intel.classify_device
                addr @t0, pci_test_vectors
                t1 := i_s
                t1 <<= 2
                t1 += 2
                a2 = mem16[t0 + t1]
                if r0 ~= a2 then
                    a0 = 10
                    a0 += i_s
                    invoke fail_step
                end

                // Also verify is_supported_device accepts PCI Class 0x03
                addr @t0, pci_test_vectors
                t1 := i_s
                t1 <<= 2
                movi @a0, intel.PCI_VENDOR_INTEL
                a1 = mem16[t0 + t1]
                a2 = pci.CLASS_DISPLAY
                invoke intel.is_supported_device
                if r0 ~= 1 then
                    a0 = 30
                    a0 += i_s
                    invoke fail_step
                end
                i_s += 1
            end

            // Reject non-Intel vendors (NVIDIA 0x10DE, AMD 0x1002)
            movi @a0, 0x10de
            movi @a1, 0x1912
            invoke intel.classify_device
            if r0 ~= intel.INTEL_DISP_UNKNOWN then
                a0 = 50
                invoke fail_step
            end

            movi @a0, 0x1002
            movi @a1, 0x7d55
            a2 = pci.CLASS_DISPLAY
            invoke intel.is_supported_device
            if r0 ~= 0 then
                a0 = 51
                invoke fail_step
            end

            // Reject unknown Intel device ID & non-display PCI class (0x02 Network)
            movi @a0, intel.PCI_VENDOR_INTEL
            movi @a1, 0x1234
            invoke intel.classify_device
            if r0 ~= intel.INTEL_DISP_UNKNOWN then
                a0 = 52
                invoke fail_step
            end

            movi @a0, intel.PCI_VENDOR_INTEL
            movi @a1, 0x46a6
            a2 = pci.CLASS_NETWORK
            invoke intel.is_supported_device
            if r0 ~= 0 then
                a0 = 53
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 1: Intel Gen9 (Skylake 0x1912) GOP Pipe A Discovery & Atomic Page-Flip
// ============================================================================

align 4
test_gen9_gop_and_flip:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2
        let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Initialize Gen9 Skylake 0x1912
            a0 := arena_s
            movi @a1, 0x1912
            invoke sim_init_arena

            t0:32 = mem32[st_s + intel.IntelState.gen]
            if t0 ~= intel.INTEL_DISP_GEN9 then
                a0 = 100
                invoke fail_step
            end

            // Configure UEFI GOP live Pipe A: 2560x1600, stride=160*64=10240, surf=0x00400000, frm=42
            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[sim_s + SimPipe.pipeconf] = t0:32
            movi @t0, ((2560 - 1) << 16) | (1600 - 1)
            mem32[sim_s + SimPipe.pipesrc] = t0:32
            t0 = 42
            mem32[sim_s + SimPipe.frmcount] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[sim_s + SimPipe.plane_ctl] = t0:32
            t0 = 160                            // 160 * 64B = 10240 bytes/line (2560 * 4 Bpp)
            mem32[sim_s + SimPipe.plane_stride] = t0:32
            movi @t0, 0x00400000
            mem32[sim_s + SimPipe.plane_surf] = t0:32
            mem32[sim_s + SimPipe.plane_surflive] = t0:32

            // Discover active GOP pipe without disturbing PLL/pipe
            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 101
                invoke fail_step
            end

            t0:32 = mem32[st_s + intel.IntelState.pipe_active]
            if t0 ~= 1 then
                a0 = 102
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.active_pipe]
            if t0 ~= 0 then
                a0 = 103
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.width]
            movi @t1, 2560
            if t0 ~= t1 then
                a0 = 104
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.height]
            movi @t1, 1600
            if t0 ~= t1 then
                a0 = 105
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.stride_bytes]
            movi @t1, 10240
            if t0 ~= t1 then
                a0 = 106
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.surf_addr]
            movi @t1, 0x00400000
            if t0 ~= t1 then
                a0 = 107
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.frame_count]
            if t0 ~= 42 then
                a0 = 108
                invoke fail_step
            end

            // Atomic VBlank Page-Flip #1: 0x00400000 -> 0x01800000 (masking low 12 bits)
            a0 := st_s
            movi @a1, 0x01800123
            invoke intel.flip_surface
            if r0 ~= err.OK then
                a0 = 109
                invoke fail_step
            end

            t0:32 = mem32[st_s + intel.IntelState.surf_addr]
            movi @t1, 0x01800000
            if t0 ~= t1 then
                a0 = 110
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.plane_surflive]
            movi @t1, 0x01800000
            if t0 ~= t1 then
                a0 = 111
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.frame_count]
            if t0 ~= 43 then
                a0 = 112
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.flip_count]
            if t0 ~= 1 then
                a0 = 113
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.sleep_cnt]
            if t0 <u 2 then
                a0 = 114
                invoke fail_step
            end

            // Atomic VBlank Page-Flip #2 (back-buffer swap) & #3 (same-buffer VBlank sync)
            a0 := st_s
            movi @a1, 0x02400000
            invoke intel.flip_surface
            if r0 ~= err.OK then
                a0 = 115
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.frame_count]
            if t0 ~= 44 then
                a0 = 116
                invoke fail_step
            end

            a0 := st_s
            movi @a1, 0x02400000
            invoke intel.flip_surface
            if r0 ~= err.OK then
                a0 = 117
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.frame_count]
            if t0 ~= 45 then
                a0 = 118
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.flip_count]
            if t0 ~= 3 then
                a0 = 119
                invoke fail_step
            end

            // Reject >32-bit GGTT surface address with ERR_RANGE
            a0 := st_s
            movi @a1, 0x100400000
            invoke intel.flip_surface
            t0 = err.ERR_RANGE
            if r0 ~= t0 then
                a0 = 120
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 2: Intel Gen12 (Alder Lake 0x46A6) Pipe B Flip + GMBUS I2C EDID Read
// ============================================================================

align 4
test_gen12_gmbus_edid:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2, info_s @ abi.s3
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Initialize Gen12 Alder Lake 0x46A6
            a0 := arena_s
            movi @a1, 0x46a6
            invoke sim_init_arena

            t0:32 = mem32[st_s + intel.IntelState.gen]
            if t0 ~= intel.INTEL_DISP_GEN12 then
                a0 = 200
                invoke fail_step
            end

            // Configure active Pipe B (1) on Gen12: 1920x1080, stride=120*64=7680, surf=0x03000000
            t1 := sim_s
            t1 += SimPipe.SIZE                  // Pipe B slot
            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[t1 + SimPipe.pipeconf] = t0:32
            movi @t0, ((1920 - 1) << 16) | (1080 - 1)
            mem32[t1 + SimPipe.pipesrc] = t0:32
            t0 = 100
            mem32[t1 + SimPipe.frmcount] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[t1 + SimPipe.plane_ctl] = t0:32
            t0 = 120
            mem32[t1 + SimPipe.plane_stride] = t0:32
            movi @t0, 0x03000000
            mem32[t1 + SimPipe.plane_surf] = t0:32
            mem32[t1 + SimPipe.plane_surflive] = t0:32

            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 201
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.active_pipe]
            if t0 ~= 1 then
                a0 = 202
                invoke fail_step
            end

            a0 := st_s
            movi @a1, 0x04000000
            invoke intel.flip_surface
            if r0 ~= err.OK then
                a0 = 203
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.frame_count]
            if t0 ~= 101 then
                a0 = 204
                invoke fail_step
            end

            // Load 128-byte VESA EDID 1.4 ("RUBY-GMBUS", 2560x1600 @ 60.000 Hz) onto GMBUS pin pair 5
            a0 := sim_s
            movi @t0, SimDisp.gmbus_edid
            a0 += t0
            addr @a1, edid_gmbus_tmpl
            a2 = 128
            invoke mem.copy

            a0 := sim_s
            movi @t0, SimDisp.gmbus_edid
            a0 += t0
            invoke finalize_edid_checksum

            t0 = 5
            mem32[sim_s + SimDisp.gmbus_conn_pin] = t0:32

            // 1. Unconnected pin pair 4 MUST return ERR_IO (GMBUS NAK) and recover cleanly
            a0 := st_s
            a1 = 4
            a2 := arena_s
            movi @t0, SimArena.edid_buf
            a2 += t0
            a3 = 256
            invoke intel.gmbus_read_edid
            t0 = err.ERR_IO
            if r1 ~= t0 then
                a0 = 205
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.gmbus_naks]
            if t0 ~= 1 then
                a0 = 206
                invoke fail_step
            end

            // 2. Connected pin pair 5 MUST read 128 bytes cleanly & issue CYCLE_STOP
            a0 := st_s
            a1 = 5
            a2 := arena_s
            movi @t0, SimArena.edid_buf
            a2 += t0
            a3 = 256
            invoke intel.gmbus_read_edid
            if r1 ~= err.OK then
                a0 = 207
                invoke fail_step
            end
            if r0 ~= 128 then
                a0 = 208
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.gmbus_stops]
            if t0 ~= 1 then
                a0 = 209
                invoke fail_step
            end

            // 3. Parse harvested EDID via Sapphire's std/display/edid.asm
            info_s := arena_s
            movi @t0, SimArena.edid_info
            info_s += t0

            a0 := arena_s
            movi @t0, SimArena.edid_buf
            a0 += t0
            a1 = 128
            a2 := info_s
            a3 = 0
            a4 = 0
            invoke edid.parse
            if r0 ~= 1 then
                a0 = 210
                invoke fail_step
            end

            t0 = mem8[info_s + edid.EdidInfo.valid]
            if t0 ~= 1 then
                a0 = 211
                invoke fail_step
            end
            t0 = mem16[info_s + edid.EdidInfo.pref_mode + edid.EdidMode.width]
            movi @t1, 2560
            if t0 ~= t1 then
                a0 = 212
                invoke fail_step
            end
            t0 = mem16[info_s + edid.EdidInfo.pref_mode + edid.EdidMode.height]
            movi @t1, 1600
            if t0 ~= t1 then
                a0 = 213
                invoke fail_step
            end
            t0:32 = mem32[info_s + edid.EdidInfo.pref_mode + edid.EdidMode.refresh_mhz]
            movi @t1, 60000
            if t0 ~= t1 then
                a0 = 214
                invoke fail_step
            end
            t0 = mem16[info_s + edid.EdidInfo.width_mm]
            movi @t1, 300
            if t0 ~= t1 then
                a0 = 215
                invoke fail_step
            end
            t0 = mem16[info_s + edid.EdidInfo.height_mm]
            movi @t1, 188
            if t0 ~= t1 then
                a0 = 216
                invoke fail_step
            end

            // Verify model name == "RUBY-GMBUS\0"
            a0 := info_s
            a0 += edid.EdidInfo.name
            addr @a1, name_gmbus
            a2 = 11
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 217
                invoke fail_step
            end

            // 4. Verify end-to-end probe_edid falls back cleanly to GMBUS pin 5
            a0 := st_s
            invoke intel.probe_edid
            if r0 ~= err.OK then
                a0 = 218
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.edid_source]
            if t0 ~= intel.EDID_SRC_GMBUS then
                a0 = 219
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.edid_port]
            if t0 ~= 5 then
                a0 = 220
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 3: Intel Xe (Meteor Lake 0x7D55) DP AUX EDID (DEFER retry) + DPCD Read
// ============================================================================

align 4
test_xe_dp_aux_and_dpcd:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2, info_s @ abi.s3, dpcd_s @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Initialize Xe Meteor Lake 0x7D55
            a0 := arena_s
            movi @a1, 0x7d55
            invoke sim_init_arena

            t0:32 = mem32[st_s + intel.IntelState.gen]
            if t0 ~= intel.INTEL_DISP_XE then
                a0 = 300
                invoke fail_step
            end

            // Configure active Pipe C (2): 3840x2160, stride=240*64=15360, surf=0x08000000
            t1 := sim_s
            t1 += SimPipe.SIZE * 2              // Pipe C slot
            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[t1 + SimPipe.pipeconf] = t0:32
            movi @t0, ((3840 - 1) << 16) | (2160 - 1)
            mem32[t1 + SimPipe.pipesrc] = t0:32
            t0 = 7
            mem32[t1 + SimPipe.frmcount] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[t1 + SimPipe.plane_ctl] = t0:32
            t0 = 240
            mem32[t1 + SimPipe.plane_stride] = t0:32
            movi @t0, 0x08000000
            mem32[t1 + SimPipe.plane_surf] = t0:32
            mem32[t1 + SimPipe.plane_surflive] = t0:32

            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 301
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.active_pipe]
            if t0 ~= 2 then
                a0 = 302
                invoke fail_step
            end
            a0 := st_s
            movi @a1, 0x0a000000
            invoke intel.flip_surface
            if r0 ~= err.OK then
                a0 = 303
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.frame_count]
            if t0 ~= 8 then
                a0 = 304
                invoke fail_step
            end

            // Connect DP AUX Port A (0) with DP 1.4 HBR3 4-lane DPCD + "RUBY-DPAUX" 4K60 EDID
            t0 = 0
            mem32[sim_s + SimDisp.aux_conn_port] = t0:32

            // Inject 1 native DEFER + 2 I2C-over-AUX DEFERs to prove retry resilience!
            t0 = 1
            mem32[sim_s + SimDisp.aux_native_defers] = t0:32
            t0 = 2
            mem32[sim_s + SimDisp.aux_i2c_defers] = t0:32

            // Populate DPCD 0x0000..0x000F (DP 1.4, HBR3 = 0x1E = 8.1 Gbps, 4 lanes + enhanced frame = 0x84)
            a0 := sim_s
            movi @t0, SimDisp.dpcd_rom
            a0 += t0
            addr @a1, dpcd_hbr3_4lane
            a2 = 16
            invoke mem.copy

            // Populate 128-byte VESA EDID 1.4 ("RUBY-DPAUX", 3840x2160 @ 60.000 Hz)
            a0 := sim_s
            movi @t0, SimDisp.aux_edid
            a0 += t0
            addr @a1, edid_dpaux_tmpl
            a2 = 128
            invoke mem.copy

            a0 := sim_s
            movi @t0, SimDisp.aux_edid
            a0 += t0
            invoke finalize_edid_checksum

            // 1. Read DPCD 0x0000..0x000F via native DP AUX (surviving 1 DEFER!)
            dpcd_s := arena_s
            movi @t0, SimArena.dpcd_buf
            dpcd_s += t0

            a0 := st_s
            a1 = 0                              // Port A
            a2 := dpcd_s
            invoke intel.dp_aux_read_dpcd
            if r0 ~= err.OK then
                a0 = 305
                invoke fail_step
            end

            t0 = mem8[dpcd_s + dpcd.DPCD_REV]
            if t0 ~= 0x14 then
                a0 = 306
                invoke fail_step
            end
            t0 = mem8[dpcd_s + dpcd.MAX_LINK_RATE]
            if t0 ~= dpcd.RATE_HBR3 then
                a0 = 307
                invoke fail_step
            end
            t0 = mem8[dpcd_s + dpcd.MAX_LANE_COUNT]
            t0 &= 0x1f
            if t0 ~= 4 then
                a0 = 308
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.dpcd_link_kbps]
            movi @t1, 8100000
            if t0 ~= t1 then
                a0 = 309
                invoke fail_step
            end

            // 2. Read 128-byte EDID via DP AUX I2C-over-AUX (surviving 2 I2C DEFER retries!)
            a0 := st_s
            a1 = 0
            a2 := arena_s
            movi @t0, SimArena.edid_buf
            a2 += t0
            a3 = 256
            invoke intel.dp_aux_read_edid
            if r1 ~= err.OK then
                a0 = 310
                invoke fail_step
            end
            if r0 ~= 128 then
                a0 = 311
                invoke fail_step
            end

            // Verify all 3 injected DEFERs were observed & retried, and I2C STOP was sent!
            t0:32 = mem32[st_s + intel.IntelState.aux_defer_count]
            if t0 ~= 3 then
                a0 = 312
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.aux_i2c_stops]
            if t0 ~= 1 then
                a0 = 313
                invoke fail_step
            end

            // 3. Parse harvested DP AUX EDID via Sapphire's std/display/edid.asm
            info_s := arena_s
            movi @t0, SimArena.edid_info
            info_s += t0

            a0 := arena_s
            movi @t0, SimArena.edid_buf
            a0 += t0
            a1 = 128
            a2 := info_s
            a3 = 0
            a4 = 0
            invoke edid.parse
            if r0 ~= 1 then
                a0 = 314
                invoke fail_step
            end

            t0 = mem16[info_s + edid.EdidInfo.pref_mode + edid.EdidMode.width]
            movi @t1, 3840
            if t0 ~= t1 then
                a0 = 315
                invoke fail_step
            end
            t0 = mem16[info_s + edid.EdidInfo.pref_mode + edid.EdidMode.height]
            movi @t1, 2160
            if t0 ~= t1 then
                a0 = 316
                invoke fail_step
            end
            t0:32 = mem32[info_s + edid.EdidInfo.pref_mode + edid.EdidMode.refresh_mhz]
            movi @t1, 60000
            if t0 ~= t1 then
                a0 = 317
                invoke fail_step
            end
            t0 = mem16[info_s + edid.EdidInfo.width_mm]
            movi @t1, 597
            if t0 ~= t1 then
                a0 = 318
                invoke fail_step
            end
            t0 = mem16[info_s + edid.EdidInfo.height_mm]
            movi @t1, 336
            if t0 ~= t1 then
                a0 = 319
                invoke fail_step
            end

            a0 := info_s
            a0 += edid.EdidInfo.name
            addr @a1, name_dpaux
            a2 = 11
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 320
                invoke fail_step
            end

            // 4. End-to-end probe_edid on Xe Meteor Lake selects DP AUX Port A directly
            a0 := st_s
            invoke intel.probe_edid
            if r0 ~= err.OK then
                a0 = 321
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.edid_source]
            if t0 ~= intel.EDID_SRC_DP_AUX then
                a0 = 322
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.edid_port]
            if t0 ~= 0 then
                a0 = 323
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.has_edid]
            if t0 ~= 1 then
                a0 = 324
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 4: Gen9 SKL Packed PCH PWM Backlight (0xC8254 16:16 + >= 1% Floor)
// ============================================================================

align 4
test_gen9_packed_pwm_backlight:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2
        let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Skylake 0x1912 -> INTEL_DISP_GEN9 (non-BXT) -> BL_KIND_PCH_PWM_GEN9_PACKED
            a0 := arena_s
            movi @a1, 0x1912
            invoke sim_init_arena

            // UEFI pre-initialized PCH PWM: enabled, period=0x0400 (1024), duty=0x0200 (512 = 50%)
            movi @t0, intel.BLC_PWM_ENABLE
            mem32[sim_s + SimDisp.blc_ctl1] = t0:32
            movi @t0, (0x0400 << 16) | 0x0200
            mem32[sim_s + SimDisp.blc_ctl2] = t0:32

            a0 := st_s
            invoke intel.probe_backlight
            if r0 ~= err.OK then
                a0 = 400
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_kind]
            if t0 ~= intel.BL_KIND_PCH_PWM_GEN9_PACKED then
                a0 = 401
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_max]
            movi @t1, 1024
            if t0 ~= t1 then
                a0 = 402
                invoke fail_step
            end

            // Query (0xFFFFFFFF) returns 50% without mutating 0xC8254
            a0 := st_s
            movi @a1, intel.BACKLIGHT_QUERY
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 403
                invoke fail_step
            end
            if r0 ~= 50 then
                a0 = 404
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_freq_writes]
            if t0 ~= 0 then
                a0 = 405
                invoke fail_step
            end

            // Set 75% -> period 0x0400 preserved in upper 16 bits, duty = (75 * 1024) / 100 = 768 (0x0300)
            a0 := st_s
            a1 = 75
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 406
                invoke fail_step
            end
            if r0 ~= 75 then
                a0 = 407
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_ctl2]
            movi @t1, (0x0400 << 16) | 768
            if t0 ~= t1 then
                a0 = 408
                invoke fail_step
            end

            // Set 0% -> MUST clamp to safe >= 1% floor (duty = 1024 / 100 = 10, NEVER 0!)
            a0 := st_s
            a1 = 0
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 409
                invoke fail_step
            end
            if r0 ~= 1 then
                a0 = 410
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_ctl2]
            movi @t1, (0x0400 << 16) | 10
            if t0 ~= t1 then
                a0 = 411
                invoke fail_step
            end

            // Set 100% -> duty == period (0x0400)
            a0 := st_s
            a1 = 100
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 412
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_ctl2]
            movi @t1, (0x0400 << 16) | 0x0400
            if t0 ~= t1 then
                a0 = 413
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 5: Gen12 TGL & BXT Split 32-bit PCH PWM (0xC8254 Freq NEVER Mutated!)
// ============================================================================

align 4
test_split_pwm_tgl_and_bxt:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2
        let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Part A: Gen12 Tiger Lake (0x9A49) -> BL_KIND_PCH_PWM_SPLIT_32
            a0 := arena_s
            movi @a1, 0x9a49
            invoke sim_init_arena

            movi @t0, intel.BLC_PWM_ENABLE
            mem32[sim_s + SimDisp.blc_ctl1] = t0:32
            movi @t0, 120000                    // 32-bit BLC_PWM_FREQ (0xC8254)
            mem32[sim_s + SimDisp.blc_ctl2] = t0:32
            movi @t0, 60000                     // 32-bit BLC_PWM_DUTY (0xC8258) = 50%
            mem32[sim_s + SimDisp.blc_duty] = t0:32

            a0 := st_s
            invoke intel.probe_backlight
            if r0 ~= err.OK then
                a0 = 500
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_kind]
            if t0 ~= intel.BL_KIND_PCH_PWM_SPLIT_32 then
                a0 = 501
                invoke fail_step
            end

            // Set 25% -> BLC_PWM_DUTY = 30000, BLC_PWM_FREQ (0xC8254) NEVER written!
            a0 := st_s
            a1 = 25
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 502
                invoke fail_step
            end
            if r0 ~= 25 then
                a0 = 503
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_duty]
            movi @t1, 30000
            if t0 ~= t1 then
                a0 = 504
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_ctl2]
            movi @t1, 120000
            if t0 ~= t1 then
                a0 = 505
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_freq_writes]
            if t0 ~= 0 then
                a0 = 506
                invoke fail_step
            end

            // Set 0% -> safe >= 1% floor (120000 / 100 = 1200)
            a0 := st_s
            a1 = 0
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 507
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_duty]
            movi @t1, 1200
            if t0 ~= t1 then
                a0 = 508
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_freq_writes]
            if t0 ~= 0 then
                a0 = 509
                invoke fail_step
            end

            // Part B: Broxton / Apollo Lake (0x5A84) — Gen9 PCI ID that MUST use SPLIT_32!
            a0 := arena_s
            movi @a1, 0x5a84
            invoke sim_init_arena

            movi @t0, intel.BLC_PWM_ENABLE
            mem32[sim_s + SimDisp.blc_ctl1] = t0:32
            movi @t0, 50000
            mem32[sim_s + SimDisp.blc_ctl2] = t0:32
            movi @t0, 40000                     // 80%
            mem32[sim_s + SimDisp.blc_duty] = t0:32

            a0 := st_s
            invoke intel.probe_backlight
            if r0 ~= err.OK then
                a0 = 510
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_kind]
            if t0 ~= intel.BL_KIND_PCH_PWM_SPLIT_32 then
                a0 = 511
                invoke fail_step
            end

            a0 := st_s
            a1 = 60
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 512
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_duty]
            movi @t1, 30000
            if t0 ~= t1 then
                a0 = 513
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_ctl2]
            movi @t1, 50000
            if t0 ~= t1 then
                a0 = 514
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_freq_writes]
            if t0 ~= 0 then
                a0 = 515
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 6: eDP AUX DPCD Backlight (8-bit & 16-bit Big-Endian 0x722/0x723)
// ============================================================================

align 4
test_edp_aux_dpcd_backlight:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2, edp_s @ abi.s3
        let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0
            edp_s := sim_s
            movi @t0, SimDisp.dpcd_edp
            edp_s += t0

            // Part A: 8-bit eDP AUX DPCD Backlight on Xe Meteor Lake (0x7D55), Port A (0)
            a0 := arena_s
            movi @a1, 0x7d55
            invoke sim_init_arena

            t0 = 0
            mem32[sim_s + SimDisp.aux_conn_port] = t0:32
            t0 = 0x04                           // 0x700 EDP_DPCD_REV = eDP 1.4a
            mem8[edp_s + 0x00] = t0
            t0 = intel.EDP_CAP1_TCON_BL_ADJ     // 0x701 bit 0 = TCON_BACKLIGHT_ADJUSTMENT_CAP
            mem8[edp_s + 0x01] = t0
            t0 = intel.EDP_BL_CAP_AUX_SET       // 0x702 bit 1 = AUX_SET_CAP, bit 2 = 0 (8-bit)
            mem8[edp_s + 0x02] = t0
            t0 = intel.EDP_BL_MODE_AUX          // 0x721 bits 1:0 == 0b10 (AUX active by UEFI)
            mem8[edp_s + 0x21] = t0
            t0 = 0x80                           // 0x722 initial brightness = 128 (~50%)
            mem8[edp_s + 0x22] = t0

            a0 := st_s
            invoke intel.probe_backlight
            if r0 ~= err.OK then
                a0 = 600
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_kind]
            if t0 ~= intel.BL_KIND_EDP_AUX_DPCD then
                a0 = 601
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_16bit]
            if t0 ~= 0 then
                a0 = 602
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_cur_pct]
            if t0 ~= 50 then
                a0 = 603
                invoke fail_step
            end

            // Set 100% -> 0x722 == 0xFF
            a0 := st_s
            a1 = 100
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 604
                invoke fail_step
            end
            t0 = mem8[edp_s + 0x22]
            if t0 ~= 0xff then
                a0 = 605
                invoke fail_step
            end

            // Set 0% -> safe >= 1% floor (255 / 100 = 2)
            a0 := st_s
            a1 = 0
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 606
                invoke fail_step
            end
            t0 = mem8[edp_s + 0x22]
            if t0 ~= 2 then
                a0 = 607
                invoke fail_step
            end

            // Part B: 16-bit Big-Endian eDP AUX DPCD OLED Panel (MSB at 0x722, LSB at 0x723)
            t0 = intel.EDP_BL_CAP_AUX_SET | intel.EDP_BL_CAP_16BIT
            mem8[edp_s + 0x02] = t0
            t0 = 0x80
            mem8[edp_s + 0x22] = t0
            t0 = 0x00
            mem8[edp_s + 0x23] = t0

            a0 := st_s
            invoke intel.probe_backlight
            if r0 ~= err.OK then
                a0 = 608
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_16bit]
            if t0 ~= 1 then
                a0 = 609
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.bl_cur_pct]
            if t0 ~= 50 then
                a0 = 610
                invoke fail_step
            end

            // Set 25% -> (25 * 65535) / 100 = 16383 = 0x3FFF (MSB 0x3F at 0x722, LSB 0xFF at 0x723)
            a0 := st_s
            a1 = 25
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 611
                invoke fail_step
            end
            t0 = mem8[edp_s + 0x22]
            if t0 ~= 0x3f then
                a0 = 612
                invoke fail_step
            end
            t0 = mem8[edp_s + 0x23]
            if t0 ~= 0xff then
                a0 = 613
                invoke fail_step
            end

            // Set 0% -> safe >= 1% floor: 65535 / 100 = 655 = 0x028F (MSB 0x02, LSB 0x8F)
            a0 := st_s
            a1 = 0
            invoke intel.intel_set_backlight
            if r1 ~= err.OK then
                a0 = 614
                invoke fail_step
            end
            t0 = mem8[edp_s + 0x22]
            if t0 ~= 0x02 then
                a0 = 615
                invoke fail_step
            end
            t0 = mem8[edp_s + 0x23]
            if t0 ~= 0x8f then
                a0 = 616
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 7: Safe Zero-Modeset DPMS OFF/ON (PP_CONTROL bit 0 NEVER Dropped!)
// ============================================================================

align 4
test_safe_zero_modeset_dpms:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2, w_pp @ abi.s3, w_ctl @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Gen12 Alder Lake (0x46A6) with active Pipe A, PP_CONTROL unlock+VDD+BL, split PWM 70%
            a0 := arena_s
            movi @a1, 0x46a6
            invoke sim_init_arena

            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[sim_s + SimPipe.pipeconf] = t0:32
            movi @t0, ((1920 - 1) << 16) | (1080 - 1)
            mem32[sim_s + SimPipe.pipesrc] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[sim_s + SimPipe.plane_ctl] = t0:32
            t0 = 120
            mem32[sim_s + SimPipe.plane_stride] = t0:32
            movi @t0, 0x05000000
            mem32[sim_s + SimPipe.plane_surf] = t0:32
            mem32[sim_s + SimPipe.plane_surflive] = t0:32

            // PP_CONTROL = 0xABCD0005 (unlock key + BACKLIGHT_ENABLE bit 2 + POWER_STATE_TARGET bit 0)
            movi @t0, 0xabcd0005
            mem32[sim_s + SimDisp.pp_control] = t0:32
            movi @t0, intel.BLC_PWM_ENABLE
            mem32[sim_s + SimDisp.blc_ctl1] = t0:32
            movi @t0, 10000
            mem32[sim_s + SimDisp.blc_ctl2] = t0:32
            movi @t0, 7000                      // 70%
            mem32[sim_s + SimDisp.blc_duty] = t0:32

            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 700
                invoke fail_step
            end
            a0 := st_s
            invoke intel.probe_backlight
            if r0 ~= err.OK then
                a0 = 701
                invoke fail_step
            end

            // 1. DPMS OFF: blanks PLANE_CTL bit 31, writes raw duty 0, clears PP_CONTROL bit 2,
            //    and STRICTLY PRESERVES PP_CONTROL bit 0 (POWER_STATE_TARGET) & unlock key!
            a0 := st_s
            a1 = 0
            invoke intel.intel_set_dpms
            if r0 ~= err.OK then
                a0 = 702
                invoke fail_step
            end

            t0:32 = mem32[sim_s + SimPipe.plane_ctl]
            movi @t1, 0x04000000                // PLANE_CTL_ENABLE cleared, format preserved
            if t0 ~= t1 then
                a0 = 703
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.pp_control]
            movi @t1, 0xabcd0001                // bit 2 cleared, bit 0 NEVER dropped, 0xABCD0000 preserved!
            if t0 ~= t1 then
                a0 = 704
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_duty]
            if t0 ~= 0 then
                a0 = 705
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.plane_surf_writes]
            if t0 ~= 1 then
                a0 = 706
                invoke fail_step
            end

            // 2. Idempotent double-OFF: MUST be a clean no-op (zero extra MMIO writes!)
            w_pp:32 = mem32[sim_s + SimDisp.pp_writes]
            w_ctl:32 = mem32[sim_s + SimDisp.plane_ctl_writes]

            a0 := st_s
            a1 = 0
            invoke intel.intel_set_dpms
            if r0 ~= err.OK then
                a0 = 707
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.pp_writes]
            if t0 ~= w_pp then
                a0 = 708
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.plane_ctl_writes]
            if t0 ~= w_ctl then
                a0 = 709
                invoke fail_step
            end

            // 3. DPMS ON: re-enables PLANE_CTL bit 31 + latches PLANE_SURF, restores PP_CONTROL bit 2,
            //    and restores saved 70% backlight (duty == 7000)!
            a0 := st_s
            a1 = 1
            invoke intel.intel_set_dpms
            if r0 ~= err.OK then
                a0 = 710
                invoke fail_step
            end

            t0:32 = mem32[sim_s + SimPipe.plane_ctl]
            movi @t1, intel.PLANE_CTL_ENABLE | (4 << 24)
            if t0 ~= t1 then
                a0 = 711
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.pp_control]
            movi @t1, 0xabcd0005
            if t0 ~= t1 then
                a0 = 712
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.blc_duty]
            movi @t1, 7000
            if t0 ~= t1 then
                a0 = 713
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.plane_surf_writes]
            if t0 ~= 2 then
                a0 = 714
                invoke fail_step
            end

            // 4. Idempotent double-ON: MUST be a clean no-op (zero extra MMIO writes!)
            w_pp:32 = mem32[sim_s + SimDisp.pp_writes]
            w_ctl:32 = mem32[sim_s + SimDisp.plane_ctl_writes]

            a0 := st_s
            a1 = 1
            invoke intel.intel_set_dpms
            if r0 ~= err.OK then
                a0 = 715
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.pp_writes]
            if t0 ~= w_pp then
                a0 = 716
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.plane_ctl_writes]
            if t0 ~= w_ctl then
                a0 = 717
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 8: GGTT PTE Encoding (Gen9/Gen11/Gen12/Xe), GOP Protection & Allocator
// ============================================================================

align 4
test_ggtt_pte_and_allocator:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2, sg_s @ abi.s3, gva_s @ abi.s4
        let addr1_s @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0
            sg_s := arena_s
            movi @t0, SimArena.sg_entries
            sg_s += t0
            gva_s := arena_s
            movi @t0, SimArena.ggtt_ptes
            gva_s += t0

            // 1. Verify Gen9, Gen11, Gen12 LP, and Xe/MTL+ 64-bit GGTT PTE encoding
            a0 = intel.INTEL_DISP_GEN9
            movi @a1, 0x0000000123456789
            invoke intel.ggtt_encode_pte
            movi @t0, 0x0000000123456001
            if r0 ~= t0 then
                a0 = 800
                invoke fail_step
            end

            a0 = intel.INTEL_DISP_GEN11
            movi @a1, 0x0000000280000000
            invoke intel.ggtt_encode_pte
            movi @t0, 0x0000000280000001
            if r0 ~= t0 then
                a0 = 801
                invoke fail_step
            end

            a0 = intel.INTEL_DISP_GEN12
            movi @a1, 0x0000000412345000
            invoke intel.ggtt_encode_pte
            movi @t0, 0x0000000412345001
            if r0 ~= t0 then
                a0 = 802
                invoke fail_step
            end

            a0 = intel.INTEL_DISP_XE
            movi @a1, 0x0000000412345fff
            invoke intel.ggtt_encode_pte
            movi @t0, 0x0020000412345001        // Xe PAT_INDEX=2 (bit 53) | VALID (bit 0)
            if r0 ~= t0 then
                a0 = 803
                invoke fail_step
            end

            // 2. Verify GGTT_ALLOC_BASE above low GOP stolen aperture (Gen12 Alder Lake)
            a0 := arena_s
            movi @a1, 0x46a6
            invoke sim_init_arena

            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[sim_s + SimPipe.pipeconf] = t0:32
            movi @t0, ((1920 - 1) << 16) | (1080 - 1)
            mem32[sim_s + SimPipe.pipesrc] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[sim_s + SimPipe.plane_ctl] = t0:32
            t0 = 120                            // 7680 B/line * 1080 = ~8 MiB
            mem32[sim_s + SimPipe.plane_stride] = t0:32
            movi @t0, 0x00400000
            mem32[sim_s + SimPipe.plane_surf] = t0:32
            mem32[sim_s + SimPipe.plane_surflive] = t0:32

            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 804
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.gop_surf_addr]
            movi @t1, 0x00400000
            if t0 ~= t1 then
                a0 = 805
                invoke fail_step
            end
            t0:32 = mem32[st_s + intel.IntelState.ggtt_alloc_base]
            movi @t1, 0x04000000                // floor 64 MiB
            if t0 ~= t1 then
                a0 = 806
                invoke fail_step
            end

            // 3. Verify GGTT_ALLOC_BASE above HIGH GOP framebuffer (Xe Meteor Lake, 4K @ 0x05000000)
            a0 := arena_s
            movi @a1, 0x7d55
            invoke sim_init_arena

            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[sim_s + SimPipe.pipeconf] = t0:32
            movi @t0, ((3840 - 1) << 16) | (2160 - 1)
            mem32[sim_s + SimPipe.pipesrc] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[sim_s + SimPipe.plane_ctl] = t0:32
            t0 = 240                            // 15360 B/line * 2160 = 33,177,600 (0x01FA4000)
            mem32[sim_s + SimPipe.plane_stride] = t0:32
            movi @t0, 0x05000000
            mem32[sim_s + SimPipe.plane_surf] = t0:32
            mem32[sim_s + SimPipe.plane_surflive] = t0:32

            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 807
                invoke fail_step
            end
            // align_up(0x05000000 + 0x01FA4000, 0x00100000) == 0x07000000 (strictly above GOP!)
            t0:32 = mem32[st_s + intel.IntelState.ggtt_alloc_base]
            movi @t1, 0x07000000
            if t0 ~= t1 then
                a0 = 808
                invoke fail_step
            end

            // 4. Allocate 6 pages + bind 3-entry SG list (2 + 1 + 3 pages) on Xe
            a0 := st_s
            a1 = 6
            invoke intel.ggtt_alloc
            if r1 ~= err.OK then
                a0 = 809
                invoke fail_step
            end
            addr1_s := r0
            movi @t1, 0x07000000
            if addr1_s ~= t1 then
                a0 = 810
                invoke fail_step
            end

            // Populate DmaSgEntry[3]: {0x1_0000_0000, 8192}, {0x2_0000_4000, 4096}, {0x3_0001_0000, 12288}
            movi @t0, 0x0000000100000000
            mem64[sg_s + 0] = t0
            movi @t0, 8192
            mem64[sg_s + 8] = t0
            movi @t0, 0x0000000200004000
            mem64[sg_s + 16] = t0
            movi @t0, 4096
            mem64[sg_s + 24] = t0
            movi @t0, 0x0000000300010000
            mem64[sg_s + 32] = t0
            movi @t0, 12288
            mem64[sg_s + 40] = t0

            a0 := st_s
            a1 := addr1_s
            a2 := sg_s
            a3 = 3
            invoke intel.ggtt_bind_sg
            if r1 ~= err.OK then
                a0 = 811
                invoke fail_step
            end
            if r0 ~= 6 then
                a0 = 812
                invoke fail_step
            end

            // Verify exact Xe PTEs at pte_idx = 0x07000000 >> 12 = 0x7000 (byte offset 0x38000)
            t0 := addr1_s
            t0 >>= 12
            t0 <<= 3
            t0 += gva_s

            a0 = mem64[t0 + 0]
            movi @t1, 0x0020000100000001
            if a0 ~= t1 then
                a0 = 813
                invoke fail_step
            end
            a0 = mem64[t0 + 8]
            movi @t1, 0x0020000100001001
            if a0 ~= t1 then
                a0 = 814
                invoke fail_step
            end
            a0 = mem64[t0 + 16]
            movi @t1, 0x0020000200004001
            if a0 ~= t1 then
                a0 = 815
                invoke fail_step
            end
            a0 = mem64[t0 + 40]                 // 6th page: 0x3_0001_2000
            movi @t1, 0x0020000300012001
            if a0 ~= t1 then
                a0 = 816
                invoke fail_step
            end

            // 5. Second allocation (4 pages) MUST be placed after addr1 + 6*4096 (non-overlapping)
            a0 := st_s
            a1 = 4
            invoke intel.ggtt_alloc
            if r1 ~= err.OK then
                a0 = 817
                invoke fail_step
            end
            movi @t1, 0x07006000
            if r0 ~= t1 then
                a0 = 818
                invoke fail_step
            end

            // 6. Unbind addr1 (6 pages): verify all PTEs zeroed, barrier called, and slot freed for reuse!
            a0 := st_s
            a1 := addr1_s
            a2 = 6
            invoke intel.ggtt_unbind
            if r0 ~= err.OK then
                a0 = 819
                invoke fail_step
            end

            t0 := addr1_s
            t0 >>= 12
            t0 <<= 3
            t0 += gva_s
            a0 = mem64[t0 + 0]
            if a0 ~= 0 then
                a0 = 820
                invoke fail_step
            end
            a0 = mem64[t0 + 40]
            if a0 ~= 0 then
                a0 = 821
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.barrier_cnt]
            if t0 <u 2 then
                a0 = 822
                invoke fail_step
            end

            // Re-allocating 6 pages MUST cleanly reuse freed addr1 (0x07000000)!
            a0 := st_s
            a1 = 6
            invoke intel.ggtt_alloc
            if r1 ~= err.OK then
                a0 = 823
                invoke fail_step
            end
            if r0 ~= addr1_s then
                a0 = 824
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 9: Hardware Cursor Plane (CUR_BUF_CFG DDB Carve, CUR_CTL, CUR_POS)
// ============================================================================

align 4
test_hw_cursor_plane:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Initialize Gen12 Alder Lake on Pipe A with UEFI GOP leaving CUR_BUF_CFG == 0
            // and PLANE_BUF_CFG == [0..511] (512 DDB blocks)
            a0 := arena_s
            movi @a1, 0x46a6
            invoke sim_init_arena

            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[sim_s + SimPipe.pipeconf] = t0:32
            movi @t0, ((1920 - 1) << 16) | (1080 - 1)
            mem32[sim_s + SimPipe.pipesrc] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[sim_s + SimPipe.plane_ctl] = t0:32
            t0 = 120
            mem32[sim_s + SimPipe.plane_stride] = t0:32
            movi @t0, 0x00800000
            mem32[sim_s + SimPipe.plane_surf] = t0:32
            mem32[sim_s + SimPipe.plane_surflive] = t0:32
            movi @t0, (511 << 16) | 0           // PLANE_BUF_CFG = 512 blocks [0..511]
            mem32[sim_s + SimPipe.plane_buf_cfg] = t0:32
            t0 = 0                              // CUR_BUF_CFG = 0 (UEFI GOP default!)
            mem32[sim_s + SimPipe.cur_buf_cfg] = t0:32

            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 900
                invoke fail_step
            end

            // 1. Enable 64x64 ARGB8888 cursor @ GGTT 0x04000000 -> MUST carve 32 DDB blocks [480..511]!
            a0 := st_s
            movi @a1, 0x04000000
            a2 = 1
            invoke intel.intel_set_cursor
            if r0 ~= err.OK then
                a0 = 901
                invoke fail_step
            end

            t0:32 = mem32[sim_s + SimPipe.plane_buf_cfg]
            movi @t1, (479 << 16) | 0           // Primary plane safely shrunk to [0..479]
            if t0 ~= t1 then
                a0 = 902
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_buf_cfg]
            movi @t1, (511 << 16) | 480         // Cursor DDB carved to [480..511] (32 blocks)
            if t0 ~= t1 then
                a0 = 903
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_wm_0]
            movi @t1, intel.CUR_WM_0_SAFE
            if t0 ~= t1 then
                a0 = 904
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_ctl]
            if t0 ~= intel.CUR_MODE_64X64_ARGB then
                a0 = 905
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_base]
            movi @t1, 0x04000000
            if t0 ~= t1 then
                a0 = 906
                invoke fail_step
            end

            // 2. CUR_POS positive coordinates (320, 240)
            a0 := st_s
            a1 = 320
            a2 = 240
            invoke intel.intel_move_cursor
            if r0 ~= err.OK then
                a0 = 907
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_pos]
            movi @t1, (240 << 16) | 320
            if t0 ~= t1 then
                a0 = 908
                invoke fail_step
            end

            // 3. CUR_POS negative off-screen left/top hotspot (-12, -5) -> sign bits 15 & 31 set!
            a0 := st_s
            movi @a1, 0xfffffff4                // -12 as i32
            movi @a2, 0xfffffffb                // -5 as i32
            invoke intel.intel_move_cursor
            if r0 ~= err.OK then
                a0 = 909
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_pos]
            movi @t1, intel.CUR_POS_SIGN_Y | (5 << 16) | intel.CUR_POS_SIGN_X | 12
            if t0 ~= t1 then
                a0 = 910
                invoke fail_step
            end

            // 4. CUR_POS mixed (-1, 100) and (50, -63)
            a0 := st_s
            movi @a1, 0xffffffff                // -1
            a2 = 100
            invoke intel.intel_move_cursor
            t0:32 = mem32[sim_s + SimPipe.cur_pos]
            movi @t1, (100 << 16) | intel.CUR_POS_SIGN_X | 1
            if t0 ~= t1 then
                a0 = 911
                invoke fail_step
            end

            a0 := st_s
            a1 = 50
            movi @a2, 0xffffffc1                // -63
            invoke intel.intel_move_cursor
            t0:32 = mem32[sim_s + SimPipe.cur_pos]
            movi @t1, intel.CUR_POS_SIGN_Y | (63 << 16) | 50
            if t0 ~= t1 then
                a0 = 912
                invoke fail_step
            end

            // 5. Disable cursor -> CUR_CTL == 0, CUR_BASE == 0
            a0 := st_s
            a1 = 0
            a2 = 0
            invoke intel.intel_set_cursor
            if r0 ~= err.OK then
                a0 = 913
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_ctl]
            if t0 ~= 0 then
                a0 = 914
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_base]
            if t0 ~= 0 then
                a0 = 915
                invoke fail_step
            end

            // 6. Safety Guard: PLANE_BUF_CFG too small (64 blocks < 96) with CUR_BUF_CFG == 0
            //    MUST refuse with ERR_OOM rather than shrinking PLANE_BUF_CFG below scanout lines!
            t0 = 0
            mem32[sim_s + SimPipe.cur_buf_cfg] = t0:32
            movi @t0, (63 << 16) | 0            // 64 blocks only
            mem32[sim_s + SimPipe.plane_buf_cfg] = t0:32

            a0 := st_s
            movi @a1, 0x04000000
            a2 = 1
            invoke intel.intel_set_cursor
            t0 = err.ERR_OOM
            if r0 ~= t0 then
                a0 = 916
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.plane_buf_cfg]
            movi @t1, (63 << 16) | 0            // untouched!
            if t0 ~= t1 then
                a0 = 917
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimPipe.cur_ctl]
            if t0 ~= 0 then
                a0 = 918
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 10: Display Pipe Legacy Gamma LUT / Night Light (LGC_PALETTE_A/B/C)
// ============================================================================

align 4
test_night_light_gamma_lut:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2, lut_s @ abi.s3, i_s @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0

            // Initialize Gen12 on Pipe B (1) -> LGC_PALETTE_B = 0x4A800
            a0 := arena_s
            movi @a1, 0x46a6
            invoke sim_init_arena

            t1 := sim_s
            t1 += SimPipe.SIZE                  // Pipe B
            movi @t0, intel.PIPECONF_ENABLE | intel.PIPECONF_STATE
            mem32[t1 + SimPipe.pipeconf] = t0:32
            movi @t0, ((1920 - 1) << 16) | (1080 - 1)
            mem32[t1 + SimPipe.pipesrc] = t0:32
            movi @t0, intel.PLANE_CTL_ENABLE | (4 << 24)
            mem32[t1 + SimPipe.plane_ctl] = t0:32
            t0 = 120
            mem32[t1 + SimPipe.plane_stride] = t0:32
            movi @t0, 0x01000000
            mem32[t1 + SimPipe.plane_surf] = t0:32
            mem32[t1 + SimPipe.plane_surflive] = t0:32

            a0 := st_s
            invoke intel.discover_gop_pipe
            if r0 ~= err.OK then
                a0 = 950
                invoke fail_step
            end

            // Pipe B LUT pointer in SimDisp: sim_s + SimDisp.lgc_palette + 1 * 1024
            lut_s := sim_s
            movi @t0, SimDisp.lgc_palette + 1024
            lut_s += t0

            // 1. Identity Night Light (strength = 0% -> g_scale_q8=256, b_scale_q8=256)
            a0 := st_s
            a1 = 256
            a2 = 256
            invoke intel.intel_set_night_light
            if r0 ~= err.OK then
                a0 = 951
                invoke fail_step
            end

            // Verify all 256 entries == (i << 16) | (i << 8) | i
            i_s = 0
            while i_s <u 256 do
                t0 := i_s
                t0 <<= 16
                t1 := i_s
                t1 <<= 8
                t0 |= t1
                t0 |= i_s
                t1 := i_s
                t1 <<= 2
                a0:32 = mem32[lut_s + t1]
                if a0 ~= t0 then
                    a0 = 952
                    invoke fail_step
                end
                i_s += 1
            end

            // 2. Warm Night Light (strength = 100% -> g_scale_q8=192 (75%), b_scale_q8=112 (~44%))
            a0 := st_s
            a1 = 192
            a2 = 112
            invoke intel.intel_set_night_light
            if r0 ~= err.OK then
                a0 = 953
                invoke fail_step
            end

            // Entry 0: 0x000000
            a0:32 = mem32[lut_s + 0]
            if a0 ~= 0 then
                a0 = 954
                invoke fail_step
            end
            // Entry 128: r=128 (0x80), g=(128*192)>>8=96 (0x60), b=(128*112)>>8=56 (0x38) -> 0x00806038
            a0:32 = mem32[lut_s + 128 * 4]
            movi @t1, 0x00806038
            if a0 ~= t1 then
                a0 = 955
                invoke fail_step
            end
            // Entry 255: r=255 (0xFF), g=(255*192)>>8=191 (0xBF), b=(255*112)>>8=111 (0x6F) -> 0x00FFBF6F
            a0:32 = mem32[lut_s + 255 * 4]
            movi @t1, 0x00ffbf6f
            if a0 ~= t1 then
                a0 = 956
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Suite 11: Forward+ Bindless GPU1 Submission & Adversarial Security Rejection
// ============================================================================

// sim_lookup_surface(ctx, surface_id) -> (ret0=size_bytes, ret1=ggtt_addr)
// Simulated imported surface table: IDs 1..7 exist (size = 65536 B, GGTT = 0x08000000 + id*0x10000).
// Any other ID (e.g. 0, 999, or Porygon's scanout/cursor) returns (0, 0) -> REJECTED!
align 4
sim_lookup_surface:
    do
        let sid @ abi.arg1, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
        if sid:32 >=u 1 then
            if sid:32 <=u 7 then
                movi @r0, 65536
                r1:32 := sid:32
                r1 <<= 16
                movi @t0, 0x08000000
                r1 += t0
                ret
            end
        end
        r0 = 0
        r1 = 0
        ret
    end

align 4
test_forward_plus_rcs0_submission:
    do
        let arena_s @ abi.s0, st_s @ abi.s1, sim_s @ abi.s2, cmd_s @ abi.s3, len_s @ abi.s4
        let tail0_s @ abi.s5
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(enc: u8[gcmd.GpuCmdEncoder.SIZE], disp: u8[gtypes.GpuDispatch.SIZE], rpass: u8[gcmd.GpuRenderPassPacket.SIZE], bslots: u32[4], out_fence: u64), align 16
            arena_s := a0
            st_s := arena_s
            movi @t0, SimArena.state
            st_s += t0
            sim_s := arena_s
            movi @t0, SimArena.sim
            sim_s += t0
            cmd_s := arena_s
            movi @t0, SimArena.sim_cmd_buf
            cmd_s += t0

            // Initialize Xe Meteor Lake 0x7D55
            a0 := arena_s
            movi @a1, 0x7d55
            invoke sim_init_arena

            // Wire simulated 16 KiB RCS0 ringbuffer & 4 KiB HWSP into SimDisp and init RCS0
            a1 := arena_s
            movi @t0, SimArena.sim_ring_buf
            a1 += t0
            mem64[sim_s + SimDisp.rcs_ring_va] = a1

            a3 := arena_s
            movi @t0, SimArena.sim_hwsp_buf
            a3 += t0
            mem64[sim_s + SimDisp.rcs_hwsp_va] = a3

            t0 = 1
            mem32[sim_s + SimDisp.rcs_auto_complete] = t0:32

            a0 := st_s
            movi @a2, 0x06000000                // ring GGTT
            movi @a4, 0x06010000                // HWSP GGTT
            invoke intel.rcs_init
            if r0 ~= err.OK then
                a0 = 960
                invoke fail_step
            end

            // Verify RCS_RING_START and RCS_RING_CTL were programmed via MMIO
            t0:32 = mem32[sim_s + SimDisp.rcs_start]
            movi @t1, 0x06000000
            if t0 ~= t1 then
                a0 = 961
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_ctl]
            t0 &= intel.RCS_RING_CTL_ENABLE
            if t0 == 0 then
                a0 = 962
                invoke fail_step
            end

            // ---- Test 1: Valid Forward+ Pipeline (Bind x7 + Compute Light-Cull + Barrier + Multi-SSBO RenderPass + Fence) ----
            addr_stack @a0, frame.enc
            a1 := cmd_s
            movi @a2, 4096
            a3 = 1
            invoke gcmd.cmd_begin
            if r0 ~= err.OK then
                a0 = 963
                invoke fail_step
            end

            // Bind slots 0..6 to imported surfaces 1..7:
            //   slot 0 (sid=1): light-grid SSBO, slot 1 (sid=2): light-list SSBO,
            //   slot 2 (sid=3): VS shader, slot 3 (sid=4): FS shader,
            //   slot 4 (sid=5): vertex buffer, slot 5 (sid=6): RGBA16F color RT,
            //   slot 6 (sid=7): depth Z32F RT
            a4 = 0
            while a4 <u 7 do
                addr_stack @a0, frame.enc
                a1 := a4
                a2 := a4
                a2 += 1
                a3 = 0
                movi @t0, 65536
                mem64[stack + frame.out_fence] = a4
                a4 := t0
                invoke gcmd.cmd_bind_surface
                if r0 ~= err.OK then
                    a0 = 964
                    invoke fail_step
                end
                a4 = mem64[stack + frame.out_fence]
                a4 += 1
            end

            // Forward+ Light-Cull Compute Dispatch (grid 16x9x1, 2 SSBOs: slots 0 & 1)
            addr_stack @a0, frame.disp
            a1 = gtypes.GpuDispatch.SIZE
            invoke mem.zero
            addr_stack @t0, frame.disp
            t1 = 16
            mem32[t0 + gtypes.GpuDispatch.grid_x] = t1:32
            t1 = 9
            mem32[t0 + gtypes.GpuDispatch.grid_y] = t1:32
            t1 = 1
            mem32[t0 + gtypes.GpuDispatch.grid_z] = t1:32
            t1 = 4
            mem32[t0 + gtypes.GpuDispatch.num_uniforms] = t1:32
            addr_stack @t1, frame.bslots
            a0 = 0
            mem32[t1 + 0] = a0:32
            a0 = 1
            mem32[t1 + 4] = a0:32

            addr_stack @a0, frame.enc
            a1 = 1                              // compute shader surface_id = 1
            addr_stack @a2, frame.bslots
            a3 = 2
            addr_stack @a4, frame.disp
            invoke gcmd.cmd_compute_dispatch
            if r0 ~= err.OK then
                a0 = 965
                invoke fail_step
            end

            // Compute-to-Gfx Barrier
            addr_stack @a0, frame.enc
            a1 = gtypes.GPU_BARRIER_COMPUTE_TO_COMPUTE | gtypes.GPU_BARRIER_COMPUTE_TO_INDIRECT
            invoke gcmd.cmd_barrier
            if r0 ~= err.OK then
                a0 = 966
                invoke fail_step
            end

            // Forward+ Render Pass with GPU_PASS_PS_MULTI_BUF (2 PS SSBOs: light grid + light list)
            addr_stack @a0, frame.rpass
            a1 = gcmd.GpuRenderPassPacket.SIZE
            invoke mem.zero
            addr_stack @t0, frame.rpass
            t1 = 5
            mem32[t0 + gcmd.GpuRenderPassPacket.color_slot] = t1:32
            t1 = 6
            mem32[t0 + gcmd.GpuRenderPassPacket.depth_slot] = t1:32
            t1 = 2
            mem32[t0 + gcmd.GpuRenderPassPacket.vs_slot] = t1:32
            t1 = 3
            mem32[t0 + gcmd.GpuRenderPassPacket.fs_slot] = t1:32
            t1 = 4
            mem32[t0 + gcmd.GpuRenderPassPacket.vb_slot] = t1:32
            movi @t1, gcmd.GPU_SLOT_NONE
            mem32[t0 + gcmd.GpuRenderPassPacket.idx_slot] = t1:32
            t1 = 2
            mem32[t0 + gcmd.GpuRenderPassPacket.ssbo_count] = t1:32
            t1 = 0
            mem32[t0 + gcmd.GpuRenderPassPacket.ssbo_slots + 0] = t1:32
            t1 = 1
            mem32[t0 + gcmd.GpuRenderPassPacket.ssbo_slots + 4] = t1:32
            movi @t1, 1280
            mem32[t0 + gcmd.GpuRenderPassPacket.pass + gtypes.GpuRenderPass.width] = t1:32
            mem32[t0 + gcmd.GpuRenderPassPacket.viewport + gtypes.GpuViewport.w] = t1:32
            movi @t1, 720
            mem32[t0 + gcmd.GpuRenderPassPacket.pass + gtypes.GpuRenderPass.height] = t1:32
            mem32[t0 + gcmd.GpuRenderPassPacket.viewport + gtypes.GpuViewport.h] = t1:32
            t1 = gtypes.GPU_COLOR_RGBA16F
            mem32[t0 + gcmd.GpuRenderPassPacket.pass + gtypes.GpuRenderPass.color_swap] = t1:32
            movi @t1, gtypes.GPU_PASS_CLEAR_COLOR | gtypes.GPU_PASS_CLEAR_DEPTH | gtypes.GPU_PASS_PS_MULTI_BUF
            mem32[t0 + gcmd.GpuRenderPassPacket.pass + gtypes.GpuRenderPass.pass_flags] = t1:32

            addr_stack @a0, frame.enc
            addr_stack @a1, frame.rpass
            invoke gcmd.cmd_render_pass
            if r0 ~= err.OK then
                a0 = 967
                invoke fail_step
            end

            // Signal timeline fence 42
            addr_stack @a0, frame.enc
            a1 = 42
            invoke gcmd.cmd_signal_fence
            if r0 ~= err.OK then
                a0 = 968
                invoke fail_step
            end

            addr_stack @a0, frame.enc
            invoke gcmd.cmd_end
            if r1 ~= err.OK then
                a0 = 969
                invoke fail_step
            end
            len_s := r0

            // Submit validated GPU1 buffer to RCS0 ring!
            a0 := st_s
            a1 := cmd_s
            a2 := len_s
            addr @a3, sim_lookup_surface
            a4 = 0
            addr_stack @a5, frame.out_fence
            invoke intel.rcs_submit_gpu1
            if r0 ~= err.OK then
                a0 = 970
                invoke fail_step
            end

            // Verify real MI packets executed, RCS_RING_TAIL advanced & 8B aligned, fence == 42 completed!
            t0 = mem64[stack + frame.out_fence]
            if t0 ~= 42 then
                a0 = 971
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_tail]
            if t0 == 0 then
                a0 = 972
                invoke fail_step
            end
            t1 := t0
            t1 &= 7
            if t1 ~= 0 then
                a0 = 973
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_mi_bb_cnt]
            if t0 ~= 2 then
                a0 = 974
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_mi_pc_cnt]
            if t0 ~= 4 then
                a0 = 975
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_mi_sdi_cnt]
            if t0 ~= 1 then
                a0 = 976
                invoke fail_step
            end

            a0 := st_s
            a1 = 42
            a2 = 8
            invoke intel.rcs_wait_fence
            if r1 ~= err.OK then
                a0 = 977
                invoke fail_step
            end
            if r0 ~= 42 then
                a0 = 978
                invoke fail_step
            end

            // Snapshot rcs_tail & rcs_tail_writes before adversarial tests (MUST remain unchanged!)
            tail0_s:32 = mem32[sim_s + SimDisp.rcs_tail]
            t0:32 = mem32[sim_s + SimDisp.rcs_tail_writes]
            mem64[stack + frame.out_fence] = t0

            // ---- Test 2: Hostile OOB Surface Offset (64B-aligned offset + length > 65536) -> ERR_RANGE, 0 ring writes! ----
            addr_stack @a0, frame.enc
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            addr_stack @a0, frame.enc
            a1 = 0
            a2 = 1
            movi @a3, 60032
            movi @a4, 8192                      // 60032 + 8192 = 68224 > 65536!
            invoke gcmd.cmd_bind_surface
            addr_stack @a0, frame.enc
            invoke gcmd.cmd_end
            a2 := r0

            a0 := st_s
            a1 := cmd_s
            addr @a3, sim_lookup_surface
            a4 = 0
            a5 = 0
            invoke intel.rcs_submit_gpu1
            t0 = err.ERR_RANGE
            if r0 ~= t0 then
                a0 = 979
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_tail]
            if t0 ~= tail0_s then
                a0 = 980
                invoke fail_step
            end

            // ---- Test 3: Hostile Unknown Surface ID (999 -> Porygon scanout isolation) -> ERR_INVAL, 0 ring writes! ----
            addr_stack @a0, frame.enc
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            addr_stack @a0, frame.enc
            a1 = 0
            movi @a2, 999
            a3 = 0
            a4 = 4096
            invoke gcmd.cmd_bind_surface
            addr_stack @a0, frame.enc
            invoke gcmd.cmd_end
            a2 := r0

            a0 := st_s
            a1 := cmd_s
            addr @a3, sim_lookup_surface
            a4 = 0
            a5 = 0
            invoke intel.rcs_submit_gpu1
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 981
                invoke fail_step
            end

            // ---- Test 4: Hostile u64 Integer Wraparound (crafted raw packet bypassing encoder!) -> ERR_RANGE ----
            addr_stack @a0, frame.enc
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            addr_stack @a0, frame.enc
            a1 = 0
            a2 = 1
            a3 = 0
            a4 = 4096
            invoke gcmd.cmd_bind_surface
            addr_stack @a0, frame.enc
            invoke gcmd.cmd_end
            a2 := r0
            // Corrupt offset + length in raw buffer to wrap u64!
            movi @t0, 0xfffffffffffff000
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.offset] = t0
            movi @t0, 0x2000
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.length] = t0

            a0 := st_s
            a1 := cmd_s
            addr @a3, sim_lookup_surface
            a4 = 0
            a5 = 0
            invoke intel.rcs_submit_gpu1
            t0 = err.ERR_RANGE
            if r0 ~= t0 then
                a0 = 982
                invoke fail_step
            end

            // ---- Test 5: Hostile Malformed Packet Length -> ERR_INVAL, 0 ring writes! ----
            t0 = 12                             // not 8B aligned & wrong size
            mem32[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuPacketHdr.byte_len] = t0:32
            a0 := st_s
            a1 := cmd_s
            a2 = gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.SIZE
            addr @a3, sim_lookup_surface
            a4 = 0
            a5 = 0
            invoke intel.rcs_submit_gpu1
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 983
                invoke fail_step
            end

            // ---- Test 5b: Hostile Unaligned Offset = 4 (MI_BATCH_BUFFER_START low-bit injection) -> ERR_INVAL, 0 ring writes! ----
            t0 = gcmd.GpuBindTableEntry.SIZE
            mem32[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuPacketHdr.byte_len] = t0:32
            t0 = 4
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.offset] = t0
            movi @t0, 4096
            mem64[cmd_s + gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.length] = t0
            a0 := st_s
            a1 := cmd_s
            a2 = gcmd.GpuCmdHeader.SIZE + gcmd.GpuBindTableEntry.SIZE
            addr @a3, sim_lookup_surface
            a4 = 0
            a5 = 0
            invoke intel.rcs_submit_gpu1
            t0 = err.ERR_INVAL
            if r0 ~= t0 then
                a0 = 987
                invoke fail_step
            end

            // Confirm NOT A SINGLE WORD was written to RCS0 ring across all 5 hostile rejections!
            t0:32 = mem32[sim_s + SimDisp.rcs_tail]
            if t0 ~= tail0_s then
                a0 = 984
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_tail_writes]
            t1 = mem64[stack + frame.out_fence]
            if t0 ~= t1 then
                a0 = 985
                invoke fail_step
            end

            // ---- Test 6: Bounded Hang Detection Timeout (rcs_auto_complete = 0) -> ERR_TIMED_OUT ----
            t0 = 0
            mem32[sim_s + SimDisp.rcs_auto_complete] = t0:32
            a0 := st_s
            a1 = 999                            // never written to HWSP
            a2 = 4                              // bounded 4 polls
            invoke intel.rcs_wait_fence
            t0 = err.ERR_TIMED_OUT
            if r1 ~= t0 then
                a0 = 986
                invoke fail_step
            end

            // ---- Test 7: RCS0 16 KiB Ring Wraparound & Backpressure Protection ----
            // Encode a valid GPU1 submission (bind + compute + barrier = 108 B -> 112 B aligned in ring)
            addr_stack @a0, frame.enc
            a1 := cmd_s
            movi @a2, 4096
            a3 = 0
            invoke gcmd.cmd_begin
            addr_stack @a0, frame.enc
            a1 = 0
            a2 = 1
            a3 = 0
            movi @a4, 4096
            invoke gcmd.cmd_bind_surface
            addr_stack @t1, frame.bslots
            a0 = 0
            mem32[t1 + 0] = a0:32
            addr_stack @a0, frame.enc
            a1 = 1
            addr_stack @a2, frame.bslots
            a3 = 1
            addr_stack @a4, frame.disp
            invoke gcmd.cmd_compute_dispatch
            addr_stack @a0, frame.enc
            a1 = gtypes.GPU_BARRIER_COMPUTE_TO_COMPUTE
            invoke gcmd.cmd_barrier
            addr_stack @a0, frame.enc
            invoke gcmd.cmd_end
            len_s := r0

            // 7a. Submit 200 times with rcs_auto_complete=1 (> 22 KiB > 16 KiB ring: wraps cleanly!)
            t0 = 1
            mem32[sim_s + SimDisp.rcs_auto_complete] = t0:32
            tail0_s = 0
            while tail0_s <u 200 do
                a0 := st_s
                a1 := cmd_s
                a2 := len_s
                addr @a3, sim_lookup_surface
                a4 = 0
                a5 = 0
                invoke intel.rcs_submit_gpu1
                if r0 ~= err.OK then
                    a0 = 988
                    invoke fail_step
                end
                tail0_s += 1
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_tail]
            t1:32 = mem32[sim_s + SimDisp.rcs_head]
            if t0 ~= t1 then
                a0 = 989
                invoke fail_step
            end

            // 7b. Stall GPU (rcs_auto_complete=0), fill ring near RCS_RING_BYTES, and verify
            //     backpressure returns ERR_AGAIN WITHOUT overwriting unread commands at rcs_head!
            t0 = 0
            mem32[sim_s + SimDisp.rcs_auto_complete] = t0:32

            // Submit first stalled batch and snapshot unread dword at sim_ring_buf[rcs_head]
            a0 := st_s
            a1 := cmd_s
            a2 := len_s
            addr @a3, sim_lookup_surface
            a4 = 0
            a5 = 0
            invoke intel.rcs_submit_gpu1
            if r0 ~= err.OK then
                a0 = 990
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_head]
            t1 = mem64[sim_s + SimDisp.rcs_ring_va]
            t0:32 = mem32[t1 + t0]
            mem64[stack + frame.out_fence] = t0         // saved unread dword at rcs_head

            // Keep submitting until ring free-space check triggers ERR_AGAIN
            tail0_s = 0
            t0 = 0
            mem64[stack + frame.bslots + 8] = t0        // hit_backpressure = 0
            while tail0_s <u 256 do
                t0:32 = mem32[st_s + intel.IntelState.rcs_tail]
                mem64[stack + frame.bslots + 0] = t0    // snapshot tail before submit
                a0 := st_s
                a1 := cmd_s
                a2 := len_s
                addr @a3, sim_lookup_surface
                a4 = 0
                a5 = 0
                invoke intel.rcs_submit_gpu1
                t1 = err.ERR_AGAIN
                if r0 == t1 then
                    t0 = 1
                    mem64[stack + frame.bslots + 8] = t0
                    break
                end
                if r0 ~= err.OK then
                    a0 = 991
                    invoke fail_step
                end
                tail0_s += 1
            end
            t0 = mem64[stack + frame.bslots + 8]
            if t0 == 0 then
                a0 = 992
                invoke fail_step
            end
            // Verify tail did NOT move on ERR_AGAIN and unread command at rcs_head was NOT overwritten!
            t0:32 = mem32[st_s + intel.IntelState.rcs_tail]
            t1 = mem64[stack + frame.bslots + 0]
            if t0 ~= t1 then
                a0 = 993
                invoke fail_step
            end
            t0:32 = mem32[sim_s + SimDisp.rcs_head]
            t1 = mem64[sim_s + SimDisp.rcs_ring_va]
            t0:32 = mem32[t1 + t0]
            t1 = mem64[stack + frame.out_fence]
            if t0 ~= t1 then
                a0 = 994
                invoke fail_step
            end

            // 7c. Simulate GPU draining head up to tail -> next submit MUST immediately succeed!
            t0:32 = mem32[sim_s + SimDisp.rcs_tail]
            mem32[sim_s + SimDisp.rcs_head] = t0:32
            t0 = mem64[st_s + intel.IntelState.rcs_fence_seq]
            t1 = mem64[sim_s + SimDisp.rcs_hwsp_va]
            mem64[t1] = t0
            t0 = 1
            mem32[sim_s + SimDisp.rcs_auto_complete] = t0:32

            a0 := st_s
            a1 := cmd_s
            a2 := len_s
            addr @a3, sim_lookup_surface
            a4 = 0
            a5 = 0
            invoke intel.rcs_submit_gpu1
            if r0 ~= err.OK then
                a0 = 995
                invoke fail_step
            end
        end
        ret
    end

// ============================================================================
// Top-Level Test Runner
// ============================================================================

align 4
run_all_tests:
    do
        let arena_s @ abi.s0
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0

        frame save abi.lr, abi.s0, align 16
            addr @arena_s, bss_base

            invoke test_pci_classification

            a0 := arena_s
            invoke test_gen9_gop_and_flip

            a0 := arena_s
            invoke test_gen12_gmbus_edid

            a0 := arena_s
            invoke test_xe_dp_aux_and_dpcd

            a0 := arena_s
            invoke test_gen9_packed_pwm_backlight

            a0 := arena_s
            invoke test_split_pwm_tgl_and_bxt

            a0 := arena_s
            invoke test_edp_aux_dpcd_backlight

            a0 := arena_s
            invoke test_safe_zero_modeset_dpms

            a0 := arena_s
            invoke test_ggtt_pte_and_allocator

            a0 := arena_s
            invoke test_hw_cursor_plane

            a0 := arena_s
            invoke test_night_light_gamma_lut

            a0 := arena_s
            invoke test_forward_plus_rcs0_submission

            a0 = 1
            addr @a1, msg_pass
            a2 = MSG_PASS_LEN
            invoke host_write

            r0 = 0
        end
        ret
    end

// ============================================================================
// Emitted Shared Hardware Engine, Stdlib & Read-Only Data
// ============================================================================

emit intel.text
emit gcmd.text
emit math.text
emit edid.text
emit dpcd.text
emit mem.text

align 16
emit edid.rodata
emit math.rodata

align 4
// (u16 device_id, u16 expected_gen) x 15
pci_test_vectors:
    word 0x1912, intel.INTEL_DISP_GEN9          // Skylake
    word 0x5912, intel.INTEL_DISP_GEN9          // Kaby Lake
    word 0x3e92, intel.INTEL_DISP_GEN9          // Coffee Lake
    word 0x9bc8, intel.INTEL_DISP_GEN9          // Comet Lake
    word 0x5a84, intel.INTEL_DISP_GEN9          // Apollo Lake
    word 0x3184, intel.INTEL_DISP_GEN9          // Gemini Lake
    word 0x8a52, intel.INTEL_DISP_GEN11         // Ice Lake
    word 0x9a49, intel.INTEL_DISP_GEN12         // Tiger Lake
    word 0x4c8a, intel.INTEL_DISP_GEN12         // Rocket Lake
    word 0x46a6, intel.INTEL_DISP_GEN12         // Alder Lake
    word 0xa780, intel.INTEL_DISP_GEN12         // Raptor Lake
    word 0x56a0, intel.INTEL_DISP_XE            // Arc Alchemist
    word 0x7d55, intel.INTEL_DISP_XE            // Meteor Lake
    word 0x64a0, intel.INTEL_DISP_XE            // Lunar Lake
    word 0x7d67, intel.INTEL_DISP_XE            // Arrow Lake

// DPCD 0x0000..0x000F: DP 1.4 (0x14), HBR3 (0x1E = 8.1 Gbps), 4 lanes + enhanced framing (0x84)
dpcd_hbr3_4lane:
    byte 0x14, dpcd.RATE_HBR3, 0x84, 0x01, 0x01, 0x00, 0x01, 0x80
    byte 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00

// VESA EDID 1.4 Template #1 (GMBUS): 2560x1600 @ 60.000 Hz (h_tot=2720, v_tot=1650, pclk=269280 kHz), 300x188 mm, "RUBY-GMBUS"
edid_gmbus_tmpl:
    byte 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00     // 0..7: EDID magic
    byte 0x48, 0x59, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00     // 8..15: mfg="RBY", prod=1, serial=1
    byte 0x01, 0x24, 0x01, 0x04                             // 16..19: week=1, year=2026, EDID 1.4
    byte 0xa5, 0x1e, 0x13, 0x78, 0x02                       // 20..24: digital 8bpc DP, 30x19 cm, gamma 2.2
    byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 // 25..34: chromaticity
    byte 0x00, 0x00, 0x00                                   // 35..37: established timings
    byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01     // 38..45: standard timings (unused)
    byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01     // 46..53: standard timings (unused)
    // 54..71: DTD #1 — 2560x1600 @ 60.000 Hz, 300x188 mm
    byte 0x30, 0x69, 0x00, 0xa0, 0xa0, 0x40, 0x32, 0x60, 0x30, 0x20, 0x36, 0x00, 0x2c, 0xbc, 0x10, 0x00, 0x00, 0x1e
    // 72..89: Display Descriptor 0xFC (Monitor Name = "RUBY-GMBUS")
    byte 0x00, 0x00, 0x00, 0xfc, 0x00, 'R', 'U', 'B', 'Y', '-', 'G', 'M', 'B', 'U', 'S', 0x0a, 0x20, 0x20
    // 90..107: Dummy descriptor
    byte 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    // 108..125: Dummy descriptor
    byte 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    // 126..127: ext_count=0, checksum (filled dynamically by finalize_edid_checksum)
    byte 0x00, 0x00
edid_gmbus_tmpl_end:
assert (edid_gmbus_tmpl_end - edid_gmbus_tmpl) == 128

// VESA EDID 1.4 Template #2 (DP AUX): 3840x2160 @ 60.000 Hz (h_tot=4000, v_tot=2250, pclk=540000 kHz), 597x336 mm, "RUBY-DPAUX"
edid_dpaux_tmpl:
    byte 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00     // 0..7: EDID magic
    byte 0x48, 0x59, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00     // 8..15: mfg="RBY", prod=2, serial=2
    byte 0x01, 0x24, 0x01, 0x04                             // 16..19: week=1, year=2026, EDID 1.4
    byte 0xb5, 0x3c, 0x22, 0x78, 0x02                       // 20..24: digital 10bpc DP, 60x34 cm, gamma 2.2
    byte 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 // 25..34: chromaticity
    byte 0x00, 0x00, 0x00                                   // 35..37: established timings
    byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01     // 38..45: standard timings (unused)
    byte 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01     // 46..53: standard timings (unused)
    // 54..71: DTD #1 — 3840x2160 @ 60.000 Hz, 597x336 mm
    byte 0xf0, 0xd2, 0x00, 0xa0, 0xf0, 0x70, 0x5a, 0x80, 0x30, 0x20, 0x36, 0x00, 0x55, 0x50, 0x21, 0x00, 0x00, 0x1e
    // 72..89: Display Descriptor 0xFC (Monitor Name = "RUBY-DPAUX")
    byte 0x00, 0x00, 0x00, 0xfc, 0x00, 'R', 'U', 'B', 'Y', '-', 'D', 'P', 'A', 'U', 'X', 0x0a, 0x20, 0x20
    // 90..107: Dummy descriptor
    byte 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    // 108..125: Dummy descriptor
    byte 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    // 126..127: ext_count=0, checksum (filled dynamically by finalize_edid_checksum)
    byte 0x00, 0x00
edid_dpaux_tmpl_end:
assert (edid_dpaux_tmpl_end - edid_dpaux_tmpl) == 128

name_gmbus:
    byte "RUBY-GMBUS", 0
name_dpaux:
    byte "RUBY-DPAUX", 0

msg_pass:
    byte "[DISP_INTEL HOST TEST] ALL 12 SUITES PASSED (PCI_ID, GOP/Flip, GMBUS, DP AUX/DPCD, Gen9 PWM, Split PWM, eDP AUX, Safe DPMS, GGTT/SG, HW Cursor/DDB, Night Light LUT, Forward+ RCS0 GPU)\n"
msg_pass_end:
assert (msg_pass_end - msg_pass) == MSG_PASS_LEN

msg_fail:
    byte "[DISP_INTEL HOST TEST] FAIL at step "
msg_fail_end:
assert (msg_fail_end - msg_fail) == MSG_FAIL_LEN

text_end:
if_abi darwin_a64
    align 0x4000
else
    align 0x1000
end
file_end:
bss_base:
