// boot/uefi/uefi_common.asm — Portable 100% PIC UEFI Boot Services loader core (x86_64 + aarch64)
// Shared by boot/uefi/x86_64.asm (BOOTX64.EFI) and boot/uefi/aarch64.asm (BOOTAA64.EFI).
// Strict Boot-Services-only: ZERO UEFI Runtime Services pointers read or invoked.

import "exe/exe.asm" as sgex
import "std/mem.asm" as mem
import "l0/types.asm" as typ
import "l0/boot_info.asm" as bi
import "boot/common/gex_load.asm" as gl
import "boot/common/boot_pt.asm" as bpt

if_arch x86
    UEFI_IS_ARM64 = 0
elseif_arch aarch64
    UEFI_IS_ARM64 = 1
end

// ---- UEFI 64-bit Table & Protocol Offsets ----
EFI_ST_BOOT_SERVICES    = 0x60
EFI_ST_NUM_TABLES       = 0x68
EFI_ST_CONFIG_TABLE     = 0x70
EFI_BS_ALLOC_PAGES      = 0x28
EFI_BS_FREE_PAGES       = 0x30
EFI_BS_GET_MMAP         = 0x38
EFI_BS_FREE_POOL        = 0x48
EFI_BS_HANDLE_PROTO     = 0x98
EFI_BS_EXIT_BS          = 0xe8
EFI_BS_SET_WATCHDOG     = 0x100
EFI_BS_LOCATE_HBUF      = 0x138
EFI_BS_LOCATE_PROTO     = 0x140
EFI_LI_DEVICE_HANDLE    = 0x18
EFI_LI_LOAD_OPT_SIZE    = 0x30
EFI_LI_LOAD_OPT         = 0x38
EFI_SFS_OPEN_VOLUME     = 0x08
EFI_FILE_OPEN           = 0x08
EFI_FILE_CLOSE          = 0x10
EFI_FILE_READ           = 0x20
EFI_FILE_GET_INFO       = 0x40
EFI_PXE_MTFTP           = 0x28
EFI_PXE_MODE            = 0x68
EFI_PXE_OP_GET_SIZE     = 1                 // EFI_PXE_BASE_CODE_TFTP_GET_FILE_SIZE
EFI_PXE_OP_READ_FILE    = 2                 // EFI_PXE_BASE_CODE_TFTP_READ_FILE
EFI_PXE_MODE_STARTED    = 0x00
EFI_PXE_MODE_USING_IPV6 = 0x03
EFI_PXE_MODE_DHCP_ACK_R = 0x09
EFI_PXE_MODE_PROXY_R    = 0x0a
EFI_PXE_MODE_PXE_REP_R  = 0x0c
EFI_PXE_MODE_DHCP_ACK   = 0x5f4
EFI_PXE_MODE_PROXY_OFF  = 0xbb4
EFI_PXE_MODE_PXE_REPLY  = 0x1734
EFI_PXE_PKT_SIADDR      = 20
EFI_PXE_PKT_BOOTFILE    = 108
EFI_PXE_PKT_MAGIC       = 236
EFI_PXE_PKT_OPTIONS     = 240
EFI_PXE_PKT_SIZE        = 1472
EFI_PXE_DHCP_MAGIC_LE   = 0x63538263
EFI_PXE_MAX_FILE_BYTES  = 128 * 1024 * 1024
EFI_PXE_FALLBACK_BYTES  = 32 * 1024 * 1024
EFI_PXE_PREFIX_CAP      = 128
EFI_PXE_PATH_CAP        = 256
EFI_GOP_QUERY_MODE      = 0x00
EFI_GOP_SET_MODE        = 0x08
EFI_GOP_MODE            = 0x18
UEFI_GOP_MAX_BYTES      = 16360 * 4096
EFI_ALLOC_MAX_ADDR      = 1
EFI_LOADER_DATA         = 2
EFI_LOAD_ERROR          = 0x8000000000000001
EFI_BUFFER_TOO_SMALL    = 0x8000000000000005
EFI_POST_EBS_ERROR      = 2
EFI_HHDM_MAX_PA         = 0x00003ffffffff000

// Single contiguous pre-EBS scratch allocation (< 64 TiB); raw EFI mmap is dynamically probed & allocated
SCRATCH_PT_PAGES        = 512
SCRATCH_PT_END_OFF      = SCRATCH_PT_PAGES * 4096
SCRATCH_KSTACK_TOP_OFF  = (SCRATCH_PT_PAGES + 4) * 4096
SCRATCH_BOOT_INFO_OFF   = (SCRATCH_PT_PAGES + 4) * 4096    // +0 boot_info, +256 gex_info, +384 pt_pool_desc, +1024 cmdline (3072 B)
SCRATCH_EXE_INFO_OFF    = SCRATCH_BOOT_INFO_OFF + 256
SCRATCH_PT_DESC_OFF     = SCRATCH_BOOT_INFO_OFF + 384
SCRATCH_CMDLINE_OFF     = SCRATCH_BOOT_INFO_OFF + 1024
SCRATCH_CMDLINE_MAX     = 3071
SCRATCH_MMAP_OFF        = (SCRATCH_PT_PAGES + 5) * 4096    // 24 KiB == 1024 * 24 B (gl.BOOT_MMAP_CAP)
SCRATCH_TOTAL_PAGES     = SCRATCH_PT_PAGES + 11            // 523 pages = 2092 KiB
EFI_MMAP_SLACK_BYTES    = 16384                            // +4 pages slack for allocation & EBS retries
UEFI_FDT_MAX_DEPTH      = 8

region rdata, align=8
    guid_loaded_img: qword 0x11d295625b1b31a1, 0x3b7269c9a0003f8e
    guid_simple_fs:  qword 0x11d26459964e5b22, 0x3b7269c9a000398e
    guid_file_info:  qword 0x11d26d3f09576e92, 0x3b7269c9a000398e
    guid_pxe_bc:     qword 0x11d3ac2803c4e603, 0x4dc13f2790002d9a
    guid_gop:        qword 0x4a3823dc9042a9de, 0x6a5180d0de7afb96
    guid_edid_active: qword 0x44ec9f36bd8c1056, 0x8679817f33a6a892
    guid_edid_disc:  qword 0x41fad3801c0c34f6, 0xaa661a6cd08a49a0
    guid_acpi20:     qword 0x11d3e4f18868e871, 0x81883cc7800022bc
    guid_acpi10:     qword 0x11d32d88eb9d2d30, 0x4dc13f279000169a
    guid_fdt:        qword 0x41a5f19cb1b621d5, 0xe0aa692c15d90b83
    // EFI_MEMORY_TYPE (0..15) -> RubyMemRegion.kind
    // 0:RES, 1-2:BOOT_RECLAIM, 3-4:USABLE, 5-6:RES(Runtime), 7:USABLE, 8:RES, 9:ACPI_RECLAIM, 10:ACPI_NVS, 11-12:MMIO, 13-15:RES
    efi_kind_tbl:    byte 2, 6, 6, 1, 1, 2, 2, 1, 2, 3, 4, 5, 5, 2, 2, 2
    wstr_kernel:     word '\\', 'r', 'u', 'b', 'y', '.', 'e', 'x', 'e', 0
    wstr_initrd:     word '\\', 'i', 'n', 'i', 't', 'r', 'd', '.', 'l', 'z', '4', 0
    wstr_cmdline:    word '\\', 'c', 'm', 'd', 'l', 'i', 'n', 'e', '.', 't', 'x', 't', 0
    str_pxe_kernel:  byte "ruby.exe", 0
    str_pxe_initrd:  byte "initrd.lz4", 0
    str_pxe_cmdline: byte "cmdline.txt", 0
    str_psci:        byte "psci", 0
    str_method:      byte "method", 0
    str_hvc:         byte "hvc", 0
    str_smc:         byte "smc", 0
    str_compatible:  byte "compatible", 0
    str_status:      byte "status", 0
    str_disabled:    byte "disabled", 0
    str_reg:         byte "reg", 0
    str_addr_cells:  byte "#address-cells", 0
    str_pl011:       byte "arm,pl011", 0
    str_ns16550a:    byte "ns16550a", 0
    str_ns16550:     byte "ns16550", 0
    str_psci_compat: byte "arm,psci-1.0", 0
end

region text
    // SysV / AAPCS64 -> UEFI 5-arg call bridge: efi_call(arg0=fn, arg1=u0, arg2=u1, arg3=u2, arg4=u3, arg5=u4) -> ret0
    align 16
    efi_call:
    if_arch x86
        sub rsp, 40
        mov r11, rdi
        mov [rsp + 32], r9
        mov r9, r8
        mov r8, rcx
        mov rcx, rsi
        call r11
        add rsp, 40
        ret
    elseif_arch aarch64
        mov x9, x0
        mov x0, x1
        mov x1, x2
        mov x2, x3
        mov x3, x4
        mov x4, x5
        br x9
    end

    // SysV / AAPCS64 -> UEFI 10-arg call bridge: efi_call10(arg0=fn, arg1=u64_args10_ptr) -> ret0
    align 16
    efi_call10:
    if_arch x86
        sub rsp, 88
        mov r11, rdi
        mov r10, rsi
        mov rcx, [r10 + 0]
        mov rdx, [r10 + 8]
        mov r8, [r10 + 16]
        mov r9, [r10 + 24]
        mov rax, [r10 + 32]
        mov [rsp + 32], rax
        mov rax, [r10 + 40]
        mov [rsp + 40], rax
        mov rax, [r10 + 48]
        mov [rsp + 48], rax
        mov rax, [r10 + 56]
        mov [rsp + 56], rax
        mov rax, [r10 + 64]
        mov [rsp + 64], rax
        mov rax, [r10 + 72]
        mov [rsp + 72], rax
        call r11
        add rsp, 88
        ret
    elseif_arch aarch64
        sub sp, sp, 32
        stp x29, x30, [sp, 16]
        mov x9, x0
        mov x12, x1
        ldp x10, x11, [x12, 64]
        stp x10, x11, [sp, 0]
        ldp x0, x1, [x12, 0]
        ldp x2, x3, [x12, 16]
        ldp x4, x5, [x12, 32]
        ldp x6, x7, [x12, 48]
        blr x9
        ldp x29, x30, [sp, 16]
        add sp, sp, 32
        ret
    end

    // guid_eq(arg0=g1, arg1=g2) -> ret0=1 if equal else 0
    align 4
    contract guid_eq
        inputs    abi.arg0, abi.arg1
        outputs   abi.ret0
        clobbers  abi.arg2, abi.arg3, abi.ret0, flags
        stack_max 0
        stack_net 0
    end
    guid_eq:
        do
            let g1 @ abi.arg0, g2 @ abi.arg1, lo1 @ abi.arg2, lo2 @ abi.arg3, r0 @ abi.ret0
            lo1 = mem64[g1]
            lo2 = mem64[g2]
            if lo1 ~= lo2 then
                r0 = 0
                ret
            end
            lo1 = mem64[g1 + 8]
            lo2 = mem64[g2 + 8]
            r0 = 0
            if lo1 == lo2 then
                r0 = 1
            end
            ret
        end

    // efi_alloc_pages(arg0=bs, arg1=pages) -> ret0=phys_addr (< 64 TiB) or 0 on failure
    align 4
    efi_alloc_pages:
        do
            let bs @ abi.arg0, pages @ abi.arg1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, r0 @ abi.ret0
            frame save abi.lr, locals(pa: u64), align 16
                a3 := pages
                a0 = mem64[bs + EFI_BS_ALLOC_PAGES]
                movi @a1, EFI_HHDM_MAX_PA
                mem64[stack + frame.pa] = a1
                a1 = EFI_ALLOC_MAX_ADDR
                a2 = EFI_LOADER_DATA
                addr_stack @a4, frame.pa
                invoke efi_call
                if r0 ~= 0 then
                    r0 = 0
                else
                    r0 = mem64[stack + frame.pa]
                end
            end
            ret
        end

    // efi_read_file(arg0=bs, arg1=root, arg2=wname) -> (ret0=buf_pa [0 on err], ret1=file_size)
    align 4
    efi_read_file:
        do
            let in_bs @ abi.arg0, in_root @ abi.arg1, in_name @ abi.arg2
            let bs @ abi.s0, fptr @ abi.s1, fsize @ abi.s2, buf @ abi.s3, got @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(fh: u64, sz: u64, finfo: u8[256]), align 16
                bs = in_bs
                fptr = 0
                mem64[stack + frame.fh] = fptr

                a0 = mem64[in_root + EFI_FILE_OPEN]
                a3 := in_name
                a1 := in_root
                addr_stack @a2, frame.fh
                a4 = 1
                a5 = 0
                invoke efi_call
                if r0 ~= 0 then
                    goto .fail
                end
                fptr = mem64[stack + frame.fh]

                a0 = 256
                mem64[stack + frame.sz] = a0
                a0 = mem64[fptr + EFI_FILE_GET_INFO]
                a1 := fptr
                addr @a2, guid_file_info
                addr_stack @a3, frame.sz
                addr_stack @a4, frame.finfo
                invoke efi_call
                if r0 ~= 0 then
                    goto .close_fail
                end
                fsize = mem64[stack + frame.finfo + 8]
                if fsize == 0 then
                    goto .close_fail
                end

                a0 := bs
                a1 = fsize
                a1 += typ.PAGE_OFFSET_MASK
                a1 >>= typ.PAGE_SHIFT
                invoke efi_alloc_pages
                if r0 == 0 then
                    goto .close_fail
                end
                buf := r0

                got = 0
                while got <u fsize do
                    a0 = fsize
                    a0 -= got
                    mem64[stack + frame.sz] = a0
                    a0 = mem64[fptr + EFI_FILE_READ]
                    a1 := fptr
                    addr_stack @a2, frame.sz
                    a3 = buf
                    a3 += got
                    invoke efi_call
                    if r0 ~= 0 then
                        goto .close_fail
                    end
                    a0 = mem64[stack + frame.sz]
                    if a0 == 0 then
                        goto .close_fail
                    end
                    got += a0
                end

                a0 = mem64[fptr + EFI_FILE_CLOSE]
                a1 := fptr
                invoke efi_call
                r0 := buf
                r1 := fsize
                goto .done
            .close_fail:
                a0 = mem64[fptr + EFI_FILE_CLOSE]
                a1 := fptr
                invoke efi_call
            .fail:
                r0 = 0
                r1 = 0
            .done:
            end
            ret
        end

    // uefi_pxe_scan_opt(arg0=pkt, arg1=opt_code, arg2=out_ptr, arg3=max_len) -> ret0=copied_len (0 if absent)
    align 4
    contract uefi_pxe_scan_opt
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 0
        stack_net 0
    end
    uefi_pxe_scan_opt:
        do
            let pkt @ abi.arg0, code @ abi.arg1, out @ abi.arg2, maxl @ abi.arg3
            let off @ abi.arg4, olen @ abi.arg5, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            t0:32 = mem32[pkt + EFI_PXE_PKT_MAGIC]
            movi @t1, EFI_PXE_DHCP_MAGIC_LE
            if t0:32 ~= t1:32 then
                r0 = 0
                ret
            end

            off = EFI_PXE_PKT_OPTIONS
            while off <u EFI_PXE_PKT_SIZE do
                t0 = mem8[pkt + off]
                if t0 == 0 then
                    off += 1
                    continue
                end
                if t0 == 255 then
                    break
                end
                t1 = off
                t1 += 2
                if t1 >u EFI_PXE_PKT_SIZE then
                    break
                end
                off += 1
                olen = mem8[pkt + off]
                off += 1
                t1 = off
                t1 += olen
                if t1 >u EFI_PXE_PKT_SIZE then
                    break
                end
                if t0 == code then
                    if olen >u maxl then
                        olen := maxl
                    end
                    code = 0
                    while code <u olen do
                        t1 = off
                        t1 += code
                        t0 = mem8[pkt + t1]
                        mem8[out + code] = t0
                        code += 1
                    end
                    r0 := olen
                    ret
                end
                off += olen
            end
            r0 = 0
            ret
        end

    // uefi_pxe_extract_prefix(arg0=bf_ptr, arg1=bf_max, arg2=out_pfx, arg3=pfx_cap) -> ret0=prefix_len
    // Extracts directory prefix (through last '/' or '\') from a BOOTP/DHCP bootfile path.
    align 4
    contract uefi_pxe_extract_prefix
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 0
        stack_net 0
    end
    uefi_pxe_extract_prefix:
        do
            let bf @ abi.arg0, bf_max @ abi.arg1, out @ abi.arg2, cap @ abi.arg3
            let idx @ abi.arg4, last_sep @ abi.arg5, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            if cap == 0 then
                r0 = 0
                ret
            end
            idx = 0
            last_sep = 0
            while idx <u bf_max do
                t0 = mem8[bf + idx]
                if t0 == 0 then
                    break
                end
                if t0 == '/' then
                    last_sep = idx
                    last_sep += 1
                elseif t0 == '\\' then
                    last_sep = idx
                    last_sep += 1
                end
                idx += 1
            end
            t1 = cap
            t1 -= 1
            if last_sep >u t1 then
                last_sep := t1
            end
            idx = 0
            while idx <u last_sep do
                t0 = mem8[bf + idx]
                mem8[out + idx] = t0
                idx += 1
            end
            t0 = 0
            mem8[out + last_sep] = t0
            r0 := last_sep
            ret
        end

    // uefi_pxe_pkt_probe(arg0=pkt, arg1=out_ip16, arg2=out_pfx, arg3=pfx_cap) -> (ret0=ok, ret1=pfx_len)
    align 4
    contract uefi_pxe_pkt_probe
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
        outputs   abi.ret0, abi.ret1
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
        stack_max 224
        stack_net 0
    end
    uefi_pxe_pkt_probe:
        do
            let in_pkt @ abi.arg0, in_ip @ abi.arg1, in_pfx @ abi.arg2, in_cap @ abi.arg3
            let pkt @ abi.s0, ip16 @ abi.s1, pfx @ abi.s2, cap @ abi.s3, ip32 @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(opt67: u8[128]), align 16
                pkt = in_pkt
                ip16 = in_ip
                pfx = in_pfx
                cap = in_cap

                t0 = 0
                mem64[ip16 + 0] = t0
                mem64[ip16 + 8] = t0

                ip32:32 = mem32[pkt + EFI_PXE_PKT_SIADDR]
                if ip32:32 == 0 then
                    // Fallback to DHCP Option 54 (Server Identifier) when siaddr is omitted
                    a0 := pkt
                    a1 = 54
                    a2 := ip16
                    a3 = 4
                    invoke uefi_pxe_scan_opt
                    if r0 == 4 then
                        ip32:32 = mem32[ip16 + 0]
                    end
                end
                if ip32:32 == 0 then
                    r0 = 0
                    r1 = 0
                    goto .done
                end
                mem32[ip16 + 0] = ip32:32

                t0 = mem8[pkt + EFI_PXE_PKT_BOOTFILE]
                if t0 ~= 0 then
                    a0 = pkt
                    a0 += EFI_PXE_PKT_BOOTFILE
                    a1 = 128
                    a2 := pfx
                    a3 := cap
                    invoke uefi_pxe_extract_prefix
                    r1 := r0
                else
                    // Fallback to DHCP Option 67 (Bootfile Name)
                    a0 := pkt
                    a1 = 67
                    addr_stack @a2, frame.opt67
                    a3 = 128
                    invoke uefi_pxe_scan_opt
                    if r0 ~= 0 then
                        a1 := r0
                        addr_stack @a0, frame.opt67
                        a2 := pfx
                        a3 := cap
                        invoke uefi_pxe_extract_prefix
                        r1 := r0
                    else
                        if cap ~= 0 then
                            t0 = 0
                            mem8[pfx + 0] = t0
                        end
                        r1 = 0
                    end
                end
                r0 = 1
            .done:
            end
            ret
        end

    // uefi_pxe_extract_info(arg0=mode_ptr, arg1=out_ip16, arg2=out_pfx, arg3=pfx_cap) -> (ret0=ok, ret1=pfx_len)
    // Extracts IPv4 TFTP server IP & optional bootfile directory prefix from EFI_PXE_BASE_CODE_MODE.
    align 4
    contract uefi_pxe_extract_info
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
        outputs   abi.ret0, abi.ret1
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
        stack_max 288
        stack_net 0
    end
    uefi_pxe_extract_info:
        do
            let in_mode @ abi.arg0, in_ip @ abi.arg1, in_pfx @ abi.arg2, in_cap @ abi.arg3
            let mode @ abi.s0, ip16 @ abi.s1, pfx @ abi.s2, cap @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                mode = in_mode
                ip16 = in_ip
                pfx = in_pfx
                cap = in_cap

                if mode == 0 then
                    goto .fail
                end
                t0 = mem8[mode + EFI_PXE_MODE_STARTED]
                if t0 == 0 then
                    goto .fail
                end
                t0 = mem8[mode + EFI_PXE_MODE_USING_IPV6]
                if t0 ~= 0 then
                    goto .fail
                end

                // Priority 1: PxeReply (dedicated PXE boot server reply)
                t0 = mem8[mode + EFI_PXE_MODE_PXE_REP_R]
                if t0 ~= 0 then
                    movi @a0, EFI_PXE_MODE_PXE_REPLY
                    a0 += mode
                    a1 := ip16
                    a2 := pfx
                    a3 := cap
                    invoke uefi_pxe_pkt_probe
                    if r0 ~= 0 then
                        goto .done
                    end
                end

                // Priority 2: ProxyOffer (ProxyDHCP server, e.g. dnsmasq --dhcp-range=...,proxy)
                t0 = mem8[mode + EFI_PXE_MODE_PROXY_R]
                if t0 ~= 0 then
                    movi @a0, EFI_PXE_MODE_PROXY_OFF
                    a0 += mode
                    a1 := ip16
                    a2 := pfx
                    a3 := cap
                    invoke uefi_pxe_pkt_probe
                    if r0 ~= 0 then
                        goto .done
                    end
                end

                // Priority 3: DhcpAck (standard DHCP + PXE next-server, e.g. QEMU SLIRP / ISC DHCP)
                t0 = mem8[mode + EFI_PXE_MODE_DHCP_ACK_R]
                if t0 ~= 0 then
                    movi @a0, EFI_PXE_MODE_DHCP_ACK
                    a0 += mode
                    a1 := ip16
                    a2 := pfx
                    a3 := cap
                    invoke uefi_pxe_pkt_probe
                    if r0 ~= 0 then
                        goto .done
                    end
                end

            .fail:
                r0 = 0
                r1 = 0
            .done:
            end
            ret
        end

    // uefi_join_path(arg0=pfx, arg1=pfx_len, arg2=name_cstr, arg3=out_buf, arg4=out_cap) -> ret0=total_len (0 on err)
    align 4
    contract uefi_join_path
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 0
        stack_net 0
    end
    uefi_join_path:
        do
            let pfx @ abi.arg0, plen @ abi.arg1, name @ abi.arg2, out @ abi.arg3, cap @ abi.arg4
            let dst @ abi.arg5, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            if cap <u 2 then
                r0 = 0
                ret
            end
            t1 = cap
            t1 -= 1
            if plen >=u t1 then
                r0 = 0
                ret
            end
            dst = 0
            while dst <u plen do
                t0 = mem8[pfx + dst]
                mem8[out + dst] = t0
                dst += 1
            end
            r0 = 0
            while dst <u t1 do
                t0 = mem8[name + r0]
                if t0 == 0 then
                    mem8[out + dst] = t0
                    r0 := dst
                    ret
                end
                mem8[out + dst] = t0
                dst += 1
                r0 += 1
            end
            r0 = 0
            ret
        end

    // uefi_parse_load_options(arg0=opts_utf16, arg1=opts_bytes, arg2=out_ascii, arg3=out_cap) -> ret0=out_len
    // Converts UTF-16LE LoadedImage->LoadOptions into UTF-8/ASCII cmdline, stripping optional argv[0] *.efi token.
    align 4
    contract uefi_parse_load_options
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 0
        stack_net 0
    end
    uefi_parse_load_options:
        do
            let src @ abi.arg0, sbytes @ abi.arg1, dst @ abi.arg2, cap @ abi.arg3
            let n @ abi.arg4, i @ abi.arg5, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            if src == 0 then
                r0 = 0
                ret
            end
            if cap <u 2 then
                r0 = 0
                ret
            end
            sbytes >>= 1                            // UTF-16 code units
            if sbytes == 0 then
                r0 = 0
                ret
            end

            // Skip leading ASCII whitespace
            i = 0
            while i <u sbytes do
                t0 = mem16[src + i * 2]
                if t0 == 0 then
                    r0 = 0
                    ret
                end
                if t0 ~= ' ' then
                    if t0 ~= '\t' then
                        break
                    end
                end
                i += 1
            end
            if i >=u sbytes then
                r0 = 0
                ret
            end

            // Copy remaining printable ASCII chars up to CR/LF/NUL/cap
            n = 0
            t1 = cap
            t1 -= 1
            while i <u sbytes do
                if n >=u t1 then
                    break
                end
                t0 = mem16[src + i * 2]
                match t0
                when 0, 10, 13 then
                    break
                end
                if t0 >=u 0x20 then
                    if t0 <=u 0x7e then
                        mem8[dst + n] = t0
                        n += 1
                    end
                end
                i += 1
            end
            t0 = 0
            mem8[dst + n] = t0
            if n == 0 then
                r0 = 0
                ret
            end

            // If token 0 ends with ".efi" (case-insensitive), strip argv[0] + whitespace
            i = 0
            while i <u n do
                t0 = mem8[dst + i]
                if t0 == ' ' then
                    break
                end
                if t0 == '\t' then
                    break
                end
                i += 1
            end
            if i >=u 4 then
                t1 = dst
                t1 += i
                t1 -= 4
                t0 = mem8[t1 + 0]
                if t0 == '.' then
                    t0 = mem8[t1 + 1]
                    t0 |= 0x20
                    if t0 == 'e' then
                        t0 = mem8[t1 + 2]
                        t0 |= 0x20
                        if t0 == 'f' then
                            t0 = mem8[t1 + 3]
                            t0 |= 0x20
                            if t0 == 'i' then
                                while i <u n do
                                    t0 = mem8[dst + i]
                                    if t0 ~= ' ' then
                                        if t0 ~= '\t' then
                                            break
                                        end
                                    end
                                    i += 1
                                end
                                r0 = 0
                                while i <u n do
                                    t0 = mem8[dst + i]
                                    mem8[dst + r0] = t0
                                    r0 += 1
                                    i += 1
                                end
                                t0 = 0
                                mem8[dst + r0] = t0
                                ret
                            end
                        end
                    end
                end
            end

            r0 := n
            ret
        end

    // efi_pxe_read_path(arg0=bs, arg1=pxe, arg2=ip16, arg3=path_ascii) -> (ret0=buf_pa [0 on err], ret1=file_size)
    // Fetches a file over native UEFI EFI_PXE_BASE_CODE_PROTOCOL.Mtftp (TFTP GET_FILE_SIZE + READ_FILE).
    align 4
    efi_pxe_read_path:
        do
            let in_bs @ abi.arg0, in_pxe @ abi.arg1, in_ip @ abi.arg2, in_path @ abi.arg3
            let bs @ abi.s0, pxe @ abi.s1, ip16 @ abi.s2, path @ abi.s3, buf @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(fsize: u64, pages: u64, args10: u64[10]), align 16
                bs = in_bs
                pxe = in_pxe
                ip16 = in_ip
                path = in_path
                buf = 0
                t0 = 0
                mem64[stack + frame.fsize] = t0
                mem64[stack + frame.pages] = t0

                // 1. Query exact file size via TFTP_GET_FILE_SIZE (RFC 2349 tsize, or firmware bit-bucket fallback)
                addr_stack @a1, frame.args10
                mem64[a1 + 0] = pxe                         // This
                t0 = EFI_PXE_OP_GET_SIZE
                mem64[a1 + 8] = t0                          // Operation
                t0 = 0
                mem64[a1 + 16] = t0                         // BufferPtr = NULL
                mem64[a1 + 24] = t0                         // Overwrite = FALSE
                addr_stack @t1, frame.fsize
                mem64[a1 + 32] = t1                         // &BufferSize
                mem64[a1 + 40] = t0                         // BlockSize = NULL (default)
                mem64[a1 + 48] = ip16                       // ServerIp
                mem64[a1 + 56] = path                       // Filename (ASCII)
                mem64[a1 + 64] = t0                         // Info = NULL (standard TFTP)
                mem64[a1 + 72] = t0                         // DontUseBuffer = FALSE
                a0 = mem64[pxe + EFI_PXE_MTFTP]
                invoke efi_call10

                t0 = mem64[stack + frame.fsize]
                if r0 ~= 0 then
                    // Some minimal TFTP servers reject GET_FILE_SIZE without returning a size; only fallback
                    // if status was not TFTP_ERROR (absent optional file should fail fast without 32 MiB alloc!)
                    movi @t1, 0x8000000000000003            // EFI_UNSUPPORTED
                    if r0 ~= t1 then
                        goto .fail
                    end
                    movi @t0, EFI_PXE_FALLBACK_BYTES
                    mem64[stack + frame.fsize] = t0
                end
                if t0 == 0 then
                    goto .fail
                end
                movi @t1, EFI_PXE_MAX_FILE_BYTES
                if t0 >u t1 then
                    goto .fail
                end

                // 2. Allocate < 64 TiB EfiLoaderData pages and TFTP_READ_FILE into buffer
                a1 = t0
                a1 += typ.PAGE_OFFSET_MASK
                a1 >>= typ.PAGE_SHIFT
                mem64[stack + frame.pages] = a1
                a0 := bs
                invoke efi_alloc_pages
                if r0 == 0 then
                    goto .fail
                end
                buf := r0

                addr_stack @a1, frame.args10
                mem64[a1 + 0] = pxe
                t0 = EFI_PXE_OP_READ_FILE
                mem64[a1 + 8] = t0
                mem64[a1 + 16] = buf
                t0 = 0
                mem64[a1 + 24] = t0
                addr_stack @t1, frame.fsize
                mem64[a1 + 32] = t1
                mem64[a1 + 40] = t0
                mem64[a1 + 48] = ip16
                mem64[a1 + 56] = path
                mem64[a1 + 64] = t0
                mem64[a1 + 72] = t0
                a0 = mem64[pxe + EFI_PXE_MTFTP]
                invoke efi_call10
                if r0 ~= 0 then
                    a0 = mem64[bs + EFI_BS_FREE_PAGES]
                    a1 := buf
                    a2 = mem64[stack + frame.pages]
                    invoke efi_call
                    goto .fail
                end

                r1 = mem64[stack + frame.fsize]
                if r1 == 0 then
                    a0 = mem64[bs + EFI_BS_FREE_PAGES]
                    a1 := buf
                    a2 = mem64[stack + frame.pages]
                    invoke efi_call
                    goto .fail
                end
                r0 := buf
                goto .done
            .fail:
                r0 = 0
                r1 = 0
            .done:
            end
            ret
        end

    // efi_pxe_read_file(arg0=bs, arg1=pxe, arg2=ip16, arg3=pfx, arg4=plen, arg5=name_ascii) -> (ret0=buf_pa, ret1=size)
    // Tries <pfx><name_ascii> first (e.g. "x64/ruby.exe"); falls back to bare <name_ascii> if prefix was non-empty.
    align 4
    efi_pxe_read_file:
        do
            let in_bs @ abi.arg0, in_pxe @ abi.arg1, in_ip @ abi.arg2
            let in_pfx @ abi.arg3, in_plen @ abi.arg4, in_name @ abi.arg5
            let bs @ abi.s0, pxe @ abi.s1, ip16 @ abi.s2, name @ abi.s3, plen @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(pathbuf: u8[EFI_PXE_PATH_CAP]), align 16
                bs = in_bs
                pxe = in_pxe
                ip16 = in_ip
                name = in_name
                plen = in_plen

                if plen ~= 0 then
                    a0 := in_pfx
                    a1 := plen
                    a2 := name
                    addr_stack @a3, frame.pathbuf
                    a4 = EFI_PXE_PATH_CAP
                    invoke uefi_join_path
                    if r0 ~= 0 then
                        a0 := bs
                        a1 := pxe
                        a2 := ip16
                        addr_stack @a3, frame.pathbuf
                        invoke efi_pxe_read_path
                        if r0 ~= 0 then
                            goto .done
                        end
                    end
                end

                a0 := bs
                a1 := pxe
                a2 := ip16
                a3 := name
                invoke efi_pxe_read_path
            .done:
            end
            ret
        end

    // efi_translate_mmap(arg0=efi_buf, arg1=map_size, arg2=desc_size, arg3=out_arr) -> ret0=count
    align 4
    contract efi_translate_mmap
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 80
        stack_net 0
    end
    efi_translate_mmap:
        do
            let in_ebuf @ abi.arg0, in_msz @ abi.arg1, in_dsz @ abi.arg2, in_out @ abi.arg3
            let cur @ abi.s0, endp @ abi.s1, dsz @ abi.s2, out @ abi.s3, cnt @ abi.s4
            let kind @ abi.arg4, base_v @ abi.t0, len_v @ abi.t1, tmp @ abi.arg5, prev @ abi.arg1, r0 @ abi.ret0

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                cur = in_ebuf
                endp = in_ebuf
                endp += in_msz
                dsz = in_dsz
                out = in_out
                cnt = 0
                while cur <u endp do
                    kind:32 = mem32[cur]
                    base_v = mem64[cur + 8]
                    len_v = mem64[cur + 24]
                    len_v <<= typ.PAGE_SHIFT
                    if len_v == 0 then
                        goto .next_d
                    end
                    tmp = mem64[cur + 32]
                    tmp >>= 63
                    if tmp ~= 0 then
                        kind = bi.MEM_REGION_RESERVED
                    elseif kind:32 >=u 16 then
                        kind = bi.MEM_REGION_RESERVED
                    else
                        addr @tmp, efi_kind_tbl
                        kind = mem8[tmp + kind]
                    end

                    if cnt ~= 0 then
                        prev = out
                        prev -= bi.RubyMemRegion.SIZE
                        tmp:32 = mem32[prev + bi.RubyMemRegion.kind]
                        if tmp:32 == kind:32 then
                            tmp = mem64[prev + bi.RubyMemRegion.base]
                            r0 = mem64[prev + bi.RubyMemRegion.len]
                            tmp += r0
                            if tmp == base_v then
                                len_v += r0
                                mem64[prev + bi.RubyMemRegion.len] = len_v
                                goto .next_d
                            end
                        end
                    end
                    if cnt <u gl.BOOT_MMAP_CAP then
                        mem64[out + bi.RubyMemRegion.base] = base_v
                        mem64[out + bi.RubyMemRegion.len] = len_v
                        mem32[out + bi.RubyMemRegion.kind] = kind:32
                        tmp = 0
                        mem32[out + bi.RubyMemRegion.flags] = tmp:32
                        out += bi.RubyMemRegion.SIZE
                        cnt += 1
                    end
                .next_d:
                    cur += dsz
                end
                r0 := cnt
            end
            ret
        end

    // uefi_be32(arg0=ptr) -> ret0=u32 big-endian value
    align 4
    contract uefi_be32
        inputs    abi.arg0
        outputs   abi.ret0
        clobbers  abi.ret0
        stack_max 0
        stack_net 0
    end
    uefi_be32:
        do
            let p @ abi.arg0, r0 @ abi.ret0
            r0:32 = mem32[p]
            if_arch x86
                bswap @r0:32
            elseif_arch aarch64
                rev @r0:32, @r0:32
            end
            ret
        end

    // uefi_acpi_cksum(arg0=ptr, arg1=len) -> ret0=0 if sum mod 256 == 0
    align 4
    contract uefi_acpi_cksum
        inputs    abi.arg0, abi.arg1
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, flags
        stack_max 0
        stack_net 0
    end
    uefi_acpi_cksum:
        do
            let p @ abi.arg0, n @ abi.arg1, b @ abi.arg2, acc @ abi.arg3, res @ abi.ret0
            acc = 0
            while n ~= 0 do
                b = mem8[p]
                acc += b
                p += 1
                n -= 1
            end
            acc &= 0xff
            res := acc
            ret
        end

    // uefi_cstr_eq(arg0=s_ptr, arg1=s_end, arg2=lit_ptr) -> ret0=1 if exact NUL-terminated match
    align 4
    contract uefi_cstr_eq
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg2, abi.arg3, abi.arg4, abi.ret0, flags
        stack_max 0
        stack_net 0
    end
    uefi_cstr_eq:
        do
            let s @ abi.arg0, send @ abi.arg1, lit @ abi.arg2
            let c1 @ abi.arg3, c2 @ abi.arg4, res @ abi.ret0
            while s <u send do
                c1 = mem8[s]
                c2 = mem8[lit]
                if c1 ~= c2 then
                    res = 0
                    ret
                end
                if c1 == 0 then
                    res = 1
                    ret
                end
                s += 1
                lit += 1
            end
            res = 0
            ret
        end

    // uefi_node_eq(arg0=name_ptr, arg1=name_end, arg2=lit_ptr) -> ret0=1 if name == lit or starts with lit + '@'
    align 4
    contract uefi_node_eq
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg2, abi.arg3, abi.arg4, abi.ret0, flags
        stack_max 0
        stack_net 0
    end
    uefi_node_eq:
        do
            let s @ abi.arg0, send @ abi.arg1, lit @ abi.arg2
            let c1 @ abi.arg3, c2 @ abi.arg4, res @ abi.ret0
            while s <u send do
                c1 = mem8[s]
                c2 = mem8[lit]
                if c2 == 0 then
                    if c1 == 0 then
                        res = 1
                        ret
                    end
                    if c1 == '@' then
                        res = 1
                        ret
                    end
                    res = 0
                    ret
                end
                if c1 ~= c2 then
                    res = 0
                    ret
                end
                s += 1
                lit += 1
            end
            res = 0
            ret
        end

    // uefi_strlist_has(arg0=prop_ptr, arg1=prop_len, arg2=lit_ptr) -> ret0=1 if any NUL-delimited entry == lit
    align 4
    contract uefi_strlist_has
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.ret0, abi.t0, flags
        stack_max 64
        stack_net 0
    end
    uefi_strlist_has:
        do
            let in_p @ abi.arg0, in_len @ abi.arg1, in_lit @ abi.arg2
            let cur @ abi.s0, endp @ abi.s1, lit @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, bval @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                cur = in_p
                endp = in_p
                endp += in_len
                lit = in_lit
                while cur <u endp do
                    a0 := cur
                    a1 := endp
                    a2 := lit
                    invoke uefi_cstr_eq
                    if r0 ~= 0 then
                        goto .done
                    end
                    while cur <u endp do
                        bval = mem8[cur]
                        cur += 1
                        if bval == 0 then
                            break
                        end
                    end
                end
                r0 = 0
            .done:
            end
            ret
        end

    // uefi_probe_acpi(arg0=rsdp_pa, arg1=binfo) -> ret0=probe_mask (bit 0=UART from SPCR, bit 1=PSCI from FADT)
    // Scans XSDT/RSDT under UEFI identity mapping for SPCR (UART) and FACP/FADT (ARM_BOOT_ARCH PSCI conduit).
    align 4
    contract uefi_probe_acpi
        inputs    abi.arg0, abi.arg1
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 128
        stack_net 0
    end
    uefi_probe_acpi:
        do
            let in_rsdp @ abi.arg0, in_binfo @ abi.arg1
            let rsdp @ abi.s0, binfo @ abi.s1, sdt @ abi.s2, idx @ abi.s3, pmask @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(is_xsdt: u64, n_ent: u64, tbl: u64), align 16
                rsdp = in_rsdp
                binfo = in_binfo
                pmask = 0
                if rsdp == 0 then
                    goto .done
                end
                t0 = mem64[rsdp]
                movi @t1, 0x2052545020445352
                if t0 ~= t1 then
                    goto .done
                end
                a0 := rsdp
                a1 = 20
                invoke uefi_acpi_cksum
                if r0 ~= 0 then
                    goto .done
                end

                sdt = 0
                t0 = 0
                mem64[stack + frame.is_xsdt] = t0
                t0 = mem8[rsdp + 15]
                if t0 >=u 2 then
                    t1 = mem64[rsdp + 24]
                    if t1 ~= 0 then
                        a0 := rsdp
                        a1 = 36
                        invoke uefi_acpi_cksum
                        if r0 == 0 then
                            sdt = mem64[rsdp + 24]
                            t0 = 1
                            mem64[stack + frame.is_xsdt] = t0
                        end
                    end
                end
                if sdt == 0 then
                    sdt:32 = mem32[rsdp + 16]
                end
                if sdt == 0 then
                    goto .done
                end

                a1:32 = mem32[sdt + 4]
                if a1 <u 36 then
                    goto .done
                end
                movi @t0, 65536
                if a1 >u t0 then
                    goto .done
                end
                a0 := sdt
                invoke uefi_acpi_cksum
                if r0 ~= 0 then
                    goto .done
                end
                a1:32 = mem32[sdt + 4]
                a1 -= 36
                t0 = mem64[stack + frame.is_xsdt]
                if t0 ~= 0 then
                    a1 >>= 3
                else
                    a1 >>= 2
                end
                mem64[stack + frame.n_ent] = a1

                idx = 0
                while idx <u a1 do
                    a0 = sdt
                    a0 += 36
                    t0 = mem64[stack + frame.is_xsdt]
                    if t0 ~= 0 then
                        t1 = idx
                        t1 <<= 3
                        a0 += t1
                        t0:32 = mem32[a0]
                        t1:32 = mem32[a0 + 4]
                        t1 <<= 32
                        t0 |= t1
                    else
                        t1 = idx
                        t1 <<= 2
                        t0:32 = mem32[a0 + t1]
                    end
                    if t0 == 0 then
                        goto .next_ent
                    end
                    mem64[stack + frame.tbl] = t0

                    a2:32 = mem32[t0]
                    a3:32 = mem32[t0 + 4]
                    movi @t1, 65536
                    if a3 >u t1 then
                        goto .next_ent
                    end

                    // SPCR ("SPCR" = 0x52435053): Serial Port Console Redirection
                    movi @t1, 0x52435053
                    if a2:32 == t1:32 then
                        if a3 >=u 52 then
                            a0 := t0
                            a1 := a3
                            invoke uefi_acpi_cksum
                            if r0 == 0 then
                                t0 = mem64[stack + frame.tbl]
                                a0 = mem8[t0 + 36]              // Interface Type
                                a1 = mem8[t0 + 40]              // GAS AddressSpaceID (0=MMIO, 1=PIO)
                                a2:32 = mem32[t0 + 44]          // GAS Address low
                                a3:32 = mem32[t0 + 48]          // GAS Address high
                                a3 <<= 32
                                a2 |= a3
                                if a2 ~= 0 then
                                    t1 = bi.UART_KIND_NONE
                                    match a0
                                    when 3, 13, 14 then
                                        if a1 == 0 then
                                            t1 = bi.UART_KIND_PL011
                                        end
                                    when 0, 1, 5, 18 then
                                        if a1 == 0 then
                                            t1 = bi.UART_KIND_NS16550_MMIO
                                        elseif a1 == 1 then
                                            t1 = bi.UART_KIND_NS16550_PIO
                                        end
                                    end
                                    if t1 ~= bi.UART_KIND_NONE then
                                        mem64[binfo + bi.RubyBootInfo.uart_addr] = a2
                                        mem32[binfo + bi.RubyBootInfo.uart_kind] = t1:32
                                        a0 = mem64[binfo + bi.RubyBootInfo.flags]
                                        if t1 == bi.UART_KIND_NS16550_PIO then
                                            t0 = ~bi.BOOT_FLAG_UART_MMIO
                                            a0 &= t0
                                        else
                                            a0 |= bi.BOOT_FLAG_UART_MMIO
                                        end
                                        mem64[binfo + bi.RubyBootInfo.flags] = a0
                                        pmask |= 1
                                    end
                                end
                            end
                        end
                        goto .next_ent
                    end

                    // FADT ("FACP" = 0x50434146): ARM_BOOT_ARCH (+129) bit 0=PSCI_COMPLIANT, bit 1=PSCI_USE_HVC
                    movi @t1, 0x50434146
                    if a2:32 == t1:32 then
                        a0 = UEFI_IS_ARM64
                        if a0 ~= 0 then
                            if a3 >=u 131 then
                                a0 := t0
                                a1 := a3
                                invoke uefi_acpi_cksum
                                if r0 == 0 then
                                    t0 = mem64[stack + frame.tbl]
                                    a0 = mem8[t0 + 129]
                                    a1 = a0
                                    a1 &= 1
                                    if a1 ~= 0 then
                                        t1 = mem64[binfo + bi.RubyBootInfo.flags]
                                        a0 &= 2
                                        if a0 ~= 0 then
                                            t1 |= bi.BOOT_FLAG_PSCI_HVC
                                        else
                                            a2 = ~bi.BOOT_FLAG_PSCI_HVC
                                            t1 &= a2
                                        end
                                        mem64[binfo + bi.RubyBootInfo.flags] = t1
                                        pmask |= 2
                                    end
                                end
                            end
                        end
                    end

                .next_ent:
                    idx += 1
                    a1 = mem64[stack + frame.n_ent]
                end
            .done:
                r0 := pmask
            end
            ret
        end

    // uefi_fdt_commit_uart(arg0=binfo, arg1=u_kind, arg2=u_base, arg3=need) -> ret0=new_need
    align 4
    contract uefi_fdt_commit_uart
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
        outputs   abi.ret0
        clobbers  abi.arg3, abi.ret0, abi.t0, abi.t1, flags
        stack_max 0
        stack_net 0
    end
    uefi_fdt_commit_uart:
        do
            let binfo @ abi.arg0, ukind @ abi.arg1, ubase @ abi.arg2, need @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            t0 = need
            t0 &= 1
            if t0 ~= 0 then
                if ukind ~= 0 then
                    if ubase ~= 0 then
                        mem64[binfo + bi.RubyBootInfo.uart_addr] = ubase
                        mem32[binfo + bi.RubyBootInfo.uart_kind] = ukind:32
                        t0 = mem64[binfo + bi.RubyBootInfo.flags]
                        t0 |= bi.BOOT_FLAG_UART_MMIO
                        mem64[binfo + bi.RubyBootInfo.flags] = t0
                        t1 = ~1
                        need &= t1
                    end
                end
            end
            r0 := need
            ret
        end

    // uefi_protect_range(arg0=mmap, arg1=cnt, arg2=pa, arg3=len, arg4=kind) -> ret0=new_cnt
    // Appends an outward-page-aligned protection entry (resolved by precedence in gl.mmap_normalize).
    align 4
    contract uefi_protect_range
        inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
        outputs   abi.ret0
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 0
        stack_net 0
    end
    uefi_protect_range:
        do
            let arr @ abi.arg0, cnt @ abi.arg1, pa @ abi.arg2, len @ abi.arg3, kind @ abi.arg4
            let endp @ abi.arg5, m @ abi.t0, orig_cnt @ abi.t1, res @ abi.ret0
            if len == 0 then
                res := cnt
                ret
            end
            if cnt >=u gl.BOOT_MMAP_CAP then
                res := cnt
                ret
            end
            endp = pa
            endp += len
            if endp <u pa then
                res := cnt
                ret
            end
            m = endp
            endp += typ.PAGE_OFFSET_MASK
            if endp <u m then
                res := cnt
                ret
            end
            movi @m, typ.PAGE_MASK
            pa &= m
            endp &= m
            if endp <=u pa then
                res := cnt
                ret
            end
            endp -= pa
            orig_cnt := cnt
            m = bi.RubyMemRegion.SIZE
            cnt *= m
            arr += cnt
            mem64[arr + bi.RubyMemRegion.base] = pa
            mem64[arr + bi.RubyMemRegion.len] = endp
            mem32[arr + bi.RubyMemRegion.kind] = kind:32
            m = 0
            mem32[arr + bi.RubyMemRegion.flags] = m:32
            res = orig_cnt
            res += 1
            ret
        end

    // uefi_probe_fdt(arg0=dtb_pa, arg1=binfo, arg2=need_mask)
    // Portable bounds-checked FDT fallback scanner for UART (need bit 0) and /psci method (need bit 1).
    align 4
    contract uefi_probe_fdt
        inputs    abi.arg0, abi.arg1, abi.arg2
        outputs   none
        clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.t0, abi.t1, flags
        stack_max 224
        stack_net 0
    end
    uefi_probe_fdt:
        do
            let in_dtb @ abi.arg0, in_binfo @ abi.arg1, in_need @ abi.arg2
            let cur @ abi.s0, send @ abi.s1, sbase @ abi.s2, strend @ abi.s3, depth @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(dtb: u64, binfo: u64, need: u64, totalsz: u64, strsz: u64, plen: u64, pname: u64, pval: u64, u_kind: u64, u_base: u64, u_dis: u64, psci_hit: u64, acells: u8[8]), align 16
                mem64[stack + frame.dtb] = in_dtb
                mem64[stack + frame.binfo] = in_binfo
                mem64[stack + frame.need] = in_need
                if in_dtb == 0 then
                    goto .done
                end
                if in_need == 0 then
                    goto .done
                end
                invoke uefi_be32
                movi @t0, 0xd00dfeed
                if r0 ~= t0 then
                    goto .done
                end
                a0 = mem64[stack + frame.dtb]
                a0 += 4
                invoke uefi_be32
                if r0 <u 40 then
                    goto .done
                end
                mem64[stack + frame.totalsz] = r0
                a1 = mem64[stack + frame.dtb]
                t0 = a1
                t0 += r0
                if t0 <u a1 then
                    goto .done
                end

                a0 = mem64[stack + frame.dtb]
                a0 += 8
                invoke uefi_be32
                cur := r0
                a0 = mem64[stack + frame.dtb]
                a0 += 36
                invoke uefi_be32
                send := r0
                if cur <u 40 then
                    goto .done
                end
                t0 = cur
                t0 &= 3
                if t0 ~= 0 then
                    goto .done
                end
                t0 = cur
                t0 += send
                if t0 <u cur then
                    goto .done
                end
                t1 = mem64[stack + frame.totalsz]
                if t0 >u t1 then
                    goto .done
                end
                a1 = mem64[stack + frame.dtb]
                cur += a1
                send += cur

                a0 = mem64[stack + frame.dtb]
                a0 += 12
                invoke uefi_be32
                sbase := r0
                a0 = mem64[stack + frame.dtb]
                a0 += 32
                invoke uefi_be32
                strend := r0
                mem64[stack + frame.strsz] = strend
                if sbase <u 40 then
                    goto .done
                end
                t0 = sbase
                t0 += strend
                if t0 <u sbase then
                    goto .done
                end
                t1 = mem64[stack + frame.totalsz]
                if t0 >u t1 then
                    goto .done
                end
                a1 = mem64[stack + frame.dtb]
                sbase += a1
                strend += sbase

                t0 = 0
                mem64[stack + frame.u_kind] = t0
                mem64[stack + frame.u_base] = t0
                mem64[stack + frame.u_dis] = t0
                mem64[stack + frame.psci_hit] = t0
                addr_stack @a0, frame.acells
                t0 = 2
                mem8[a0 + 0] = t0
                mem8[a0 + 1] = t0
                depth = 0

                while cur <u send do
                    t0 = mem64[stack + frame.need]
                    if t0 == 0 then
                        goto .done
                    end
                    t0 = cur
                    t0 += 4
                    if t0 >u send then
                        goto .done
                    end
                    a0 := cur
                    invoke uefi_be32
                    cur += 4

                    if r0 == 9 then
                        goto .done
                    end
                    if r0 == 4 then
                        continue
                    end
                    if r0 == 2 then
                        if depth == 0 then
                            goto .done
                        end
                        t0 = mem64[stack + frame.u_dis]
                        if t0 == 0 then
                            a0 = mem64[stack + frame.binfo]
                            a1 = mem64[stack + frame.u_kind]
                            a2 = mem64[stack + frame.u_base]
                            a3 = mem64[stack + frame.need]
                            invoke uefi_fdt_commit_uart
                            mem64[stack + frame.need] = r0
                        end
                        t0 = 0
                        mem64[stack + frame.u_kind] = t0
                        mem64[stack + frame.u_base] = t0
                        mem64[stack + frame.u_dis] = t0
                        mem64[stack + frame.psci_hit] = t0
                        depth -= 1
                        continue
                    end

                    if r0 == 1 then
                        // Commit any pending parent UART node before entering a child node
                        t0 = mem64[stack + frame.u_dis]
                        if t0 == 0 then
                            a0 = mem64[stack + frame.binfo]
                            a1 = mem64[stack + frame.u_kind]
                            a2 = mem64[stack + frame.u_base]
                            a3 = mem64[stack + frame.need]
                            invoke uefi_fdt_commit_uart
                            mem64[stack + frame.need] = r0
                        end
                        t0 = 0
                        mem64[stack + frame.u_kind] = t0
                        mem64[stack + frame.u_base] = t0
                        mem64[stack + frame.u_dis] = t0
                        mem64[stack + frame.psci_hit] = t0
                        a0 := cur
                        a1 := cur
                        while a1 <u send do
                            t0 = mem8[a1]
                            a1 += 1
                            if t0 == 0 then
                                goto .name_ok
                            end
                        end
                        goto .done
                    .name_ok:
                        cur = a1
                        cur += 3
                        t0 = ~3
                        cur &= t0
                        if cur >u send then
                            goto .done
                        end
                        depth += 1
                        if depth >=u 2 then
                            if depth <u UEFI_FDT_MAX_DEPTH then
                                addr_stack @a2, frame.acells
                                a3 = depth
                                a3 -= 1
                                t0 = mem8[a2 + a3]
                                mem8[a2 + depth] = t0
                            end
                        end
                        if depth == 2 then
                            addr @a2, str_psci
                            invoke uefi_node_eq
                            if r0 ~= 0 then
                                t0 = 1
                                mem64[stack + frame.psci_hit] = t0
                            end
                        end
                        continue
                    end

                    if r0 ~= 3 then
                        goto .done
                    end

                    t0 = cur
                    t0 += 8
                    if t0 >u send then
                        goto .done
                    end
                    a0 := cur
                    invoke uefi_be32
                    mem64[stack + frame.plen] = r0
                    a0 = cur
                    a0 += 4
                    invoke uefi_be32
                    t0 = mem64[stack + frame.strsz]
                    if r0 >=u t0 then
                        goto .done
                    end
                    t1 = sbase
                    t1 += r0
                    mem64[stack + frame.pname] = t1
                    cur += 8
                    mem64[stack + frame.pval] = cur
                    t0 = mem64[stack + frame.plen]
                    t1 = t0
                    t1 += 3
                    if t1 <u t0 then
                        goto .done
                    end
                    a0 = ~3
                    t1 &= a0
                    a0 = cur
                    a0 += t1
                    if a0 <u cur then
                        goto .done
                    end
                    if a0 >u send then
                        goto .done
                    end
                    cur := a0

                    if depth >=u 1 then
                        if depth <u UEFI_FDT_MAX_DEPTH then
                            a0 = mem64[stack + frame.plen]
                            if a0 == 4 then
                                a0 = mem64[stack + frame.pname]
                                a1 := strend
                                addr @a2, str_addr_cells
                                invoke uefi_cstr_eq
                                if r0 ~= 0 then
                                    a0 = mem64[stack + frame.pval]
                                    invoke uefi_be32
                                    if r0 >=u 1 then
                                        if r0 <=u 2 then
                                            addr_stack @a1, frame.acells
                                            mem8[a1 + depth] = r0
                                        end
                                    end
                                    continue
                                end
                            end
                        end
                    end

                    if depth >=u 2 then
                        a0 = mem64[stack + frame.pname]
                        a1 := strend
                        addr @a2, str_compatible
                        invoke uefi_cstr_eq
                        if r0 ~= 0 then
                            a0 = mem64[stack + frame.pval]
                            a1 = mem64[stack + frame.plen]
                            addr @a2, str_pl011
                            invoke uefi_strlist_has
                            if r0 ~= 0 then
                                t0 = bi.UART_KIND_PL011
                                mem64[stack + frame.u_kind] = t0
                                continue
                            end
                            a0 = mem64[stack + frame.pval]
                            a1 = mem64[stack + frame.plen]
                            addr @a2, str_ns16550a
                            invoke uefi_strlist_has
                            if r0 ~= 0 then
                                t0 = bi.UART_KIND_NS16550_MMIO
                                mem64[stack + frame.u_kind] = t0
                                continue
                            end
                            a0 = mem64[stack + frame.pval]
                            a1 = mem64[stack + frame.plen]
                            addr @a2, str_ns16550
                            invoke uefi_strlist_has
                            if r0 ~= 0 then
                                t0 = bi.UART_KIND_NS16550_MMIO
                                mem64[stack + frame.u_kind] = t0
                                continue
                            end
                            a0 = mem64[stack + frame.pval]
                            a1 = mem64[stack + frame.plen]
                            addr @a2, str_psci_compat
                            invoke uefi_strlist_has
                            if r0 ~= 0 then
                                t0 = 1
                                mem64[stack + frame.psci_hit] = t0
                            end
                            continue
                        end

                        t0 = mem64[stack + frame.psci_hit]
                        if t0 ~= 0 then
                            t0 = mem64[stack + frame.need]
                            t0 &= 2
                            if t0 ~= 0 then
                                a0 = mem64[stack + frame.pname]
                                a1 := strend
                                addr @a2, str_method
                                invoke uefi_cstr_eq
                                if r0 ~= 0 then
                                    a0 = mem64[stack + frame.pval]
                                    a1 = a0
                                    t0 = mem64[stack + frame.plen]
                                    a1 += t0
                                    addr @a2, str_hvc
                                    invoke uefi_cstr_eq
                                    if r0 ~= 0 then
                                        a2 = mem64[stack + frame.binfo]
                                        t0 = mem64[a2 + bi.RubyBootInfo.flags]
                                        t0 |= bi.BOOT_FLAG_PSCI_HVC
                                        mem64[a2 + bi.RubyBootInfo.flags] = t0
                                        t0 = mem64[stack + frame.need]
                                        t1 = ~2
                                        t0 &= t1
                                        mem64[stack + frame.need] = t0
                                        continue
                                    end
                                    a0 = mem64[stack + frame.pval]
                                    a1 = a0
                                    t0 = mem64[stack + frame.plen]
                                    a1 += t0
                                    addr @a2, str_smc
                                    invoke uefi_cstr_eq
                                    if r0 ~= 0 then
                                        a2 = mem64[stack + frame.binfo]
                                        t0 = mem64[a2 + bi.RubyBootInfo.flags]
                                        t1 = ~bi.BOOT_FLAG_PSCI_HVC
                                        t0 &= t1
                                        mem64[a2 + bi.RubyBootInfo.flags] = t0
                                        t0 = mem64[stack + frame.need]
                                        t1 = ~2
                                        t0 &= t1
                                        mem64[stack + frame.need] = t0
                                    end
                                    continue
                                end
                            end
                        end

                        a0 = mem64[stack + frame.pname]
                        a1 := strend
                        addr @a2, str_status
                        invoke uefi_cstr_eq
                        if r0 ~= 0 then
                            a0 = mem64[stack + frame.pval]
                            a1 = a0
                            t0 = mem64[stack + frame.plen]
                            a1 += t0
                            addr @a2, str_disabled
                            invoke uefi_cstr_eq
                            if r0 ~= 0 then
                                t0 = 1
                                mem64[stack + frame.u_dis] = t0
                            end
                            continue
                        end

                        a0 = mem64[stack + frame.pname]
                        a1 := strend
                        addr @a2, str_reg
                        invoke uefi_cstr_eq
                        if r0 ~= 0 then
                            a3 = depth
                            a3 -= 1
                            if a3 >=u UEFI_FDT_MAX_DEPTH then
                                a3 = 1
                            end
                            addr_stack @a2, frame.acells
                            a1 = mem8[a2 + a3]
                            t0 = a1
                            t0 <<= 2
                            a2 = mem64[stack + frame.plen]
                            if a2 >=u t0 then
                                if a1 == 1 then
                                    a0 = mem64[stack + frame.pval]
                                    invoke uefi_be32
                                    mem64[stack + frame.u_base] = r0
                                else
                                    a0 = mem64[stack + frame.pval]
                                    invoke uefi_be32
                                    t1 := r0
                                    t1 <<= 32
                                    a0 = mem64[stack + frame.pval]
                                    a0 += 4
                                    invoke uefi_be32
                                    t1 |= r0
                                    mem64[stack + frame.u_base] = t1
                                end
                            end
                        end
                    end
                end
            .done:
            end
            ret
        end

    // uefi_gop_check_fmt(arg0=info_ptr) -> ret0=bi.FB_FMT_XRGB8888 / bi.FB_FMT_XBGR8888 / 0
    align 4
    contract uefi_gop_check_fmt
        inputs    abi.arg0
        outputs   abi.ret0
        clobbers  abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.t0, abi.t1, flags
        stack_max 0
        stack_net 0
    end
    uefi_gop_check_fmt:
        do
            let in_info @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, info @ abi.arg3, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            info := in_info
            t0:32 = mem32[info + 12]
            r0 = 0
            match t0
            when 0 then
                r0 = bi.FB_FMT_XBGR8888
            when 1 then
                r0 = bi.FB_FMT_XRGB8888
            when 2 then
                // PixelBitMask: accept standard 32-bpp XRGB8888 / XBGR8888 masks
                t1:32 = mem32[info + 20]
                movi @a1, 0x0000ff00
                if t1:32 == a1:32 then
                    t0:32 = mem32[info + 16]
                    a2:32 = mem32[info + 24]
                    movi @a1, 0x00ff0000
                    if t0:32 == a1:32 then
                        if a2:32 == 0x000000ff then
                            r0 = bi.FB_FMT_XRGB8888
                        end
                    elseif t0:32 == 0x000000ff then
                        if a2:32 == a1:32 then
                            r0 = bi.FB_FMT_XBGR8888
                        end
                    end
                end
            end
            ret
        end

    // uefi_gop_probe(arg0=bs, arg1=binfo) — locates linear GOP handle, selects best valid mode pre-EBS & harvests EDID
    align 4
    uefi_gop_probe:
        do
            let in_bs @ abi.arg0, in_bi @ abi.arg1
            let bs @ abi.s0, binfo @ abi.s1, gop @ abi.s2, ghandle @ abi.s3, mi @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(hcnt: u64, hbuf: u64, hidx: u64, out_ptr: u64, q_sz: u64, q_info: u64, cur_mode: u64, max_mode: u64, best_mode: u64, best_area: u64, fmt: u64, edid_ptr: u64, edid_len: u64), align 16
                bs = in_bs
                binfo = in_bi
                t0 = 0
                mem64[stack + frame.hcnt] = t0
                mem64[stack + frame.hbuf] = t0
                mem64[stack + frame.out_ptr] = t0

                // Enumerate ALL GOP handles (skips OVMF ConSplitter PixelBltOnly; finds linear QemuVideoDxe / Ramfb / HW GOP)
                a0 = mem64[bs + EFI_BS_LOCATE_HBUF]
                a1 = 2                                  // ByProtocol
                addr @a2, guid_gop
                a3 = 0
                addr_stack @a4, frame.hcnt
                addr_stack @a5, frame.out_ptr
                invoke efi_call
                if r0 ~= 0 then
                    goto .done
                end
                t0 = mem64[stack + frame.out_ptr]
                mem64[stack + frame.hbuf] = t0
                t0 = 0
                mem64[stack + frame.hidx] = t0
                a1 = mem64[stack + frame.hcnt]
                while t0 <u a1 do
                    a1 = mem64[stack + frame.hbuf]
                    ghandle = mem64[a1 + t0 * 8]
                    a0 = mem64[bs + EFI_BS_HANDLE_PROTO]
                    a1 := ghandle
                    addr @a2, guid_gop
                    addr_stack @a3, frame.out_ptr
                    invoke efi_call
                    if r0 == 0 then
                        gop = mem64[stack + frame.out_ptr]
                        if gop ~= 0 then
                            a1 = mem64[gop + EFI_GOP_MODE]
                            if a1 ~= 0 then
                                a0 = mem64[a1 + 8]      // Info*
                                a3 = mem64[a1 + 24]     // FrameBufferBase
                                a4 = mem64[a1 + 32]     // FrameBufferSize
                                if a0 ~= 0 then
                                    if a3 ~= 0 then
                                        if a4 ~= 0 then
                                            invoke uefi_gop_check_fmt
                                            if r0 ~= 0 then
                                                a1 = mem64[gop + EFI_GOP_MODE]
                                                a2 = mem64[a1 + 8]
                                                a4 = mem64[a1 + 32]
                                                a5:32 = mem32[a2 + 4]
                                                t1:32 = mem32[a2 + 8]
                                                a1:32 = mem32[a2 + 32]
                                                if a5 ~= 0 then
                                                    if t1 ~= 0 then
                                                        if a1 >=u a5 then
                                                            a1 <<= 2
                                                            a0 = a1
                                                            a0 *= t1
                                                            if a0 <=u a4 then
                                                                goto .found_gop
                                                            end
                                                        end
                                                    end
                                                end
                                            end
                                        end
                                    end
                                end
                            end
                        end
                    end
                    t0 = mem64[stack + frame.hidx]
                    t0 += 1
                    mem64[stack + frame.hidx] = t0
                    a1 = mem64[stack + frame.hcnt]
                end
                goto .done

            .found_gop:
                // Select largest valid 32-bpp linear mode (<= 3840x2160, even width, <= UEFI_GOP_MAX_BYTES) before reading final GOP->Mode
                a1 = mem64[gop + EFI_GOP_MODE]
                t0:32 = mem32[a1 + 0]                   // MaxMode
                if t0 >u 256 then
                    t0 = 256
                end
                mem64[stack + frame.max_mode] = t0
                t0:32 = mem32[a1 + 4]                   // Mode (current)
                mem64[stack + frame.cur_mode] = t0
                mem64[stack + frame.best_mode] = t0
                a2 = mem64[a1 + 8]                      // Info*
                t0:32 = mem32[a2 + 4]
                t1:32 = mem32[a2 + 8]
                t0 *= t1
                mem64[stack + frame.best_area] = t0

                mi = 0
                t1 = mem64[stack + frame.max_mode]
                while mi <u t1 do
                    t0 = 0
                    mem64[stack + frame.q_sz] = t0
                    mem64[stack + frame.q_info] = t0
                    a0 = mem64[gop + EFI_GOP_QUERY_MODE]
                    a1 := gop
                    a2 := mi
                    addr_stack @a3, frame.q_sz
                    addr_stack @a4, frame.q_info
                    invoke efi_call
                    if r0 == 0 then
                        a0 = mem64[stack + frame.q_info]
                        if a0 ~= 0 then
                            invoke uefi_gop_check_fmt
                            if r0 ~= 0 then
                                a1 = mem64[stack + frame.q_info]
                                a2:32 = mem32[a1 + 4]   // w
                                a3:32 = mem32[a1 + 8]   // h
                                a4:32 = mem32[a1 + 32]  // pixels_per_scanline
                                if a2 ~= 0 then
                                    if a3 ~= 0 then
                                        if a4 >=u a2 then
                                            t0 = a2
                                            t0 &= 1
                                            if t0 == 0 then
                                                movi @t0, 3840
                                                if a2 <=u t0 then
                                                    movi @t0, 2160
                                                    if a3 <=u t0 then
                                                        t0 = a4
                                                        t0 <<= 2
                                                        t0 *= a3
                                                        movi @t1, UEFI_GOP_MAX_BYTES
                                                        if t0 <=u t1 then
                                                            t0 = a2
                                                            t0 *= a3
                                                            t1 = mem64[stack + frame.best_area]
                                                            if t0 >u t1 then
                                                                mem64[stack + frame.best_area] = t0
                                                                mem64[stack + frame.best_mode] = mi
                                                            end
                                                        end
                                                    end
                                                end
                                            end
                                        end
                                    end
                                end
                            end
                            a0 = mem64[bs + EFI_BS_FREE_POOL]
                            a1 = mem64[stack + frame.q_info]
                            invoke efi_call
                        end
                    end
                    mi += 1
                    t1 = mem64[stack + frame.max_mode]
                end

                a2 = mem64[stack + frame.best_mode]
                t0 = mem64[stack + frame.cur_mode]
                if a2 ~= t0 then
                    a0 = mem64[gop + EFI_GOP_SET_MODE]
                    a1 := gop
                    invoke efi_call
                end

                // Re-read final GOP->Mode after potential SetMode and record RubyFramebuffer
                a1 = mem64[gop + EFI_GOP_MODE]
                if a1 == 0 then
                    goto .done
                end
                a0 = mem64[a1 + 8]
                if a0 == 0 then
                    goto .done
                end
                invoke uefi_gop_check_fmt
                if r0 == 0 then
                    goto .done
                end
                mem64[stack + frame.fmt] = r0
                a1 = mem64[gop + EFI_GOP_MODE]
                a2 = mem64[a1 + 8]
                a3 = mem64[a1 + 24]
                a4 = mem64[a1 + 32]
                if a3 == 0 then
                    goto .done
                end
                if a4 == 0 then
                    goto .done
                end
                a5:32 = mem32[a2 + 4]
                t1:32 = mem32[a2 + 8]
                a1:32 = mem32[a2 + 32]
                if a5 == 0 then
                    goto .done
                end
                if t1 == 0 then
                    goto .done
                end
                if a1 <u a5 then
                    goto .done
                end
                a1 <<= 2
                a0 = a1
                a0 *= t1
                if a0 >u a4 then
                    goto .done
                end
                mem64[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.phys] = a3
                mem64[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.size] = a4
                mem32[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.width] = a5:32
                mem32[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.height] = t1:32
                mem32[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.pitch] = a1:32
                a0 = 32
                mem16[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.bpp] = a0
                a0 = mem64[stack + frame.fmt]
                mem16[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.format] = a0
                t0 = mem64[binfo + bi.RubyBootInfo.flags]
                t0 |= bi.BOOT_FLAG_FB
                mem64[binfo + bi.RubyBootInfo.flags] = t0

                // Harvest UEFI EDID on chosen GOP handle (Active first, Discovered fallback)
                t0 = 0
                mem64[stack + frame.edid_ptr] = t0
                mem64[stack + frame.edid_len] = t0
                mem64[stack + frame.out_ptr] = t0
                a0 = mem64[bs + EFI_BS_HANDLE_PROTO]
                a1 := ghandle
                addr @a2, guid_edid_active
                addr_stack @a3, frame.out_ptr
                invoke efi_call
                if r0 == 0 then
                    a0 = mem64[stack + frame.out_ptr]
                    if a0 ~= 0 then
                        t0:32 = mem32[a0 + 0]           // SizeOfEdid
                        t1 = mem64[a0 + 8]              // Edid*
                        if t0 >=u 128 then
                            if t1 ~= 0 then
                                mem64[stack + frame.edid_len] = t0
                                mem64[stack + frame.edid_ptr] = t1
                            end
                        end
                    end
                end
                t1 = mem64[stack + frame.edid_ptr]
                if t1 == 0 then
                    t0 = 0
                    mem64[stack + frame.out_ptr] = t0
                    a0 = mem64[bs + EFI_BS_HANDLE_PROTO]
                    a1 := ghandle
                    addr @a2, guid_edid_disc
                    addr_stack @a3, frame.out_ptr
                    invoke efi_call
                    if r0 == 0 then
                        a0 = mem64[stack + frame.out_ptr]
                        if a0 ~= 0 then
                            t0:32 = mem32[a0 + 0]       // SizeOfEdid
                            t1 = mem64[a0 + 8]          // Edid*
                            if t0 >=u 128 then
                                if t1 ~= 0 then
                                    mem64[stack + frame.edid_len] = t0
                                    mem64[stack + frame.edid_ptr] = t1
                                end
                            end
                        end
                    end
                end

                t1 = mem64[stack + frame.edid_ptr]
                if t1 ~= 0 then
                    t0 = mem64[stack + frame.edid_len]
                    if t0 >u 512 then
                        t0 = 512
                        mem64[stack + frame.edid_len] = t0
                    end
                    a0 := bs
                    a1 = 1                              // 1-page EfiLoaderData (< 64 TiB, BOOT_RECLAIM)
                    invoke efi_alloc_pages
                    if r0 ~= 0 then
                        mi := r0                        // edid_pa
                        a0 := mi
                        a1 = mem64[stack + frame.edid_ptr]
                        a2 = mem64[stack + frame.edid_len]
                        invoke mem.copy
                        t0 = mem64[stack + frame.edid_len]
                        t0 <<= 48
                        t0 |= mi
                        mem64[binfo + bi.RubyBootInfo.reserved0] = t0
                        t0 = mem64[binfo + bi.RubyBootInfo.flags]
                        t0 |= bi.BOOT_F_EDID
                        mem64[binfo + bi.RubyBootInfo.flags] = t0
                    end
                end

            .done:
                a1 = mem64[stack + frame.hbuf]
                if a1 ~= 0 then
                    a0 = mem64[bs + EFI_BS_FREE_POOL]
                    invoke efi_call
                end
                r0 = 0
            end
            ret
        end

    // uefi_main(arg0=image_handle, arg1=system_table, arg2=tramp_pa, arg3=out_handoff[6*u64]) -> ret0=0, EFI_LOAD_ERROR, or EFI_POST_EBS_ERROR
    align 4
    uefi_main:
        do
            let in_img @ abi.arg0, in_st @ abi.arg1, in_tramp @ abi.arg2, in_hout @ abi.arg3
            let bs @ abi.s0, scratch @ abi.s1, binfo @ abi.s2, kphys @ abi.s3, gex_buf @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(img: u64, st: u64, tramp: u64, hout: u64, out_ptr: u64, li_ptr: u64, dev_h: u64, root: u64, pxe_ptr: u64, pxe_plen: u64, ksize: u64, entry_va: u64, msz: u64, mkey: u64, dsz: u64, dver: u64, mcnt: u64, efi_mmap: u64, efi_mmap_cap: u64, pxe_ip: u8[16], pxe_pfx: u8[EFI_PXE_PREFIX_CAP]), align 16
                mem64[stack + frame.img] = in_img
                mem64[stack + frame.st] = in_st
                mem64[stack + frame.tramp] = in_tramp
                mem64[stack + frame.hout] = in_hout
                bs = mem64[in_st + EFI_ST_BOOT_SERVICES]

                // 1. Disable UEFI boot watchdog & allocate single 144-page <64TiB scratch block
                a0 = mem64[bs + EFI_BS_SET_WATCHDOG]
                a1 = 0
                a2 = 0
                a3 = 0
                a4 = 0
                invoke efi_call

                a0 := bs
                a1 = SCRATCH_TOTAL_PAGES
                invoke efi_alloc_pages
                if r0 == 0 then
                    goto .err
                end
                scratch := r0
                movi @t0, SCRATCH_BOOT_INFO_OFF
                binfo = scratch
                binfo += t0
                a0 := binfo
                a1 = typ.PAGE_SIZE
                invoke mem.zero

                // Seed architecture defaults (strictly Boot-Services-only; never touch RuntimeServices)
                // ARM64 never hardcodes QEMU PL011 or PSCI_HVC — probed below from ACPI SPCR/FADT or FDT.
                a0 = UEFI_IS_ARM64
                if a0 == 0 then
                    t0 = bi.BOOT_FLAG_UEFI
                    mem64[binfo + bi.RubyBootInfo.flags] = t0
                    t0 = 0x3f8
                    mem64[binfo + bi.RubyBootInfo.uart_addr] = t0
                    t0 = bi.UART_KIND_NS16550_PIO
                    mem32[binfo + bi.RubyBootInfo.uart_kind] = t0:32
                else
                    t0 = bi.BOOT_FLAG_UEFI
                    mem64[binfo + bi.RubyBootInfo.flags] = t0
                    t0 = 0
                    mem64[binfo + bi.RubyBootInfo.uart_addr] = t0
                    t0 = bi.UART_KIND_NONE
                    mem32[binfo + bi.RubyBootInfo.uart_kind] = t0:32
                end

                // 2. Scan ConfigurationTable for ACPI 2.0 (preferred), ACPI 1.0 fallback, and FDT
                a5 = mem64[stack + frame.st]
                a4 = mem64[a5 + EFI_ST_NUM_TABLES]
                a5 = mem64[a5 + EFI_ST_CONFIG_TABLE]
                while a4 ~= 0 do
                    a0 := a5
                    addr @a1, guid_acpi20
                    invoke guid_eq
                    if r0 ~= 0 then
                        t0 = mem64[a5 + 16]
                        mem64[binfo + bi.RubyBootInfo.rsdp_phys] = t0
                        t0 = mem64[binfo + bi.RubyBootInfo.flags]
                        t0 |= bi.BOOT_FLAG_ACPI
                        mem64[binfo + bi.RubyBootInfo.flags] = t0
                        goto .next_cfg
                    end
                    a0 := a5
                    addr @a1, guid_acpi10
                    invoke guid_eq
                    if r0 ~= 0 then
                        t0 = mem64[binfo + bi.RubyBootInfo.rsdp_phys]
                        if t0 == 0 then
                            t0 = mem64[a5 + 16]
                            mem64[binfo + bi.RubyBootInfo.rsdp_phys] = t0
                            t0 = mem64[binfo + bi.RubyBootInfo.flags]
                            t0 |= bi.BOOT_FLAG_ACPI
                            mem64[binfo + bi.RubyBootInfo.flags] = t0
                        end
                        goto .next_cfg
                    end
                    a0 := a5
                    addr @a1, guid_fdt
                    invoke guid_eq
                    if r0 ~= 0 then
                        t0 = mem64[a5 + 16]
                        if t0 ~= 0 then
                            t1:32 = mem32[t0]
                            movi @a2, 0xedfe0dd0
                            if t1:32 == a2:32 then
                                mem64[binfo + bi.RubyBootInfo.dtb_phys] = t0
                                a2:32 = mem32[t0 + 4]
                                if_arch x86
                                    bswap @a2:32
                                elseif_arch aarch64
                                    rev @a2:32, @a2:32
                                end
                                mem64[binfo + bi.RubyBootInfo.dtb_size] = a2
                                t0 = mem64[binfo + bi.RubyBootInfo.flags]
                                t0 |= bi.BOOT_FLAG_DTB
                                mem64[binfo + bi.RubyBootInfo.flags] = t0
                            end
                        end
                    end
                .next_cfg:
                    a5 += 24
                    a4 -= 1
                end

                // 2b. Probe real UART & PSCI conduit from ACPI (SPCR/FADT) and FDT fallback
                t0 = 0
                mem64[stack + frame.dver] = t0
                a0 = mem64[binfo + bi.RubyBootInfo.rsdp_phys]
                if a0 ~= 0 then
                    a1 := binfo
                    invoke uefi_probe_acpi
                    mem64[stack + frame.dver] = r0
                end
                a0 = mem64[binfo + bi.RubyBootInfo.dtb_phys]
                if a0 ~= 0 then
                    t0 = mem64[stack + frame.dver]
                    a2 = 1
                    t1 = UEFI_IS_ARM64
                    if t1 ~= 0 then
                        a2 = 3
                    end
                    t0 ^= a2
                    a2 &= t0
                    if a2 ~= 0 then
                        a1 := binfo
                        invoke uefi_probe_fdt
                    end
                end

                // 3. Probe linear GOP handle, select best valid pre-EBS mode & harvest UEFI EDID
                a0 := bs
                a1 := binfo
                invoke uefi_gop_probe

                // 4. Open boot media via LoadedImage -> SimpleFileSystem (ESP/USB/iPXE),
                //    or fallback to native UEFI EFI_PXE_BASE_CODE_PROTOCOL (zero-dep PXE TFTP)
                t0 = 0
                mem64[stack + frame.root] = t0
                mem64[stack + frame.pxe_ptr] = t0
                mem64[stack + frame.pxe_plen] = t0
                a0 = mem64[bs + EFI_BS_HANDLE_PROTO]
                a1 = mem64[stack + frame.img]
                addr @a2, guid_loaded_img
                addr_stack @a3, frame.out_ptr
                invoke efi_call
                if r0 ~= 0 then
                    goto .err
                end
                a1 = mem64[stack + frame.out_ptr]
                mem64[stack + frame.li_ptr] = a1
                a1 = mem64[a1 + EFI_LI_DEVICE_HANDLE]
                mem64[stack + frame.dev_h] = a1

                a0 = mem64[bs + EFI_BS_HANDLE_PROTO]
                addr @a2, guid_simple_fs
                addr_stack @a3, frame.out_ptr
                invoke efi_call
                if r0 == 0 then
                    a1 = mem64[stack + frame.out_ptr]
                    a0 = mem64[a1 + EFI_SFS_OPEN_VOLUME]
                    addr_stack @a2, frame.root
                    invoke efi_call
                    if r0 == 0 then
                        goto .media_ok
                    end
                end

                // Native UEFI PXE fallback: HandleProtocol(DeviceHandle, guid_pxe_bc), then LocateProtocol fallback
                a0 = mem64[bs + EFI_BS_HANDLE_PROTO]
                a1 = mem64[stack + frame.dev_h]
                addr @a2, guid_pxe_bc
                addr_stack @a3, frame.out_ptr
                invoke efi_call
                if r0 ~= 0 then
                    a0 = mem64[bs + EFI_BS_LOCATE_PROTO]
                    addr @a1, guid_pxe_bc
                    a2 = 0
                    addr_stack @a3, frame.out_ptr
                    invoke efi_call
                    if r0 ~= 0 then
                        goto .err
                    end
                end
                a1 = mem64[stack + frame.out_ptr]
                if a1 == 0 then
                    goto .err
                end
                mem64[stack + frame.pxe_ptr] = a1
                a0 = mem64[a1 + EFI_PXE_MODE]
                addr_stack @a1, frame.pxe_ip
                addr_stack @a2, frame.pxe_pfx
                a3 = EFI_PXE_PREFIX_CAP
                invoke uefi_pxe_extract_info
                if r0 == 0 then
                    goto .err
                end
                mem64[stack + frame.pxe_plen] = r1

            .media_ok:
                // 5. Read & validate ruby.exe via exe/exe.asm, allocate kphys, copy segments
                a1 = mem64[stack + frame.root]
                if a1 ~= 0 then
                    a0 := bs
                    addr @a2, wstr_kernel
                    invoke efi_read_file
                else
                    a0 := bs
                    a1 = mem64[stack + frame.pxe_ptr]
                    addr_stack @a2, frame.pxe_ip
                    addr_stack @a3, frame.pxe_pfx
                    a4 = mem64[stack + frame.pxe_plen]
                    addr @a5, str_pxe_kernel
                    invoke efi_pxe_read_file
                end
                if r0 == 0 then
                    goto .err
                end
                gex_buf := r0
                a0 := gex_buf
                a1 := r1
                movi @a2, SCRATCH_EXE_INFO_OFF
                a2 += scratch
                invoke gl.gex_validate_kernel
                if r0 ~= 0 then
                    goto .err
                end
                movi @a0, SCRATCH_EXE_INFO_OFF
                a0 += scratch
                t0 = mem64[a0 + sgex.ExeInfo.image_span]
                mem64[stack + frame.ksize] = t0
                t1 = mem64[a0 + sgex.ExeInfo.image_base]
                a1 = mem64[a0 + sgex.ExeInfo.entry_rva]
                t1 += a1
                mem64[stack + frame.entry_va] = t1

                a0 := bs
                a1 = t0
                a1 >>= typ.PAGE_SHIFT
                invoke efi_alloc_pages
                if r0 == 0 then
                    goto .err
                end
                kphys := r0
                a0 := gex_buf
                movi @a1, SCRATCH_EXE_INFO_OFF
                a1 += scratch
                a2 := kphys
                invoke gl.gex_copy_segments

                // Optional initrd.lz4 & cmdline.txt (SimpleFS or native PXE TFTP)
                a1 = mem64[stack + frame.root]
                if a1 ~= 0 then
                    a0 := bs
                    addr @a2, wstr_initrd
                    invoke efi_read_file
                else
                    a0 := bs
                    a1 = mem64[stack + frame.pxe_ptr]
                    addr_stack @a2, frame.pxe_ip
                    addr_stack @a3, frame.pxe_pfx
                    a4 = mem64[stack + frame.pxe_plen]
                    addr @a5, str_pxe_initrd
                    invoke efi_pxe_read_file
                end
                if r0 ~= 0 then
                    mem64[binfo + bi.RubyBootInfo.initrd_phys] = r0
                    mem64[binfo + bi.RubyBootInfo.initrd_size] = r1
                end
                a1 = mem64[stack + frame.root]
                if a1 ~= 0 then
                    a0 := bs
                    addr @a2, wstr_cmdline
                    invoke efi_read_file
                else
                    a0 := bs
                    a1 = mem64[stack + frame.pxe_ptr]
                    addr_stack @a2, frame.pxe_ip
                    addr_stack @a3, frame.pxe_pfx
                    a4 = mem64[stack + frame.pxe_plen]
                    addr @a5, str_pxe_cmdline
                    invoke efi_pxe_read_file
                end
                if r0 ~= 0 then
                    t1 := r1
                    if t1 >u SCRATCH_CMDLINE_MAX then
                        t1 = SCRATCH_CMDLINE_MAX
                    end
                    movi @a2, SCRATCH_CMDLINE_OFF
                    a2 += scratch
                    a3 = 0
                    while a3 <u t1 do
                        t0 = mem8[r0 + a3]
                        match t0
                        when 10, 13, 0 then
                            break
                        end
                        mem8[a2 + a3] = t0
                        a3 += 1
                    end
                    t0 = 0
                    mem8[a2 + a3] = t0
                    if a3 ~= 0 then
                        mem64[binfo + bi.RubyBootInfo.cmdline_phys] = a2
                        mem64[binfo + bi.RubyBootInfo.cmdline_len] = a3
                    end
                end
                // Fallback to UEFI LoadedImage->LoadOptions if no cmdline.txt was present
                t0 = mem64[binfo + bi.RubyBootInfo.cmdline_len]
                if t0 == 0 then
                    t1 = mem64[stack + frame.li_ptr]
                    a1:32 = mem32[t1 + EFI_LI_LOAD_OPT_SIZE]
                    a0 = mem64[t1 + EFI_LI_LOAD_OPT]
                    if a0 ~= 0 then
                        if a1 ~= 0 then
                            movi @a2, SCRATCH_CMDLINE_OFF
                            a2 += scratch
                            movi @a3, SCRATCH_CMDLINE_MAX + 1
                            invoke uefi_parse_load_options
                            if r0 ~= 0 then
                                movi @a2, SCRATCH_CMDLINE_OFF
                                a2 += scratch
                                mem64[binfo + bi.RubyBootInfo.cmdline_phys] = a2
                                mem64[binfo + bi.RubyBootInfo.cmdline_len] = r0
                            end
                        end
                    end
                end
                a1 = mem64[stack + frame.root]
                if a1 ~= 0 then
                    a0 = mem64[a1 + EFI_FILE_CLOSE]
                    invoke efi_call
                end

                // 6. Probe required GetMemoryMap buffer size dynamically, allocate with slack, then EBS loop
                a0 = 0
                mem64[stack + frame.msz] = a0
                a0 = mem64[bs + EFI_BS_GET_MMAP]
                addr_stack @a1, frame.msz
                a2 = 0
                addr_stack @a3, frame.mkey
                addr_stack @a4, frame.dsz
                addr_stack @a5, frame.dver
                invoke efi_call
                a1 = mem64[stack + frame.msz]
                if a1 == 0 then
                    movi @a1, 32768
                end
                movi @t0, EFI_MMAP_SLACK_BYTES
                a1 += t0
                a1 += typ.PAGE_OFFSET_MASK
                a1 >>= typ.PAGE_SHIFT
                t1 := a1
                t1 <<= typ.PAGE_SHIFT
                mem64[stack + frame.efi_mmap_cap] = t1
                a0 := bs
                invoke efi_alloc_pages
                if r0 == 0 then
                    goto .err
                end
                mem64[stack + frame.efi_mmap] = r0

                // GetMemoryMap -> ExitBootServices retry loop (handles EFI_BUFFER_TOO_SMALL cleanly)
                a5 = 8
                while a5 ~= 0 do
                    a5 -= 1
                    mem64[stack + frame.mcnt] = a5
                    a0 = mem64[stack + frame.efi_mmap_cap]
                    mem64[stack + frame.msz] = a0
                    a0 = mem64[bs + EFI_BS_GET_MMAP]
                    addr_stack @a1, frame.msz
                    a2 = mem64[stack + frame.efi_mmap]
                    addr_stack @a3, frame.mkey
                    addr_stack @a4, frame.dsz
                    addr_stack @a5, frame.dver
                    invoke efi_call
                    if r0 ~= 0 then
                        movi @t0, EFI_BUFFER_TOO_SMALL
                        if r0 ~= t0 then
                            goto .err
                        end
                        // Memory map grew before ExitBootServices: free old buffer and allocate required + slack
                        a0 = mem64[bs + EFI_BS_FREE_PAGES]
                        a1 = mem64[stack + frame.efi_mmap]
                        a2 = mem64[stack + frame.efi_mmap_cap]
                        a2 >>= typ.PAGE_SHIFT
                        invoke efi_call
                        a1 = mem64[stack + frame.msz]
                        movi @t0, EFI_MMAP_SLACK_BYTES
                        a1 += t0
                        a1 += typ.PAGE_OFFSET_MASK
                        a1 >>= typ.PAGE_SHIFT
                        t1 := a1
                        t1 <<= typ.PAGE_SHIFT
                        mem64[stack + frame.efi_mmap_cap] = t1
                        a0 := bs
                        invoke efi_alloc_pages
                        if r0 == 0 then
                            goto .err
                        end
                        mem64[stack + frame.efi_mmap] = r0
                        a5 = mem64[stack + frame.mcnt]
                        continue
                    end
                    a0 = mem64[bs + EFI_BS_EXIT_BS]
                    a1 = mem64[stack + frame.img]
                    a2 = mem64[stack + frame.mkey]
                    invoke efi_call
                    if r0 == 0 then
                        goto .ebs_ok
                    end
                    a5 = mem64[stack + frame.mcnt]
                end
                goto .err

            .ebs_ok:
                // ---- POST-ExitBootServices: ZERO UEFI calls permitted below! ----
                a0 = mem64[stack + frame.efi_mmap]
                a1 = mem64[stack + frame.msz]
                a2 = mem64[stack + frame.dsz]
                movi @a3, SCRATCH_MMAP_OFF
                a3 += scratch
                invoke efi_translate_mmap

                a1 := r0
                movi @a0, SCRATCH_MMAP_OFF
                a0 += scratch
                invoke gl.mmap_normalize
                mem64[stack + frame.mcnt] = r0

                a1 := r0
                movi @a0, SCRATCH_MMAP_OFF
                a0 += scratch
                a2 = gl.BOOT_MMAP_CAP
                a3 = 0
                a4 = typ.PAGE_SIZE
                a5 = bi.MEM_REGION_RESERVED
                invoke gl.mmap_carve

                a1 := r0
                movi @a0, SCRATCH_MMAP_OFF
                a0 += scratch
                a2 = gl.BOOT_MMAP_CAP
                a3 := kphys
                a4 = mem64[stack + frame.ksize]
                a5 = bi.MEM_REGION_KERNEL_IMAGE
                invoke gl.mmap_carve
                mem64[stack + frame.mcnt] = r0

                a4 = mem64[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.size]
                if a4 ~= 0 then
                    movi @a0, SCRATCH_MMAP_OFF
                    a0 += scratch
                    a1 = mem64[stack + frame.mcnt]
                    a2 = gl.BOOT_MMAP_CAP
                    a3 = mem64[binfo + bi.RubyBootInfo.fb + bi.RubyFramebuffer.phys]
                    a5 = bi.MEM_REGION_FRAMEBUFFER
                    invoke gl.mmap_carve
                    mem64[stack + frame.mcnt] = r0
                end
                // Protect DTB as BOOT_RECLAIM without downgrading higher-precedence RESERVED/ACPI_NVS regions
                a3 = mem64[binfo + bi.RubyBootInfo.dtb_size]
                if a3 ~= 0 then
                    movi @a0, SCRATCH_MMAP_OFF
                    a0 += scratch
                    a1 = mem64[stack + frame.mcnt]
                    a2 = mem64[binfo + bi.RubyBootInfo.dtb_phys]
                    a4 = bi.MEM_REGION_BOOT_RECLAIM
                    invoke uefi_protect_range
                    a1 := r0
                    movi @a0, SCRATCH_MMAP_OFF
                    a0 += scratch
                    invoke gl.mmap_normalize
                    mem64[stack + frame.mcnt] = r0
                end

                // 7. Build RAM-only HHDM + W^X kernel + 1-page identity trampoline (+ probed MMIO UART & RSDP)
                movi @a0, SCRATCH_PT_DESC_OFF
                a0 += scratch
                mem64[a0 + bpt.PtPool.cur] = scratch
                movi @t0, SCRATCH_PT_END_OFF
                t0 += scratch
                mem64[a0 + bpt.PtPool.endp] = t0
                movi @a1, SCRATCH_MMAP_OFF
                a1 += scratch
                a2 = mem64[stack + frame.mcnt]
                a3 := gex_buf
                a4 := kphys
                a5 = mem64[stack + frame.tramp]
                invoke bpt.pt_build_boot_tables
                if r0 == 0 then
                    goto .post_ebs_err
                end
                mem64[stack + frame.msz] = r0
                mem64[stack + frame.mkey] = r1

                // Ensure rsdp_phys page(s) remain HHDM-accessible (RO+NX) even if placed outside RAM
                a3 = mem64[binfo + bi.RubyBootInfo.rsdp_phys]
                if a3 ~= 0 then
                    t0 = a3
                    t0 += 36
                    if t0 >u a3 then
                        t1 = t0
                        t0 += typ.PAGE_OFFSET_MASK
                        if t0 >=u t1 then
                            movi @t1, typ.PAGE_MASK
                            a3 &= t1
                            t0 &= t1
                            movi @a4, typ.RUBY_HHDM_LIMIT
                            if t0 <=u a4 then
                                a4 = t0
                                a4 -= a3
                                if a4 ~= 0 then
                                    movi @a0, SCRATCH_PT_DESC_OFF
                                    a0 += scratch
                                    a1 = mem64[stack + frame.msz]
                                    movi @a2, typ.RUBY_HHDM_BASE
                                    a2 += a3
                                    movi @a5, bpt.PT_RO_NX_LEAF
                                    invoke bpt.pt_map_range
                                    if r0 ~= 0 then
                                        goto .post_ebs_err
                                    end
                                end
                            end
                        end
                    end
                end

                // Map early UART fixmap ONLY if a real MMIO UART address was discovered
                t0 = mem64[binfo + bi.RubyBootInfo.flags]
                t0 &= bi.BOOT_FLAG_UART_MMIO
                if t0 ~= 0 then
                    a3 = mem64[binfo + bi.RubyBootInfo.uart_addr]
                    if a3 ~= 0 then
                        movi @t0, typ.PAGE_MASK
                        a3 &= t0
                        movi @a0, SCRATCH_PT_DESC_OFF
                        a0 += scratch
                        a1 = mem64[stack + frame.msz]
                        movi @a2, typ.RUBY_EARLY_UART_VA
                        a4 = typ.PAGE_SIZE
                        movi @a5, bpt.PT_DEV_LEAF
                        invoke bpt.pt_map_range
                        if r0 ~= 0 then
                            goto .post_ebs_err
                        end
                    end
                end

                // 8. Finalize RubyBootInfo v1 & return handoff descriptors to arch entry
                a0 := binfo
                a1 := kphys
                a2 = mem64[stack + frame.ksize]
                movi @a3, SCRATCH_MMAP_OFF
                a3 += scratch
                a4 = mem64[stack + frame.mcnt]
                invoke bpt.boot_finalize_info

                a4 = mem64[stack + frame.hout]
                a0 = mem64[stack + frame.msz]
                mem64[a4 + 0] = a0
                movi @a1, typ.RUBY_HHDM_BASE
                a1 += binfo
                mem64[a4 + 8] = a1
                movi @a2, SCRATCH_KSTACK_TOP_OFF
                a2 += scratch
                movi @t0, typ.RUBY_HHDM_BASE
                a2 += t0
                mem64[a4 + 16] = a2
                a3 = mem64[stack + frame.entry_va]
                mem64[a4 + 24] = a3
                a0 = mem64[stack + frame.mkey]
                mem64[a4 + 32] = a0
                mem64[a4 + 40] = binfo
                r0 = 0
                goto .done

            .post_ebs_err:
                r0 = EFI_POST_EBS_ERROR
                goto .done
            .err:
                movi @r0, EFI_LOAD_ERROR
            .done:
            end
            ret
        end
end
