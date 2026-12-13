// boot/uefi/pxe_host_test.asm — Native Host Unit Test for UEFI PXE & LoadOptions Helpers
// Directly exercises the production functions in boot/uefi/uefi_common.asm across:
//   1. DhcpAck server IP + subdirectory bootfile prefix ("x64/BOOTX64.EFI" -> "x64/")
//   2. PXE packet priority (PxeReply > ProxyOffer > DhcpAck)
//   3. DHCP Option 54 (Server Identifier) & Option 67 (Bootfile Name) fallbacks
//   4. Mode safety guards (NULL, Started==0, UsingIpv6==1)
//   5. Path join + overflow bounds check
//   6. UTF-16LE LoadedImage->LoadOptions parsing (argv[0] *.efi stripping, bare flags, CR/LF)

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
    import "std/abi/darwin.asm" as dsys
else
    org 0x400000
    import "std/elf64_exe.asm" as elf_exe
end

import "std/mem.asm" as mem
import "std/hash/crc32c.asm" as crc
import "exe/exe.asm" as sgex
import "boot/common/gex_load.asm" as gl
import "boot/common/boot_pt.asm" as bpt
import "boot/uefi/uefi_common.asm" as uefi

if_arch x86
    bits 64
end

// Scratch arena in BSS (covers full EFI_PXE_BASE_CODE_MODE packets up to 0x2400)
MODE_BUF_SIZE = 0x2400

struct TestArena, layout=c
    mode:      u8[MODE_BUF_SIZE]
    ip16:      u8[16]
    pfx:       u8[128]
    joined:    u8[256]
    cmdline:   u8[256]
    fail_buf:  u8[16]
end

BSS_SIZE = TestArena.SIZE

if_abi darwin_a64
ehdr:
    emit mo_exe.hdr_minimal_bss(entry=_start, base=ehdr, text_end=text_end, file_end=file_end, bss_size=BSS_SIZE, uuid0=0x75657870, uuid1=0x6f686966, uuid2=0x745f7473, uuid3=0x34367473)
else
ehdr:
    emit elf_exe.wx(entry=_start, text_end=file_end, mem_end=file_end + BSS_SIZE)
end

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

// fail_step(arg0=step_code 1..99)
align 4
fail_step:
    do
        let code @ abi.arg0, a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, t0 @ abi.t0, t1 @ abi.t1
        let c_s @ abi.s0
        frame save abi.lr, abi.s0, align 16
            c_s := code
            a0 = 1
            addr @a1, msg_fail
            a2 = 24
            invoke host_write

            addr @a1, arena_base
            movi @t0, TestArena.fail_buf
            a1 += t0
            t0 := c_s
            // Simple 2-digit decimal
            t1 = 0
            while t0 >=u 10 do
                t0 -= 10
                t1 += 1
            end
            t1 += '0'
            mem8[a1 + 0] = t1
            t0 += '0'
            mem8[a1 + 1] = t0
            t0 = 10
            mem8[a1 + 2] = t0
            a0 = 1
            a2 = 3
            invoke host_write

            a0 = 1
            invoke host_exit
        end
        ret
    end

// run_all_tests() -> ret0=0 on pass
align 4
run_all_tests:
    do
        let arena @ abi.s0, mode @ abi.s1, ip16 @ abi.s2, pfx @ abi.s3, tmp @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
        let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
            addr @arena, arena_base
            mode := arena
            ip16 := arena
            movi @t0, TestArena.ip16
            ip16 += t0
            pfx := arena
            movi @t0, TestArena.pfx
            pfx += t0

            // ---- Test 1: Mode guards (NULL, Started==0, UsingIpv6==1) ----
            a0 = 0
            a1 := ip16
            a2 := pfx
            a3 = 128
            invoke uefi.uefi_pxe_extract_info
            if r0 ~= 0 then
                a0 = 1
                invoke fail_step
            end

            a0 := mode
            movi @a1, MODE_BUF_SIZE
            invoke mem.zero
            a0 := mode
            a1 := ip16
            a2 := pfx
            a3 = 128
            invoke uefi.uefi_pxe_extract_info
            if r0 ~= 0 then
                a0 = 2
                invoke fail_step
            end

            t0 = 1
            mem8[mode + uefi.EFI_PXE_MODE_STARTED] = t0
            mem8[mode + uefi.EFI_PXE_MODE_USING_IPV6] = t0
            mem8[mode + uefi.EFI_PXE_MODE_DHCP_ACK_R] = t0
            a0 := mode
            a1 := ip16
            a2 := pfx
            a3 = 128
            invoke uefi.uefi_pxe_extract_info
            if r0 ~= 0 then
                a0 = 3
                invoke fail_step
            end

            // ---- Test 2: Standard DhcpAck (siaddr=10.0.2.2, bootfile="x64/BOOTX64.EFI") ----
            t0 = 0
            mem8[mode + uefi.EFI_PXE_MODE_USING_IPV6] = t0
            movi @tmp, uefi.EFI_PXE_MODE_DHCP_ACK
            tmp += mode
            movi @t0, 0x0202000a                        // 10.0.2.2 in network byte order
            mem32[tmp + uefi.EFI_PXE_PKT_SIADDR] = t0:32
            a0 = tmp
            a0 += uefi.EFI_PXE_PKT_BOOTFILE
            addr @a1, str_bf_x64
            a2 = 16
            invoke mem.copy

            a0 := mode
            a1 := ip16
            a2 := pfx
            a3 = 128
            invoke uefi.uefi_pxe_extract_info
            if r0 ~= 1 then
                a0 = 4
                invoke fail_step
            end
            if r1 ~= 4 then
                a0 = 5
                invoke fail_step
            end
            t0:32 = mem32[ip16 + 0]
            movi @t1, 0x0202000a
            if t0:32 ~= t1:32 then
                a0 = 6
                invoke fail_step
            end
            a0 := pfx
            addr @a1, str_exp_x64
            a2 = 5
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 7
                invoke fail_step
            end

            // ---- Test 3: ProxyDHCP priority (ProxyOffer overrides DhcpAck, PxeReply overrides ProxyOffer) ----
            t0 = 1
            mem8[mode + uefi.EFI_PXE_MODE_PROXY_R] = t0
            movi @tmp, uefi.EFI_PXE_MODE_PROXY_OFF
            tmp += mode
            movi @t0, 0x0a01a8c0                        // 192.168.1.10
            mem32[tmp + uefi.EFI_PXE_PKT_SIADDR] = t0:32
            a0 = tmp
            a0 += uefi.EFI_PXE_PKT_BOOTFILE
            addr @a1, str_bf_arm64
            a2 = 19
            invoke mem.copy

            a0 := mode
            a1 := ip16
            a2 := pfx
            a3 = 128
            invoke uefi.uefi_pxe_extract_info
            if r0 ~= 1 then
                a0 = 8
                invoke fail_step
            end
            if r1 ~= 6 then
                a0 = 9
                invoke fail_step
            end
            t0:32 = mem32[ip16 + 0]
            movi @t1, 0x0a01a8c0
            if t0:32 ~= t1:32 then
                a0 = 10
                invoke fail_step
            end
            a0 := pfx
            addr @a1, str_exp_arm64
            a2 = 7
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 11
                invoke fail_step
            end

            // Add PxeReply -> must override ProxyOffer!
            t0 = 1
            mem8[mode + uefi.EFI_PXE_MODE_PXE_REP_R] = t0
            movi @tmp, uefi.EFI_PXE_MODE_PXE_REPLY
            tmp += mode
            movi @t0, 0x1401a8c0                        // 192.168.1.20
            mem32[tmp + uefi.EFI_PXE_PKT_SIADDR] = t0:32
            a0 := mode
            a1 := ip16
            a2 := pfx
            a3 = 128
            invoke uefi.uefi_pxe_extract_info
            if r0 ~= 1 then
                a0 = 12
                invoke fail_step
            end
            t0:32 = mem32[ip16 + 0]
            movi @t1, 0x1401a8c0
            if t0:32 ~= t1:32 then
                a0 = 13
                invoke fail_step
            end
            if r1 ~= 0 then
                a0 = 14
                invoke fail_step
            end

            // ---- Test 4: DHCP Option 54 (Server Identifier) & Option 67 (Bootfile Name) fallbacks ----
            a0 := mode
            movi @a1, MODE_BUF_SIZE
            invoke mem.zero
            t0 = 1
            mem8[mode + uefi.EFI_PXE_MODE_STARTED] = t0
            mem8[mode + uefi.EFI_PXE_MODE_DHCP_ACK_R] = t0
            movi @tmp, uefi.EFI_PXE_MODE_DHCP_ACK
            tmp += mode
            // Leave siaddr == 0 and BootpBootFile == 0; populate DHCP magic + PAD + Opt54 + Opt67 + END
            movi @t0, uefi.EFI_PXE_DHCP_MAGIC_LE
            mem32[tmp + uefi.EFI_PXE_PKT_MAGIC] = t0:32
            a0 = tmp
            a0 += uefi.EFI_PXE_PKT_OPTIONS
            addr @a1, dhcp_opts_sample
            a2 = 31
            invoke mem.copy

            a0 := mode
            a1 := ip16
            a2 := pfx
            a3 = 128
            invoke uefi.uefi_pxe_extract_info
            if r0 ~= 1 then
                a0 = 15
                invoke fail_step
            end
            t0:32 = mem32[ip16 + 0]
            movi @t1, 0x320010ac                        // 172.16.0.50
            if t0:32 ~= t1:32 then
                a0 = 16
                invoke fail_step
            end
            if r1 ~= 9 then                             // "ruby/x64/"
                a0 = 17
                invoke fail_step
            end
            a0 := pfx
            addr @a1, str_exp_opt67
            a2 = 10
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 18
                invoke fail_step
            end

            // ---- Test 5: uefi_join_path (normal + overflow guard) ----
            tmp := arena
            movi @t0, TestArena.joined
            tmp += t0
            a0 := pfx
            a1 = 9
            addr @a2, str_ruby_exe
            a3 := tmp
            a4 = 256
            invoke uefi.uefi_join_path
            if r0 ~= 17 then                            // "ruby/x64/ruby.exe"
                a0 = 19
                invoke fail_step
            end
            a0 := tmp
            addr @a1, str_exp_joined
            a2 = 18
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 20
                invoke fail_step
            end
            // Overflow cap rejection
            a0 := pfx
            a1 = 9
            addr @a2, str_ruby_exe
            a3 := tmp
            a4 = 12
            invoke uefi.uefi_join_path
            if r0 ~= 0 then
                a0 = 21
                invoke fail_step
            end

            // ---- Test 6: uefi_parse_load_options (argv[0] *.efi stripping & bare flags) ----
            tmp := arena
            movi @t0, TestArena.cmdline
            tmp += t0
            addr @a0, wstr_opts_efi
            a1 = 70                                     // 35 UTF-16LE chars
            a2 := tmp
            a3 = 256
            invoke uefi.uefi_parse_load_options
            if r0 ~= 22 then                            // "--verbose --remote-dev"
                a0 = 22
                invoke fail_step
            end
            a0 := tmp
            addr @a1, str_exp_opts1
            a2 = 23
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 23
                invoke fail_step
            end

            addr @a0, wstr_opts_bare
            a1 = 24                                     // 12 UTF-16LE chars ("--ktest=m2\r\n")
            a2 := tmp
            a3 = 256
            invoke uefi.uefi_parse_load_options
            if r0 ~= 10 then                            // "--ktest=m2"
                a0 = 24
                invoke fail_step
            end
            a0 := tmp
            addr @a1, str_exp_opts2
            a2 = 11
            invoke mem.eq
            if r0 ~= 1 then
                a0 = 25
                invoke fail_step
            end

            a0 = 1
            addr @a1, msg_pass
            a2 = 76
            invoke host_write
            r0 = 0
        end
        ret
    end

emit crc.text
emit sgex.text
emit gl.text
emit bpt.text
emit uefi.text

align 8
emit crc.rodata
emit uefi.rdata

msg_pass:       byte "[PXE HOST TEST PASS] DHCP/ProxyDHCP/Opt54/Opt67/Prefix/Join/LoadOptions OK!\n", 0
msg_fail:       byte "[PXE HOST TEST FAIL] s=", 0
str_bf_x64:     byte "x64/BOOTX64.EFI", 0
str_exp_x64:    byte "x64/", 0
str_bf_arm64:   byte "arm64/BOOTAA64.EFI", 0
str_exp_arm64:  byte "arm64/", 0
// PAD(0), Opt54(54, len=4, 172.16.0.50), Opt67(67, len=20, "ruby/x64/BOOTX64.EFI"), END(255)
dhcp_opts_sample:
    byte 0, 54, 4, 172, 16, 0, 50
    byte 67, 20, 'r','u','b','y','/','x','6','4','/','B','O','O','T','X','6','4','.','E','F','I'
    byte 255, 0, 0
str_exp_opt67:  byte "ruby/x64/", 0
str_ruby_exe:   byte "ruby.exe", 0
str_exp_joined: byte "ruby/x64/ruby.exe", 0
align 2
wstr_opts_efi:
    word ' ', 'B','O','O','T','X','6','4','.','E','F','I',' ','-','-','v','e','r','b','o','s','e',' ','-','-','r','e','m','o','t','e','-','d','e','v', 0
str_exp_opts1:  byte "--verbose --remote-dev", 0
align 2
wstr_opts_bare:
    word '-','-','k','t','e','s','t','=','m','2', 13, 10, 0
str_exp_opts2:  byte "--ktest=m2", 0

text_end:
if_abi darwin_a64
    align 0x4000
else
    align 0x1000
end
file_end:
arena_base:
