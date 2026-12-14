// user/tests/menu_host_test.asm — Freestanding Host Test for "GMNU" v1 Builder & Validator
// Proves dual-arch contracts (`sysv_x64`, `aapcs64`) and adversarial bounds safety.

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
else
    org 0x400000
    import "std/abi/elf64.asm" as elf
end

import "std/mem.asm" as mem
import "user/lib/emerald/protocol.asm" as proto
import "user/lib/emerald/menu.asm" as gmenu
import "user/tests/host_harness.asm" as harness

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=_start, file_end=file_end, bss_size=bss_end - bss_start, base=ehdr, text_end=file_end, uuid0=0x756e6d67, uuid1=0x74736574, uuid2=0x00000001, uuid3=0x34366177)
else
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=bss_end - bss_start)
end

align 4
_start:
    do
        let total @ abi.s0, b @ abi.s1, outp @ abi.s2, fails @ abi.s3
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        fails = 0
        addr @a0, str_banner
        invoke harness.print_cstr

        // 1. Build a rich 3-section menu with standard + custom actions, separators & shortcuts
        addr @b, builder_buf
        addr @t0, sec_scratch
        mem64[b + gmenu.MenuBuilder.sections_ptr] = t0
        t0 = 16
        mem32[b + gmenu.MenuBuilder.sections_cap] = t0:32
        addr @t0, item_scratch
        mem64[b + gmenu.MenuBuilder.items_ptr] = t0
        t0 = 64
        mem32[b + gmenu.MenuBuilder.items_cap] = t0:32
        addr @t0, str_scratch
        mem64[b + gmenu.MenuBuilder.strings_ptr] = t0
        t0 = 2048
        mem32[b + gmenu.MenuBuilder.strings_cap] = t0:32
        a0 := b
        invoke gmenu.builder_reset

        // Section 0: Bold App Menu
        a0 := b
        addr @a1, s_app
        a2 = 8
        a3 = proto.MENU_SEC_APP_TITLE
        invoke gmenu.builder_begin_menu
        a0 := b
        a1 = proto.MENU_ACT_ABOUT
        addr @a2, s_about
        a3 = 14
        a4 = 0
        movi @a5, (proto.MENU_ITEM_ENABLED << 32)
        invoke gmenu.builder_add_item
        a0 := b
        a1 = proto.MENU_ACT_PREFERENCES
        addr @a2, s_prefs
        a3 = 12
        addr @a4, s_sc_prefs
        movi @a5, ((proto.MENU_ITEM_ENABLED << 32) | 6)
        invoke gmenu.builder_add_item
        a0 := b
        invoke gmenu.builder_add_separator
        a0 := b
        a1 = proto.MENU_ACT_QUIT
        addr @a2, s_quit
        a3 = 13
        addr @a4, s_sc_quit
        movi @a5, (((proto.MENU_ITEM_ENABLED | proto.MENU_ITEM_DESTRUCTIVE) << 32) | 6)
        invoke gmenu.builder_add_item

        // Section 1: File Menu
        a0 := b
        addr @a1, s_file
        a2 = 4
        a3 = 0
        invoke gmenu.builder_begin_menu
        a0 := b
        a1 = proto.MENU_ACT_NEW_WINDOW
        addr @a2, s_newwin
        a3 = 10
        addr @a4, s_sc_new
        movi @a5, ((proto.MENU_ITEM_ENABLED << 32) | 6)
        invoke gmenu.builder_add_item

        // Section 2: View Menu with checked item + custom action
        a0 := b
        addr @a1, s_view
        a2 = 4
        a3 = 0
        invoke gmenu.builder_begin_menu
        a0 := b
        a1 = proto.MENU_ACT_CUSTOM_BASE + 7
        addr @a2, s_sidebar
        a3 = 12
        a4 = 0
        movi @a5, ((proto.MENU_ITEM_ENABLED | proto.MENU_ITEM_CHECKED) << 32)
        invoke gmenu.builder_add_item

        addr @outp, out_buf
        a0 := b
        a1 := outp
        a2 = 4096
        invoke gmenu.builder_finish
        total := r0
        if total == 0 then
            fails += 1
            addr @a0, str_t1
            a1 = 28
            invoke harness.report_fail
        else
            a0 := outp
            a1 := total
            invoke gmenu.validate
            if r0 == 1 then
                addr @a0, str_t1
                a1 = 28
                invoke harness.report_pass
            else
                fails += 1
                addr @a0, str_t1
                a1 = 28
                invoke harness.report_fail
            end
        end

        // 2. Adversarial: corrupted magic must fail
        addr @a0, mut_buf
        a1 := outp
        a2 := total
        invoke mem.copy
        addr @t0, mut_buf
        movi @t1, 0xDEADBEEF
        mem32[t0 + proto.GlobalMenuHeader.magic] = t1:32
        a0 := t0
        a1 := total
        invoke gmenu.validate
        if r0 == 0 then
            addr @a0, str_t2
            a1 = 26
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t2
            a1 = 26
            invoke harness.report_fail
        end

        // 3. Adversarial: truncated length must fail
        a0 := outp
        a1 := total
        a1 -= 1
        invoke gmenu.validate
        if r0 == 0 then
            addr @a0, str_t3
            a1 = 27
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t3
            a1 = 27
            invoke harness.report_fail
        end

        // 4. Adversarial: OOB section first_item + item_count must fail
        addr @a0, mut_buf
        a1 := outp
        a2 := total
        invoke mem.copy
        addr @t0, mut_buf
        t1 = 99
        mem16[t0 + proto.GlobalMenuHeader.SIZE + proto.GlobalMenuSection.item_count] = t1
        a0 := t0
        a1 := total
        invoke gmenu.validate
        if r0 == 0 then
            addr @a0, str_t4
            a1 = 31
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t4
            a1 = 31
            invoke harness.report_fail
        end

        // 5. Adversarial: zero action_id on non-separator item must fail
        addr @a0, mut_buf
        a1 := outp
        a2 := total
        invoke mem.copy
        addr @t0, mut_buf
        a2:32 = mem32[t0 + proto.GlobalMenuHeader.items_off]
        t0 += a2
        t1 = 0
        mem32[t0 + proto.GlobalMenuItem.action_id] = t1:32
        addr @a0, mut_buf
        a1 := total
        invoke gmenu.validate
        if r0 == 0 then
            addr @a0, str_t5
            a1 = 34
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t5
            a1 = 34
            invoke harness.report_fail
        end

        // 6. Adversarial: control character (0x0A) inside label must fail
        addr @a0, mut_buf
        a1 := outp
        a2 := total
        invoke mem.copy
        addr @t0, mut_buf
        a2:32 = mem32[t0 + proto.GlobalMenuHeader.strings_off]
        t1 = 0x0A
        mem8[t0 + a2] = t1
        a0 := t0
        a1 := total
        invoke gmenu.validate
        if r0 == 0 then
            addr @a0, str_t6
            a1 = 33
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t6
            a1 = 33
            invoke harness.report_fail
        end

        // 7. Adversarial: builder overflow returns 0 from builder_finish
        a0 := b
        a1 := outp
        a2 = 16
        invoke gmenu.builder_finish
        if r0 == 0 then
            addr @a0, str_t7
            a1 = 31
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t7
            a1 = 31
            invoke harness.report_fail
        end

        a0 := fails
        invoke harness.exit_process
    end

emit mem.text
emit gmenu.text
emit harness.text

align 8
emit harness.rodata

str_banner: byte "=== Global Menu (GMNU v1) Builder & Validator Host Tests ===\n", 0
str_t1:     byte "1. build & validate 3 menus!"
str_t2:     byte "2. reject corrupted magic!"
str_t3:     byte "3. reject truncated buffer!"
str_t4:     byte "4. reject OOB section items   !"
str_t5:     byte "5. reject zero action_id non-sep !"
str_t6:     byte "6. reject control byte in string!"
str_t7:     byte "7. builder_finish rejects tiny!"

s_app:      byte "Showcase"
s_about:    byte "About Showcase"
s_prefs:    byte "Preferences..."
s_sc_prefs: byte "Ctrl+,"
s_quit:     byte "Quit Showcase"
s_sc_quit:  byte "Ctrl+Q"
s_file:     byte "File"
s_newwin:   byte "New Window"
s_sc_new:   byte "Ctrl+N"
s_view:     byte "View"
s_sidebar:  byte "Show Sidebar"

align 4096
text_end:
file_end:

region bss, nobits, align=16
bss_start:
    builder_buf:  reserve u8[gmenu.MenuBuilder.SIZE]
    sec_scratch:  reserve u8[16 * proto.GlobalMenuSection.SIZE]
    item_scratch: reserve u8[64 * proto.GlobalMenuItem.SIZE]
    str_scratch:  reserve u8[2048]
    out_buf:      reserve u8[4096]
    mut_buf:      reserve u8[4096]
bss_end:
end

emit bss
