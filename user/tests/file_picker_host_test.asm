// user/tests/file_picker_host_test.asm — Freestanding Dual-Arch Host Unit Tests for Shared Default File Picker
// Verifies: (1) init + dirs-first natural sort, (2) live search filter, (3) PICK_OPEN_FOLDER dynamic selection,
// (4) PICK_SAVE_FILE overwrite detection, (5) Back/Forward/Up + breadcrumb jump, (6) 16pt L-shaped corner resize,
// (7) real pixel render into offscreen ARGB surface in both Light & Dark theme palettes.

if_abi darwin_a64
    org 0x100000000
    import "std/macho64_exe.asm" as mo_exe
else
    org 0x400000
    import "std/abi/elf64.asm" as elf
end

import "std/mem.asm" as mem
import "std/enc/codec.asm" as codec
import "std/compress/deflate.asm" as deflate
import "std/gfx/png.asm" as png
import "std/gfx/blit.asm" as blit
import "user/lib/gfx/math.asm" as math
import "user/lib/gfx/color.asm" as color
import "user/lib/gfx/surface.asm" as surf
import "user/lib/gfx/blur_shadow.asm" as effects
import "user/lib/gfx/font.asm" as font
import "user/vex/vector.asm" as vec
import "user/emerald/common/panel_ui.asm" as ui
import "user/lib/emerald/protocol.asm" as proto
import "src/l0_abi/dev_types.asm" as devt
import "user/lib/system_calls.asm" as usys
import "user/lib/storage.asm" as storage
import "user/lib/emerald/file_picker.asm" as fpick
import "user/tests/host_harness.asm" as harness

CANVAS_W = 680
CANVAS_H = 480

ehdr:
if_abi darwin_a64
    emit mo_exe.hdr_minimal_bss(entry=_start, file_end=file_end, bss_size=bss_end - bss_start, base=ehdr, text_end=file_end, uuid0=0x706b6366, uuid1=0x74736574, uuid2=0x00000001, uuid3=0x34366177)
else
    emit elf.elf64_wx_header(entry=_start, base=ehdr, rx_size=text_end - ehdr, rw_off=text_end - ehdr, rw_vaddr=text_end, rw_filesz=0, rw_memsz=bss_end - bss_start)
end

// ---- Helper Contracts ----

contract bytes_eq
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.arg4, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract send_click
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract send_key_ev
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

// bytes_eq(a, alen, b, blen) -> ret0 = 1 if equal else 0
align 4
bytes_eq:
    do
        let a @ abi.arg0, alen @ abi.arg1, b @ abi.arg2, blen @ abi.arg3, i @ abi.arg4
        let r0 @ abi.ret0, c1 @ abi.t0, c2 @ abi.t1
        if alen ~= blen then
            r0 = 0
            ret
        end
        i = 0
        while i <u alen do
            c1 = mem8[a + i]
            c2 = mem8[b + i]
            if c1 ~= c2 then
                r0 = 0
                ret
            end
            i += 1
        end
        r0 = 1
        ret
    end

// send_click(state, x_pt, y_pt, now_ns) -> writes result to global g_outcome
align 4
send_click:
    do
        let st @ abi.s0, xpt @ abi.s1, ypt @ abi.s2, ns @ abi.s3
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let t0 @ abi.t0, t1 @ abi.t1
        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(ev: u8[proto.PointerEvent.SIZE]), align 16
            st := a0
            xpt := a1
            ypt := a2
            ns := a3

            addr_stack @a0, frame.ev
            a1 = 0
            a2 = proto.PointerEvent.SIZE
            invoke mem.set

            addr_stack @t0, frame.ev
            t1 := xpt
            t1 <<= 8
            mem32[t0 + proto.PointerEvent.x_q8] = t1:32
            t1 := ypt
            t1 <<= 8
            mem32[t0 + proto.PointerEvent.y_q8] = t1:32
            t1 = 1
            mem32[t0 + proto.PointerEvent.button] = t1:32
            t1 = proto.POINTER_MOVE
            mem32[t0 + proto.PointerEvent.kind] = t1:32
            a0 := st
            addr_stack @a1, frame.ev
            a2 := ns
            addr @a3, g_outcome
            invoke fpick.picker_on_pointer

            addr_stack @t0, frame.ev
            t1 = proto.POINTER_DOWN
            mem32[t0 + proto.PointerEvent.kind] = t1:32
            t1 = 42
            mem32[t0 + proto.PointerEvent.press_serial] = t1:32
            a0 := st
            addr_stack @a1, frame.ev
            a2 := ns
            addr @a3, g_outcome
            invoke fpick.picker_on_pointer

            addr_stack @t0, frame.ev
            t1 = proto.POINTER_UP
            mem32[t0 + proto.PointerEvent.kind] = t1:32
            a0 := st
            addr_stack @a1, frame.ev
            a2 := ns
            addr @a3, g_outcome
            invoke fpick.picker_on_pointer
        end
        ret
    end

// send_key_ev(state, hid_code, utf32, modifiers) -> writes result to global g_outcome
align 4
send_key_ev:
    do
        let st @ abi.s0, hid @ abi.s1, u32c @ abi.s2, mods @ abi.s3
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
        let t0 @ abi.t0, t1 @ abi.t1
        frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(kev: u8[proto.KeyEvent.SIZE]), align 16
            st := a0
            hid := a1
            u32c := a2
            mods := a3

            addr_stack @a0, frame.kev
            a1 = 0
            a2 = proto.KeyEvent.SIZE
            invoke mem.set

            addr_stack @t0, frame.kev
            mem32[t0 + proto.KeyEvent.hid_code] = hid:32
            mem32[t0 + proto.KeyEvent.utf32] = u32c:32
            mem32[t0 + proto.KeyEvent.modifiers] = mods:32
            t1 = devt.KEY_DOWN
            mem32[t0 + proto.KeyEvent.key_flags] = t1:32

            a0 := st
            addr_stack @a1, frame.kev
            addr @a2, g_outcome
            invoke fpick.picker_on_key
        end
        ret
    end

align 4
_start:
    do
        let st @ abi.s0, spec_p @ abi.s1, fails @ abi.s2, ok @ abi.s3, px_light @ abi.s4
        let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
        let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

        fails = 0
        addr @a0, str_banner
        invoke harness.print_cstr

        addr @st, g_state
        addr @spec_p, g_spec

        // ====================================================================
        // Test 1: Init + Dirs-First Natural Sort (file2 < file10, hidden excl)
        // ====================================================================
        ok = 1
        a0 := spec_p
        a1 = 0
        a2 = fpick.FilePickerSpec.SIZE
        invoke mem.set

        t0 = fpick.PICK_OPEN_FILE
        mem32[spec_p + fpick.FilePickerSpec.mode] = t0:32
        t0 = color.THEME_LIGHT
        mem32[spec_p + fpick.FilePickerSpec.theme] = t0:32
        t0 = color.ACCENT_BLUE
        mem32[spec_p + fpick.FilePickerSpec.accent] = t0:32
        addr @t0, g_entries
        mem64[spec_p + fpick.FilePickerSpec.entries_ptr] = t0
        t0 = fpick.PICKER_MAX_ENTRIES
        mem32[spec_p + fpick.FilePickerSpec.entries_cap] = t0:32
        addr @t0, s_home_proj
        mem64[spec_p + fpick.FilePickerSpec.start_dir_ptr] = t0
        t0 = 14
        mem32[spec_p + fpick.FilePickerSpec.start_dir_len] = t0:32

        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        a0 := st
        addr @a1, s_file10
        a2 = 10
        a3 = 2048
        a4 = 0
        invoke fpick.picker_add_entry

        a0 := st
        addr @a1, s_alpha
        a2 = 9
        a3 = 128
        a4 = 0
        invoke fpick.picker_add_entry

        a0 := st
        addr @a1, s_file2
        a2 = 9
        a3 = 512
        a4 = 0
        invoke fpick.picker_add_entry

        a0 := st
        addr @a1, s_zdir
        a2 = 9
        a3 = 0
        a4 = fpick.PICKER_FLAG_DIR
        invoke fpick.picker_add_entry

        a0 := st
        addr @a1, s_adir
        a2 = 9
        a3 = 0
        a4 = fpick.PICKER_FLAG_DIR
        invoke fpick.picker_add_entry

        a0 := st
        addr @a1, s_hidden
        a2 = 7
        a3 = 64
        a4 = fpick.PICKER_FLAG_HIDDEN
        invoke fpick.picker_add_entry

        a0 := st
        invoke fpick.picker_finish_entries

        // Must have 5 visible entries (hidden excluded)
        t0:32 = mem32[st + fpick.FilePickerState.filtered_count]
        if t0 ~= 5 then
            ok = 0
        end

        // Row 0 must be "Alpha_Dir" (dir)
        addr @a0, g_entries
        a0 += fpick.PickerEntry.name
        a1 = 9
        addr @a2, s_adir
        a3 = 9
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Row 1 must be "zebra_dir" (dir)
        addr @a0, g_entries
        a0 += fpick.PickerEntry.SIZE + fpick.PickerEntry.name
        a1 = 9
        addr @a2, s_zdir
        a3 = 9
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Row 3 must be "file2.txt" (via filtered_idx[3])
        t0 = mem16[st + fpick.FilePickerState.filtered_idx + 6]
        t1 = fpick.PickerEntry.SIZE
        t0 *= t1
        addr @a0, g_entries
        a0 += t0
        a0 += fpick.PickerEntry.name
        a1 = 9
        addr @a2, s_file2
        a3 = 9
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Row 4 must be "file10.txt" (via filtered_idx[4])
        t0 = mem16[st + fpick.FilePickerState.filtered_idx + 8]
        t1 = fpick.PickerEntry.SIZE
        t0 *= t1
        addr @a0, g_entries
        a0 += t0
        a0 += fpick.PickerEntry.name
        a1 = 10
        addr @a2, s_file10
        a3 = 10
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t1
            a1 = 44
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t1
            a1 = 44
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 2: Live Search Filter (Ctrl+F + "file" -> 2 matches, Esc -> 5)
        // ====================================================================
        ok = 1
        a0 := st
        a1 = 0x09
        a2 = 0
        a3 = devt.MOD_CTRL
        invoke send_key_ev

        a0 := st
        a1 = 0x09
        a2 = 'f'
        a3 = 0
        invoke send_key_ev

        a0 := st
        a1 = 0x0C
        a2 = 'i'
        a3 = 0
        invoke send_key_ev

        a0 := st
        a1 = 0x0F
        a2 = 'l'
        a3 = 0
        invoke send_key_ev

        a0 := st
        a1 = 0x08
        a2 = 'e'
        a3 = 0
        invoke send_key_ev

        t0:32 = mem32[st + fpick.FilePickerState.filtered_count]
        if t0 ~= 2 then
            ok = 0
        end

        // Esc clears search filter
        a0 := st
        a1 = 0x29
        a2 = 0
        a3 = 0
        invoke send_key_ev

        t0:32 = mem32[st + fpick.FilePickerState.filtered_count]
        if t0 ~= 5 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t2
            a1 = 39
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t2
            a1 = 39
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 3: PICK_OPEN_FOLDER Dynamic Selection & Non-Selectable Files
        // ====================================================================
        ok = 1
        t0 = fpick.PICK_OPEN_FOLDER
        mem32[spec_p + fpick.FilePickerSpec.mode] = t0:32
        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        a0 := st
        addr @a1, s_ruby
        a2 = 4
        a3 = 0
        a4 = fpick.PICKER_FLAG_DIR
        invoke fpick.picker_add_entry

        a0 := st
        addr @a1, s_notes
        a2 = 9
        a3 = 300
        a4 = 0
        invoke fpick.picker_add_entry

        a0 := st
        invoke fpick.picker_finish_entries

        // Click row 1 ("notes.txt" file at y = 44 + 24 + 30 + 15 = 113) -> must stay unselected (-1)
        a0 := st
        a1 = 220
        a2 = 113
        movi @a3, 1000000000
        invoke send_click
        t0 = smem32[st + fpick.FilePickerState.selected_vis]
        movi @t1, -1
        if t0 ~= t1 then
            ok = 0
        end

        // Press Enter with nothing selected -> selects cwd "/Home/Projects"
        a0 := st
        a1 = 0x28
        a2 = 0
        a3 = 0
        invoke send_key_ev
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.action]
        if t1 ~= fpick.PICK_ACT_CONFIRM then
            ok = 0
        end
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_result
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_home_proj
        a3 = 14
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Click row 0 ("ruby" dir at y = 44 + 24 + 15 = 83) -> selected_vis == 0
        a0 := st
        a1 = 220
        a2 = 83
        movi @a3, 2000000000
        invoke send_click
        t0 = smem32[st + fpick.FilePickerState.selected_vis]
        if t0 ~= 0 then
            ok = 0
        end

        // Press Enter -> selects "/Home/Projects/ruby"
        a0 := st
        a1 = 0x28
        a2 = 0
        a3 = 0
        invoke send_key_ev
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.action]
        if t1 ~= fpick.PICK_ACT_CONFIRM then
            ok = 0
        end
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_result
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_home_proj_ruby
        a3 = 19
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Click whitespace below rows (y = 300) -> deselects back to -1
        a0 := st
        a1 = 220
        a2 = 300
        movi @a3, 3000000000
        invoke send_click
        t0 = smem32[st + fpick.FilePickerState.selected_vis]
        movi @t1, -1
        if t0 ~= t1 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t3
            a1 = 48
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t3
            a1 = 48
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 4: PICK_SAVE_FILE Overwrite Detection (overwrite_match & Replace)
        // ====================================================================
        ok = 1
        t0 = fpick.PICK_SAVE_FILE
        mem32[spec_p + fpick.FilePickerSpec.mode] = t0:32
        addr @t0, s_home_docs
        mem64[spec_p + fpick.FilePickerSpec.start_dir_ptr] = t0
        t0 = 15
        mem32[spec_p + fpick.FilePickerSpec.start_dir_len] = t0:32
        addr @t0, s_draft
        mem64[spec_p + fpick.FilePickerSpec.default_name_ptr] = t0
        t0 = 9
        mem32[spec_p + fpick.FilePickerSpec.default_name_len] = t0:32

        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        a0 := st
        addr @a1, s_sub
        a2 = 3
        a3 = 0
        a4 = fpick.PICKER_FLAG_DIR
        invoke fpick.picker_add_entry

        a0 := st
        addr @a1, s_report
        a2 = 10
        a3 = 4096
        a4 = 0
        invoke fpick.picker_add_entry

        a0 := st
        invoke fpick.picker_finish_entries

        // Initially "draft.txt" does not match -> overwrite_match == 0
        t0 = mem8[st + fpick.FilePickerState.overwrite_match]
        if t0 ~= 0 then
            ok = 0
        end

        // Click "report.txt" (row 1 at y = 113) -> copies name & sets overwrite_match == 1
        a0 := st
        a1 = 220
        a2 = 113
        movi @a3, 1000000000
        invoke send_click
        t0 = mem8[st + fpick.FilePickerState.overwrite_match]
        if t0 ~= 1 then
            ok = 0
        end

        // Press Enter -> confirms "/Home/Documents/report.txt"
        a0 := st
        a1 = 0x28
        a2 = 0
        a3 = 0
        invoke send_key_ev
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.action]
        if t1 ~= fpick.PICK_ACT_CONFIRM then
            ok = 0
        end
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_result
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_docs_report
        a3 = 26
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t4
            a1 = 44
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t4
            a1 = 44
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 5: Back / Forward / Up Navigation + Breadcrumb Jump
        // ====================================================================
        ok = 1
        t0 = fpick.PICK_OPEN_FILE
        mem32[spec_p + fpick.FilePickerSpec.mode] = t0:32
        addr @t0, s_home_proj_ruby
        mem64[spec_p + fpick.FilePickerSpec.start_dir_ptr] = t0
        t0 = 19
        mem32[spec_p + fpick.FilePickerSpec.start_dir_len] = t0:32
        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        // Click Up (x=150, y=20) -> "/Home/Projects"
        a0 := st
        a1 = 150
        a2 = 20
        movi @a3, 1000000000
        invoke send_click
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.action]
        if t1 ~= fpick.PICK_ACT_RELOAD_DIR then
            ok = 0
        end
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_cwd
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_home_proj
        a3 = 14
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Click Up again -> "/Home"
        a0 := st
        a1 = 150
        a2 = 20
        movi @a3, 2000000000
        invoke send_click
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_cwd
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_home
        a3 = 5
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Click Back (x=90, y=20) -> "/Home/Projects"
        a0 := st
        a1 = 90
        a2 = 20
        movi @a3, 3000000000
        invoke send_click
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_cwd
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_home_proj
        a3 = 14
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Click Forward (x=120, y=20) -> "/Home"
        a0 := st
        a1 = 120
        a2 = 20
        movi @a3, 4000000000
        invoke send_click
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_cwd
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_home
        a3 = 5
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Click root breadcrumb "/" (crumb_x = 172, width 22 -> x=180, y=20) -> "/"
        a0 := st
        a1 = 180
        a2 = 20
        movi @a3, 5000000000
        invoke send_click
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.action]
        if t1 ~= fpick.PICK_ACT_RELOAD_DIR then
            ok = 0
        end
        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_cwd
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_root
        a3 = 1
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t5
            a1 = 44
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t5
            a1 = 44
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 6: 16pt L-Shaped Corner Resize Detection
        // ====================================================================
        ok = 1
        addr @a0, g_pev
        a1 = 0
        a2 = proto.PointerEvent.SIZE
        invoke mem.set

        // Top-left L-corner: (10, 2) -> EDGE_TOP | EDGE_LEFT
        addr @t0, g_pev
        t1 = proto.POINTER_DOWN
        mem32[t0 + proto.PointerEvent.kind] = t1:32
        t1 = 10 << 8
        mem32[t0 + proto.PointerEvent.x_q8] = t1:32
        t1 = 2 << 8
        mem32[t0 + proto.PointerEvent.y_q8] = t1:32
        t1 = 1
        mem32[t0 + proto.PointerEvent.button] = t1:32
        a0 := st
        a1 := t0
        movi @a2, 6000000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.action]
        if t1 ~= fpick.PICK_ACT_BEGIN_RESIZE then
            ok = 0
        end
        t1:32 = mem32[t0 + fpick.PickerOutcome.aux]
        if t1 ~= (proto.EDGE_TOP | proto.EDGE_LEFT) then
            ok = 0
        end

        // Bottom-right L-corner: (678, 470) -> EDGE_RIGHT | EDGE_BOTTOM
        addr @t0, g_pev
        movi @t1, 678 << 8
        mem32[t0 + proto.PointerEvent.x_q8] = t1:32
        movi @t1, 470 << 8
        mem32[t0 + proto.PointerEvent.y_q8] = t1:32
        a0 := st
        a1 := t0
        movi @a2, 6100000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.action]
        if t1 ~= fpick.PICK_ACT_BEGIN_RESIZE then
            ok = 0
        end
        t1:32 = mem32[t0 + fpick.PickerOutcome.aux]
        if t1 ~= (proto.EDGE_RIGHT | proto.EDGE_BOTTOM) then
            ok = 0
        end

        // Pure top edge: (340, 2) -> EDGE_TOP
        addr @t0, g_pev
        movi @t1, 340 << 8
        mem32[t0 + proto.PointerEvent.x_q8] = t1:32
        t1 = 2 << 8
        mem32[t0 + proto.PointerEvent.y_q8] = t1:32
        a0 := st
        a1 := t0
        movi @a2, 6200000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        addr @t0, g_outcome
        t1:32 = mem32[t0 + fpick.PickerOutcome.aux]
        if t1 ~= proto.EDGE_TOP then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t6
            a1 = 41
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t6
            a1 = 41
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 7: Real Pixel Render into Offscreen ARGB Surface (Light & Dark)
        // ====================================================================
        ok = 1
        addr @a0, g_surf
        addr @a1, g_canvas
        a2 = CANVAS_W
        a3 = CANVAS_H
        a4 = CANVAS_W
        invoke blit.surface_init

        addr @a0, g_env
        a1 = 0
        a2 = ui.RenderEnv.SIZE
        invoke mem.set
        addr @t0, g_env
        addr @t1, g_surf
        mem64[t0 + ui.RenderEnv.surface] = t1

        // Light theme render
        addr @a0, g_canvas
        a1 = 0
        movi @a2, CANVAS_W * CANVAS_H * 4
        invoke mem.set

        a0 := st
        addr @a1, g_env
        invoke fpick.picker_render

        // Sample pixel inside sidebar (x=40, y=100) — must be opaque non-zero
        addr @t0, g_canvas
        movi @t1, (100 * CANVAS_W + 40) * 4
        px_light:32 = mem32[t0 + t1]
        t1 := px_light
        t1 >>= 24
        if t1 ~= 0xFF then
            ok = 0
        end

        // Switch to Dark theme via picker_configure & re-render
        addr @a0, g_cfg
        a1 = 0
        a2 = proto.ConfigureEvent.SIZE
        invoke mem.set
        addr @t0, g_cfg
        t1 = CANVAS_W
        mem32[t0 + proto.ConfigureEvent.width] = t1:32
        t1 = CANVAS_H
        mem32[t0 + proto.ConfigureEvent.height] = t1:32
        movi @t1, 65536
        mem32[t0 + proto.ConfigureEvent.scale_q16] = t1:32
        t1 = CANVAS_W
        mem32[t0 + proto.ConfigureEvent.native_width] = t1:32
        t1 = CANVAS_H
        mem32[t0 + proto.ConfigureEvent.native_height] = t1:32
        t1 = color.THEME_DARK
        mem32[t0 + proto.ConfigureEvent.theme] = t1:32
        t1 = color.ACCENT_PURPLE
        mem32[t0 + proto.ConfigureEvent.accent] = t1:32
        t1 = proto.STATE_FOCUSED
        mem32[t0 + proto.ConfigureEvent.states] = t1:32
        a0 := st
        a1 := t0
        invoke fpick.picker_configure

        a0 := st
        addr @a1, g_env
        invoke fpick.picker_render

        addr @t0, g_canvas
        movi @t1, (100 * CANVAS_W + 40) * 4
        t0:32 = mem32[t0 + t1]
        t1 := t0
        t1 >>= 24
        if t1 ~= 0xFF then
            ok = 0
        end
        if t0 == px_light then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t7
            a1 = 47
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t7
            a1 = 47
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 8: '.' & '..' Path Normalization (and Root Clamp)
        // ====================================================================
        ok = 1
        a0 := spec_p
        a1 = 0
        a2 = fpick.FilePickerSpec.SIZE
        invoke mem.set

        t0 = fpick.PICK_OPEN_FILE
        mem32[spec_p + fpick.FilePickerSpec.mode] = t0:32
        addr @t0, g_entries
        mem64[spec_p + fpick.FilePickerSpec.entries_ptr] = t0
        t0 = fpick.PICKER_MAX_ENTRIES
        mem32[spec_p + fpick.FilePickerSpec.entries_cap] = t0:32
        addr @t0, s_dotdot_path
        mem64[spec_p + fpick.FilePickerSpec.start_dir_ptr] = t0
        t0 = 36
        mem32[spec_p + fpick.FilePickerSpec.start_dir_len] = t0:32

        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_cwd
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_home_docs
        a3 = 15
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // Excess ".." clamps cleanly at "/"
        addr @t0, s_root_clamp
        mem64[spec_p + fpick.FilePickerSpec.start_dir_ptr] = t0
        t0 = 14
        mem32[spec_p + fpick.FilePickerSpec.start_dir_len] = t0:32
        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        a0 := st
        addr @a1, g_out_len
        invoke fpick.picker_get_cwd
        a0 := r0
        addr @t0, g_out_len
        a1:32 = mem32[t0]
        addr @a2, s_root
        a3 = 1
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t8
            a1 = 44
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t8
            a1 = 44
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 9: default_name Prefix Stripping & '.' / '..' Rejection
        // ====================================================================
        ok = 1
        t0 = fpick.PICK_SAVE_FILE
        mem32[spec_p + fpick.FilePickerSpec.mode] = t0:32
        addr @t0, s_home_docs
        mem64[spec_p + fpick.FilePickerSpec.start_dir_ptr] = t0
        t0 = 15
        mem32[spec_p + fpick.FilePickerSpec.start_dir_len] = t0:32
        addr @t0, s_prefixed_name
        mem64[spec_p + fpick.FilePickerSpec.default_name_ptr] = t0
        t0 = 21
        mem32[spec_p + fpick.FilePickerSpec.default_name_len] = t0:32

        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        t0:32 = mem32[st + fpick.FilePickerState.filename_len]
        if t0 ~= 10 then
            ok = 0
        end
        a0 := st
        a0 += fpick.FilePickerState.filename_buf
        a1 := t0
        addr @a2, s_report
        a3 = 10
        invoke bytes_eq
        if r0 == 0 then
            ok = 0
        end

        // "foo/.." -> rejected (filename_len == 0)
        addr @t0, s_bad_dotdot
        mem64[spec_p + fpick.FilePickerSpec.default_name_ptr] = t0
        t0 = 6
        mem32[spec_p + fpick.FilePickerSpec.default_name_len] = t0:32
        a0 := st
        a1 := spec_p
        invoke fpick.picker_init
        t0:32 = mem32[st + fpick.FilePickerState.filename_len]
        if t0 ~= 0 then
            ok = 0
        end

        // "." -> rejected (filename_len == 0)
        addr @t0, s_bad_dot
        mem64[spec_p + fpick.FilePickerSpec.default_name_ptr] = t0
        t0 = 1
        mem32[spec_p + fpick.FilePickerSpec.default_name_len] = t0:32
        a0 := st
        a1 := spec_p
        invoke fpick.picker_init
        t0:32 = mem32[st + fpick.FilePickerState.filename_len]
        if t0 ~= 0 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t9
            a1 = 49
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t9
            a1 = 49
            invoke harness.report_fail
        end

        // ====================================================================
        // Test 10: +/-120 Scroll Wheel Sign & Magnitude (+120 -> +3 rows)
        // ====================================================================
        ok = 1
        t0 = fpick.PICK_OPEN_FILE
        mem32[spec_p + fpick.FilePickerSpec.mode] = t0:32
        t0 = 0
        mem64[spec_p + fpick.FilePickerSpec.default_name_ptr] = t0
        mem32[spec_p + fpick.FilePickerSpec.default_name_len] = t0:32
        a0 := st
        a1 := spec_p
        invoke fpick.picker_init

        // Populate 30 entries so list is scrollable
        px_light = 0
        while px_light <u 30 do
            a0 := st
            addr @a1, s_file2
            a2 = 9
            a3 = 128
            a4 = 0
            invoke fpick.picker_add_entry
            px_light += 1
        end
        a0 := st
        invoke fpick.picker_finish_entries

        addr @a0, g_pev
        a1 = 0
        a2 = proto.PointerEvent.SIZE
        invoke mem.set

        // +120 wheel detent -> scroll_row becomes 3
        addr @t0, g_pev
        t1 = proto.POINTER_SCROLL
        mem32[t0 + proto.PointerEvent.kind] = t1:32
        t1 = 120
        mem32[t0 + proto.PointerEvent.scroll_y] = t1:32
        a0 := st
        a1 := t0
        movi @a2, 7000000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        t0 = smem32[st + fpick.FilePickerState.scroll_row]
        if t0 ~= 3 then
            ok = 0
        end

        // Second +120 wheel detent -> scroll_row becomes 6
        addr @t0, g_pev
        a0 := st
        a1 := t0
        movi @a2, 7100000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        t0 = smem32[st + fpick.FilePickerState.scroll_row]
        if t0 ~= 6 then
            ok = 0
        end

        // -120 wheel detent -> scroll_row becomes 3
        addr @t0, g_pev
        movi @t1, -120
        mem32[t0 + proto.PointerEvent.scroll_y] = t1:32
        a0 := st
        a1 := t0
        movi @a2, 7200000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        t0 = smem32[st + fpick.FilePickerState.scroll_row]
        if t0 ~= 3 then
            ok = 0
        end

        // Two more -120 detents -> clamps cleanly at 0
        addr @t0, g_pev
        a0 := st
        a1 := t0
        movi @a2, 7300000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        addr @t0, g_pev
        a0 := st
        a1 := t0
        movi @a2, 7400000000
        addr @a3, g_outcome
        invoke fpick.picker_on_pointer
        t0 = smem32[st + fpick.FilePickerState.scroll_row]
        if t0 ~= 0 then
            ok = 0
        end

        if ok ~= 0 then
            addr @a0, str_t10
            a1 = 48
            invoke harness.report_pass
        else
            fails += 1
            addr @a0, str_t10
            a1 = 48
            invoke harness.report_fail
        end

        a0 := fails
        invoke harness.exit_process
    end

// ============================================================================
// Emitted Code & Data Regions
// ============================================================================

emit mem.text
emit codec.text
emit deflate.text
emit png.text
emit blit.text
emit math.text
emit color.text
emit surf.text
emit effects.text
emit font.text
emit vec.text
emit ui.text
emit usys.text
emit storage.text
emit fpick.text
emit harness.text

align 8
emit codec.rodata
emit deflate.rodata
emit png.rodata
emit math.rodata
emit color.rodata
emit vec.rodata
emit ui.rodata
emit fpick.rodata
emit harness.rodata

str_banner:       byte "=== Shared Default File Picker Host Unit Tests ===\n", 0
str_t1:           byte "1. init + dirs-first natural sort & hidden!!"
str_t2:           byte "2. live search filter (Ctrl+F & Esc)!!!"
str_t3:           byte "3. PICK_OPEN_FOLDER dynamic select & dim files!!"
str_t4:           byte "4. PICK_SAVE_FILE overwrite match & confirm!"
str_t5:           byte "5. Back/Forward/Up nav & breadcrumb jump!!!!"
str_t6:           byte "6. 16pt L-shaped corner resize detection!"
str_t7:           byte "7. offscreen ARGB render (Light & Dark themes)!"
str_t8:           byte "8. '.' and '..' path normalization & root!!!"
str_t9:           byte "9. default_name prefix strip & '..' rejection!!!!"
str_t10:          byte "10. +/-120 scroll wheel sign & +3 row step!!!!!!"

s_home:           byte "/Home"
s_root:           byte "/"
s_home_proj:      byte "/Home/Projects"
s_home_proj_ruby: byte "/Home/Projects/ruby"
s_home_docs:      byte "/Home/Documents"
s_docs_report:    byte "/Home/Documents/report.txt"
s_dotdot_path:    byte "/Home/./Projects/../Documents/sub/.."
s_root_clamp:     byte "/Home/../../.."
s_prefixed_name:  byte "/Home/Docs/report.txt"
s_bad_dotdot:     byte "foo/.."
s_bad_dot:        byte "."
s_file10:         byte "file10.txt"
s_file2:          byte "file2.txt"
s_alpha:          byte "alpha.txt"
s_zdir:           byte "zebra_dir"
s_adir:           byte "Alpha_Dir"
s_hidden:         byte ".hidden"
s_ruby:           byte "ruby"
s_notes:          byte "notes.txt"
s_draft:          byte "draft.txt"
s_sub:            byte "sub"
s_report:         byte "report.txt"

align 4096
text_end:
file_end:

region bss, nobits, align=16
bss_start:
    g_state:   reserve u8[fpick.FilePickerState.SIZE]
    g_spec:    reserve u8[fpick.FilePickerSpec.SIZE]
    g_entries: reserve u8[fpick.PICKER_MAX_ENTRIES * fpick.PickerEntry.SIZE]
    g_outcome: reserve u8[fpick.PickerOutcome.SIZE]
    g_pev:     reserve u8[proto.PointerEvent.SIZE]
    g_cfg:     reserve u8[proto.ConfigureEvent.SIZE]
    g_surf:    reserve u8[blit.BlitSurface.SIZE]
    g_env:     reserve u8[ui.RenderEnv.SIZE]
    g_out_len: reserve u32
    align 16
    g_canvas:  reserve u32[CANVAS_W * CANVAS_H]
bss_end:
end

emit bss
