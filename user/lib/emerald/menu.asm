// user/lib/emerald/menu.asm — Authoritative "GMNU" v1 Global Menu Builder & Validator
// Pure Dual-Arch Kyogre Assembly (`sysv_x64` + `aapcs64`), 100% PIC, pure integer (`--no-simd`).
// Zero bytes emitted on import. Shared by Porygon, Wingull, Milotic, Terminal, and native apps.

import "std/mem.asm" as mem
import "user/lib/emerald/protocol.asm" as proto

// Caller-backed zero-allocation builder (zero artificial menu/item limits; bounded only by caller slices)
struct MenuBuilder, layout=c
    sections_ptr:    u64        // +0x00 caller GlobalMenuSection[] scratch
    sections_cap:    u32        // +0x08 max sections in scratch
    sections_len:    u32        // +0x0C current section count
    items_ptr:       u64        // +0x10 caller GlobalMenuItem[] scratch
    items_cap:       u32        // +0x18 max items in scratch
    items_len:       u32        // +0x1C current item count
    strings_ptr:     u64        // +0x20 caller UTF-8 string pool scratch
    strings_cap:     u32        // +0x28 max string pool bytes
    strings_len:     u32        // +0x2C current string pool bytes
    overflow:        u32        // +0x30 1 if any add exceeded scratch capacity
    _pad:            u32        // +0x34 0
end
assert MenuBuilder.SIZE == 56

contract _check_printable
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract _append_str
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 64
    stack_net 0
end

// hydro: function validate(ptr: *const u8, len: u64): u32
contract validate
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 128
    stack_net 0
end

// hydro: function builder_init(b: *mut MenuBuilder, sec_ptr: *mut u8, sec_cap: u32, it_ptr: *mut u8, it_cap: u32, str_ptr: *mut u8, str_cap: u32)
// Note: 7 args -> pass via small InitDesc or 2 calls to keep <= 6 register args on sysv_x64 & aapcs64!
// hydro: function builder_reset(b: *mut MenuBuilder)
contract builder_reset
    inputs    abi.arg0
    outputs   none
    clobbers  abi.t0, flags
    stack_max 0
    stack_net 0
end

// hydro: function builder_begin_menu(b: *mut MenuBuilder, title_ptr: *const u8, title_len: u32, flags: u32): u32
contract builder_begin_menu
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 128
    stack_net 0
end

// hydro: function builder_add_item(b: *mut MenuBuilder, action_id: u32, label_ptr: *const u8, label_len: u32, shortcut_ptr: *const u8, shortcut_len_and_flags: u64): u32
// shortcut_len_and_flags: low 32 bits = shortcut_len (0..65535), high 32 bits = MENU_ITEM_* flags
contract builder_add_item
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 160
    stack_net 0
end

// hydro: function builder_add_separator(b: *mut MenuBuilder): u32
contract builder_add_separator
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 160
    stack_net 0
end

// hydro: function builder_finish(b: *const MenuBuilder, out_ptr: *mut u8, out_cap: u32): u32
contract builder_finish
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, flags
    stack_max 128
    stack_net 0
end

region text, align=16

    // Internal helper: check_printable_utf8(ptr, len) -> 1 ok, 0 if any byte < 0x20
    align 4
    _check_printable:
        do
            let ptr @ abi.arg0, len @ abi.arg1, i @ abi.t0, byte_v @ abi.t1, r0 @ abi.ret0
            i = 0
            while i <u len do
                byte_v = mem8[ptr + i]
                if byte_v <u 0x20 then
                    r0 = 0
                    ret
                end
                i += 1
            end
            r0 = 1
            ret
        end

    // validate(ptr, len) -> 1 if strictly valid "GMNU" v1 buffer, else 0
    // Wraparound-safe 64-bit bounds checks on every section, item, and string span.
    align 4
    validate:
        do
            let buf @ abi.s0, blen @ abi.s1, mcnt @ abi.s2, icnt @ abi.s3, soff @ abi.s4, sbytes @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = 0
                ret
            end
            if a1 <u proto.GlobalMenuHeader.SIZE then
                r0 = 0
                ret
            end
            movi @t0, proto.GLOBAL_MENU_MAX_BYTES
            if a1 >u t0 then
                r0 = 0
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                buf := a0
                blen := a1

                // Header magic, version, total_bytes
                t0:32 = mem32[buf + proto.GlobalMenuHeader.magic]
                movi @t1, proto.GLOBAL_MENU_MAGIC
                if t0:32 ~= t1:32 then
                    goto .bad
                end
                t0 = mem16[buf + proto.GlobalMenuHeader.version]
                if t0 ~= proto.GLOBAL_MENU_VERSION then
                    goto .bad
                end
                t0:32 = mem32[buf + proto.GlobalMenuHeader.total_bytes]
                if t0 ~= blen then
                    goto .bad
                end

                mcnt = mem16[buf + proto.GlobalMenuHeader.menu_count]
                icnt = mem16[buf + proto.GlobalMenuHeader.item_count]
                a2:32 = mem32[buf + proto.GlobalMenuHeader.sections_off]
                a3:32 = mem32[buf + proto.GlobalMenuHeader.items_off]
                soff:32 = mem32[buf + proto.GlobalMenuHeader.strings_off]
                sbytes:32 = mem32[buf + proto.GlobalMenuHeader.strings_bytes]

                // Monotonic non-overlapping section table bounds
                if a2 <u proto.GlobalMenuHeader.SIZE then
                    goto .bad
                end
                if a2 >u blen then
                    goto .bad
                end
                if a3 >u blen then
                    goto .bad
                end
                if soff >u blen then
                    goto .bad
                end
                t0 := blen
                t0 -= soff
                if sbytes >u t0 then
                    goto .bad
                end

                // sections_off + menu_count * 12 <= items_off
                t0 := mcnt
                t1 = proto.GlobalMenuSection.SIZE
                t0 *= t1
                t1 := a2
                t1 += t0
                if t1 >u a3 then
                    goto .bad
                end

                // items_off + item_count * 20 <= strings_off
                t0 := icnt
                t1 = proto.GlobalMenuItem.SIZE
                t0 *= t1
                t1 := a3
                t1 += t0
                if t1 >u soff then
                    goto .bad
                end

                // Validate every GlobalMenuSection
                a4 = 0
                while a4 <u mcnt do
                    a5:32 = mem32[buf + proto.GlobalMenuHeader.sections_off]
                    t0 := a4
                    t1 = proto.GlobalMenuSection.SIZE
                    t0 *= t1
                    a5 += t0
                    a5 += buf

                    t0:32 = mem32[a5 + proto.GlobalMenuSection.title_off]
                    t1 = mem16[a5 + proto.GlobalMenuSection.title_len]
                    if t1 == 0 then
                        goto .bad
                    end
                    if t0 >u sbytes then
                        goto .bad
                    end
                    a0 := sbytes
                    a0 -= t0
                    if t1 >u a0 then
                        goto .bad
                    end
                    a0 := buf
                    a0 += soff
                    a0 += t0
                    a1 := t1
                    invoke _check_printable
                    if r0 == 0 then
                        goto .bad
                    end

                    // first_item + item_count <= icnt
                    t0 = mem16[a5 + proto.GlobalMenuSection.first_item]
                    t1 = mem16[a5 + proto.GlobalMenuSection.item_count]
                    if t0 >u icnt then
                        goto .bad
                    end
                    a0 := icnt
                    a0 -= t0
                    if t1 >u a0 then
                        goto .bad
                    end

                    a4 += 1
                end

                // Validate every GlobalMenuItem
                a4 = 0
                while a4 <u icnt do
                    a5:32 = mem32[buf + proto.GlobalMenuHeader.items_off]
                    t0 := a4
                    t1 = proto.GlobalMenuItem.SIZE
                    t0 *= t1
                    a5 += t0
                    a5 += buf

                    a2:32 = mem32[a5 + proto.GlobalMenuItem.flags]
                    a3:32 = mem32[a5 + proto.GlobalMenuItem.action_id]
                    t0 = a2
                    t0 &= proto.MENU_ITEM_SEPARATOR
                    if t0 == 0 then
                        if a3 == 0 then
                            goto .bad
                        end
                        t1 = mem16[a5 + proto.GlobalMenuItem.label_len]
                        if t1 == 0 then
                            goto .bad
                        end
                    end

                    // Label span & printability
                    t0:32 = mem32[a5 + proto.GlobalMenuItem.label_off]
                    t1 = mem16[a5 + proto.GlobalMenuItem.label_len]
                    if t0 >u sbytes then
                        goto .bad
                    end
                    a0 := sbytes
                    a0 -= t0
                    if t1 >u a0 then
                        goto .bad
                    end
                    if t1 >u 0 then
                        a0 := buf
                        a0 += soff
                        a0 += t0
                        a1 := t1
                        invoke _check_printable
                        if r0 == 0 then
                            goto .bad
                        end
                    end

                    // Shortcut span & printability
                    t0:32 = mem32[a5 + proto.GlobalMenuItem.shortcut_off]
                    t1 = mem16[a5 + proto.GlobalMenuItem.shortcut_len]
                    if t0 >u sbytes then
                        goto .bad
                    end
                    a0 := sbytes
                    a0 -= t0
                    if t1 >u a0 then
                        goto .bad
                    end
                    if t1 >u 0 then
                        a0 := buf
                        a0 += soff
                        a0 += t0
                        a1 := t1
                        invoke _check_printable
                        if r0 == 0 then
                            goto .bad
                        end
                    end

                    a4 += 1
                end

                r0 = 1
                goto .done
            .bad:
                r0 = 0
            .done:
            end
            ret
        end

    // builder_reset(b) — clears counters & overflow flag (preserving caller buffer pointers/caps)
    align 4
    builder_reset:
        do
            let b @ abi.arg0, t0 @ abi.t0
            if b == 0 then
                ret
            end
            t0 = 0
            mem32[b + MenuBuilder.sections_len] = t0:32
            mem32[b + MenuBuilder.items_len] = t0:32
            mem32[b + MenuBuilder.strings_len] = t0:32
            mem32[b + MenuBuilder.overflow] = t0:32
            ret
        end

    // Internal helper: _append_str(b, ptr, len) -> (ret0 = offset_in_pool, ret1 = 1 ok / 0 overflow)
    align 4
    _append_str:
        do
            let b @ abi.s0, str_p @ abi.s1, str_l @ abi.s2, off @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            if a2 == 0 then
                r0 = 0
                r1 = 1
                ret
            end
            if a1 == 0 then
                r0 = 0
                r1 = 1
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                b := a0
                str_p := a1
                str_l := a2
                movi @t0, 0xFFFF
                if str_l >u t0 then
                    t0 = 1
                    mem32[b + MenuBuilder.overflow] = t0:32
                    r0 = 0
                    r1 = 0
                    goto .as_done
                end
                off:32 = mem32[b + MenuBuilder.strings_len]
                t0:32 = mem32[b + MenuBuilder.strings_cap]
                if off >u t0 then
                    t1 = 1
                    mem32[b + MenuBuilder.overflow] = t1:32
                    r0 = 0
                    r1 = 0
                    goto .as_done
                end
                t0 -= off
                if str_l >u t0 then
                    t1 = 1
                    mem32[b + MenuBuilder.overflow] = t1:32
                    r0 = 0
                    r1 = 0
                    goto .as_done
                end
                a0 = mem64[b + MenuBuilder.strings_ptr]
                a0 += off
                a1 := str_p
                a2 := str_l
                invoke mem.copy
                t0 := off
                t0 += str_l
                mem32[b + MenuBuilder.strings_len] = t0:32
                r0 := off
                r1 = 1
            .as_done:
            end
            ret
        end

    // builder_begin_menu(b, title_ptr, title_len, flags) -> 1 ok, 0 overflow/invalid
    align 4
    builder_begin_menu:
        do
            let b @ abi.s0, fl @ abi.s1, tlen @ abi.s2, idx @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = 0
                ret
            end
            if a2 == 0 then
                r0 = 0
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                b := a0
                tlen := a2
                fl := a3
                idx:32 = mem32[b + MenuBuilder.sections_len]
                t0:32 = mem32[b + MenuBuilder.sections_cap]
                if idx >=u t0 then
                    t1 = 1
                    mem32[b + MenuBuilder.overflow] = t1:32
                    r0 = 0
                    goto .bm_done
                end
                a0 := b
                a2 := tlen
                invoke _append_str
                if r1 == 0 then
                    r0 = 0
                    goto .bm_done
                end
                // Write GlobalMenuSection
                t0 := idx
                t1 = proto.GlobalMenuSection.SIZE
                t0 *= t1
                t1 = mem64[b + MenuBuilder.sections_ptr]
                t1 += t0
                mem32[t1 + proto.GlobalMenuSection.title_off] = r0:32
                mem16[t1 + proto.GlobalMenuSection.title_len] = tlen
                mem16[t1 + proto.GlobalMenuSection.flags] = fl
                t0:32 = mem32[b + MenuBuilder.items_len]
                mem16[t1 + proto.GlobalMenuSection.first_item] = t0
                t0 = 0
                mem16[t1 + proto.GlobalMenuSection.item_count] = t0

                idx += 1
                mem32[b + MenuBuilder.sections_len] = idx:32
                r0 = 1
            .bm_done:
            end
            ret
        end

    // builder_add_item(b, action_id, label_ptr, label_len, shortcut_ptr, shortcut_len_and_flags) -> 1 ok, 0 fail
    align 4
    builder_add_item:
        do
            let b @ abi.s0, act @ abi.s1, lptr @ abi.s2, llen @ abi.s3, sptr @ abi.s4, sfl @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = 0
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(loff: u32, soff: u32), align 16
                b := a0
                act := a1
                lptr := a2
                llen := a3
                sptr := a4
                sfl := a5

                t0:32 = mem32[b + MenuBuilder.sections_len]
                if t0 == 0 then
                    r0 = 0
                    goto .ai_done
                end
                t0:32 = mem32[b + MenuBuilder.items_len]
                t1:32 = mem32[b + MenuBuilder.items_cap]
                if t0 >=u t1 then
                    t1 = 1
                    mem32[b + MenuBuilder.overflow] = t1:32
                    r0 = 0
                    goto .ai_done
                end

                // Append label string
                a0 := b
                a1 := lptr
                a2 := llen
                invoke _append_str
                if r1 == 0 then
                    r0 = 0
                    goto .ai_done
                end
                addr_stack @t0, frame.loff
                mem32[t0] = r0:32

                // Append shortcut string (low 32 bits of sfl)
                a0 := b
                a1 := sptr
                a2 := sfl
                a2 &= 0xFFFF
                invoke _append_str
                if r1 == 0 then
                    r0 = 0
                    goto .ai_done
                end
                addr_stack @t0, frame.soff
                mem32[t0] = r0:32

                // Write GlobalMenuItem
                t0:32 = mem32[b + MenuBuilder.items_len]
                t1 = proto.GlobalMenuItem.SIZE
                a0 := t0
                a0 *= t1
                a1 = mem64[b + MenuBuilder.items_ptr]
                a1 += a0
                mem32[a1 + proto.GlobalMenuItem.action_id] = act:32
                addr_stack @a2, frame.loff
                a2:32 = mem32[a2]
                mem32[a1 + proto.GlobalMenuItem.label_off] = a2:32
                addr_stack @a2, frame.soff
                a2:32 = mem32[a2]
                mem32[a1 + proto.GlobalMenuItem.shortcut_off] = a2:32
                mem16[a1 + proto.GlobalMenuItem.label_len] = llen
                a2 := sfl
                a2 &= 0xFFFF
                mem16[a1 + proto.GlobalMenuItem.shortcut_len] = a2
                a2 := sfl
                a2 >>= 32
                mem32[a1 + proto.GlobalMenuItem.flags] = a2:32

                t0 += 1
                mem32[b + MenuBuilder.items_len] = t0:32

                // Increment current section's item_count
                t0:32 = mem32[b + MenuBuilder.sections_len]
                t0 -= 1
                t1 = proto.GlobalMenuSection.SIZE
                t0 *= t1
                a1 = mem64[b + MenuBuilder.sections_ptr]
                a1 += t0
                t0 = mem16[a1 + proto.GlobalMenuSection.item_count]
                t0 += 1
                mem16[a1 + proto.GlobalMenuSection.item_count] = t0
                r0 = 1
            .ai_done:
            end
            ret
        end

    // builder_add_separator(b) -> 1 ok, 0 fail
    align 4
    builder_add_separator:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            a1 = 0
            a2 = 0
            a3 = 0
            a4 = 0
            movi @a5, (proto.MENU_ITEM_SEPARATOR << 32)
            tail_invoke builder_add_item
        end

    // builder_finish(b, out_ptr, out_cap) -> total_bytes written (0 on overflow/invalid)
    align 4
    builder_finish:
        do
            let b @ abi.s0, outp @ abi.s1, outc @ abi.s2, sec_b @ abi.s3, it_b @ abi.s4, total @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = 0
                ret
            end
            if a1 == 0 then
                r0 = 0
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, align 16
                b := a0
                outp := a1
                outc := a2

                t0:32 = mem32[b + MenuBuilder.overflow]
                if t0 ~= 0 then
                    r0 = 0
                    goto .bf_done
                end

                t0:32 = mem32[b + MenuBuilder.sections_len]
                t1 = proto.GlobalMenuSection.SIZE
                sec_b := t0
                sec_b *= t1

                t0:32 = mem32[b + MenuBuilder.items_len]
                t1 = proto.GlobalMenuItem.SIZE
                it_b := t0
                it_b *= t1

                t0:32 = mem32[b + MenuBuilder.strings_len]
                total = proto.GlobalMenuHeader.SIZE
                total += sec_b
                total += it_b
                total += t0

                if total >u outc then
                    r0 = 0
                    goto .bf_done
                end
                movi @t1, proto.GLOBAL_MENU_MAX_BYTES
                if total >u t1 then
                    r0 = 0
                    goto .bf_done
                end

                // Write GlobalMenuHeader
                movi @t0, proto.GLOBAL_MENU_MAGIC
                mem32[outp + proto.GlobalMenuHeader.magic] = t0:32
                t0 = proto.GLOBAL_MENU_VERSION
                mem16[outp + proto.GlobalMenuHeader.version] = t0
                t0 = 0
                mem16[outp + proto.GlobalMenuHeader.flags] = t0
                mem32[outp + proto.GlobalMenuHeader.total_bytes] = total:32
                t0:32 = mem32[b + MenuBuilder.sections_len]
                mem16[outp + proto.GlobalMenuHeader.menu_count] = t0
                t0:32 = mem32[b + MenuBuilder.items_len]
                mem16[outp + proto.GlobalMenuHeader.item_count] = t0
                t0 = proto.GlobalMenuHeader.SIZE
                mem32[outp + proto.GlobalMenuHeader.sections_off] = t0:32
                t0 += sec_b
                mem32[outp + proto.GlobalMenuHeader.items_off] = t0:32
                t0 += it_b
                mem32[outp + proto.GlobalMenuHeader.strings_off] = t0:32
                t0:32 = mem32[b + MenuBuilder.strings_len]
                mem32[outp + proto.GlobalMenuHeader.strings_bytes] = t0:32

                // Copy sections
                if sec_b >u 0 then
                    a0 := outp
                    a0 += proto.GlobalMenuHeader.SIZE
                    a1 = mem64[b + MenuBuilder.sections_ptr]
                    a2 := sec_b
                    invoke mem.copy
                end

                // Copy items
                if it_b >u 0 then
                    a0 := outp
                    a0 += proto.GlobalMenuHeader.SIZE
                    a0 += sec_b
                    a1 = mem64[b + MenuBuilder.items_ptr]
                    a2 := it_b
                    invoke mem.copy
                end

                // Copy strings
                a2:32 = mem32[b + MenuBuilder.strings_len]
                if a2 >u 0 then
                    a0 := outp
                    a0 += proto.GlobalMenuHeader.SIZE
                    a0 += sec_b
                    a0 += it_b
                    a1 = mem64[b + MenuBuilder.strings_ptr]
                    invoke mem.copy
                end

                r0 := total
            .bf_done:
            end
            ret
        end

end
