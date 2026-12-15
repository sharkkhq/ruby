// user/lib/emerald/client.asm — Emerald Protocol v1 Client Transport (0 bytes emitted on import)
// Dual-Arch (`sysv_x64` + `aapcs64`), 100% PIC, Strict W^X, zero C-style prefix stutter.
//
// Namespace-local plain-English API (`import "user/lib/emerald/client.asm" as window`):
//   window.send_raw, window.send_header, window.open, window.attach_buffers,
//   window.present_damage, window.set_title, window.begin_move, window.begin_resize,
//   window.request_state, window.ack_configure, window.begin_drag, window.close,
//   window.set_cursor, window.clipboard_set, window.clipboard_get, window.set_size,
//   window.receive_event, window.send_appearance, window.send_launch_app,
//   window.send_launch_app_args, window.send_prefs, window.send_notify,
//   window.send_data_offer, window.send_data_request, window.send_data_payload_inline,
//   window.send_data_payload_handle.

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "user/lib/system_calls.asm" as usys
import "user/lib/emerald/protocol.asm" as proto

if_arch x86
    bits 64
end

// ---- Machine-Checked Contracts ----

// hydro: function send_raw(channel: u64, bytes_ptr: *const u8, bytes_len: u64, optional_ro_vmo: u64): i64
contract send_raw
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

// hydro: function send_header(channel: u64, kind: u32, serial: u32, aux: u32): i64
contract send_header
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function open(channel: u64, open_req: *proto.OpenRequest): i64
contract open
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

// hydro: function attach_buffers(channel: u64, vmo_handle: u64, attach_req: *proto.AttachBuffersRequest): i64
contract attach_buffers
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

// hydro: function attach_swapchain(channel: u64, vmo_handle: u64, attach_req: *proto.AttachSwapchainRequest): i64
contract attach_swapchain
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 192
    stack_net 0
end

// hydro: function present_damage(channel: u64, slot: u32, frame_serial: u32, config_serial: u32, damage_ptr: *const proto.DamageRect, damage_count: u32): i64
contract present_damage
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 576
    stack_net 0
end

// hydro: function set_title(channel: u64, title_ptr: *const u8, title_len: u64): i64
contract set_title
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 352
    stack_net 0
end

// hydro: function begin_move(channel: u64, press_serial: u32): i64
contract begin_move
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function begin_resize(channel: u64, press_serial: u32, edge_mask: u32): i64
contract begin_resize
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function request_state(channel: u64, state_request: u32): i64
contract request_state
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function ack_configure(channel: u64, config_serial: u32): i64
contract ack_configure
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function close(channel: u64): i64
contract close
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function set_cursor(channel: u64, cursor_kind: u32): i64
contract set_cursor
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function set_blur_rects(channel: u64, req_ptr: *proto.BlurRectsRequest): i64
contract set_blur_rects
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function clipboard_set(channel: u64, text_ptr: *const u8, text_len: u64): i64
contract clipboard_set
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 1344
    stack_net 0
end

// hydro: function clipboard_get(channel: u64): i64
contract clipboard_get
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function set_size(channel: u64, width_pt: u32, height_pt: u32): i64
contract set_size
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function receive_event(channel: u64, out_bytes_ptr: *u8, out_cap: u64, out_handle_ptr: *u64): (u64, i64)
contract receive_event
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 160
    stack_net 0
end

// hydro: function send_appearance(channel: u64, theme: u32, accent: u32, scale_q16: u32): i64
contract send_appearance
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 288
    stack_net 0
end

// hydro: function send_launch_app(channel: u64, path_ptr: *const u8, path_len: u64): i64
contract send_launch_app
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 352
    stack_net 0
end

// hydro: function send_prefs(channel: u64, prefs: *const proto.PrefsRequest): i64
contract send_prefs
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 320
    stack_net 0
end

// hydro: function send_notify(channel: u64, notify: *const proto.NotifyMessage): i64
contract send_notify
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

// hydro: function begin_drag(channel: u64, press_serial: u32, kind: u32, payload_ptr: *const u8, payload_len: u32): i64
contract begin_drag
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

// hydro: function begin_drag_count(channel: u64, press_serial: u32, kind: u32, payload_ptr: *const u8, payload_len: u32, drag_count: u32): i64
contract begin_drag_count
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 576
    stack_net 0
end

// hydro: function send_launch_app_args(channel: u64, path_ptr: *const u8, path_len: u32, arg_ptr: *const u8, arg_len: u32): i64
contract send_launch_app_args
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

// hydro: function send_data_offer(channel: u64, req_ptr: *const proto.DataOfferRequest): i64
contract send_data_offer
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 640
    stack_net 0
end

// hydro: function send_data_request(channel: u64, offer_id: u64, mime_ptr: *const u8, mime_len: u32, tx_end_h: u64): i64
contract send_data_request
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 320
    stack_net 0
end

// hydro: function send_data_payload_inline(tx_end_h: u64, data_ptr: *const u8, data_len: u32): i64
contract send_data_payload_inline
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 4416
    stack_net 0
end

// hydro: function send_data_payload_handle(tx_end_h: u64, mode: u32, total_bytes: u64, obj_h: u64, rights_mask: u64): i64
contract send_data_payload_handle
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// create_window(parent_channel) -> (ret0 = new_app_channel, ret1 = err_code)
contract create_window
    inputs    abi.arg0
    outputs   abi.ret0, abi.ret1
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

// hydro: function set_menu(channel: u64, gmnu_ptr: *const u8, gmnu_len: u32): i64
contract set_menu
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5, abi.ret0, abi.ret1, abi.t0, abi.t1, abi.syscall_clobbers, flags
    stack_max 4096
    stack_net 0
end

region text, align=16

    // send_raw(channel, bytes_ptr, bytes_len, optional_ro_vmo) -> err
    // When optional_ro_vmo != 0, duplicates an attenuated RO handle (READ|MAP|INSPECT|TRANSFER)
    // and transfers it atomically via GRANT_MOVE so the client keeps its writable backing VmObj.
    align 4
    send_raw:
        do
            let channel @ abi.s0, bytes_ptr @ abi.s1, bytes_len @ abi.s2, vmo_handle @ abi.s3, dup_handle @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(desc: u8[ipc.ChanMsgDesc.SIZE], grant: u8[st.HandleGrant.SIZE]), align 16
                channel = a0
                bytes_ptr = a1
                bytes_len = a2
                vmo_handle = a3
                dup_handle = 0

                if vmo_handle ~= 0 then
                    a0 = sc.SYS_HANDLE_DUP
                    a1 := vmo_handle
                    movi @a2, typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_INSPECT | typ.RIGHT_TRANSFER
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        r0 := r1
                        goto .done
                    end
                    dup_handle := r0
                end

                addr_stack @t0, frame.desc
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = bytes_ptr
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = bytes_len:32
                if dup_handle ~= 0 then
                    addr_stack @a0, frame.grant
                    mem64[a0 + st.HandleGrant.src_handle] = dup_handle
                    t1 = 0
                    mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                    movi @t1, typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_INSPECT
                    mem32[a0 + st.HandleGrant.rights_mask] = t1:32
                    t1 = st.GRANT_MOVE
                    mem32[a0 + st.HandleGrant.flags] = t1:32
                    t1 = 0
                    mem32[a0 + st.HandleGrant.pad] = t1:32
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                    a0 = 1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = a0:32
                else
                    a0 = 0
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = a0:32
                end
                a0 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = a0:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = a0:32

                a0 = sc.SYS_CHAN_SEND
                a1 := channel
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    if dup_handle ~= 0 then
                        channel := r1
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := dup_handle
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        r0 := channel
                        goto .done
                    end
                end
                r0 := r1
            .done:
            end
            ret
        end

    // send_header(channel, kind, serial, aux) -> err
    align 4
    send_header:
        do
            let channel @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, locals(hdr: u8[proto.Header.SIZE]), align 16
                channel := a0
                addr_stack @t0, frame.hdr
                mem16[t0 + proto.Header.kind] = a1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.Header.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem32[t0 + proto.Header.serial] = a2:32
                mem32[t0 + proto.Header.aux] = a3:32
                a0 := channel
                a1 := t0
                a2 = proto.Header.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // open(channel, open_req_ptr) -> err
    // Stamps Header (MSG_OPEN, OpenRequest.SIZE) into caller's OpenRequest and sends it.
    align 4
    open:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            t0 = proto.MSG_OPEN
            mem16[a1 + proto.Header.kind] = t0
            t0 = proto.VERSION
            mem16[a1 + proto.Header.flags] = t0
            t0 = proto.OpenRequest.SIZE
            mem32[a1 + proto.Header.size] = t0:32
            a2 = proto.OpenRequest.SIZE
            a3 = 0
            tail_invoke send_raw
        end

    // attach_buffers(channel, vmo_handle, attach_req_ptr) -> err
    // Stamps Header (MSG_ATTACH_BUFFERS) into AttachBuffersRequest and transfers an attenuated RO VmObj.
    align 4
    attach_buffers:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a2 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            t0 = proto.MSG_ATTACH_BUFFERS
            mem16[a2 + proto.Header.kind] = t0
            t0 = 0
            mem16[a2 + proto.Header.flags] = t0
            t0 = proto.AttachBuffersRequest.SIZE
            mem32[a2 + proto.Header.size] = t0:32
            a3 := a1
            a1 := a2
            a2 = proto.AttachBuffersRequest.SIZE
            tail_invoke send_raw
        end

    // attach_swapchain(channel, vmo_handle, attach_req_ptr) -> err
    // Stamps Header (MSG_ATTACH_SWAPCHAIN) into AttachSwapchainRequest and transfers an attenuated RO VmObj.
    align 4
    attach_swapchain:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a2 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            t0 = proto.MSG_ATTACH_SWAPCHAIN
            mem16[a2 + proto.Header.kind] = t0
            t0 = 0
            mem16[a2 + proto.Header.flags] = t0
            t0 = proto.AttachSwapchainRequest.SIZE
            mem32[a2 + proto.Header.size] = t0:32
            a3 := a1
            a1 := a2
            a2 = proto.AttachSwapchainRequest.SIZE
            tail_invoke send_raw
        end

    // set_blur_rects(channel, req_ptr) -> err
    // Stamps Header (MSG_SET_BLUR_RECTS, BlurRectsRequest.SIZE) and sends caller-owned BlurRectsRequest.
    align 4
    set_blur_rects:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            t0 = proto.MSG_SET_BLUR_RECTS
            mem16[a1 + proto.Header.kind] = t0
            t0 = 0
            mem16[a1 + proto.Header.flags] = t0
            t0 = proto.BlurRectsRequest.SIZE
            mem32[a1 + proto.Header.size] = t0:32
            t0 = 0
            mem32[a1 + proto.Header.serial] = t0:32
            mem32[a1 + proto.Header.aux] = t0:32
            a2 = proto.BlurRectsRequest.SIZE
            a3 = 0
            tail_invoke send_raw
        end

    // present_damage(channel, slot, frame_serial, config_serial, damage_ptr, damage_count) -> err
    // Sends PresentRequest + up to 16 inline DamageRect entries (0 => full surface damage).
    align 4
    present_damage:
        do
            let channel @ abi.s0, dmg_ptr @ abi.s1, dmg_cnt @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(buf: u8[proto.PresentRequest.SIZE + proto.MAX_DAMAGE_RECTS * proto.DamageRect.SIZE]), align 16
                channel := a0
                dmg_ptr := a4
                dmg_cnt := a5
                if dmg_ptr == 0 then
                    dmg_cnt = 0
                end
                if dmg_cnt >u proto.MAX_DAMAGE_RECTS then
                    dmg_cnt = 0
                end

                addr_stack @t0, frame.buf
                t1 = proto.MSG_PRESENT
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1

                t1 := dmg_cnt
                t1 <<= 4
                t1 += proto.PresentRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem32[t0 + proto.Header.serial] = a2:32
                mem32[t0 + proto.Header.aux] = a3:32
                mem32[t0 + proto.PresentRequest.slot] = a1:32
                mem32[t0 + proto.PresentRequest.damage_count] = dmg_cnt:32

                if dmg_cnt ~= 0 then
                    a0 := t0
                    a0 += proto.PresentRequest.SIZE
                    a1 := dmg_cnt
                    a1 <<= 4
                    a2 = 0
                    while a2 <u a1 do
                        a3:32 = mem32[dmg_ptr + a2]
                        mem32[a0 + a2] = a3:32
                        a2 += 4
                    end
                end

                a0 := channel
                addr_stack @a1, frame.buf
                a2 := t1
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // set_title(channel, title_ptr, title_len) -> err
    // Explicit bounded span (pointer + byte_len); clamped to MAX_TITLE_BYTES - 1.
    align 4
    set_title:
        do
            let channel @ abi.s0, src_ptr @ abi.s1, src_len @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(req: u8[proto.TitleRequest.SIZE]), align 16
                channel := a0
                src_ptr := a1
                src_len := a2
                if src_ptr == 0 then
                    src_len = 0
                end
                if src_len >u 47 then
                    src_len = 47
                end

                addr_stack @t0, frame.req
                t1 = proto.MSG_SET_TITLE
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.TitleRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.Header.serial] = t1:32
                mem32[t0 + proto.Header.aux] = t1:32
                mem32[t0 + proto.TitleRequest.title_len] = src_len:32

                a0 := t0
                a0 += proto.TitleRequest.title
                a1 = 0
                while a1 <u src_len do
                    t1 = mem8[src_ptr + a1]
                    mem8[a0 + a1] = t1
                    a1 += 1
                end
                t1 = 0
                while a1 <u proto.MAX_TITLE_BYTES do
                    mem8[a0 + a1] = t1
                    a1 += 1
                end

                a0 := channel
                addr_stack @a1, frame.req
                a2 = proto.TitleRequest.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // begin_move(channel, press_serial) -> err
    align 4
    begin_move:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            a2 := a1
            a1 = proto.MSG_BEGIN_MOVE
            a3 = 0
            tail_invoke send_header
        end

    // begin_resize(channel, press_serial, edge_mask) -> err
    align 4
    begin_resize:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            a3 := a2
            a2 := a1
            a1 = proto.MSG_BEGIN_RESIZE
            tail_invoke send_header
        end

    // request_state(channel, state_request) -> err
    align 4
    request_state:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            a3 := a1
            a1 = proto.MSG_REQUEST_STATE
            a2 = 0
            tail_invoke send_header
        end

    // ack_configure(channel, config_serial) -> err
    align 4
    ack_configure:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            a2 := a1
            a1 = proto.MSG_ACK_CONFIGURE
            a3 = 0
            tail_invoke send_header
        end

    // close(channel) -> err
    align 4
    close:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            a1 = proto.MSG_CLOSE
            a2 = 0
            a3 = 0
            tail_invoke send_header
        end

    // set_cursor(channel, cursor_kind) -> err
    align 4
    set_cursor:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            a3 := a1
            a1 = proto.MSG_SET_CURSOR
            a2 = 0
            tail_invoke send_header
        end

    // clipboard_set(channel, text_ptr, text_len) -> err (focused surface only; up to 1024 B inline)
    align 4
    clipboard_set:
        do
            let channel @ abi.s0, src_ptr @ abi.s1, src_len @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(buf: u8[proto.Header.SIZE + 1024]), align 16
                channel := a0
                src_ptr := a1
                src_len := a2
                if src_ptr == 0 then
                    src_len = 0
                end
                if src_len >u 1024 then
                    src_len = 1024
                end
                addr_stack @t0, frame.buf
                t1 = proto.MSG_CLIPBOARD_SET
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 := src_len
                t1 += proto.Header.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                a0 = 0
                mem32[t0 + proto.Header.serial] = a0:32
                mem32[t0 + proto.Header.aux] = src_len:32
                a0 := t0
                a0 += proto.Header.SIZE
                a1 = 0
                while a1 <u src_len do
                    a2 = mem8[src_ptr + a1]
                    mem8[a0 + a1] = a2
                    a1 += 1
                end
                a0 := channel
                a1 := t0
                a2 := t1
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // clipboard_get(channel) -> err (focused surface only -> EVENT_CLIPBOARD_DATA)
    align 4
    clipboard_get:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            a1 = proto.MSG_CLIPBOARD_GET
            a2 = 0
            a3 = 0
            tail_invoke send_header
        end

    // set_size(channel, width_pt, height_pt) -> err
    // Header-only programmatic window resize request: aux = (w_pt << 16) | h_pt.
    align 4
    set_size:
        do
            let a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, t0 @ abi.t0
            a3 := a1
            a3 &= 0xFFFF
            a3 <<= 16
            t0 := a2
            t0 &= 0xFFFF
            a3 |= t0
            a1 = proto.MSG_SET_SIZE
            a2 = 0
            tail_invoke send_header
        end

    // receive_event(channel, out_bytes_ptr, out_cap, out_handle_ptr_or_0) -> (bytes_read, err)
    // Optional out_handle_ptr receives up to 1 transferred capability handle (e.g., EVENT_DROP).
    align 4
    receive_event:
        do
            let channel @ abi.s0, out_ptr @ abi.s1, out_cap @ abi.s2, h_ptr @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(desc: u8[ipc.ChanMsgDesc.SIZE]), align 16
                channel = a0
                out_ptr = a1
                out_cap = a2
                h_ptr = a3

                addr_stack @t0, frame.desc
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = out_ptr
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = out_cap:32
                if h_ptr ~= 0 then
                    a0 = 0
                    mem64[h_ptr] = a0
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = h_ptr
                    a0 = 1
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = a0:32
                else
                    a0 = 0
                    mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                    mem32[t0 + ipc.ChanMsgDesc.handles_len] = a0:32
                end
                a0 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = a0:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = a0:32

                a0 = sc.SYS_CHAN_RECV
                a1 := channel
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                movi @t0, 0xffffffff
                r0 &= t0
            end
            ret
        end

    // ---- Typed Shell-Control Helpers ----

    // send_appearance(channel, theme, accent, scale_q16) -> err
    // Sends SHELL_SET_APPEARANCE with caller-supplied theme, accent, and Q16.16 display scale.
    align 4
    send_appearance:
        do
            let channel @ abi.s0, theme_v @ abi.s1, accent_v @ abi.s2, scale_v @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(req: u8[proto.AppearanceRequest.SIZE]), align 16
                channel := a0
                theme_v:32 := a1:32
                accent_v:32 := a2:32
                scale_v:32 := a3:32

                addr_stack @a0, frame.req
                a1 = proto.AppearanceRequest.SIZE
                invoke mem.zero

                addr_stack @t0, frame.req
                t1 = proto.SHELL_SET_APPEARANCE
                mem16[t0 + proto.Header.kind] = t1
                t1 = proto.AppearanceRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem32[t0 + proto.AppearanceRequest.theme] = theme_v:32
                mem32[t0 + proto.AppearanceRequest.accent] = accent_v:32
                mem32[t0 + proto.AppearanceRequest.scale_q16] = scale_v:32

                a0 := channel
                a1 := t0
                a2 = proto.AppearanceRequest.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // send_launch_app(channel, path_ptr, path_len) -> err
    // Sends SHELL_LAUNCH_APP with explicit bounded UTF-8 path (clamped to 63 bytes).
    align 4
    send_launch_app:
        do
            let channel @ abi.s0, path_p @ abi.s1, path_l @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(req: u8[proto.LaunchRequest.SIZE]), align 16
                channel := a0
                path_p := a1
                path_l := a2
                if path_p == 0 then
                    path_l = 0
                end
                if path_l >u 63 then
                    path_l = 63
                end

                addr_stack @a0, frame.req
                a1 = proto.LaunchRequest.SIZE
                invoke mem.zero

                addr_stack @t0, frame.req
                t1 = proto.SHELL_LAUNCH_APP
                mem16[t0 + proto.Header.kind] = t1
                t1 = proto.LaunchRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem32[t0 + proto.LaunchRequest.path_len] = path_l:32

                if path_l ~= 0 then
                    addr_stack @a0, frame.req
                    a0 += proto.LaunchRequest.path
                    a1 := path_p
                    a2 := path_l
                    invoke mem.copy
                end

                a0 := channel
                addr_stack @a1, frame.req
                a2 = proto.LaunchRequest.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // begin_drag(channel, press_serial, kind, payload_ptr, payload_len) -> err
    // Backward-compatible single-item drag wrapper (sets Header.aux = 0).
    align 4
    begin_drag:
        do
            let a5 @ abi.arg5
            frame save abi.lr, align 16
                a5 = 0
                invoke begin_drag_count
            end
            ret
        end

    // begin_drag_count(channel, press_serial, kind, payload_ptr, payload_len, drag_count) -> err
    // Builds DragRequest (Header.aux = drag_count), clamps payload_len <= MAX_DRAG_PAYLOAD (255), and sends MSG_BEGIN_DRAG.
    align 4
    begin_drag_count:
        do
            let channel @ abi.s0, serial_v @ abi.s1, kind_v @ abi.s2, pay_p @ abi.s3, pay_l @ abi.s4, cnt_v @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(req: u8[proto.DragRequest.SIZE]), align 16
                channel := a0
                serial_v:32 := a1:32
                kind_v:32 := a2:32
                pay_p := a3
                pay_l:32 := a4:32
                cnt_v:32 := a5:32
                if pay_p == 0 then
                    pay_l = 0
                end
                if pay_l >u proto.MAX_DRAG_PAYLOAD then
                    pay_l = proto.MAX_DRAG_PAYLOAD
                end

                addr_stack @a0, frame.req
                a1 = proto.DragRequest.SIZE
                invoke mem.zero

                addr_stack @t0, frame.req
                t1 = proto.MSG_BEGIN_DRAG
                mem16[t0 + proto.Header.kind] = t1
                t1 = proto.DragRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem32[t0 + proto.Header.serial] = serial_v:32
                mem32[t0 + proto.Header.aux] = cnt_v:32
                mem32[t0 + proto.DragRequest.kind] = kind_v:32
                mem32[t0 + proto.DragRequest.payload_len] = pay_l:32

                if pay_l ~= 0 then
                    addr_stack @a0, frame.req
                    a0 += proto.DragRequest.payload
                    a1 := pay_p
                    a2 := pay_l
                    invoke mem.copy
                end

                a0 := channel
                addr_stack @a1, frame.req
                a2 = proto.DragRequest.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // send_launch_app_args(channel, path_ptr, path_len, arg_ptr, arg_len) -> err
    // Builds LaunchArgsRequest, clamps path_len <= 63 & arg_len <= MAX_LAUNCH_ARG (255), sends SHELL_LAUNCH_APP_ARGS.
    align 4
    send_launch_app_args:
        do
            let channel @ abi.s0, path_p @ abi.s1, path_l @ abi.s2, arg_p @ abi.s3, arg_l @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(req: u8[proto.LaunchArgsRequest.SIZE]), align 16
                channel := a0
                path_p := a1
                path_l:32 := a2:32
                arg_p := a3
                arg_l:32 := a4:32
                if path_p == 0 then
                    path_l = 0
                end
                if path_l >u 63 then
                    path_l = 63
                end
                if arg_p == 0 then
                    arg_l = 0
                end
                if arg_l >u proto.MAX_LAUNCH_ARG then
                    arg_l = proto.MAX_LAUNCH_ARG
                end

                addr_stack @a0, frame.req
                a1 = proto.LaunchArgsRequest.SIZE
                invoke mem.zero

                addr_stack @t0, frame.req
                t1 = proto.SHELL_LAUNCH_APP_ARGS
                mem16[t0 + proto.Header.kind] = t1
                t1 = proto.LaunchArgsRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem16[t0 + proto.LaunchArgsRequest.path_len] = path_l
                mem16[t0 + proto.LaunchArgsRequest.arg_len] = arg_l

                if path_l ~= 0 then
                    addr_stack @a0, frame.req
                    a0 += proto.LaunchArgsRequest.path
                    a1 := path_p
                    a2 := path_l
                    invoke mem.copy
                end

                if arg_l ~= 0 then
                    addr_stack @a0, frame.req
                    a0 += proto.LaunchArgsRequest.arg
                    a1 := arg_p
                    a2 := arg_l
                    invoke mem.copy
                end

                a0 := channel
                addr_stack @a1, frame.req
                a2 = proto.LaunchArgsRequest.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // send_prefs(channel, prefs_ptr) -> err
    // Copies caller's PrefsRequest, stamps SHELL_SET_PREFS header, and sends without mutating input.
    align 4
    send_prefs:
        do
            let channel @ abi.s0, src_p @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, locals(req: u8[proto.PrefsRequest.SIZE]), align 16
                channel := a0
                src_p := a1

                addr_stack @a0, frame.req
                a1 := src_p
                a2 = proto.PrefsRequest.SIZE
                invoke mem.copy

                addr_stack @t0, frame.req
                t1 = proto.SHELL_SET_PREFS
                mem16[t0 + proto.Header.kind] = t1
                // Preserve caller's header.flags (e.g. PREF_FLAG_DIM_VALID | PREF_FLAG_DIM_WALLPAPER)
                t1 = proto.PrefsRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.Header.serial] = t1:32
                mem32[t0 + proto.Header.aux] = t1:32

                a0 := channel
                a1 := t0
                a2 = proto.PrefsRequest.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // send_notify(channel, notify_ptr) -> err
    // Copies caller's NotifyMessage, clamps field lengths, stamps SHELL_NOTIFY header, and sends.
    align 4
    send_notify:
        do
            let channel @ abi.s0, src_p @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, locals(req: u8[proto.NotifyMessage.SIZE]), align 16
                channel := a0
                src_p := a1

                addr_stack @a0, frame.req
                a1 := src_p
                a2 = proto.NotifyMessage.SIZE
                invoke mem.copy

                addr_stack @t0, frame.req
                t1 = proto.SHELL_NOTIFY
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.NotifyMessage.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.Header.serial] = t1:32
                mem32[t0 + proto.Header.aux] = t1:32
                mem16[t0 + proto.NotifyMessage._pad] = t1

                t1 = mem16[t0 + proto.NotifyMessage.title_len]
                if t1 >u 47 then
                    t1 = 47
                    mem16[t0 + proto.NotifyMessage.title_len] = t1
                end
                t1 = mem16[t0 + proto.NotifyMessage.body_len]
                if t1 >u 95 then
                    t1 = 95
                    mem16[t0 + proto.NotifyMessage.body_len] = t1
                end
                t1 = mem16[t0 + proto.NotifyMessage.icon_len]
                if t1 >u 47 then
                    t1 = 47
                    mem16[t0 + proto.NotifyMessage.icon_len] = t1
                end

                a0 := channel
                a1 := t0
                a2 = proto.NotifyMessage.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // ---- Unified Lazy Typed DataOffer Client Helpers ----

    // send_data_offer(channel, req_ptr) -> err
    // Copies caller's DataOfferRequest, stamps MSG_DATA_OFFER header (preserving serial & aux), and sends.
    align 4
    send_data_offer:
        do
            let channel @ abi.s0, src_p @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a1 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, locals(req: u8[proto.DataOfferRequest.SIZE]), align 16
                channel := a0
                src_p := a1

                addr_stack @a0, frame.req
                a1 := src_p
                a2 = proto.DataOfferRequest.SIZE
                invoke mem.copy

                addr_stack @t0, frame.req
                t1 = proto.MSG_DATA_OFFER
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.DataOfferRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32

                a0 := channel
                a1 := t0
                a2 = proto.DataOfferRequest.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // send_data_request(channel, offer_id, mime_ptr, mime_len, tx_end_h) -> err
    // Sends MSG_DATA_REQUEST with tx_end_h moved via GRANT_MOVE attenuated to RIGHT_WRITE | RIGHT_TRANSFER.
    align 4
    send_data_request:
        do
            let channel @ abi.s0, offer_id_v @ abi.s1, mime_p @ abi.s2, mime_l @ abi.s3, tx_h @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a2 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a3:32 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a4 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(req: u8[proto.DataRequest.SIZE], desc: u8[ipc.ChanMsgDesc.SIZE], grant: u8[st.HandleGrant.SIZE]), align 16
                channel := a0
                offer_id_v := a1
                mime_p := a2
                mime_l:32 := a3:32
                tx_h := a4
                if mime_l >u (proto.MIME_TYPE_MAX - 1) then
                    mime_l = proto.MIME_TYPE_MAX - 1
                end

                addr_stack @a0, frame.req
                a1 = proto.DataRequest.SIZE
                invoke mem.zero

                addr_stack @t0, frame.req
                t1 = proto.MSG_DATA_REQUEST
                mem16[t0 + proto.Header.kind] = t1
                t1 = proto.DataRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem64[t0 + proto.DataRequest.offer_id] = offer_id_v

                a0 := t0
                a0 += proto.DataRequest.mime_type
                a1 := mime_p
                a2 := mime_l
                invoke mem.copy

                addr_stack @t0, frame.desc
                addr_stack @a0, frame.req
                mem64[t0 + ipc.ChanMsgDesc.bytes_ptr] = a0
                t1 = proto.DataRequest.SIZE
                mem32[t0 + ipc.ChanMsgDesc.bytes_len] = t1:32

                addr_stack @a0, frame.grant
                mem64[a0 + st.HandleGrant.src_handle] = tx_h
                t1 = 0
                mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                movi @t1, typ.RIGHT_WRITE | typ.RIGHT_TRANSFER
                mem32[a0 + st.HandleGrant.rights_mask] = t1:32
                t1 = st.GRANT_MOVE
                mem32[a0 + st.HandleGrant.flags] = t1:32
                t1 = 0
                mem32[a0 + st.HandleGrant.pad] = t1:32

                mem64[t0 + ipc.ChanMsgDesc.handles_ptr] = a0
                t1 = 1
                mem32[t0 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[t0 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[t0 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := channel
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                r0 := r1
            end
            ret
        end

    // send_data_payload_inline(tx_end_h, data_ptr, data_len) -> err
    // Sends MSG_DATA_PAYLOAD (DATA_MODE_INLINE) + up to 4072 inline bytes directly to peer.
    align 4
    send_data_payload_inline:
        do
            let tx_h @ abi.s0, src_p @ abi.s1, src_l @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            t0:32 := a2:32
            movi @t1, ipc.CHAN_MAX_MSG_BYTES - proto.DataPayloadHeader.SIZE
            if t0 >u t1 then
                r0 = err.ERR_INVAL
                ret
            end
            if t0 ~= 0 then
                if a1 == 0 then
                    r0 = err.ERR_INVAL
                    ret
                end
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(buf: u8[ipc.CHAN_MAX_MSG_BYTES]), align 16
                tx_h := a0
                src_p := a1
                src_l:32 := a2:32

                addr_stack @t0, frame.buf
                t1 = proto.MSG_DATA_PAYLOAD
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 := src_l
                t1 += proto.DataPayloadHeader.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.Header.serial] = t1:32
                t1 = proto.DATA_MODE_INLINE
                mem32[t0 + proto.Header.aux] = t1:32
                mem64[t0 + proto.DataPayloadHeader.total_bytes] = src_l

                if src_l ~= 0 then
                    a0 := t0
                    a0 += proto.DataPayloadHeader.SIZE
                    a1 := src_p
                    a2 := src_l
                    invoke mem.copy
                end

                a0 := tx_h
                addr_stack @a1, frame.buf
                a2 := src_l
                a2 += proto.DataPayloadHeader.SIZE
                a3 = 0
                invoke send_raw
            end
            ret
        end

    // send_data_payload_handle(tx_end_h, mode, total_bytes, obj_h, rights_mask) -> err
    // Sends MSG_DATA_PAYLOAD (DATA_MODE_VMO_RO / STORAGE_FILE / STREAM) moving obj_h directly to peer.
    align 4
    send_data_payload_handle:
        do
            let tx_h @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a3 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            frame save abi.lr, abi.s0, locals(hdr: u8[proto.DataPayloadHeader.SIZE], desc: u8[ipc.ChanMsgDesc.SIZE], grant: u8[st.HandleGrant.SIZE]), align 16
                tx_h := a0

                addr_stack @t0, frame.hdr
                t1 = proto.MSG_DATA_PAYLOAD
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.DataPayloadHeader.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.Header.serial] = t1:32
                mem32[t0 + proto.Header.aux] = a1:32
                mem64[t0 + proto.DataPayloadHeader.total_bytes] = a2

                addr_stack @a0, frame.grant
                mem64[a0 + st.HandleGrant.src_handle] = a3
                t1 = 0
                mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                mem32[a0 + st.HandleGrant.rights_mask] = a4:32
                t1 = st.GRANT_MOVE
                mem32[a0 + st.HandleGrant.flags] = t1:32
                t1 = 0
                mem32[a0 + st.HandleGrant.pad] = t1:32

                addr_stack @a1, frame.desc
                mem64[a1 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 = proto.DataPayloadHeader.SIZE
                mem32[a1 + ipc.ChanMsgDesc.bytes_len] = t1:32
                mem64[a1 + ipc.ChanMsgDesc.handles_ptr] = a0
                t1 = 1
                mem32[a1 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a1 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a1 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := tx_h
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                r0 := r1
            end
            ret
        end

    // create_window(parent_channel) -> (ret0 = new_app_channel, ret1 = err_code)
    // Allocates a fresh ChannelEnd pair and registers the peer end with Porygon via MSG_CREATE_WINDOW.
    // The new channel inherits the caller's client_group_id and has full window capability.
    align 4
    create_window:
        do
            let parent_ch @ abi.s0, pory_end @ abi.s1, app_end @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = 0
                r1 = err.ERR_INVAL
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(ends: u64[2], hdr: u8[proto.Header.SIZE], desc: u8[ipc.ChanMsgDesc.SIZE], grant: u8[st.HandleGrant.SIZE]), align 16
                parent_ch := a0
                pory_end = 0
                app_end = 0

                a0 = sc.SYS_CHAN_CREATE
                movi @a1, proto.HANDLE_SELF_JOB
                a2 = 32
                a3 = 0
                addr_stack @a4, frame.ends
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = 0
                    goto .cw_done
                end

                addr_stack @t0, frame.ends
                pory_end = mem64[t0 + 0]
                app_end = mem64[t0 + 8]

                addr_stack @t0, frame.hdr
                t1 = proto.MSG_CREATE_WINDOW
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.Header.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.Header.serial] = t1:32
                mem32[t0 + proto.Header.aux] = t1:32

                addr_stack @a0, frame.grant
                mem64[a0 + st.HandleGrant.src_handle] = pory_end
                t1 = 0
                mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                movi @t1, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_WAIT | typ.RIGHT_INSPECT | typ.RIGHT_TRANSFER
                mem32[a0 + st.HandleGrant.rights_mask] = t1:32
                t1 = st.GRANT_MOVE
                mem32[a0 + st.HandleGrant.flags] = t1:32
                t1 = 0
                mem32[a0 + st.HandleGrant.pad] = t1:32

                addr_stack @a1, frame.desc
                mem64[a1 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 = proto.Header.SIZE
                mem32[a1 + ipc.ChanMsgDesc.bytes_len] = t1:32
                mem64[a1 + ipc.ChanMsgDesc.handles_ptr] = a0
                t1 = 1
                mem32[a1 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a1 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a1 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := parent_ch
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    t0 := r1
                    // Clean up both ends on failure (pory_end was not moved on error)
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := pory_end
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := app_end
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 = 0
                    r1 := t0
                    goto .cw_done
                end

                r0 := app_end
                r1 = err.OK
            .cw_done:
            end
            ret
        end

    // set_menu(channel, gmnu_ptr, gmnu_len) -> err
    // Publishes a "GMNU" v1 global menu (inline when <= GLOBAL_MENU_INLINE_MAX, else moved RO VmObj).
    // Passing gmnu_len == 0 clears the surface's custom menu.
    align 4
    set_menu:
        do
            let chan_h @ abi.s0, gptr @ abi.s1, glen @ abi.s2, vh @ abi.s3, va @ abi.s4, alen @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                r0 = err.ERR_INVAL
                ret
            end
            if a2 == 0 then
                a1 = proto.MSG_SET_MENU
                a2 = 0
                a3 = 0
                tail_invoke send_header
            end
            if a1 == 0 then
                a1 = proto.MSG_SET_MENU
                a2 = 0
                a3 = 0
                tail_invoke send_header
            end
            movi @t0, proto.GLOBAL_MENU_MAX_BYTES
            if a2 >u t0 then
                r0 = err.ERR_INVAL
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(buf: u8[proto.Header.SIZE + proto.GLOBAL_MENU_INLINE_MAX], desc: u8[ipc.ChanMsgDesc.SIZE], grant: u8[st.HandleGrant.SIZE]), align 16
                chan_h := a0
                gptr := a1
                glen := a2
                vh = 0
                va = 0

                // Fast path: inline inside channel message (0 VmObj allocations, 0 TLB shootdowns!)
                movi @t0, proto.GLOBAL_MENU_INLINE_MAX
                if glen <=u t0 then
                    addr_stack @t0, frame.buf
                    t1 = proto.MSG_SET_MENU
                    mem16[t0 + proto.Header.kind] = t1
                    t1 = 0
                    mem16[t0 + proto.Header.flags] = t1
                    t1 := glen
                    t1 += proto.Header.SIZE
                    mem32[t0 + proto.Header.size] = t1:32
                    a0 = 0
                    mem32[t0 + proto.Header.serial] = a0:32
                    mem32[t0 + proto.Header.aux] = glen:32
                    a0 := t0
                    a0 += proto.Header.SIZE
                    a1 = 0
                    while a1 <u glen do
                        a2 = mem8[gptr + a1]
                        mem8[a0 + a1] = a2
                        a1 += 1
                    end
                    a0 := chan_h
                    a1 := t0
                    a2 := t1
                    a3 = 0
                    invoke send_raw
                    goto .sm_done
                end

                // Large menu (> 3840 B, up to 32 KiB): allocate & move RO VmObj
                alen := glen
                alen += 4095
                alen &= ~4095

                a0 = sc.SYS_VMOBJ_CREATE
                movi @a1, proto.HANDLE_SELF_JOB
                a2 := alen
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .sm_done
                end
                vh := r0

                movi @a0, proto.HANDLE_SELF_SPACE
                a1 = 0
                a2 := vh
                a3 = 0
                a4 := alen
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    t0 := r1
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 := t0
                    goto .sm_done
                end
                va := r0

                a1 = 0
                while a1 <u glen do
                    a2 = mem8[gptr + a1]
                    mem8[va + a1] = a2
                    a1 += 1
                end

                a0 = sc.SYS_VM_UNMAP
                movi @a1, proto.HANDLE_SELF_SPACE
                a2 := va
                a3 := alen
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5

                // Send Header + GRANT_MOVE attenuated RO VmObj
                addr_stack @t0, frame.buf
                t1 = proto.MSG_SET_MENU
                mem16[t0 + proto.Header.kind] = t1
                t1 = 0
                mem16[t0 + proto.Header.flags] = t1
                t1 = proto.Header.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.Header.serial] = t1:32
                mem32[t0 + proto.Header.aux] = glen:32

                addr_stack @a0, frame.grant
                mem64[a0 + st.HandleGrant.src_handle] = vh
                t1 = 0
                mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                movi @t1, typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_INSPECT
                mem32[a0 + st.HandleGrant.rights_mask] = t1:32
                t1 = st.GRANT_MOVE
                mem32[a0 + st.HandleGrant.flags] = t1:32
                t1 = 0
                mem32[a0 + st.HandleGrant.pad] = t1:32

                addr_stack @a1, frame.desc
                mem64[a1 + ipc.ChanMsgDesc.bytes_ptr] = t0
                t1 = proto.Header.SIZE
                mem32[a1 + ipc.ChanMsgDesc.bytes_len] = t1:32
                mem64[a1 + ipc.ChanMsgDesc.handles_ptr] = a0
                t1 = 1
                mem32[a1 + ipc.ChanMsgDesc.handles_len] = t1:32
                t1 = 0
                mem32[a1 + ipc.ChanMsgDesc.flags] = t1:32
                mem32[a1 + ipc.ChanMsgDesc.pad] = t1:32

                a0 = sc.SYS_CHAN_SEND
                a1 := chan_h
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    t0 := r1
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    r0 := t0
                    goto .sm_done
                end
                r0 = err.OK
            .sm_done:
            end
            ret
        end
end
