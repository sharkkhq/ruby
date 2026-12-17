// user/milotic/milotic.asm — Shared Milotic Kahlua App Runner (EXE_KIND_USER, 100% PIC, Strict W^X, Dual-Arch)
// Normative Specs: docs/spec/14-emerald-architecture.md & docs/spec/15-milotic-uiml-and-css.md
//
// Shared Read-Only Code, Independently Isolated Processes:
//   Each Kahlua `.app` instance executes in its own Proc, VmSpace, Job quota, Kahlua heap, and handle table.
//   Multiple Kahlua apps share ONLY this immutable, sealed RO `milotic.exe` executable VmObj.
//
// Standard Graphical App Handle Slots (Zero Ambient Authority):
//   Slot 0: Self Proc   | Slot 1: Self VmSpace | Slot 2: Self Job
//   Slot 3: HANDLE_WINDOW (private ChannelEnd to porygon.exe)
//   Slot 4: HANDLE_FONTS  (RO VmObj: fonts.glyf — raw "GLYF" at +0 or u64-len prefixed at +8)
//   Slot 5: HANDLE_ICONS  (RO VmObj: icons.vpk / core_icons.vpk — raw "VPK2" at +0 or u64-len prefixed at +8)
//   Slot 6: HANDLE_BUNDLE  (Storage Protocol v1 ChannelEnd for `.app/` dir bundle OR RO VmObj for flat GRD1 fallback)
//   Slot 7: HANDLE_EXTRA     (optional: ChannelEnd for system_settings)
//   Slot 8: HANDLE_STORAGE   (optional: ChannelEnd for Storage Protocol v1 via storage.exe)
//   Slot 9: HANDLE_TELEMETRY (optional: read-only DEV_KIND_TELEMETRY OBJ_DEVICE)

import "l0/types.asm" as typ
import "l0/mm_types.asm" as mm
import "l0/sys_types.asm" as st
import "l0/ipc_types.asm" as ipc
import "l0/dev_types.asm" as devt
import "l0/syscalls.asm" as sc
import "l0/errors.asm" as err
import "std/mem.asm" as mem
import "std/str.asm" as str
import "std/toml.asm" as toml
import "std/enc/codec.asm" as codec
import "std/compress/deflate.asm" as deflate
import "std/gfx/png.asm" as png
import "std/gfx/qoi.asm" as qoi
import "std/gfx/blit.asm" as blit
import "user/lib/system_calls.asm" as usys
import "user/lib/workers.asm" as workers
import "user/lib/grd1.asm" as grd1
import "user/lib/storage.asm" as storage
import "user/gfs/protocol/storage_protocol.asm" as sproto
import "user/lib/gfx/math.asm" as math
import "user/lib/gfx/color.asm" as color
import "user/lib/gfx/motion.asm" as motion
import "user/lib/gfx/surface.asm" as surf
import "user/lib/gfx/blur_shadow.asm" as effects
import "user/lib/gfx/font.asm" as font
import "user/vex/vector.asm" as vec
import "user/lib/gfx/jpeg.asm" as jpeg
import "user/lib/emerald/protocol.asm" as proto
import "user/lib/emerald/client.asm" as window
import "user/lib/emerald/menu.asm" as gmenu
import "user/lib/emerald/runtime.asm" as rt
import "user/emerald/common/panel_ui.asm" as pui
import "user/lib/emerald/file_picker.asm" as fpick
import "user/lib/milotic/types.asm" as mtypes
import "user/lib/milotic/render_sink.asm" as msink
import "user/lib/milotic/uiml.asm" as muiml
import "user/lib/milotic/css.asm" as mcss
import "user/lib/milotic/layout.asm" as mlay
import "user/lib/milotic/desktop_preview.asm" as mprev
import "user/lib/milotic/render.asm" as mren
import "user/lib/milotic/milotic.asm" as milotic
import "user/lib/milotic/kahlua/bridge.asm" as mbridge
import "kahlua/lib.asm" as klua
import "kahlua/vm.asm" as kvm
import "user/lib/audio_messages.asm" as paud
import "user/milotic/audio_codecs.asm" as acodecs
import "user/milotic/audio_engine.asm" as aeng
import "user/milotic/runner_core.asm" as rcore

export _start

// Single-Port event correlation keys
KEY_TOAST_TIMER  = 2
KEY_SETTINGS     = 3
KEY_APP_TIMER    = 4
KEY_ANIM_TIMER   = 5
KEY_AUDIO_TIMER  = 6
KEY_DATA_RX_0    = 10
KEY_DATA_RX_1    = 11
KEY_DATA_TO_0    = 12
KEY_DATA_TO_1    = 13
KEY_NET_HTTP     = 60
KEY_WORKER       = 70
KEY_PICKER_WIN   = 80
KEY_WINDOW_BASE  = 0x1000       // KEY_WINDOW_BASE + slot_idx for every OS window in this process!

PICKER_ENTRIES_VMO_BYTES = 65536 // 64 KiB lazily allocated RW VMO for 512 * PickerEntry (freed on close -> 0 B persistent!)

WIN_INIT_CAP     = 8            // Initial WinSlot table capacity (doubles dynamically via VmObj!)
GMENU_SEC_CAP    = 32
GMENU_ITEM_CAP   = 256
GMENU_STR_CAP    = 16384

ANIM_FRAME_NS           = 16000000
KAHLUA_OUT_CAP          = 2048
CALLBACK_BUF_CAP        = 1536
TOAST_TIMEOUT_NS        = 3000000000
TELEM_CPUS_CAP          = 128
MAX_INFLIGHT_TRANSFERS  = 2
MAX_READERS             = 4
DATA_XFER_TIMEOUT_NS    = 5000000000
UNTRUSTED_FS_TIMEOUT_NS = 2000000000
FS_READ_MAX_BYTES       = 262144
READER_KIND_NONE        = 0
READER_KIND_FILE        = 1
READER_KIND_VMO         = 2

WORKER_MAX_THREADS      = 4
WORKER_HEAP_BYTES       = 524288
WORKER_MAX_INFLIGHT     = 16
WORKER_CODE_CAP         = 16384
WORKER_ARG_CAP          = 65536
WORKER_RES_CAP          = 65536
WORKER_DEFAULT_FUEL     = 50000000
WORKER_MAX_FUEL         = 250000000

AUDIO_TIMER_NS          = 40000000      // 40 ms ring refill / fallback tick (0% idle CPU when paused/stopped)
AUDIO_RPC_TIMEOUT_NS    = 500000000     // 500 ms bounded synchronous AUD1 RPC timeout
AUDIO_PREFILL_FRAMES    = 6144          // ~128 ms initial prefill @ 48 kHz
AUDIO_REFILL_TARGET     = 8192          // ~170 ms steady-state target @ 48 kHz
AUDIO_LOW_WATER         = 4096          // ~85 ms low-water mark for AUD_OP_KICK
AUDIO_FILE_MAX_ALIGN    = 0xFFFFFFFFFFFFF000 // u64 page-align wraparound guard (zero artificial file cap)

// ============================================================================
// OS Runtime State (small BSS; large arenas live in private RW VmObjs)
// ============================================================================

struct InflightTransfer, layout=c
    rx_h:                u64            // +0x00 (0 = slot free)
    timer_id:            u64            // +0x08 active 5s timeout timer req_id
    req_tag:             u64            // +0x10 Lua request tag
end
assert InflightTransfer.SIZE == 24

struct OpenReader, layout=c
    kind:                u32            // +0x00 0=free, 1=STORAGE_FILE, 2=VMO_RO
    _pad0:               u32            // +0x04
    handle:              u64            // +0x08 OBJ_CHANNEL_END or OBJ_VMOBJ
    size_bytes:          u64            // +0x10 verified byte size
    map_va:              u64            // +0x18 mapped RO VA (for VMO_RO)
    map_len:             u64            // +0x20 page-aligned mapped len (for VMO_RO)
end
assert OpenReader.SIZE == 40

MAX_MEDIA_SLOTS = 32

struct MediaHostSlot, layout=c
    vmo_h:               u64            // +0x00 RW VmObj handle (0 = slot free)
    va:                  u64            // +0x08 mapped VA
    bytes:               u64            // +0x10 exact page-aligned mapped byte length
end
assert MediaHostSlot.SIZE == 24

struct DecodedMediaTmp, layout=c
    pix_h:               u64            // +0x00 decoded pixel/vex VmObj handle
    pix_va:              u64            // +0x08 mapped VA
    pix_bytes:           u64            // +0x10 exact page-aligned byte length
end
assert DecodedMediaTmp.SIZE == 24

struct RuntimeState, layout=c
    pool:                rt.SurfacePool // +0x00  (376 B: backing VmObj, old pool, native_w/h, cursor, frame pacing, prev_dirty_rects, pending_serial)
    port_h:              u64            // +0x68
    toast_timer_id:      u64            // +0x70
    arena_vmo_h:         u64            // +0x78  2.50 MiB Milotic arenas VmObj
    arena_va:            u64            // +0x80
    kheap_vmo_h:         u64            // +0x88  1 MiB isolated Kahlua heap VmObj
    kheap_va:            u64            // +0x90
    fonts_va:            u64            // +0x98  prefix-stripped Slot 4 data_ptr from rt.map_ro_asset_vmo (fallback only, never unmapped)
    fonts_map_len:       u64            // +0xA0  prefix-stripped Slot 4 data_len from rt.map_ro_asset_vmo (fallback only, never unmapped)
    fonts_ready:         u32            // +0xA8
    config_serial:       u32            // +0xAC
    icons_data_ptr:      u64            // +0xB0  mapped RO icons.vpk
    icons_data_len:      u64            // +0xB8
    bundle_data_ptr:     u64            // +0xC0  mapped RO .app GRD1 bundle
    bundle_data_len:     u64            // +0xC8
    fs_port_h:           u64            // +0xD0  optional Port slot passed to storage.*
    settings_h:          u64            // +0xD8  optional system_settings ChannelEnd (Slot 7)
    storage_h:           u64            // +0xE0  optional Storage Protocol v1 ChannelEnd (Slot 8)
    extra_kind:          u32            // +0xE8
    _pad0:               u32            // +0xEC
    custom_font_vmo:     u64            // +0xF0  active hot-swapped GLYF RO VmObj handle
    custom_font_va:      u64            // +0xF8  mapped RO VA of custom_font_vmo
    custom_font_mlen:    u64            // +0x100 mapped byte length of custom_font_vmo
    app_timer_id:        u64            // +0x108 active periodic app timer id (0 = unarmed)
    has_telemetry:       u32            // +0x110 1 if Slot 9 read-only OBJ_DEVICE telemetry handle is present
    anim_timer_armed:    u32            // +0x114 1 if one-shot KEY_ANIM_TIMER is armed (0 = 0% idle CPU)
    anim_timer_id:       u64            // +0x118 active KEY_ANIM_TIMER timer id (0 = unarmed)
    anim_timer_is_long:  u32            // +0x120 1 if armed delay > ANIM_FRAME_NS (e.g. tooltip hover wait)
    _pad1:               u32            // +0x124
    anim_timer_deadline: u64            // +0x128 monotonic deadline of active KEY_ANIM_TIMER
    pending_send_tx:     u64            // +0x238 active tx_end handle during __sdk_fulfill_offer
    xfers:               u8[MAX_INFLIGHT_TRANSFERS * InflightTransfer.SIZE]
    readers:             u8[MAX_READERS * OpenReader.SIZE]
    has_network:         u32            // +0x310 1 if Slot 12 HANDLE_NETWORK ChannelEnd is present
    _pad2:               u32            // +0x314
    volumes_h:           u64            // +0x318 optional /Volumes OSP v1 ChannelEnd (Slot 11)
    media_next_evict:    u32            // +0x328 round-robin eviction cursor (0..MAX_MEDIA_SLOTS-1)
    _pad_media:          u32            // +0x32C
    media_host_slots:    u8[MAX_MEDIA_SLOTS * MediaHostSlot.SIZE]
    media_paint_slots:   u8[MAX_MEDIA_SLOTS * mtypes.MediaSlot.SIZE]
    // Multi-window process state (growable WinSlot VMO; active window runs in static BSS runner/pool)
    cur_win_ch:          u64            // active window's Porygon ChannelEnd handle
    cur_win_slot:        u32            // active WinSlot index
    cur_win_id:          u32            // active monotonic win_id (>= 1)
    next_win_id:         u32            // monotonic win_id counter (starts at 1)
    open_win_count:      u32            // count of live open windows in this process
    quit_requested:      u32            // 1 when app:quit() / Global Menu Quit closes all windows
    win_table_cap:       u32            // current WinSlot capacity (starts 8, doubles on demand)
    win_table_vmo:       u64            // growable RW VmObj storing WinSlot[win_table_cap]
    win_table_va:        u64            // mapped VA of win_table_vmo
    win_table_bytes:     u64            // page-aligned mapped bytes of win_table_vmo
    font_cache_vmo:      u64            // process-wide shared FontService glyph cache VmObj (survives closing Window 0!)
    font_cache_va:       u64            // mapped VA of font_cache_vmo
end

struct PickerHostState, layout=c
    pool:                rt.SurfacePool // +0x00 backing VmObj, frame pacing, cursor, native_w/h
    win_ch:              u64            // Porygon ChannelEnd handle (0 = closed)
    entries_vmo:         u64            // lazily allocated 64 KiB RW VMO for 512 * PickerEntry
    entries_va:          u64            // mapped VA of entries_vmo
    config_serial:       u32            // latest ConfigureEvent serial for pool_present
    parent_slot:         u32            // WinSlot index of parent window
    parent_win_id:       u32            // monotonic win_id of parent window
    cb_len:              u32            // byte length of cb[] (0..63)
    cb:                  u8[64]         // Lua callback identifier
end

struct WinSlot, layout=c
    in_use:              u32
    win_id:              u32
    pending_close:       u32
    surface_id:          u32
    channel_h:           u64
    config_serial:       u32
    media_next_evict:    u32
    toast_timer_id:      u64
    arena_vmo_h:         u64
    arena_va:            u64
    pool:                rt.SurfacePool
    media_host_slots:    u8[MAX_MEDIA_SLOTS * MediaHostSlot.SIZE]
    media_paint_slots:   u8[MAX_MEDIA_SLOTS * mtypes.MediaSlot.SIZE]
    runner:              rcore.RunnerState
end

struct WorkerJobSlot, layout=c
    state:      u32                     // +0x00  0=free, 1=queued/running, 2=done (atomic acquire/release)
    ok:         u32                     // +0x04  1=success, 0=error
    job_id:     u64                     // +0x08  monotonic job id from Lua
    fuel:       u32                     // +0x10  fuel budget (clamped to [1, WORKER_MAX_FUEL])
    code_len:   u32                     // +0x14  <= WORKER_CODE_CAP
    arg_len:    u32                     // +0x18  <= WORKER_ARG_CAP
    res_len:    u32                     // +0x1C  <= WORKER_RES_CAP
    code_buf:   u8[WORKER_CODE_CAP]     // +0x20  16 KiB
    arg_buf:    u8[WORKER_ARG_CAP]      // +0x4020 64 KiB
    res_buf:    u8[WORKER_RES_CAP]      // +0x14020 64 KiB
end
assert WorkerJobSlot.SIZE == 147488

WORKER_SLOTS_BYTES = ((WORKER_MAX_INFLIGHT * WorkerJobSlot.SIZE) + 4095) & ~4095
WORKER_VMS_OFF     = WORKER_SLOTS_BYTES
WORKER_HEAPS_OFF   = WORKER_SLOTS_BYTES + 4096

struct WorkerRuntime, layout=c
    initialized:   u32                  // +0x00  0=not init, 1=ready
    num_workers:   u32                  // +0x04  1..4
    wake_pending:  u32                  // +0x08  atomic coalesced doorbell flag (0 or 1)
    _pad0:         u32                  // +0x0C
    arena_vmo_h:   u64                  // +0x10  single RW VmObj handle
    arena_va:      u64                  // +0x18  mapped RW VA
    arena_bytes:   u64                  // +0x20  exact mapped byte length
    rx_h:          u64                  // +0x28  doorbell ChannelEnd RX (bound at KEY_WORKER)
    tx_h:          u64                  // +0x30  doorbell ChannelEnd TX
end
assert WorkerRuntime.SIZE == 0x38

struct AudioRuntime, layout=c
    has_audio:       u32                // +0x00  1 if Slot 13 HANDLE_AUDIO responded to AUD_OP_GET_STATE
    stream_open:     u32                // +0x04  1 if AUD_OP_OPEN_STREAM succeeded & ring_va mapped
    stream_id:       u32                // +0x08  allocated stream ID from audio.exe
    timer_armed:     u32                // +0x0C  1 if KEY_AUDIO_TIMER is armed
    port_h:          u64                // +0x10  dedicated Port (cap 4) bound to HANDLE_AUDIO
    req_seq:         u64                // +0x18  monotonic AudReq.seq counter
    ring_vmo_h:      u64                // +0x20  moved 64 KiB PCM ring VmObj handle
    ring_va:         u64                // +0x28  mapped RW VA of ring_vmo_h
    local_write_idx: u32                // +0x30  monotonic client producer frame index
    _pad0:           u32                // +0x34
    timer_id:        u64                // +0x38  active KEY_AUDIO_TIMER req_id on rstate.port_h
    last_tick_ns:    u64                // +0x40  monotonic timestamp for headless fallback
    wav_vmo_h:       u64                // +0x48  mapped RO VmObj handle for active audio file
    wav_va:          u64                // +0x50  mapped RO VA of wav_vmo_h
    wav_map_len:     u64                // +0x58  page-aligned mapped bytes of wav_vmo_h
    wav_size:        u64                // +0x60  exact byte length of loaded audio file
    ws_vmo_h:        u64                // +0x68  lazily mapped 1 MiB RW CodecWorkspace VmObj handle (0 until first file play)
    ws_va:           u64                // +0x70  mapped RW VA of ws_vmo_h
end
assert AudioRuntime.SIZE == 0x78

// ============================================================================
// Machine-Checked Dual-Arch Contracts (100% Local Routine Coverage)
// ============================================================================

contract load_bundle_file_ro
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7168
    stack_net 0
end

contract load_bundle_dir
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7680
    stack_net 0
end

contract win_slot_ptr
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract win_ensure_cap
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract win_save_current
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract win_load_slot
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract win_switch_slot
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 192
    stack_net 0
end

contract win_find_slot_by_id
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.arg0, abi.arg1, abi.arg2, abi.ret0, abi.t0, abi.t1, flags
    stack_max 64
    stack_net 0
end

contract win_open_new
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1536
    stack_net 0
end

contract reap_closed_windows
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract flush_all_windows
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 5120
    stack_net 0
end

contract picker_close
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract picker_flush
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 4096
    stack_net 0
end

contract picker_open_from_lua
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract picker_apply_outcome
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract handle_picker_events
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2560
    stack_net 0
end

contract tick_all_window_anims
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, flags
    stack_max 512
    stack_net 0
end

contract dispatch_toast_timer
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract dispatch_app_timer
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract notify_if_apps_mutated
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract resolve_storage_target
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, flags
    stack_max 128
    stack_net 0
end

contract resolve_parent_object
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7168
    stack_net 0
end

contract os_list_dir
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7168
    stack_net 0
end

contract os_fs_mkdir
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7680
    stack_net 0
end

contract os_fs_delete
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7680
    stack_net 0
end

contract os_fs_rename
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7680
    stack_net 0
end

contract os_fs_copy
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 8192
    stack_net 0
end

contract os_fs_read
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 8192
    stack_net 0
end

contract os_fs_write
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 8192
    stack_net 0
end

contract os_fs_stat
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7680
    stack_net 0
end

contract free_media_slot
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract free_all_media_slots
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 768
    stack_net 0
end

contract scrub_dead_media_slots
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 768
    stack_net 0
end

contract find_media_slot_for_node
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract alloc_media_slot_for_node
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, flags
    stack_max 64
    stack_net 0
end

contract evict_one_media_slot
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 768
    stack_net 0
end

contract os_decode_media_raw
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2560
    stack_net 0
end

contract os_commit_media_slot
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4, abi.arg5
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 8192
    stack_net 0
end

contract os_load_media
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 10240
    stack_net 0
end

contract os_decode_peek_thumb64
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 10240
    stack_net 0
end

contract os_load_folder_peek
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 12288
    stack_net 0
end

contract os_data_request
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract os_data_reply_inline
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 6144
    stack_net 0
end

contract os_data_reply_file
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 8192
    stack_net 0
end

contract os_reader_read
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 9216
    stack_net 0
end

contract os_reader_load_media
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 10240
    stack_net 0
end

contract os_reader_close
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract handle_data_rx_event
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 9216
    stack_net 0
end

contract handle_net_http_event
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 9216
    stack_net 0
end

contract os_net_fetch
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract wrk_atomic_load_u32
    inputs    abi.arg0
    outputs   abi.ret0
    clobbers  abi.ret0
    stack_max 0
    stack_net 0
end

contract wrk_atomic_store_u32
    inputs    abi.arg0, abi.arg1
    clobbers  none
    stack_max 0
    stack_net 0
end

contract wrk_atomic_xchg_u32
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.ret0, abi.t0, abi.t1, flags
    stack_max 0
    stack_net 0
end

contract worker_lazy_init
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract worker_exec_job
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract os_worker_submit
    inputs    abi.arg0, abi.arg1
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract handle_worker_event
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract worker_shutdown_if_init
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract os_set_wallpaper
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7680
    stack_net 0
end

contract os_set_font
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1024
    stack_net 0
end

contract sync_cursor_if_changed
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 320
    stack_net 0
end

contract flush_pending_ipc
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract reload_chooser_dir
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 7680
    stack_net 0
end

contract os_user_op_rpc
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0, abi.ret1
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1024
    stack_net 0
end

contract os_lock_session
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract host_dispatch
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile, abi.syscall_clobbers, flags
    stack_max 16384
    stack_net 0
end

contract register_kahlua_bindings
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract eval_kahlua_checked
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract dispatch_kahlua_callback
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract arm_toast_timer_if_needed
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract arm_app_timer_if_needed
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 128
    stack_net 0
end

contract arm_anim_timer_if_needed
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract flush_ui_updates
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract handle_porygon_event
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 9216
    stack_net 0
end

contract drain_settings_channel
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 4096
    stack_net 0
end

contract audio_rpc
    inputs    abi.arg0, abi.arg1, abi.arg2, abi.arg3, abi.arg4
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1024
    stack_net 0
end

contract audio_probe_startup
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1536
    stack_net 0
end

contract audio_cancel_timer
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract audio_arm_timer
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract audio_open_stream_if_needed
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1536
    stack_net 0
end

contract audio_close_stream
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 1536
    stack_net 0
end

contract audio_free_wav_vmo
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 512
    stack_net 0
end

contract audio_fill_ring
    inputs    abi.arg0, abi.arg1
    outputs   none
    clobbers  abi.volatile, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

contract audio_ensure_workspace
    inputs    none
    outputs   abi.ret0
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 256
    stack_net 0
end

contract audio_play_file_path
    inputs    abi.arg0, abi.arg1, abi.arg2
    outputs   abi.ret0
    clobbers  abi.volatile, abi.syscall_clobbers, flags
    stack_max 8192
    stack_net 0
end

contract dispatch_audio_timer
    inputs    abi.arg0
    outputs   none
    clobbers  abi.volatile, abi.syscall_clobbers, flags
    stack_max 2560
    stack_net 0
end

contract audio_shutdown
    inputs    none
    outputs   none
    clobbers  abi.volatile_gp, abi.syscall_clobbers, flags
    stack_max 2048
    stack_net 0
end

// ============================================================================
// Read-Only Data (1:1 elementary system.css embedded ONCE — zero duplication!)
// ============================================================================

region rodata, alloc, align=16
    // Keep std/audio rodata at the start of SEG_RO so acodecs.text at end of SEG_RX stays well within AArch64 +/-1 MiB adr!
    emit acodecs.rodata

    sys_css_start:
        incbin "user/lib/milotic/styles/system.css"
    sys_css_end:

    sdk_ui_lua_start:
        incbin "user/lib/milotic/kahlua/sdk_ui.lua"
    sdk_ui_lua_end:

    sdk_lua_start:
        incbin "user/milotic/sdk.lua"
    sdk_lua_end:

    // Kahlua host native names
    str_ui_set_text:       byte "ui_set_text"
    str_ui_set_value:      byte "ui_set_value"
    str_ui_set_checked:    byte "ui_set_checked"
    str_ui_add_class:      byte "ui_add_class"
    str_ui_remove_class:   byte "ui_remove_class"
    str_ui_set_active:     byte "ui_set_active"
    str_ui_show_toast:     byte "ui_show_toast"
    str_ui_set_appearance: byte "ui_set_appearance"
    str_ui_sys_info:        byte "ui_sys_info"
    str_ui_list_dir:        byte "ui_list_dir"
    str_ui_close:           byte "ui_close"
    str_ui_clear:           byte "ui_clear"
    str_ui_add:             byte "ui_add"
    str_ui_set_icon:        byte "ui_set_icon"
    str_ui_set_disabled:    byte "ui_set_disabled"
    str_ui_set_tooltip:     byte "ui_set_tooltip"
    str_ui_show_menu:       byte "ui_show_menu"
    str_ui_show_dialog:     byte "ui_show_dialog"
    str_ui_clipboard_copy:  byte "ui_clipboard_copy"
    str_ui_clipboard_paste: byte "ui_clipboard_paste"
    str_ui_launch_app:      byte "ui_launch_app"
    str_ui_notify:          byte "ui_notify"
    str_ui_set_prefs:       byte "ui_set_prefs"
    str_ui_set_keymap:      byte "ui_set_keymap"
    str_ui_get_keymap:      byte "ui_get_keymap"
    str_fs_mkdir:           byte "fs_mkdir"
    str_fs_rename:          byte "fs_rename"
    str_fs_delete:          byte "fs_delete"
    str_fs_copy:            byte "fs_copy"
    str_fs_volume_info:       byte "fs_volume_info"
    str_ui_show_file_chooser: byte "ui_show_file_chooser"
    str_ui_focus:             byte "ui_focus"
    str_ui_scroll_to:         byte "ui_scroll_to"
    str_ui_load_media:        byte "ui_load_media"
    str_ui_set_media_fit:     byte "ui_set_media_fit"
    str_ui_set_media_tilt:    byte "ui_set_media_tilt"
    str_ui_load_folder_peek:  byte "ui_load_folder_peek"
    str_ui_text_insert:       byte "ui_text_insert"
    str_ui_text_wrap:         byte "ui_text_wrap"
    str_ui_text_backspace:    byte "ui_text_backspace"
    str_ui_set_window_size:   byte "ui_set_window_size"
    str_ui_set_wallpaper:     byte "ui_set_wallpaper"
    str_ui_set_font:          byte "ui_set_font"
    str_ui_font_info:         byte "ui_font_info"
    str_ui_set_graph:         byte "ui_set_graph"
    str_ui_set_preview:       byte "ui_set_preview"
    str_ui_set_interval:      byte "ui_set_interval"
    str_ui_sys_telemetry:     byte "ui_sys_telemetry"
    str_ui_proc_list:         byte "ui_proc_list"
    str_ui_show_popover:      byte "ui_show_popover"
    str_ui_hide_popover:      byte "ui_hide_popover"
    str_ui_is_popover_open:   byte "ui_is_popover_open"
    str_ui_set_class:         byte "ui_set_class"
    str_ui_set_header_scheme: byte "ui_set_header_scheme"
    str_ui_set_node_stripes:  byte "ui_set_node_stripes"
    str_ui_launch_args:       byte "ui_launch_args"
    str_fs_read:              byte "fs_read"
    str_fs_write:             byte "fs_write"
    str_fs_stat:              byte "fs_stat"
    str_data_offer:           byte "__data_offer"
    str_drag_legacy:          byte "__drag_legacy"
    str_data_request:         byte "__data_request"
    str_data_reply_inline:    byte "__data_reply_inline"
    str_data_reply_file:      byte "__data_reply_file"
    str_reader_read:          byte "__reader_read"
    str_reader_load_media:    byte "__reader_load_media"
    str_reader_close:         byte "__reader_close"
    str_user_op:              byte "__user_op"
    str_ui_lock_session:      byte "ui_lock_session"
    str_ui_net_fetch:         byte "ui_net_fetch"
    str_ui_worker_cores:      byte "ui_worker_cores"
    str_ui_worker_submit:     byte "ui_worker_submit"
    str_wrk_code:             byte "_code"
    str_wrk_arg:              byte "_arg"
    str_wrk_res:              byte "_res"
    str_wrk_id:               byte "_wrk_id"
    str_wrk_ok:               byte "_wrk_ok"
    str_wrk_res_g:            byte "_wrk_res"
    str_wrk_cb:               byte "_sdk_on_worker_done()"
    str_wrk_cb_end:
    str_wrk_err_init:         byte "worker vm init failed"
    str_wrk_err_ovf:          byte "worker result exceeds 64 KiB limit"
    str_wrk_err_fuel:         byte "worker fuel exceeded"
    str_wrk_err_fail:         byte "worker execution failed"
    str_worker_boot:
        byte "local function _e(v,o,d,s)", 10
        byte "local t=type(v)", 10
        byte "if v==nil then o[#o+1]=string.char(0)", 10
        byte "elseif t=='boolean' then o[#o+1]=string.char(v and 2 or 1)", 10
        byte "elseif t=='number' then o[#o+1]=math.type(v)=='integer' and string.pack('<Bi8',3,v) or string.pack('<Bd',4,v)", 10
        byte "elseif t=='string' then o[#o+1]=string.pack('<Bs4',5,v)", 10
        byte "elseif t=='table' then", 10
        byte "if d>32 then error('workers: table nesting exceeds 32') end", 10
        byte "if s[v] then error('workers: cyclic table cannot be transferred') end", 10
        byte "s[v]=true;o[#o+1]=string.char(6)", 10
        byte "for k,val in pairs(v) do _e(k,o,d+1,s);_e(val,o,d+1,s) end", 10
        byte "s[v]=nil;o[#o+1]=string.char(7)", 10
        byte "else error('workers: unsupported return type: '..t) end", 10
        byte "end", 10
        byte "local function _d(s,p,d)", 10
        byte "if d>32 then error('workers: table nesting exceeds 32') end", 10
        byte "if p>#s then return nil,p end", 10
        byte "local g=string.byte(s,p);p=p+1", 10
        byte "if g==0 then return nil,p", 10
        byte "elseif g==1 then return false,p", 10
        byte "elseif g==2 then return true,p", 10
        byte "elseif g==3 then return string.unpack('<i8',s,p)", 10
        byte "elseif g==4 then return string.unpack('<d',s,p)", 10
        byte "elseif g==5 then return string.unpack('<s4',s,p)", 10
        byte "elseif g==6 then", 10
        byte "local t={}", 10
        byte "while p<=#s do", 10
        byte "if string.byte(s,p)==7 then return t,p+1 end", 10
        byte "local k,v;k,p=_d(s,p,d+1);v,p=_d(s,p,d+1)", 10
        byte "if k~=nil then t[k]=v end", 10
        byte "end", 10
        byte "error('workers: truncated table')", 10
        byte "else error('workers: invalid wire tag') end", 10
        byte "end", 10
        byte "arg=nil", 10
        byte "if type(_arg)=='string' and #_arg>0 then arg=_d(_arg,1,0) end", 10
        byte "local f,e=load('return '.._code)", 10
        byte "local r", 10
        byte "if f then", 10
        byte "local v=f(arg)", 10
        byte "if type(v)=='function' then r=v(arg) else r=v end", 10
        byte "else", 10
        byte "f,e=load(_code)", 10
        byte "if not f then error(e) end", 10
        byte "r=f(arg)", 10
        byte "end", 10
        byte "local o={};_e(r,o,0,{});_res=table.concat(o)", 10
    str_worker_boot_end:
    str_http_m:               byte "_http_m"
    str_http_h:               byte "_http_h"
    str_http_b:               byte "_http_b"
    str_http_cb:              byte "_sdk_on_http_raw(_http_m,_http_h,_http_b);_http_m=nil;_http_h=nil;_http_b=nil"
    str_http_cb_end:
    str_sdk_xfer_data:        byte "__sdk_xfer_data"
    str_app_toml:             byte "app.toml"
    str_icon_vex:             byte "icon.vex"
    str_volumes:              byte "Volumes"
    str_win_open:             byte "__win_open"
    str_win_select:           byte "__win_select"
    str_win_close:            byte "__win_close"
    str_win_state:            byte "__win_state"
    str_win_list:             byte "__win_list"
    str_win_active:           byte "__win_active"
    str_app_quit:             byte "__app_quit"
    str_app_info:             byte "__app_info"
    str_win_set_menu:         byte "__win_set_menu"
    str_edit_action:          byte "__edit_action"
    str_win_bundle_view:      byte "__win_bundle_view"
    str_init_default_menu:    byte "if __sdk_init_default_menu then __sdk_init_default_menu() end"
    str_init_default_menu_end:
    str_picker_appid:         byte "ruby.picker"
    str_audio_play_synth:     byte "audio_play_synth"
    str_audio_play_file:      byte "audio_play_file"
    str_audio_play_wav:       byte "audio_play_wav"
    str_audio_pause:          byte "audio_pause"
    str_audio_resume:         byte "audio_resume"
    str_audio_stop:           byte "audio_stop"
    str_audio_seek:           byte "audio_seek"
    str_audio_set_volume:     byte "audio_set_volume"
    str_audio_status:         byte "audio_status"

    align 8
    emit deflate.rodata
    emit codec.rodata
    emit png.rodata
    emit math.rodata
    emit color.rodata
    emit vec.rodata
    emit mtypes.rodata
    emit msink.rodata
    emit muiml.rodata
    emit mcss.rodata
    emit mlay.rodata
    emit mprev.rodata
    emit mren.rodata
    emit milotic.rodata
    emit mbridge.rodata
    emit aeng.rodata
    emit rcore.rodata
    emit klua.rodata
    emit pui.rodata
    emit fpick.rodata
end

// ============================================================================
// Compact Per-Process BSS (< 24 KiB)
// ============================================================================

region bss, write, nobits, align=16
    rstate:       reserve u8[RuntimeState.SIZE]
    pstate:       reserve u8[PickerHostState.SIZE]
    picker_state: reserve u8[fpick.FilePickerState.SIZE]
    wstate:       reserve u8[WorkerRuntime.SIZE]
    astate:       reserve u8[AudioRuntime.SIZE]
    audio_eng:    reserve u8[aeng.AudioEngine.SIZE]
    worker_pool:  reserve u8[workers.WorkerPool.SIZE]
    runner:       reserve u8[rcore.RunnerState.SIZE]
    bfiles:       reserve u8[rcore.BundleFiles.SIZE]
    font_svc:     reserve u8[font.Service.SIZE]
    open_req:     reserve u8[proto.OpenRequest.SIZE]
    ev_rx_buf:    reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    http_buf:     reserve u8[ipc.CHAN_MAX_MSG_BYTES]
    rx_handle:    reserve u64[1]
    port_evs:     reserve u8[8 * ipc.PortEvent.SIZE]
    kahlua_vm:    reserve u8[klua.KAHLUA_VM_SIZE]
    kahlua_out:   reserve u8[KAHLUA_OUT_CAP]
    cb_buf:       reserve u8[CALLBACK_BUF_CAP]
    dir_path_buf:  reserve u8[1024]
    dir_path_buf2: reserve u8[1024]
    dir_list_buf:  reserve u8[3840]
    telem_sys_buf:  reserve u8[devt.SysTelemetry.SIZE]
    telem_cpu_buf:  reserve u8[TELEM_CPUS_CAP * devt.CpuTelemetry.SIZE]
    telem_proc_buf: reserve u8[devt.TELEM_MAX_PROCS * devt.ProcTelemetry.SIZE]
    // Multi-window & Global Menu ("GMNU" v1) scratch
    win_open_spec:  reserve u8[rcore.WinOpenSpec.SIZE]
    win_ids_tmp:    reserve u32[128]
    gmenu_builder:  reserve u8[gmenu.MenuBuilder.SIZE]
    gmenu_sec_buf:  reserve u8[GMENU_SEC_CAP * proto.GlobalMenuSection.SIZE]
    gmenu_item_buf: reserve u8[GMENU_ITEM_CAP * proto.GlobalMenuItem.SIZE]
    gmenu_str_buf:  reserve u8[GMENU_STR_CAP]
    gmenu_out_buf:  reserve u8[proto.GLOBAL_MENU_MAX_BYTES]
end

// ============================================================================
// Executable Code
// ============================================================================

region text, exec, align=16

    // ========================================================================
    // Multi-Window Process Runtime (Dynamic Growable WinSlot Table + Context Switch)
    // ========================================================================

    // win_slot_ptr(slot_idx) -> *WinSlot (0 if out of range or table not allocated)
    align 4
    win_slot_ptr:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            addr @t0, rstate
            t1:32 = mem32[t0 + RuntimeState.win_table_cap]
            if a0 >=u t1 then
                r0 = 0
                ret
            end
            r0 = mem64[t0 + RuntimeState.win_table_va]
            if r0 == 0 then
                ret
            end
            movi @t1, WinSlot.SIZE
            t0 := a0
            t0 *= t1
            r0 += t0
            ret
        end

    // win_ensure_cap(min_cap) -> 1 ok, 0 OOM (grows WinSlot VmObj by doubling on demand; zero artificial cap!)
    align 4
    win_ensure_cap:
        do
            let want @ abi.s0, new_cap @ abi.s1, new_bytes @ abi.s2, new_vmo @ abi.s3, new_va @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            addr @t0, rstate
            t1:32 = mem32[t0 + RuntimeState.win_table_cap]
            if a0 <=u t1 then
                r0 = 1
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                want := a0
                new_cap := t1
                if new_cap == 0 then
                    new_cap = WIN_INIT_CAP
                end
                while new_cap <u want do
                    new_cap <<= 1
                end
                movi @t0, WinSlot.SIZE
                new_bytes := new_cap
                new_bytes *= t0
                new_bytes += 4095
                new_bytes &= ~4095

                a0 := new_bytes
                invoke rt.alloc_rw_vmo
                if r0 == 0 then
                    r0 = 0
                    goto .wec_done
                end
                new_va := r0
                new_vmo := r1

                // Copy existing WinSlots & free old table VmObj
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.win_table_va]
                a2:32 = mem32[t0 + RuntimeState.win_table_cap]
                if a1 ~= 0 then
                    if a2 >u 0 then
                        movi @t1, WinSlot.SIZE
                        a2 *= t1
                        a0 := new_va
                        invoke mem.copy
                    end
                    addr @t0, rstate
                    a0 = mem64[t0 + RuntimeState.win_table_vmo]
                    a1 = mem64[t0 + RuntimeState.win_table_va]
                    a2 = mem64[t0 + RuntimeState.win_table_bytes]
                    invoke rt.free_vmo
                end

                addr @t0, rstate
                mem64[t0 + RuntimeState.win_table_vmo] = new_vmo
                mem64[t0 + RuntimeState.win_table_va] = new_va
                mem64[t0 + RuntimeState.win_table_bytes] = new_bytes
                mem32[t0 + RuntimeState.win_table_cap] = new_cap:32
                r0 = 1
            .wec_done:
            end
            ret
        end

    // win_save_current() — snapshots active BSS (rstate.pool, runner, media_slots, etc.) into WinSlot[cur_win_slot]
    align 4
    win_save_current:
        do
            let slotp @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                addr @t0, rstate
                a0:32 = mem32[t0 + RuntimeState.cur_win_slot]
                invoke win_slot_ptr
                if r0 == 0 then
                    goto .wsc_done
                end
                slotp := r0
                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.cur_win_ch]
                mem64[slotp + WinSlot.channel_h] = t1
                t1:32 = mem32[t0 + RuntimeState.config_serial]
                mem32[slotp + WinSlot.config_serial] = t1:32
                t1:32 = mem32[t0 + RuntimeState.media_next_evict]
                mem32[slotp + WinSlot.media_next_evict] = t1:32
                t1 = mem64[t0 + RuntimeState.toast_timer_id]
                mem64[slotp + WinSlot.toast_timer_id] = t1
                t1 = mem64[t0 + RuntimeState.arena_vmo_h]
                mem64[slotp + WinSlot.arena_vmo_h] = t1
                t1 = mem64[t0 + RuntimeState.arena_va]
                mem64[slotp + WinSlot.arena_va] = t1

                a0 := slotp
                a0 += WinSlot.pool
                addr @a1, rstate
                a1 += RuntimeState.pool
                movi @a2, rt.SurfacePool.SIZE
                invoke mem.copy

                a0 := slotp
                a0 += WinSlot.media_host_slots
                addr @a1, rstate
                a1 += RuntimeState.media_host_slots
                movi @a2, MAX_MEDIA_SLOTS * MediaHostSlot.SIZE
                invoke mem.copy

                a0 := slotp
                a0 += WinSlot.media_paint_slots
                addr @a1, rstate
                a1 += RuntimeState.media_paint_slots
                movi @a2, MAX_MEDIA_SLOTS * mtypes.MediaSlot.SIZE
                invoke mem.copy

                a0 := slotp
                a0 += WinSlot.runner
                addr @a1, runner
                movi @a2, rcore.RunnerState.SIZE
                invoke mem.copy
            .wsc_done:
            end
            ret
        end

    // win_load_slot(slot_idx) — restores WinSlot[slot_idx] into active BSS runner/pool
    align 4
    win_load_slot:
        do
            let sidx @ abi.s0, slotp @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                sidx := a0
                invoke win_slot_ptr
                if r0 == 0 then
                    goto .wls_done
                end
                slotp := r0
                addr @t0, rstate
                mem32[t0 + RuntimeState.cur_win_slot] = sidx:32
                t1:32 = mem32[slotp + WinSlot.win_id]
                mem32[t0 + RuntimeState.cur_win_id] = t1:32
                t1 = mem64[slotp + WinSlot.channel_h]
                mem64[t0 + RuntimeState.cur_win_ch] = t1
                t1:32 = mem32[slotp + WinSlot.config_serial]
                mem32[t0 + RuntimeState.config_serial] = t1:32
                t1:32 = mem32[slotp + WinSlot.media_next_evict]
                mem32[t0 + RuntimeState.media_next_evict] = t1:32
                t1 = mem64[slotp + WinSlot.toast_timer_id]
                mem64[t0 + RuntimeState.toast_timer_id] = t1
                t1 = mem64[slotp + WinSlot.arena_vmo_h]
                mem64[t0 + RuntimeState.arena_vmo_h] = t1
                t1 = mem64[slotp + WinSlot.arena_va]
                mem64[t0 + RuntimeState.arena_va] = t1

                addr @a0, rstate
                a0 += RuntimeState.pool
                a1 := slotp
                a1 += WinSlot.pool
                movi @a2, rt.SurfacePool.SIZE
                invoke mem.copy

                addr @a0, rstate
                a0 += RuntimeState.media_host_slots
                a1 := slotp
                a1 += WinSlot.media_host_slots
                movi @a2, MAX_MEDIA_SLOTS * MediaHostSlot.SIZE
                invoke mem.copy

                addr @a0, rstate
                a0 += RuntimeState.media_paint_slots
                a1 := slotp
                a1 += WinSlot.media_paint_slots
                movi @a2, MAX_MEDIA_SLOTS * mtypes.MediaSlot.SIZE
                invoke mem.copy

                addr @a0, runner
                a1 := slotp
                a1 += WinSlot.runner
                movi @a2, rcore.RunnerState.SIZE
                invoke mem.copy
            .wls_done:
            end
            ret
        end

    // win_switch_slot(target_slot) -> ret0 = previous slot index (O(1) no-op if already active!)
    align 4
    win_switch_slot:
        do
            let target @ abi.s0, prev @ abi.s1
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0
            addr @t0, rstate
            r0:32 = mem32[t0 + RuntimeState.cur_win_slot]
            if r0:32 == a0:32 then
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, align 16
                target := a0
                prev := r0
                invoke win_save_current
                a0 := target
                invoke win_load_slot
                r0 := prev
            end
            ret
        end

    // win_find_slot_by_id(win_id) -> ret0 = slot_idx (>= 0) or -1
    align 4
    win_find_slot_by_id:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                movi @r0, -1
                ret
            end
            addr @t0, rstate
            a1:32 = mem32[t0 + RuntimeState.win_table_cap]
            a2 = mem64[t0 + RuntimeState.win_table_va]
            if a2 == 0 then
                movi @r0, -1
                ret
            end
            t0 = 0
            while t0 <u a1 do
                t1:32 = mem32[a2 + WinSlot.in_use]
                if t1:32 ~= 0 then
                    t1:32 = mem32[a2 + WinSlot.pending_close]
                    if t1:32 == 0 then
                        t1:32 = mem32[a2 + WinSlot.win_id]
                        if t1:32 == a0:32 then
                            movi @t1, WinSlot.runner + rcore.RunnerState.should_exit
                            t1:32 = mem32[a2 + t1]
                            if t1:32 == 0 then
                                addr @t1, rstate
                                t1:32 = mem32[t1 + RuntimeState.cur_win_slot]
                                if t0:32 == t1:32 then
                                    addr @t1, runner
                                    t1:32 = mem32[t1 + rcore.RunnerState.should_exit]
                                    if t1:32 ~= 0 then
                                        movi @r0, -1
                                        ret
                                    end
                                end
                                r0 := t0
                                ret
                            end
                        end
                    end
                end
                movi @t1, WinSlot.SIZE
                a2 += t1
                t0 += 1
            end
            movi @r0, -1
            ret
        end

    // win_open_new(spec_ptr) -> ret0 = new win_id (0 on fail)
    // Creates a brand-new OS window in this same process via MSG_CREATE_WINDOW with full Milotic capability!
    align 4
    win_open_new:
        do
            let specp @ abi.s0, prev_slot @ abi.s1, new_slot @ abi.s2, new_ch @ abi.s3, new_wid @ abi.s4, parent_sid @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(arena_h: u64, arena_v: u64, base_theme: u32, base_accent: u32, base_scale: u32, base_rm: u32, base_ts: u32), align 16
                specp := a0
                new_ch = 0
                new_wid = 0
                parent_sid = 0
                t0 = 0
                mem64[stack + frame.arena_h] = t0
                mem64[stack + frame.arena_v] = t0

                // Snapshot current active window & capture its appearance defaults
                invoke win_save_current
                addr @t0, rstate
                prev_slot:32 = mem32[t0 + RuntimeState.cur_win_slot]
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.theme]
                addr_stack @a0, frame.base_theme
                mem32[a0] = t1:32
                t1:32 = mem32[t0 + rcore.RunnerState.accent]
                addr_stack @a0, frame.base_accent
                mem32[a0] = t1:32
                t1:32 = mem32[t0 + rcore.RunnerState.scale_q16]
                addr_stack @a0, frame.base_scale
                mem32[a0] = t1:32
                t1:32 = mem32[t0 + rcore.RunnerState.live_reduce_motion]
                addr_stack @a0, frame.base_rm
                mem32[a0] = t1:32
                t1:32 = mem32[t0 + rcore.RunnerState.live_text_scale]
                addr_stack @a0, frame.base_ts
                mem32[a0] = t1:32

                // Resolve optional parent_win_id -> parent Porygon surface_id (for ROLE_DIALOG)
                a0:32 = mem32[specp + rcore.WinOpenSpec.parent_win_id]
                if a0:32 ~= 0 then
                    invoke win_find_slot_by_id
                    if r0 >=s 0 then
                        a0 := r0
                        invoke win_slot_ptr
                        if r0 ~= 0 then
                            parent_sid:32 = mem32[r0 + WinSlot.surface_id]
                        end
                    end
                end

                // Find free WinSlot (growing WinSlot table dynamically if full!)
                addr @t0, rstate
                a1:32 = mem32[t0 + RuntimeState.win_table_cap]
                new_slot = 0
                while new_slot <u a1 do
                    a0 := new_slot
                    invoke win_slot_ptr
                    t1:32 = mem32[r0 + WinSlot.in_use]
                    if t1:32 == 0 then
                        break
                    end
                    new_slot += 1
                end
                if new_slot >=u a1 then
                    a0 := a1
                    a0 += 1
                    invoke win_ensure_cap
                    if r0 == 0 then
                        goto .won_fail
                    end
                end

                // Create new Porygon window ChannelEnd via MSG_CREATE_WINDOW on current live channel
                addr @t0, rstate
                a0 = mem64[t0 + RuntimeState.cur_win_ch]
                invoke window.create_window
                if r1 ~= err.OK then
                    goto .won_fail
                end
                if r0 == 0 then
                    goto .won_fail
                end
                new_ch := r0

                // Bind new window ChannelEnd onto process master Port at KEY_WINDOW_BASE + new_slot
                a0 = sc.SYS_PORT_BIND
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                a2 := new_ch
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 := new_slot
                movi @t0, KEY_WINDOW_BASE
                    a4 += t0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .won_fail
                end

                // Allocate fresh 2.50 MiB demand-paged Milotic arena VmObj for this window
                movi @a0, rcore.ARENA_TOTAL_BYTES
                invoke rt.alloc_rw_vmo
                if r0 == 0 then
                    goto .won_fail
                end
                mem64[stack + frame.arena_v] = r0
                mem64[stack + frame.arena_h] = r1

                // Initialize new window inside active BSS (prev_slot already safely saved!)
                addr @t0, rstate
                mem32[t0 + RuntimeState.cur_win_slot] = new_slot:32
                a0:32 = mem32[t0 + RuntimeState.next_win_id]
                new_wid := a0
                a0 += 1
                mem32[t0 + RuntimeState.next_win_id] = a0:32
                mem32[t0 + RuntimeState.cur_win_id] = new_wid:32
                mem64[t0 + RuntimeState.cur_win_ch] = new_ch
                t1 = 0
                mem32[t0 + RuntimeState.config_serial] = t1:32
                mem64[t0 + RuntimeState.toast_timer_id] = t1
                mem32[t0 + RuntimeState.media_next_evict] = t1:32
                a0 = mem64[stack + frame.arena_h]
                mem64[t0 + RuntimeState.arena_vmo_h] = a0
                a0 = mem64[stack + frame.arena_v]
                mem64[t0 + RuntimeState.arena_va] = a0

                addr @a0, rstate
                a0 += RuntimeState.pool
                movi @a1, rt.SurfacePool.SIZE
                invoke mem.zero
                addr @a0, rstate
                a0 += RuntimeState.media_host_slots
                movi @a1, MAX_MEDIA_SLOTS * MediaHostSlot.SIZE
                invoke mem.zero
                addr @a0, rstate
                a0 += RuntimeState.media_paint_slots
                movi @a1, MAX_MEDIA_SLOTS * mtypes.MediaSlot.SIZE
                invoke mem.zero

                addr @a0, runner
                a1 = mem64[stack + frame.arena_v]
                movi @a2, typ.SYSPAGE_VA
                addr @t0, rstate
                a3:32 = mem32[t0 + RuntimeState.extra_kind]
                invoke rcore.init

                // Inherit current desktop appearance/scale/prefs
                addr @t0, runner
                addr_stack @a0, frame.base_theme
                a0:32 = mem32[a0]
                mem32[t0 + rcore.RunnerState.theme] = a0:32
                addr_stack @a0, frame.base_accent
                a0:32 = mem32[a0]
                mem32[t0 + rcore.RunnerState.accent] = a0:32
                addr_stack @a0, frame.base_scale
                a0:32 = mem32[a0]
                mem32[t0 + rcore.RunnerState.scale_q16] = a0:32
                addr_stack @a0, frame.base_rm
                a0:32 = mem32[a0]
                mem32[t0 + rcore.RunnerState.live_reduce_motion] = a0:32
                addr_stack @a0, frame.base_ts
                a0:32 = mem32[a0]
                mem32[t0 + rcore.RunnerState.live_text_scale] = a0:32

                // Load UIML + system.css + bundle style.css + optional extra CSS
                addr @a0, runner
                addr @a1, bfiles
                a2 = mem64[specp + rcore.WinOpenSpec.uiml_ptr]
                a3 = mem64[specp + rcore.WinOpenSpec.uiml_len]
                addr @a4, sys_css_start
                addr @a5, sys_css_end
                a5 -= a4
                invoke rcore.load_document_custom
                if r0 ~= mtypes.OK then
                    goto .won_fail_restore
                end

                a1 = mem64[specp + rcore.WinOpenSpec.css_ptr]
                a2 = mem64[specp + rcore.WinOpenSpec.css_len]
                if a1 ~= 0 then
                    if a2 ~= 0 then
                        addr @a0, runner
                        invoke rcore.append_extra_css
                    end
                end

                // Build OpenRequest + apply spec overrides + send MSG_OPEN
                addr @a0, runner
                addr @a1, bfiles
                addr @a2, open_req
                invoke rcore.build_open_request

                a0 := specp
                a1 := parent_sid
                addr @a2, open_req
                invoke rcore.apply_win_open_spec

                a0 := new_ch
                addr @a1, open_req
                invoke window.open

                // Commit WinSlot[new_slot] metadata & save it, then restore prev_slot
                a0 := new_slot
                invoke win_slot_ptr
                t1 = 1
                mem32[r0 + WinSlot.in_use] = t1:32
                mem32[r0 + WinSlot.win_id] = new_wid:32
                t1 = 0
                mem32[r0 + WinSlot.pending_close] = t1:32
                mem32[r0 + WinSlot.surface_id] = t1:32
                invoke win_save_current

                addr @t0, rstate
                t1:32 = mem32[t0 + RuntimeState.open_win_count]
                t1 += 1
                mem32[t0 + RuntimeState.open_win_count] = t1:32

                a0 := prev_slot
                invoke win_load_slot
                r0 := new_wid
                goto .won_done

            .won_fail_restore:
                a0 := prev_slot
                invoke win_load_slot
            .won_fail:
                a0 = mem64[stack + frame.arena_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.arena_v]
                    movi @a2, rcore.ARENA_TOTAL_BYTES
                    invoke rt.free_vmo
                end
                if new_ch ~= 0 then
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.port_h]
                    a2 := new_ch
                    a3 = 0
                    a4 := new_slot
                    movi @t0, KEY_WINDOW_BASE
                    a4 += t0
                    a5 = ipc.PORT_BIND_UNBIND
                    invoke usys.u_syscall5
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := new_ch
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                r0 = 0
            .won_done:
            end
            ret
        end

    // reap_closed_windows() — deferred UAF-safe teardown of closed WinSlots (runs outside Lua callbacks!)
    align 4
    reap_closed_windows:
        do
            let s @ abi.s0, cap @ abi.s1, slotp @ abi.s2, closed_wid @ abi.s3, quit_all @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                invoke win_save_current
                addr @t0, rstate
                cap:32 = mem32[t0 + RuntimeState.win_table_cap]
                quit_all:32 = mem32[t0 + RuntimeState.quit_requested]

                s = 0
                while s <u cap do
                    a0 := s
                    invoke win_slot_ptr
                    slotp := r0
                    if slotp ~= 0 then
                        t0:32 = mem32[slotp + WinSlot.in_use]
                        if t0:32 ~= 0 then
                            t0:32 = mem32[slotp + WinSlot.pending_close]
                            movi @t1, WinSlot.runner + rcore.RunnerState.should_exit
                            t1 += slotp
                            t1:32 = mem32[t1]
                            t0 |= t1
                            t0 |= quit_all
                            if t0:32 ~= 0 then
                                closed_wid:32 = mem32[slotp + WinSlot.win_id]
                                // If this window owns the open OS-native file picker dialog, close picker cleanly
                                addr @t0, pstate
                                t1 = mem64[t0 + PickerHostState.win_ch]
                                if t1 ~= 0 then
                                    if quit_all:32 ~= 0 then
                                        invoke picker_close
                                    else
                                        t1:32 = mem32[t0 + PickerHostState.parent_win_id]
                                        if t1:32 == closed_wid:32 then
                                            invoke picker_close
                                        end
                                    end
                                end
                                a0 := s
                                invoke win_load_slot

                                // Free media slots, send MSG_CLOSE, unbind & close channel, free SurfacePool & arena
                                invoke free_all_media_slots
                                addr @t0, rstate
                                a0 = mem64[t0 + RuntimeState.cur_win_ch]
                                if a0 ~= 0 then
                                    invoke window.close
                                    a0 = sc.SYS_PORT_BIND
                                    addr @t0, rstate
                                    a1 = mem64[t0 + RuntimeState.port_h]
                                    a2 = mem64[t0 + RuntimeState.cur_win_ch]
                                    a3 = 0
                                    a4 := s
                                    movi @t0, KEY_WINDOW_BASE
                    a4 += t0
                                    a5 = ipc.PORT_BIND_UNBIND
                                    invoke usys.u_syscall5
                                    a0 = sc.SYS_HANDLE_CLOSE
                                    addr @t0, rstate
                                    a1 = mem64[t0 + RuntimeState.cur_win_ch]
                                    a2 = 0
                                    a3 = 0
                                    a4 = 0
                                    a5 = 0
                                    invoke usys.u_syscall5
                                end

                                // Cancel any armed per-window toast timer before releasing slot resources
                                addr @t0, rstate
                                a2 = mem64[t0 + RuntimeState.toast_timer_id]
                                if a2 ~= 0 then
                                    t1 = 0
                                    mem64[t0 + RuntimeState.toast_timer_id] = t1
                                    a1 = mem64[t0 + RuntimeState.port_h]
                                    a0 = sc.SYS_PORT_CANCEL
                                    a3 = 0
                                    a4 = 0
                                    a5 = 0
                                    invoke usys.u_syscall5
                                end

                                addr @t0, rstate
                                a0 = mem64[t0 + RuntimeState.pool + rt.SurfacePool.vmo_h]
                                a1 = mem64[t0 + RuntimeState.pool + rt.SurfacePool.vmo_va]
                                a2 = mem64[t0 + RuntimeState.pool + rt.SurfacePool.vmo_bytes]
                                invoke rt.free_vmo
                                addr @a0, rstate
                                invoke rt.retire_old_pool

                                addr @t0, rstate
                                a0 = mem64[t0 + RuntimeState.arena_vmo_h]
                                a1 = mem64[t0 + RuntimeState.arena_va]
                                movi @a2, rcore.ARENA_TOTAL_BYTES
                                invoke rt.free_vmo

                                // Zero WinSlot[s] metadata & decrement open_win_count
                                a0 := s
                                invoke win_slot_ptr
                                slotp := r0
                                t1 = 0
                                mem32[slotp + WinSlot.in_use] = t1:32
                                mem32[slotp + WinSlot.pending_close] = t1:32
                                mem32[slotp + WinSlot.win_id] = t1:32
                                mem32[slotp + WinSlot.surface_id] = t1:32
                                mem64[slotp + WinSlot.channel_h] = t1
                                mem64[slotp + WinSlot.arena_vmo_h] = t1
                                mem64[slotp + WinSlot.arena_va] = t1

                                addr @t0, rstate
                                t1:32 = mem32[t0 + RuntimeState.open_win_count]
                                if t1:32 >u 0 then
                                    t1 -= 1
                                    mem32[t0 + RuntimeState.open_win_count] = t1:32
                                end

                                // Switch active slot to any remaining LIVE window before invoking on_win_closed!
                                // Guard against UAF when multiple windows close in the same tick:
                                // only invoke callback + win_save_current if a live non-exiting slot was loaded.
                                if t1:32 >u 0 then
                                    if quit_all:32 == 0 then
                                        a2 = 0                  // found_live = 0
                                        a1 = 0
                                        while a1 <u cap do
                                            a0 := a1
                                            invoke win_slot_ptr
                                            t0:32 = mem32[r0 + WinSlot.in_use]
                                            if t0:32 ~= 0 then
                                                t0:32 = mem32[r0 + WinSlot.pending_close]
                                                if t0:32 == 0 then
                                                    movi @t1, WinSlot.runner + rcore.RunnerState.should_exit
                                                    t0:32 = mem32[r0 + t1]
                                                    if t0:32 == 0 then
                                                        a0 := a1
                                                        invoke win_load_slot
                                                        a2 = 1
                                                        break
                                                    end
                                                end
                                            end
                                            a1 += 1
                                        end
                                        if a2 ~= 0 then
                                            a0 := closed_wid
                                            addr @a1, cb_buf
                                            movi @a2, CALLBACK_BUF_CAP
                                            invoke rcore.format_win_close_callback
                                            if r0 ~= 0 then
                                                a1 := r0
                                                addr @a0, cb_buf
                                                movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                                                invoke eval_kahlua_checked
                                            end
                                            invoke win_save_current
                                            // Re-read cap in case on_win_closed opened a window
                                            addr @t0, rstate
                                            cap:32 = mem32[t0 + RuntimeState.win_table_cap]
                                        end
                                    end
                                end
                            end
                        end
                    end
                    s += 1
                end

                // Ensure cur_win_slot points to a live open slot if any window remains
                addr @t0, rstate
                t1:32 = mem32[t0 + RuntimeState.open_win_count]
                if t1:32 >u 0 then
                    a0:32 = mem32[t0 + RuntimeState.cur_win_slot]
                    invoke win_slot_ptr
                    t1 = 0
                    if r0 ~= 0 then
                        t1:32 = mem32[r0 + WinSlot.in_use]
                    end
                    if t1:32 == 0 then
                        s = 0
                        while s <u cap do
                            a0 := s
                            invoke win_slot_ptr
                            if r0 ~= 0 then
                                t1:32 = mem32[r0 + WinSlot.in_use]
                                if t1:32 ~= 0 then
                                    a0 := s
                                    invoke win_load_slot
                                    break
                                end
                            end
                            s += 1
                        end
                    end
                end
            end
            ret
        end

    // flush_all_windows() — flushes pending paints & cursor shapes across every open OS window
    align 4
    flush_all_windows:
        do
            let s @ abi.s0, cap @ abi.s1, orig @ abi.s2
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                addr @t0, rstate
                orig:32 = mem32[t0 + RuntimeState.cur_win_slot]
                cap:32 = mem32[t0 + RuntimeState.win_table_cap]
                s = 0
                while s <u cap do
                    a0 := s
                    invoke win_slot_ptr
                    if r0 ~= 0 then
                        t0:32 = mem32[r0 + WinSlot.in_use]
                        if t0:32 ~= 0 then
                            t0:32 = mem32[r0 + WinSlot.pending_close]
                            if t0:32 == 0 then
                                a0 := s
                                invoke win_switch_slot
                                addr @t0, runner
                                t1:32 = mem32[t0 + rcore.RunnerState.should_exit]
                                if t1:32 == 0 then
                                    invoke sync_cursor_if_changed
                                    invoke flush_ui_updates
                                end
                            end
                        end
                    end
                    s += 1
                end
                a0 := orig
                invoke win_slot_ptr
                if r0 ~= 0 then
                    t0:32 = mem32[r0 + WinSlot.in_use]
                    if t0:32 ~= 0 then
                        a0 := orig
                        invoke win_switch_slot
                    end
                end
                invoke picker_flush
            end
            ret
        end

    // ========================================================================
    // Shared OS-Native Default File Picker Dialog (ROLE_DIALOG via fpick.*)
    // Zero persistent 48 KiB entry BSS: 64 KiB entries VMO lazily allocated on
    // open and unmapped + closed immediately on picker close.
    // ========================================================================

    align 4
    picker_close:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
                addr @t0, pstate
                a0 = mem64[t0 + PickerHostState.win_ch]
                if a0 ~= 0 then
                    invoke window.close
                    a0 = sc.SYS_PORT_BIND
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.port_h]
                    addr @t0, pstate
                    a2 = mem64[t0 + PickerHostState.win_ch]
                    a3 = 0
                    a4 = KEY_PICKER_WIN
                    a5 = ipc.PORT_BIND_UNBIND
                    invoke usys.u_syscall5

                    a0 = sc.SYS_HANDLE_CLOSE
                    addr @t0, pstate
                    a1 = mem64[t0 + PickerHostState.win_ch]
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5

                    addr @t0, pstate
                    t1 = 0
                    mem64[t0 + PickerHostState.win_ch] = t1
                end

                addr @t0, pstate
                a0 = mem64[t0 + PickerHostState.pool + rt.SurfacePool.vmo_h]
                a1 = mem64[t0 + PickerHostState.pool + rt.SurfacePool.vmo_va]
                a2 = mem64[t0 + PickerHostState.pool + rt.SurfacePool.vmo_bytes]
                invoke rt.free_vmo
                addr @a0, pstate
                invoke rt.retire_old_pool
                addr @a0, pstate
                movi @a1, rt.SurfacePool.SIZE
                invoke mem.zero

                addr @t0, pstate
                a0 = mem64[t0 + PickerHostState.entries_vmo]
                if a0 ~= 0 then
                    a1 = mem64[t0 + PickerHostState.entries_va]
                    movi @a2, PICKER_ENTRIES_VMO_BYTES
                    invoke rt.free_vmo
                    addr @t0, pstate
                    t1 = 0
                    mem64[t0 + PickerHostState.entries_vmo] = t1
                    mem64[t0 + PickerHostState.entries_va] = t1
                end

                addr @t0, pstate
                t1 = 0
                mem32[t0 + PickerHostState.config_serial] = t1:32
                mem32[t0 + PickerHostState.parent_slot] = t1:32
                mem32[t0 + PickerHostState.parent_win_id] = t1:32
                mem32[t0 + PickerHostState.cb_len] = t1:32
            end
            ret
        end

    align 4
    picker_flush:
        do
            let nw @ abi.s0, nh @ abi.s1, slot_i @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, pstate
            t1 = mem64[t0 + PickerHostState.win_ch]
            if t1 == 0 then
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(bsurf: u8[blit.BlitSurface.SIZE], renv: u8[pui.RenderEnv.SIZE]), align 16
                addr @a0, pstate
                a1 = mem64[a0 + PickerHostState.win_ch]
                addr @t0, picker_state
                a2:32 = mem32[t0 + fpick.FilePickerState.desired_cursor]
                invoke rt.sync_cursor

                addr @t0, picker_state
                a0:32 = mem32[t0 + fpick.FilePickerState.dirty]
                addr @t1, pstate
                a1:32 = mem32[t1 + PickerHostState.pool + rt.SurfacePool.fresh_pool]
                a0 |= a1
                if a0:32 == 0 then
                    goto .pf_done
                end

                nw:32 = mem32[t1 + PickerHostState.pool + rt.SurfacePool.native_w]
                nh:32 = mem32[t1 + PickerHostState.pool + rt.SurfacePool.native_h]
                if nw:32 == 0 then
                    goto .pf_done
                end
                if nh:32 == 0 then
                    goto .pf_done
                end

                invoke usys.u_clock_monotonic
                a1 := r0
                addr @a0, pstate
                invoke rt.pool_can_present
                if r0 == 0 then
                    goto .pf_done
                end

                addr @a0, pstate
                invoke rt.pool_acquire_back_slot
                if r1 == 0 then
                    goto .pf_done
                end
                slot_i:32 := r0:32

                addr_stack @a0, frame.bsurf
                a1 := r1
                a2 := nw
                a3 := nh
                a4 := nw
                invoke blit.surface_init

                addr_stack @a0, frame.renv
                addr_stack @t0, frame.bsurf
                mem64[a0 + pui.RenderEnv.surface] = t0
                addr @t0, rstate
                t1:32 = mem32[t0 + RuntimeState.fonts_ready]
                if t1:32 ~= 0 then
                    addr @t1, font_svc
                else
                    t1 = 0
                end
                mem64[a0 + pui.RenderEnv.fonts] = t1
                t1 = mem64[t0 + RuntimeState.icons_data_ptr]
                mem64[a0 + pui.RenderEnv.icons_pack] = t1
                t1 = mem64[t0 + RuntimeState.icons_data_len]
                mem64[a0 + pui.RenderEnv.icons_len] = t1
                addr @t0, runner
                t1 = mem64[t0 + rcore.RunnerState.vec_scratch_ptr]
                mem64[a0 + pui.RenderEnv.scratch] = t1
                t1 = mem64[t0 + rcore.RunnerState.vec_scratch_len]
                mem64[a0 + pui.RenderEnv.scratch_len] = t1
                t1 = 0
                mem64[a0 + pui.RenderEnv.icon_cache] = t1

                addr @a0, picker_state
                addr_stack @a1, frame.renv
                invoke fpick.picker_render

                addr @a0, pstate
                a1 = mem64[a0 + PickerHostState.win_ch]
                a2:32 := slot_i:32
                a3:32 = mem32[a0 + PickerHostState.config_serial]
                a4 = 0
                a5 = 0
                invoke rt.pool_present
                if r0 ~= err.OK then
                    addr @t0, picker_state
                    t1 = 1
                    mem32[t0 + fpick.FilePickerState.dirty] = t1:32
                end
            .pf_done:
            end
            ret
        end

    // picker_open_from_lua(vm_ptr, nargs) -> r0 = 1 if a new picker opened, 0 if already open or failed
    align 4
    picker_open_from_lua:
        do
            let vmp @ abi.s0, nargs @ abi.s1, parent_sid @ abi.s2, new_ch @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(pargs: u8[rcore.PickerOpenArgs.SIZE], spec: u8[fpick.FilePickerSpec.SIZE]), align 16
                vmp := a0
                nargs:32 := a1:32

                // If picker is already open, restore/focus it cleanly (do not hijack active callback)
                addr @t0, pstate
                a0 = mem64[t0 + PickerHostState.win_ch]
                if a0 ~= 0 then
                    a1 = proto.REQUEST_RESTORE
                    invoke window.request_state
                    r0 = 0
                    goto .po_done
                end

                // Extract Lua arguments (mode, dir, default_name, cb_name [, title])
                a0 := vmp
                a1 := nargs
                addr_stack @a2, frame.pargs
                invoke rcore.extract_picker_open_args

                // Lazily allocate 64 KiB RW VMO for 512 * PickerEntry (freed immediately on close!)
                movi @a0, PICKER_ENTRIES_VMO_BYTES
                invoke rt.alloc_rw_vmo
                if r0 == 0 then
                    r0 = 0
                    goto .po_done
                end
                addr @t0, pstate
                mem64[t0 + PickerHostState.entries_va] = r0
                mem64[t0 + PickerHostState.entries_vmo] = r1

                // Record parent window slot, win_id, and Porygon surface_id
                parent_sid = 0
                addr @t0, rstate
                a0:32 = mem32[t0 + RuntimeState.cur_win_slot]
                t1:32 = mem32[t0 + RuntimeState.cur_win_id]
                addr @a1, pstate
                mem32[a1 + PickerHostState.parent_slot] = a0:32
                mem32[a1 + PickerHostState.parent_win_id] = t1:32
                invoke win_slot_ptr
                if r0 ~= 0 then
                    parent_sid:32 = mem32[r0 + WinSlot.surface_id]
                end

                // Copy Lua callback identifier
                addr_stack @t0, frame.pargs
                a2:32 = mem32[t0 + rcore.PickerOpenArgs.cb_len]
                addr @t1, pstate
                mem32[t1 + PickerHostState.cb_len] = a2:32
                if a2:32 ~= 0 then
                    addr @a0, pstate
                    a0 += PickerHostState.cb
                    addr_stack @a1, frame.pargs
                    a1 += rcore.PickerOpenArgs.cb_buf
                    invoke mem.copy
                end

                // Open child Porygon window ChannelEnd via MSG_CREATE_WINDOW
                addr @t0, rstate
                a0 = mem64[t0 + RuntimeState.cur_win_ch]
                if a0 == 0 then
                    invoke picker_close
                    r0 = 0
                    goto .po_done
                end
                invoke window.create_window
                if r1 ~= err.OK then
                    invoke picker_close
                    r0 = 0
                    goto .po_done
                end
                if r0 == 0 then
                    invoke picker_close
                    r0 = 0
                    goto .po_done
                end
                new_ch := r0
                addr @t0, pstate
                mem64[t0 + PickerHostState.win_ch] = new_ch

                // Bind picker ChannelEnd onto process master Port at KEY_PICKER_WIN
                a0 = sc.SYS_PORT_BIND
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                a2 := new_ch
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_PICKER_WIN
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    invoke picker_close
                    r0 = 0
                    goto .po_done
                end

                addr @a0, pstate
                movi @a1, rt.SurfacePool.SIZE
                invoke mem.zero
                addr @t0, pstate
                t1 = 0
                mem32[t0 + PickerHostState.config_serial] = t1:32

                // Initialize fpick.FilePickerState via FilePickerSpec
                addr_stack @a0, frame.spec
                movi @a1, fpick.FilePickerSpec.SIZE
                invoke mem.zero

                addr_stack @a0, frame.spec
                addr_stack @a1, frame.pargs
                t0:32 = mem32[a1 + rcore.PickerOpenArgs.mode]
                mem32[a0 + fpick.FilePickerSpec.mode] = t0:32
                addr @t1, runner
                t0:32 = mem32[t1 + rcore.RunnerState.theme]
                mem32[a0 + fpick.FilePickerSpec.theme] = t0:32
                t0:32 = mem32[t1 + rcore.RunnerState.accent]
                mem32[a0 + fpick.FilePickerSpec.accent] = t0:32
                addr @t1, pstate
                t0 = mem64[t1 + PickerHostState.entries_va]
                mem64[a0 + fpick.FilePickerSpec.entries_ptr] = t0
                movi @t0, fpick.PICKER_MAX_ENTRIES
                mem32[a0 + fpick.FilePickerSpec.entries_cap] = t0:32

                t0:32 = mem32[a1 + rcore.PickerOpenArgs.dir_len]
                if t0:32 ~= 0 then
                    mem32[a0 + fpick.FilePickerSpec.start_dir_len] = t0:32
                    t1 := a1
                    t1 += rcore.PickerOpenArgs.dir_buf
                    mem64[a0 + fpick.FilePickerSpec.start_dir_ptr] = t1
                end

                t0:32 = mem32[a1 + rcore.PickerOpenArgs.name_len]
                if t0:32 ~= 0 then
                    mem32[a0 + fpick.FilePickerSpec.default_name_len] = t0:32
                    t1 := a1
                    t1 += rcore.PickerOpenArgs.name_buf
                    mem64[a0 + fpick.FilePickerSpec.default_name_ptr] = t1
                end

                t0:32 = mem32[a1 + rcore.PickerOpenArgs.title_len]
                if t0:32 ~= 0 then
                    mem32[a0 + fpick.FilePickerSpec.title_len] = t0:32
                    t1 := a1
                    t1 += rcore.PickerOpenArgs.title_buf
                    mem64[a0 + fpick.FilePickerSpec.title_ptr] = t1
                end

                addr @a0, picker_state
                addr_stack @a1, frame.spec
                invoke fpick.picker_init

                // Build ROLE_DIALOG OpenRequest and send MSG_OPEN
                addr @a0, open_req
                movi @a1, proto.OpenRequest.SIZE
                invoke mem.zero
                addr @t0, open_req
                t1 = proto.ROLE_DIALOG
                mem32[t0 + proto.OpenRequest.role] = t1:32
                t1 = 6
                mem32[t0 + proto.OpenRequest.corner_radius] = t1:32
                movi @t1, fpick.PICKER_WIN_W_PT
                mem32[t0 + proto.OpenRequest.width] = t1:32
                movi @t1, fpick.PICKER_WIN_H_PT
                mem32[t0 + proto.OpenRequest.height] = t1:32
                movi @t1, fpick.PICKER_MIN_W_PT
                mem32[t0 + proto.OpenRequest.min_width] = t1:32
                movi @t1, fpick.PICKER_MIN_H_PT
                mem32[t0 + proto.OpenRequest.min_height] = t1:32
                movi @t1, proto.FLAG_RESIZABLE | proto.FLAG_MAXIMIZABLE | proto.FLAG_CLOSABLE | proto.FLAG_PREMUL_ALPHA | proto.FLAG_ROUNDED_CLIP
                mem32[t0 + proto.OpenRequest.surface_flags] = t1:32
                mem32[t0 + proto.OpenRequest.parent_id] = parent_sid:32

                addr @t1, picker_state
                a2:32 = mem32[t1 + fpick.FilePickerState.title_len]
                if a2:32 >u 47 then
                    a2 = 47
                end
                mem32[t0 + proto.OpenRequest.title_len] = a2:32
                if a2:32 ~= 0 then
                    addr @a0, open_req
                    a0 += proto.OpenRequest.title
                    addr @a1, picker_state
                    a1 += fpick.FilePickerState.title_buf
                    invoke mem.copy
                end

                addr @t0, open_req
                t1 = 11
                mem32[t0 + proto.OpenRequest.app_id_len] = t1:32
                addr @a0, open_req
                a0 += proto.OpenRequest.app_id
                addr @a1, str_picker_appid
                a2 = 11
                invoke mem.copy

                a0 := new_ch
                addr @a1, open_req
                invoke window.open

                // Probe sidebar Places and load starting directory over Storage Protocol v1
                addr @a0, picker_state
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.storage_h]
                addr @a2, rstate
                a2 += RuntimeState.fs_port_h
                invoke fpick.picker_probe_places

                addr @a0, picker_state
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.storage_h]
                addr @a2, rstate
                a2 += RuntimeState.fs_port_h
                addr @a3, dir_list_buf
                movi @a4, 3840
                invoke fpick.picker_load_storage_dir
                r0 = 1
            .po_done:
            end
            ret
        end

    // picker_apply_outcome(outcome_ptr, press_serial)
    align 4
    picker_apply_outcome:
        do
            let outp @ abi.s0, pser @ abi.s1, act @ abi.s2, pwid @ abi.s3, cblen @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(res_len: u32), align 16
                outp := a0
                pser:32 := a1:32
                act:32 = mem32[outp + fpick.PickerOutcome.action]

                if act:32 == fpick.PICK_ACT_NONE then
                    goto .pao_done
                elseif act:32 == fpick.PICK_ACT_RELOAD_DIR then
                    addr @a0, picker_state
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.storage_h]
                    addr @a2, rstate
                    a2 += RuntimeState.fs_port_h
                    addr @a3, dir_list_buf
                    movi @a4, 3840
                    invoke fpick.picker_load_storage_dir
                elseif act:32 == fpick.PICK_ACT_CREATE_DIR then
                    addr @a0, picker_state
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.storage_h]
                    addr @a2, rstate
                    a2 += RuntimeState.fs_port_h
                    invoke fpick.picker_create_storage_dir
                    if r0 == 0 then
                        addr @a0, picker_state
                        addr @t0, rstate
                        a1 = mem64[t0 + RuntimeState.storage_h]
                        addr @a2, rstate
                        a2 += RuntimeState.fs_port_h
                        addr @a3, dir_list_buf
                        movi @a4, 3840
                        invoke fpick.picker_load_storage_dir
                    end
                elseif act:32 == fpick.PICK_ACT_BEGIN_MOVE then
                    addr @t0, pstate
                    a0 = mem64[t0 + PickerHostState.win_ch]
                    a1 := pser
                    invoke window.begin_move
                elseif act:32 == fpick.PICK_ACT_BEGIN_RESIZE then
                    addr @t0, pstate
                    a0 = mem64[t0 + PickerHostState.win_ch]
                    a1 := pser
                    a2:32 = mem32[outp + fpick.PickerOutcome.aux]
                    invoke window.begin_resize
                elseif act:32 == fpick.PICK_ACT_MINIMIZE then
                    addr @t0, pstate
                    a0 = mem64[t0 + PickerHostState.win_ch]
                    a1 = proto.REQUEST_MINIMIZE
                    invoke window.request_state
                elseif act:32 == fpick.PICK_ACT_TOGGLE_MAX then
                    addr @t0, pstate
                    a0 = mem64[t0 + PickerHostState.win_ch]
                    a1 = proto.REQUEST_TOGGLE_MAX
                    invoke window.request_state
                elseif act:32 == fpick.PICK_ACT_CONFIRM then
                    addr @t1, pstate
                    a0:32 = mem32[t1 + PickerHostState.parent_win_id]
                    invoke win_find_slot_by_id
                    if r0 >=s 0 then
                        pwid := r0
                        addr @a0, picker_state
                        addr_stack @a1, frame.res_len
                        invoke fpick.picker_get_result
                        a2 := r0
                        addr_stack @t0, frame.res_len
                        a3:32 = mem32[t0]
                        addr @t1, pstate
                        addr @a0, pstate
                        a0 += PickerHostState.cb
                        a1:32 = mem32[t1 + PickerHostState.cb_len]
                        addr @a4, cb_buf
                        movi @a5, CALLBACK_BUF_CAP
                        invoke rcore.format_picker_callback
                        cblen := r0
                        invoke picker_close
                        if cblen ~= 0 then
                            a0 := pwid
                            invoke win_switch_slot
                            addr @a0, cb_buf
                            a1 := cblen
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    else
                        invoke picker_close
                    end
                elseif act:32 == fpick.PICK_ACT_CANCEL then
                    addr @t1, pstate
                    a0:32 = mem32[t1 + PickerHostState.parent_win_id]
                    invoke win_find_slot_by_id
                    if r0 >=s 0 then
                        pwid := r0
                        addr @t1, pstate
                        addr @a0, pstate
                        a0 += PickerHostState.cb
                        a1:32 = mem32[t1 + PickerHostState.cb_len]
                        a2 = 0
                        a3 = 0
                        addr @a4, cb_buf
                        movi @a5, CALLBACK_BUF_CAP
                        invoke rcore.format_picker_callback
                        cblen := r0
                        invoke picker_close
                        if cblen ~= 0 then
                            a0 := pwid
                            invoke win_switch_slot
                            addr @a0, cb_buf
                            a1 := cblen
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    else
                        invoke picker_close
                    end
                end
            .pao_done:
            end
            ret
        end

    // handle_picker_events(ev_closed) — drains KEY_PICKER_WIN channel events
    align 4
    handle_picker_events:
        do
            let ev_closed @ abi.s0, blen @ abi.s1, kind @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(outcome: u8[fpick.PickerOutcome.SIZE]), align 16
                ev_closed := a0
            .drain_picker:
                addr @t0, pstate
                a0 = mem64[t0 + PickerHostState.win_ch]
                if a0 == 0 then
                    goto .picker_done
                end
                addr @a1, ev_rx_buf
                movi @a2, ipc.CHAN_MAX_MSG_BYTES
                addr @a3, rx_handle
                invoke window.receive_event
                t0 = err.ERR_AGAIN
                if r1 == t0 then
                    goto .picker_drained
                end
                if r1 ~= err.OK then
                    ev_closed = 1
                    goto .picker_drained
                end
                blen := r0

                // Close any unexpected attached handle on picker channel (zero handle leak)
                addr @t0, rx_handle
                a1 = mem64[t0]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                if blen <u proto.Header.SIZE then
                    goto .drain_picker
                end
                addr @t0, ev_rx_buf
                kind = mem16[t0 + proto.Header.kind]

                if kind == proto.EVENT_CONFIGURED then
                    if blen >=u proto.ConfigureEvent.SIZE then
                        t1:32 = mem32[t0 + proto.Header.serial]
                        addr @a0, pstate
                        mem32[a0 + PickerHostState.config_serial] = t1:32
                        a0 = mem64[a0 + PickerHostState.win_ch]
                        a1 := t1
                        invoke window.ack_configure

                        addr @a0, pstate
                        a1 = mem64[a0 + PickerHostState.win_ch]
                        addr @t0, ev_rx_buf
                        a2:32 = mem32[t0 + proto.ConfigureEvent.native_width]
                        a3:32 = mem32[t0 + proto.ConfigureEvent.native_height]
                        movi @a4, fpick.PICKER_WIN_W_PT
                        movi @a5, fpick.PICKER_WIN_H_PT
                        invoke rt.ensure_pool_size

                        addr @a0, picker_state
                        addr @a1, ev_rx_buf
                        invoke fpick.picker_configure
                    end
                elseif kind == proto.EVENT_FOCUS then
                    addr @a0, picker_state
                    a1:32 = mem32[t0 + proto.Header.aux]
                    invoke fpick.picker_set_focus
                elseif kind == proto.EVENT_POINTER then
                    if blen >=u proto.PointerEvent.SIZE then
                        invoke usys.u_clock_monotonic
                        a2 := r0
                        addr @a0, picker_state
                        addr @a1, ev_rx_buf
                        addr_stack @a3, frame.outcome
                        invoke fpick.picker_on_pointer

                        addr_stack @a0, frame.outcome
                        addr @t0, ev_rx_buf
                        a1:32 = mem32[t0 + proto.PointerEvent.press_serial]
                        invoke picker_apply_outcome
                    end
                elseif kind == proto.EVENT_KEY then
                    if blen >=u proto.KeyEvent.SIZE then
                        addr @a0, picker_state
                        addr @a1, ev_rx_buf
                        addr_stack @a2, frame.outcome
                        invoke fpick.picker_on_key

                        addr_stack @a0, frame.outcome
                        a1 = 0
                        invoke picker_apply_outcome
                    end
                elseif kind == proto.EVENT_FRAME_SHOWN then
                    addr @a0, pstate
                    a1:32 = mem32[t0 + proto.Header.serial]
                    invoke rt.pool_on_frame_shown_serial
                elseif kind == proto.EVENT_BUFFER_RELEASED then
                    addr @a0, pstate
                    invoke rt.retire_old_pool
                elseif kind == proto.EVENT_CLOSE_REQUESTED then
                    addr_stack @a0, frame.outcome
                    t1 = fpick.PICK_ACT_CANCEL
                    mem32[a0 + fpick.PickerOutcome.action] = t1:32
                    a1 = 0
                    invoke picker_apply_outcome
                end
                goto .drain_picker

            .picker_drained:
                if ev_closed ~= 0 then
                    addr @t0, pstate
                    t1 = mem64[t0 + PickerHostState.win_ch]
                    if t1 ~= 0 then
                        addr_stack @a0, frame.outcome
                        t1 = fpick.PICK_ACT_CANCEL
                        mem32[a0 + fpick.PickerOutcome.action] = t1:32
                        a1 = 0
                        invoke picker_apply_outcome
                    end
                end
            .picker_done:
            end
            ret
        end

    // tick_all_window_anims(now_ns) — ticks animations across every open OS window
    align 4
    tick_all_window_anims:
        do
            let now_ns @ abi.s0, s @ abi.s1, cap @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, abi.s0, abi.s1, abi.s2, align 16
                now_ns := a0
                invoke win_save_current
                addr @t0, rstate
                cap:32 = mem32[t0 + RuntimeState.win_table_cap]
                s = 0
                while s <u cap do
                    a0 := s
                    invoke win_slot_ptr
                    if r0 ~= 0 then
                        t0:32 = mem32[r0 + WinSlot.in_use]
                        if t0:32 ~= 0 then
                            t0:32 = mem32[r0 + WinSlot.pending_close]
                            if t0:32 == 0 then
                                a0 := r0
                                a0 += WinSlot.runner
                                a1 := now_ns
                                invoke rcore.tick_animations
                            end
                        end
                    end
                    s += 1
                end
                addr @t0, rstate
                a0:32 = mem32[t0 + RuntimeState.cur_win_slot]
                invoke win_load_slot
            end
            ret
        end

    // dispatch_toast_timer(req_id) — finds the window owning req_id (even if inactive!) & dismisses its toast
    align 4
    dispatch_toast_timer:
        do
            let req_id @ abi.s0, prev_s @ abi.s1, s @ abi.s2, cap @ abi.s3
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            if a0 == 0 then
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                req_id := a0
                invoke win_save_current
                addr @t0, rstate
                prev_s:32 = mem32[t0 + RuntimeState.cur_win_slot]
                cap:32 = mem32[t0 + RuntimeState.win_table_cap]
                s = 0
                while s <u cap do
                    a0 := s
                    invoke win_slot_ptr
                    if r0 ~= 0 then
                        t0:32 = mem32[r0 + WinSlot.in_use]
                        if t0:32 ~= 0 then
                            t0:32 = mem32[r0 + WinSlot.pending_close]
                            if t0:32 == 0 then
                                t1 = mem64[r0 + WinSlot.toast_timer_id]
                                if t1 == req_id then
                                    a0 := s
                                    invoke win_switch_slot
                                    addr @t0, rstate
                                    t1 = 0
                                    mem64[t0 + RuntimeState.toast_timer_id] = t1
                                    invoke usys.u_clock_monotonic
                                    addr @t0, runner
                                    mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.clock_ns] = r0
                                    addr @a0, runner
                                    invoke rcore.dismiss_toast
                                    invoke win_save_current
                                    break
                                end
                            end
                        end
                    end
                    s += 1
                end
                a0 := prev_s
                invoke win_slot_ptr
                if r0 ~= 0 then
                    t0:32 = mem32[r0 + WinSlot.in_use]
                    if t0:32 ~= 0 then
                        a0 := prev_s
                        invoke win_switch_slot
                    end
                end
            end
            ret
        end

    // dispatch_app_timer(req_id) — routes process interval timer to the owning window even across window switches
    align 4
    dispatch_app_timer:
        do
            let req_id @ abi.s0, prev_s @ abi.s1, s @ abi.s2, cap @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            addr @t0, rstate
            t1 = mem64[t0 + RuntimeState.app_timer_id]
            if t1 == 0 then
                ret
            end
            if a0 ~= t1 then
                ret
            end
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                req_id := a0
                addr @t0, rstate
                t1 = 0
                mem64[t0 + RuntimeState.app_timer_id] = t1
                prev_s:32 = mem32[t0 + RuntimeState.cur_win_slot]
                invoke win_save_current

                // Find owning live slot with interval_ms != 0 (prefer current slot, else scan WinSlot table)
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.interval_ms]
                if t1:32 == 0 then
                    addr @t0, rstate
                    cap:32 = mem32[t0 + RuntimeState.win_table_cap]
                    s = 0
                    while s <u cap do
                        a0 := s
                        invoke win_slot_ptr
                        if r0 ~= 0 then
                            t0:32 = mem32[r0 + WinSlot.in_use]
                            if t0:32 ~= 0 then
                                t0:32 = mem32[r0 + WinSlot.pending_close]
                                if t0:32 == 0 then
                                    movi @t0, WinSlot.runner + rcore.RunnerState.interval_ms
                                    t1:32 = mem32[r0 + t0]
                                    if t1:32 ~= 0 then
                                        a0 := s
                                        invoke win_switch_slot
                                        break
                                    end
                                end
                            end
                        end
                        s += 1
                    end
                end

                invoke usys.u_clock_monotonic
                addr @t0, runner
                mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.clock_ns] = r0
                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.kheap_va]
                if t1 ~= 0 then
                    addr @a0, runner
                    addr @a1, cb_buf
                    movi @a2, CALLBACK_BUF_CAP
                    invoke rcore.format_interval_callback
                    if r0 ~= 0 then
                        a1 := r0
                        addr @a0, cb_buf
                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                        invoke eval_kahlua_checked
                    end
                end
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.interval_ms]
                if t1:32 ~= 0 then
                    t1:32 = mem32[t0 + rcore.RunnerState.interval_dirty]
                    if t1:32 == 0 then
                        t1 = 1
                        mem32[t0 + rcore.RunnerState.interval_dirty] = t1:32
                    end
                end
                invoke arm_app_timer_if_needed
                invoke win_save_current

                a0 := prev_s
                invoke win_slot_ptr
                if r0 ~= 0 then
                    t0:32 = mem32[r0 + WinSlot.in_use]
                    if t0:32 ~= 0 then
                        t0:32 = mem32[r0 + WinSlot.pending_close]
                        if t0:32 == 0 then
                            a0 := prev_s
                            invoke win_switch_slot
                        end
                    end
                end
            end
            ret
        end

    // notify_if_apps_mutated(path_ptr, path_len) — pushes instant SHELL_REFRESH_CATALOG on /Applications mutations
    align 4
    notify_if_apps_mutated:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0
            frame save abi.lr, align 16
                invoke rcore.path_touches_applications
                if r0 ~= 0 then
                    addr @t0, rstate
                    a0 = mem64[t0 + RuntimeState.settings_h]
                    if a0 ~= 0 then
                        a1 = proto.SHELL_REFRESH_CATALOG
                        a2 = 0
                        a3 = 1
                        invoke window.send_header
                    end
                end
            end
            ret
        end

    // load_bundle_file_ro(bundle_ch, name_ptr, name_len, out_ptr, out_len) -> ret0 = 1 ok, 0 fail
    // Opens a regular file inside a Storage Protocol v1 `.app/` directory bundle,
    // obtains an immutable RO VmObj via storage.map_file_as_memory, maps it RO into HANDLE_SELF_SPACE
    // (page-aligned up to 4 KiB), closes the temporary VmObj handle (kernel VMA keeps the mapping alive),
    // and writes (mapped_va, exact_size_bytes) to (*out_ptr, *out_len).
    align 4
    load_bundle_file_ro:
        do
            let bch @ abi.s0, out_p @ abi.s1, out_l @ abi.s2, fsize @ abi.s3, map_va @ abi.s4, ok @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            t0 = 0
            if a3 ~= 0 then
                mem64[a3] = t0
            end
            if a4 ~= 0 then
                mem64[a4] = t0
            end
            if a0 == 0 then
                r0 = 0
                ret
            end
            if a1 == 0 then
                r0 = 0
                ret
            end
            if a2 == 0 then
                r0 = 0
                ret
            end
            if a3 == 0 then
                r0 = 0
                ret
            end
            if a4 == 0 then
                r0 = 0
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(vmo_h: u64, info: u8[sproto.ObjectInfo.SIZE]), align 16
                bch := a0
                out_p := a3
                out_l := a4
                fsize = 0
                map_va = 0
                ok = 0
                t0 = 0
                mem64[stack + frame.vmo_h] = t0

                // 1. Open file relative to `.app/` directory bundle root (base_object_id = 0)
                a3 := a1
                a4 := a2
                a0 := bch
                addr @a1, rstate
                a1 += RuntimeState.fs_port_h
                a2 = 0
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .done
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .done
                end
                fsize = mem64[t0 + sproto.ObjectInfo.size_bytes]
                if fsize == 0 then
                    goto .done
                end
                movi @t1, rt.MAX_ASSET_BYTES
                if fsize >u t1 then
                    goto .done
                end

                // 2. Snapshot file as immutable RO VmObj via storage.map_file_as_memory
                a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                a0 := bch
                addr @a1, rstate
                a1 += RuntimeState.fs_port_h
                addr_stack @a3, frame.vmo_h
                invoke storage.map_file_as_memory
                if r0 ~= err.OK then
                    goto .cleanup
                end

                t0 = mem64[stack + frame.vmo_h]
                if t0 == 0 then
                    goto .done
                end

                // 3. Map RO into HANDLE_SELF_SPACE (page-aligned up to 4 KiB)
                a4 := fsize
                a4 += 4095
                movi @t1, typ.PAGE_MASK
                a4 &= t1
                movi @a0, proto.HANDLE_SELF_SPACE
                a1 = 0
                a2 := t0
                a3 = 0
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 == err.OK then
                    map_va := r0
                    ok = 1
                end

            .cleanup:
                // Close VmObj handle (kernel VMA keeps the mapping alive if u_sys_vm_map succeeded)
                a1 = mem64[stack + frame.vmo_h]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                if ok ~= 0 then
                    mem64[out_p] = map_va
                    mem64[out_l] = fsize
                end
            .done:
                r0 := ok
            end
            ret
        end

    // load_bundle_dir(bundle_ch) -> ret0 = 1 ok, 0 fail
    // Loads a real macOS-style `.app/` directory bundle anchored at Storage Protocol v1 `bundle_ch`:
    //   app.toml (optional) -> parsed via shared rcore.parse_bundle_manifest
    //   view (required, default "view.uiml"), style (optional, "style.css"),
    //   entry (optional, "main.lua"), icon (optional, "icon.vex").
    align 4
    load_bundle_dir:
        do
            let bch @ abi.s0, ok @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, locals(names: u8[rcore.BundleManifestNames.SIZE]), align 16
                bch := a0
                ok = 0

                addr @a0, bfiles
                a1 = rcore.BundleFiles.SIZE
                invoke mem.zero

                // 1. Optional app.toml manifest
                a0 := bch
                addr @a1, str_app_toml
                a2 = 8
                addr @a3, bfiles
                a3 += rcore.BundleFiles.toml_ptr
                addr @a4, bfiles
                a4 += rcore.BundleFiles.toml_len
                invoke load_bundle_file_ro

                // 2. Parse app.toml via shared rcore.parse_bundle_manifest (zero duplication with GRD1!)
                addr @t0, bfiles
                a0 = mem64[t0 + rcore.BundleFiles.toml_ptr]
                a1 = mem64[t0 + rcore.BundleFiles.toml_len]
                a2 := t0
                addr_stack @a3, frame.names
                invoke rcore.parse_bundle_manifest

                // 3. Required view UIML file
                a0 := bch
                addr_stack @a1, frame.names
                a2:32 = mem32[a1 + rcore.BundleManifestNames.view_len]
                a1 += rcore.BundleManifestNames.view
                addr @a3, bfiles
                a3 += rcore.BundleFiles.view_ptr
                addr @a4, bfiles
                a4 += rcore.BundleFiles.view_len
                invoke load_bundle_file_ro
                if r0 == 0 then
                    goto .done
                end

                // 4. Optional CSS stylesheet
                a0 := bch
                addr_stack @a1, frame.names
                a2:32 = mem32[a1 + rcore.BundleManifestNames.style_len]
                a1 += rcore.BundleManifestNames.style
                addr @a3, bfiles
                a3 += rcore.BundleFiles.style_ptr
                addr @a4, bfiles
                a4 += rcore.BundleFiles.style_len
                invoke load_bundle_file_ro

                // 5. Optional Kahlua script (entry)
                a0 := bch
                addr_stack @a1, frame.names
                a2:32 = mem32[a1 + rcore.BundleManifestNames.script_len]
                a1 += rcore.BundleManifestNames.script
                addr @a3, bfiles
                a3 += rcore.BundleFiles.script_ptr
                addr @a4, bfiles
                a4 += rcore.BundleFiles.script_len
                invoke load_bundle_file_ro

                // 6. Optional VEX app icon
                a0 := bch
                addr_stack @a1, frame.names
                a2:32 = mem32[a1 + rcore.BundleManifestNames.icon_len]
                a1 += rcore.BundleManifestNames.icon
                addr @a3, bfiles
                a3 += rcore.BundleFiles.icon_ptr
                addr @a4, bfiles
                a4 += rcore.BundleFiles.icon_len
                invoke load_bundle_file_ro

                ok = 1
            .done:
                r0 := ok
            end
            ret
        end

    // resolve_storage_target(path_ptr, path_len, out_chan_h) -> (ret0 = new_ptr, ret1 = new_len)
    // Strips slashes and routes "Volumes" or "Volumes/<rest>" to rstate.volumes_h when granted.
    align 4
    resolve_storage_target:
        do
            let out_ch @ abi.s0, pptr @ abi.s1, plen @ abi.s2, vh @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                out_ch := a2
                invoke storage.strip_slashes
                pptr := r0
                plen := r1
                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.storage_h]
                vh = mem64[t0 + RuntimeState.volumes_h]
                mem64[out_ch] = t1
                if vh ~= 0 then
                    if plen >=u 7 then
                        a0 := pptr
                        a1 = 7
                        addr @a2, str_volumes
                        a3 = 7
                        invoke str.span_eq
                        if r0 ~= 0 then
                            if plen == 7 then
                                mem64[out_ch] = vh
                                plen = 0
                            else
                                t0 = mem8[pptr + 7]
                                if t0 == '/' then
                                    mem64[out_ch] = vh
                                    a0 := pptr
                                    a0 += 8
                                    a1 := plen
                                    a1 -= 8
                                    invoke storage.strip_slashes
                                    pptr := r0
                                    plen := r1
                                end
                            end
                        end
                    end
                end
                r0 := pptr
                r1 := plen
            end
            ret
        end

    // resolve_parent_object(path_ptr, path_len, out_leaf_ptr, out_leaf_len, out_chan_h)
    //   -> (ret0 = parent_object_id, ret1 = status)
    // Strips slashes, routes /Volumes to volumes_h, splits parent directory and leaf name, and resolves parent object_id.
    align 4
    resolve_parent_object:
        do
            let out_lp @ abi.s0, out_ll @ abi.s1, clean_p @ abi.s2, clean_n @ abi.s3, out_ch @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(info: u8[sproto.ObjectInfo.SIZE]), align 16
                out_lp := a2
                out_ll := a3
                out_ch := a4

                a2 := out_ch
                invoke resolve_storage_target
                clean_p := r0
                clean_n := r1
                t1 = mem64[out_ch]
                if t1 == 0 then
                    r0 = 0
                    r1 = err.ERR_BAD_HANDLE
                    goto .done
                end
                if clean_n == 0 then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end

                a0 := clean_p
                a1 := clean_n
                invoke storage.split_parent_leaf
                if r0 == 0 then
                    if r1 == 0 then
                        mem64[out_lp] = clean_p
                        mem64[out_ll] = clean_n
                        r0 = 0
                        r1 = err.OK
                        goto .done
                    end
                end

                if r1 >=u clean_n then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                t0 := clean_p
                t0 += r1
                mem64[out_lp] = t0
                t0 := clean_n
                t0 -= r1
                mem64[out_ll] = t0

                a4 := r0
                addr @t0, rstate
                a0 = mem64[out_ch]
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := clean_p
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    r1 := r0
                    r0 = 0
                    goto .done
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_DIRECTORY then
                    r0 = 0
                    r1 = err.ERR_INVAL
                    goto .done
                end
                r0 = mem64[t0 + sproto.ObjectInfo.object_id]
                r1 = err.OK
            .done:
            end
            ret
        end

    // os_list_dir(path_ptr, path_len, vm_ptr, arr_or_filter) -> ret0 = entry count
    // Storage Protocol v1 directory walker (zero name-length cap, zero entry-count cap!).
    //   vm_ptr ~= 0: streams entries into Kahlua array `arr_or_filter` via rcore.dir_list_append
    //                with exact size_bytes & modified_nanoseconds from storage.get_object_info.
    //   vm_ptr == 0: streams entries into OverlayFileChooser via rcore.chooser_list_append
    //                (arr_or_filter: 1 = directories only, 2 = non-directories only).
    align 4
    os_list_dir:
        do
            let vm_p @ abi.s0, arr_f @ abi.s1, dir_id @ abi.s2, cnt @ abi.s3, page_len @ abi.s4, off @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(pptr: u64, plen: u64, chan_h: u64, ent_p: u64, rec_sz: u64, nlen: u64, is_dir: u64, cursor: u8[sproto.DirectoryCursor.SIZE], info: u8[sproto.ObjectInfo.SIZE], item: u8[rcore.StorageListItem.SIZE]), align 16
                vm_p := a2
                arr_f := a3
                cnt = 0

                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                mem64[stack + frame.pptr] = r0
                mem64[stack + frame.plen] = r1

                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .done
                end

                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 = mem64[stack + frame.pptr]
                a4 = mem64[stack + frame.plen]
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .done
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_DIRECTORY then
                    goto .done
                end
                dir_id = mem64[t0 + sproto.ObjectInfo.object_id]

                // Initialize DirectoryCursor to (0, 0)
                addr_stack @t0, frame.cursor
                t1 = 0
                mem64[t0 + sproto.DirectoryCursor.primary] = t1
                mem64[t0 + sproto.DirectoryCursor.secondary] = t1

            .page_loop:
                addr @t0, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 := dir_id
                addr_stack @a3, frame.cursor
                addr @a4, dir_list_buf
                movi @a5, 3824
                invoke storage.list_directory
                if r1 ~= err.OK then
                    goto .done
                end
                page_len := r0
                if page_len == 0 then
                    goto .done
                end

                off = 0
            .entry_loop:
                t0 := off
                t0 += sproto.DirectoryListEntry.SIZE
                if t0 >u page_len then
                    goto .next_page
                end

                addr @t0, dir_list_buf
                t0 += off
                mem64[stack + frame.ent_p] = t0

                t1:32 = mem32[t0 + sproto.DirectoryListEntry.inline_name_bytes]
                mem64[stack + frame.nlen] = t1
                // Record size = 32 + align_up_8(inline_name_bytes)
                t1 += 7
                movi @a0, ~7
                t1 &= a0
                t1 += sproto.DirectoryListEntry.SIZE
                mem64[stack + frame.rec_sz] = t1

                a0 := off
                a0 += t1
                if a0 >u page_len then
                    goto .next_page
                end

                t0 = mem64[stack + frame.ent_p]
                t1 = mem16[t0 + sproto.DirectoryListEntry.kind]
                if t1 == sproto.OBJECT_KIND_DIRECTORY then
                    a0 = 1
                else
                    a0 = 0
                end
                mem64[stack + frame.is_dir] = a0

                if vm_p ~= 0 then
                    // Query exact size_bytes & modified_nanoseconds via storage.get_object_info
                    a2 = mem64[t0 + sproto.DirectoryListEntry.object_id]
                    addr @t1, rstate
                    a0 = mem64[stack + frame.chan_h]
                    a1 := t1
                    a1 += RuntimeState.fs_port_h
                    addr_stack @a3, frame.info
                    invoke storage.get_object_info

                    addr_stack @t0, frame.item
                    t1 = mem64[stack + frame.ent_p]
                    t1 += sproto.DirectoryListEntry.SIZE
                    mem64[t0 + rcore.StorageListItem.name_ptr] = t1
                    t1 = mem64[stack + frame.nlen]
                    mem64[t0 + rcore.StorageListItem.name_len] = t1
                    if r0 == err.OK then
                        addr_stack @a0, frame.info
                        t1 = mem64[stack + frame.is_dir]
                        if t1 ~= 0 then
                            t1 = mem64[a0 + sproto.ObjectInfo.subtree_logical_bytes]
                        else
                            t1 = mem64[a0 + sproto.ObjectInfo.size_bytes]
                        end
                        mem64[t0 + rcore.StorageListItem.size_bytes] = t1
                        t1 = mem64[a0 + sproto.ObjectInfo.modified_nanoseconds]
                        mem64[t0 + rcore.StorageListItem.modified_nanoseconds] = t1
                    else
                        t1 = 0
                        mem64[t0 + rcore.StorageListItem.size_bytes] = t1
                        mem64[t0 + rcore.StorageListItem.modified_nanoseconds] = t1
                    end
                    t1 = mem64[stack + frame.is_dir]
                    mem32[t0 + rcore.StorageListItem.is_dir] = t1:32
                    t1 = 0
                    mem32[t0 + rcore.StorageListItem._pad0] = t1:32

                    cnt += 1
                    a0 := vm_p
                    a1 := arr_f
                    a2 := t0
                    a3 := cnt
                    invoke rcore.dir_list_append
                else
                    // OverlayFileChooser mode: arr_f == 1 -> dirs only, arr_f == 2 -> files only
                    t1 = mem64[stack + frame.is_dir]
                    a0 = 0
                    if arr_f == 1 then
                        if t1 ~= 0 then
                            a0 = 1
                        end
                    elseif arr_f == 2 then
                        if t1 == 0 then
                            a0 = 1
                        end
                    end
                    if a0 ~= 0 then
                        addr @a0, runner
                        a1 = mem64[stack + frame.ent_p]
                        a1 += sproto.DirectoryListEntry.SIZE
                        a2 = mem64[stack + frame.nlen]
                        a3 := t1
                        invoke rcore.chooser_list_append
                        cnt += 1
                    end
                end

                t0 = mem64[stack + frame.rec_sz]
                off += t0
                goto .entry_loop

            .next_page:
                addr_stack @t0, frame.cursor
                t1 = mem64[t0 + sproto.DirectoryCursor.primary]
                a0 = mem64[t0 + sproto.DirectoryCursor.secondary]
                t1 |= a0
                if t1 ~= 0 then
                    goto .page_loop
                end

            .done:
                r0 := cnt
            end
            ret
        end

    // ---- Scoped Storage Protocol v1 Operations (via shared user/lib/storage.asm) ----

    // os_fs_mkdir(path_ptr, path_len) -> ret0 = 1 ok, 0 fail
    align 4
    os_fs_mkdir:
        do
            let ok @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, locals(leaf_p: u64, leaf_l: u64, chan_h: u64), align 16
                ok = 0
                addr_stack @a2, frame.leaf_p
                addr_stack @a3, frame.leaf_l
                addr_stack @a4, frame.chan_h
                invoke resolve_parent_object
                if r1 ~= err.OK then
                    goto .done
                end

                a2 := r0
                addr @t0, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a3 = sproto.OBJECT_KIND_DIRECTORY
                a4 = mem64[stack + frame.leaf_p]
                a5 = mem64[stack + frame.leaf_l]
                invoke storage.create_object
                if r1 == err.OK then
                    ok = 1
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_fs_delete(path_ptr, path_len) -> ret0 = 1 ok, 0 fail
    align 4
    os_fs_delete:
        do
            let ok @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            frame save abi.lr, abi.s0, locals(leaf_p: u64, leaf_l: u64, chan_h: u64), align 16
                ok = 0
                addr_stack @a2, frame.leaf_p
                addr_stack @a3, frame.leaf_l
                addr_stack @a4, frame.chan_h
                invoke resolve_parent_object
                if r1 ~= err.OK then
                    goto .done
                end

                a2 := r0
                addr @t0, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a3 = mem64[stack + frame.leaf_p]
                a4 = mem64[stack + frame.leaf_l]
                invoke storage.delete_child
                if r0 == err.OK then
                    ok = 1
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_fs_rename(old_ptr, old_len, new_ptr, new_len) -> ret0 = 1 ok, 0 fail
    // Supports both same-directory renames and cross-directory moves via storage.rename_child!
    align 4
    os_fs_rename:
        do
            let np @ abi.s0, nl @ abi.s1, src_pid @ abi.s2, ok @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(src_lp: u64, src_ll: u64, dst_lp: u64, dst_ll: u64, src_ch: u64, dst_ch: u64, args: u8[storage.StorageRenameArgs.SIZE]), align 16
                ok = 0
                np := a2
                nl := a3

                addr_stack @a2, frame.src_lp
                addr_stack @a3, frame.src_ll
                addr_stack @a4, frame.src_ch
                invoke resolve_parent_object
                if r1 ~= err.OK then
                    goto .done
                end
                src_pid := r0

                a0 := np
                a1 := nl
                addr_stack @a2, frame.dst_lp
                addr_stack @a3, frame.dst_ll
                addr_stack @a4, frame.dst_ch
                invoke resolve_parent_object
                if r1 ~= err.OK then
                    goto .done
                end

                t0 = mem64[stack + frame.src_ch]
                t1 = mem64[stack + frame.dst_ch]
                if t0 ~= t1 then
                    goto .done
                end

                addr_stack @t0, frame.args
                mem64[t0 + storage.StorageRenameArgs.src_parent_id] = src_pid
                t1 = mem64[stack + frame.src_lp]
                mem64[t0 + storage.StorageRenameArgs.src_name_ptr] = t1
                t1 = mem64[stack + frame.src_ll]
                mem64[t0 + storage.StorageRenameArgs.src_name_bytes] = t1
                mem64[t0 + storage.StorageRenameArgs.dst_parent_id] = r0
                t1 = mem64[stack + frame.dst_lp]
                mem64[t0 + storage.StorageRenameArgs.dst_name_ptr] = t1
                t1 = mem64[stack + frame.dst_ll]
                mem64[t0 + storage.StorageRenameArgs.dst_name_bytes] = t1

                addr @t1, rstate
                a0 = mem64[stack + frame.src_ch]
                a1 := t1
                a1 += RuntimeState.fs_port_h
                a2 := t0
                invoke storage.rename_child
                if r0 == err.OK then
                    ok = 1
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_fs_copy(src_ptr, src_len, dst_ptr, dst_len) -> ret0 = 1 ok, 0 fail
    // Maps source file via storage.map_file_as_memory and writes destination via storage.write_path_atomic.
    align 4
    os_fs_copy:
        do
            let src_p @ abi.s0, src_l @ abi.s1, dst_p @ abi.s2, dst_l @ abi.s3, fsize @ abi.s4, ok @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(src_ch: u64, dst_ch: u64, vmo_h: u64, map_va: u64, map_len: u64, info: u8[sproto.ObjectInfo.SIZE]), align 16
                ok = 0
                fsize = 0
                t0 = 0
                mem64[stack + frame.vmo_h] = t0
                mem64[stack + frame.map_va] = t0
                mem64[stack + frame.map_len] = t0
                dst_p := a2
                dst_l := a3

                addr_stack @a2, frame.src_ch
                invoke resolve_storage_target
                src_p := r0
                src_l := r1
                a0 := dst_p
                a1 := dst_l
                addr_stack @a2, frame.dst_ch
                invoke resolve_storage_target
                dst_p := r0
                dst_l := r1
                t0 = mem64[stack + frame.src_ch]
                t1 = mem64[stack + frame.dst_ch]
                if t0 == 0 then
                    goto .done
                end
                if t1 == 0 then
                    goto .done
                end
                if src_l == 0 then
                    goto .done
                end
                if dst_l == 0 then
                    goto .done
                end

                // 1. Resolve source file via storage.open_path
                addr @t0, rstate
                a0 = mem64[stack + frame.src_ch]
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := src_p
                a4 := src_l
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .done
                end
                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .done
                end
                fsize = mem64[t0 + sproto.ObjectInfo.size_bytes]

                // 2. Map RO VMO of source file when non-empty
                if fsize >u 0 then
                    a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                    addr @t1, rstate
                    a0 = mem64[stack + frame.src_ch]
                    a1 := t1
                    a1 += RuntimeState.fs_port_h
                    addr_stack @a3, frame.vmo_h
                    invoke storage.map_file_as_memory
                    if r0 ~= err.OK then
                        goto .cleanup
                    end

                    t0 := fsize
                    t0 += 4095
                    movi @t1, typ.PAGE_MASK
                    t0 &= t1
                    mem64[stack + frame.map_len] = t0

                    movi @a0, proto.HANDLE_SELF_SPACE
                    a1 = 0
                    a2 = mem64[stack + frame.vmo_h]
                    a3 = 0
                    a4 := t0
                    a5 = mm.VM_PROT_READ
                    invoke usys.u_sys_vm_map
                    if r1 ~= err.OK then
                        goto .cleanup
                    end
                    mem64[stack + frame.map_va] = r0
                end

                // 3. Write destination file atomically via storage.write_path_atomic
                addr @t0, rstate
                a0 = mem64[stack + frame.dst_ch]
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 := dst_p
                a3 := dst_l
                a4 = mem64[stack + frame.map_va]
                a5 := fsize
                invoke storage.write_path_atomic
                if r0 == err.OK then
                    ok = 1
                end

            .cleanup:
                a0 = mem64[stack + frame.vmo_h]
                a1 = mem64[stack + frame.map_va]
                a2 = mem64[stack + frame.map_len]
                invoke rt.free_vmo
            .done:
                r0 := ok
            end
            ret
        end

    // os_fs_read(path_ptr, path_len, vm_ptr, nargs) -> nret (1: string or nil)
    align 4
    os_fs_read:
        do
            let vm_p @ abi.s0, nargs_v @ abi.s1, p_ptr @ abi.s2, p_len @ abi.s3, fsize @ abi.s4, nret @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(chan_h: u64, vmo_h: u64, map_va: u64, map_len: u64, info: u8[sproto.ObjectInfo.SIZE]), align 16
                vm_p := a2
                nargs_v:32 := a3:32
                fsize = 0
                nret = 1
                t0 = 0
                mem64[stack + frame.vmo_h] = t0
                mem64[stack + frame.map_va] = t0
                mem64[stack + frame.map_len] = t0

                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                p_ptr := r0
                p_len := r1
                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .push_nil
                end
                if p_len == 0 then
                    goto .push_nil
                end

                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := p_ptr
                a4 := p_len
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .push_nil
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .push_nil
                end
                fsize = mem64[t0 + sproto.ObjectInfo.size_bytes]
                movi @t1, FS_READ_MAX_BYTES
                if fsize >u t1 then
                    goto .push_nil
                end
                if fsize == 0 then
                    a0 := vm_p
                    a1 := nargs_v
                    addr @a2, str_fs_read
                    a3 = 0
                    invoke rcore.push_str_result
                    nret := r0
                    goto .done
                end

                a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                addr @t1, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t1
                a1 += RuntimeState.fs_port_h
                addr_stack @a3, frame.vmo_h
                invoke storage.map_file_as_memory
                if r0 ~= err.OK then
                    goto .push_nil
                end

                t0 := fsize
                t0 += 4095
                movi @t1, typ.PAGE_MASK
                t0 &= t1
                mem64[stack + frame.map_len] = t0

                movi @a0, proto.HANDLE_SELF_SPACE
                a1 = 0
                a2 = mem64[stack + frame.vmo_h]
                a3 = 0
                a4 := t0
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .push_nil
                end
                mem64[stack + frame.map_va] = r0

                a2 := r0
                a0 := vm_p
                a1 := nargs_v
                a3 := fsize
                invoke rcore.push_str_result
                nret := r0
                goto .cleanup

            .push_nil:
                a0 := vm_p
                a1 := nargs_v
                a2 = 0
                a3 = 0
                invoke rcore.push_str_result
                nret := r0

            .cleanup:
                a0 = mem64[stack + frame.vmo_h]
                a1 = mem64[stack + frame.map_va]
                a2 = mem64[stack + frame.map_len]
                invoke rt.free_vmo
            .done:
                r0 := nret
            end
            ret
        end

    // os_fs_write(path_ptr, path_len, data_ptr, data_len) -> ret0 = 1 ok, 0 fail
    align 4
    os_fs_write:
        do
            let dptr @ abi.s0, dlen @ abi.s1, ok @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(chan_h: u64), align 16
                dptr := a2
                dlen := a3
                ok = 0

                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                if r1 == 0 then
                    goto .done
                end
                a3 := r1
                a2 := r0

                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .done
                end
                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a4 := dptr
                a5 := dlen
                invoke storage.write_path_atomic
                if r0 == err.OK then
                    ok = 1
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_fs_stat(path_ptr, path_len, vm_ptr, nargs) -> nret (1: table or nil)
    align 4
    os_fs_stat:
        do
            let vm_p @ abi.s0, nargs_v @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, locals(chan_h: u64, info: u8[sproto.ObjectInfo.SIZE]), align 16
                vm_p := a2
                nargs_v:32 := a3:32

                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                a3 := r0
                a4 := r1
                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .fail
                end
                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .fail
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 == sproto.OBJECT_KIND_DIRECTORY then
                    a3 = 1
                    a4 = mem64[t0 + sproto.ObjectInfo.subtree_logical_bytes]
                else
                    a3 = 0
                    a4 = mem64[t0 + sproto.ObjectInfo.size_bytes]
                end
                a5 = mem64[t0 + sproto.ObjectInfo.modified_nanoseconds]
                a0 := vm_p
                a1 := nargs_v
                a2 = 1
                invoke rcore.push_stat_result
                goto .done

            .fail:
                a0 := vm_p
                a1 := nargs_v
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke rcore.push_stat_result
            .done:
            end
            ret
        end

    // ---- Multi-Slot Downsampled Media Table (MAX_MEDIA_SLOTS = 32) ----

    // free_media_slot(idx: u64) — unmaps & closes slot VMO, zeroes host & paint slot, sets node_id = -1
    align 4
    free_media_slot:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let t0 @ abi.t0, t1 @ abi.t1
            if a0 >=u MAX_MEDIA_SLOTS then
                ret
            end
            frame save abi.lr, align 16
                // Compute host slot pointer & paint slot pointer
                t0 := a0
                t1 = MediaHostSlot.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.media_host_slots
                t1 += t0
                a2 := t1

                // Zero paint slot & set node_id = -1
                t0 := a0
                t0 <<= 5                        // MediaSlot.SIZE == 32
                addr @t1, rstate
                t1 += RuntimeState.media_paint_slots
                t1 += t0
                a0 = 0
                mem64[t1 + 0] = a0
                mem64[t1 + 8] = a0
                mem64[t1 + 16] = a0
                mem64[t1 + 24] = a0
                a0 = -1
                mem32[t1 + mtypes.MediaSlot.node_id] = a0:32

                // Snapshot & zero host slot, then free VMO if active
                a0 = mem64[a2 + MediaHostSlot.vmo_h]
                a1 = mem64[a2 + MediaHostSlot.va]
                t0 = mem64[a2 + MediaHostSlot.bytes]
                t1 = 0
                mem64[a2 + MediaHostSlot.vmo_h] = t1
                mem64[a2 + MediaHostSlot.va] = t1
                mem64[a2 + MediaHostSlot.bytes] = t1
                if a0 ~= 0 then
                    a2 := t0
                    invoke rt.free_vmo
                end
            end
            ret
        end

    // free_all_media_slots() — releases all 24 media slots cleanly on exit teardown
    align 4
    free_all_media_slots:
        do
            let i @ abi.s0, a0 @ abi.arg0
            frame save abi.lr, abi.s0, align 16
                i = 0
                while i <u MAX_MEDIA_SLOTS do
                    a0 := i
                    invoke free_media_slot
                    i += 1
                end
            end
            ret
        end

    // scrub_dead_media_slots() — frees any active slot whose node_id is out of range or no longer Tag.Vector/Tag.Canvas
    align 4
    scrub_dead_media_slots:
        do
            let i @ abi.s0, a0 @ abi.arg0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, align 16
                i = 0
                while i <u MAX_MEDIA_SLOTS do
                    t0 := i
                    t1 = MediaHostSlot.SIZE
                    t0 *= t1
                    addr @t1, rstate
                    t1 += RuntimeState.media_host_slots
                    t1 += t0
                    t0 = mem64[t1 + MediaHostSlot.vmo_h]
                    if t0 ~= 0 then
                        t0 := i
                        t0 <<= 5
                        addr @t1, rstate
                        t1 += RuntimeState.media_paint_slots
                        t1 += t0
                        a0 = smem32[t1 + mtypes.MediaSlot.node_id]
                        if a0 <s 0 then
                            a0 := i
                            invoke free_media_slot
                        else
                            addr @t0, runner
                            t1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.node_count]
                            if a0 >=u t1 then
                                a0 := i
                                invoke free_media_slot
                            else
                                t1 = mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.nodes]
                                if t1 == 0 then
                                    a0 := i
                                    invoke free_media_slot
                                else
                                    movi @t0, mtypes.Node.SIZE
                                    a0 *= t0
                                    t1 += a0
                                    t0 = mem8[t1 + mtypes.Node.tag]
                                    if t0 ~= mtypes.Tag__Vector then
                                        if t0 ~= mtypes.Tag__Canvas then
                                            a0 := i
                                            invoke free_media_slot
                                        end
                                    end
                                end
                            end
                        end
                    end
                    i += 1
                end
            end
            ret
        end

    // find_media_slot_for_node(node_id: i32) -> ret0 = slot index 0..31 or -1
    align 4
    find_media_slot_for_node:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1, a1 @ abi.arg1, a2 @ abi.arg2
            if a0 <s 0 then
                r0 = -1
                ret
            end
            a1 = 0
            while a1 <u MAX_MEDIA_SLOTS do
                t0 := a1
                t1 = MediaHostSlot.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.media_host_slots
                t1 += t0
                t0 = mem64[t1 + MediaHostSlot.vmo_h]
                if t0 ~= 0 then
                    t0 := a1
                    t0 <<= 5
                    addr @t1, rstate
                    t1 += RuntimeState.media_paint_slots
                    t1 += t0
                    a2 = smem32[t1 + mtypes.MediaSlot.node_id]
                    if a2 == a0 then
                        r0 := a1
                        ret
                    end
                end
                a1 += 1
            end
            r0 = -1
            ret
        end

    // alloc_media_slot_for_node(node_id: i32) -> ret0 = slot index 0..23 (in-place, first free, or round-robin evict)
    align 4
    alloc_media_slot_for_node:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1, a1 @ abi.arg1, a2 @ abi.arg2
            // 1. Existing slot for node_id?
            a1 = 0
            while a1 <u MAX_MEDIA_SLOTS do
                t0 := a1
                t1 = MediaHostSlot.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.media_host_slots
                t1 += t0
                t0 = mem64[t1 + MediaHostSlot.vmo_h]
                if t0 ~= 0 then
                    t0 := a1
                    t0 <<= 5
                    addr @t1, rstate
                    t1 += RuntimeState.media_paint_slots
                    t1 += t0
                    a2 = smem32[t1 + mtypes.MediaSlot.node_id]
                    if a2 == a0 then
                        r0 := a1
                        ret
                    end
                end
                a1 += 1
            end
            // 2. First free slot?
            a1 = 0
            while a1 <u MAX_MEDIA_SLOTS do
                t0 := a1
                t1 = MediaHostSlot.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.media_host_slots
                t1 += t0
                t0 = mem64[t1 + MediaHostSlot.vmo_h]
                if t0 == 0 then
                    r0 := a1
                    ret
                end
                a1 += 1
            end
            // 3. Evict oldest round-robin slot
            addr @t0, rstate
            r0:32 = mem32[t0 + RuntimeState.media_next_evict]
            if r0 >=u MAX_MEDIA_SLOTS then
                r0 = 0
            end
            t1 := r0
            t1 += 1
            if t1 >=u MAX_MEDIA_SLOTS then
                t1 = 0
            end
            mem32[t0 + RuntimeState.media_next_evict] = t1:32
            ret
        end

    // evict_one_media_slot() -> ret0 = 1 if an active slot was evicted, 0 if all slots empty
    align 4
    evict_one_media_slot:
        do
            let cnt @ abi.s0, idx @ abi.s1, a0 @ abi.arg0, r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, align 16
                addr @t0, rstate
                idx:32 = mem32[t0 + RuntimeState.media_next_evict]
                if idx >=u MAX_MEDIA_SLOTS then
                    idx = 0
                end
                cnt = 0
                while cnt <u MAX_MEDIA_SLOTS do
                    t0 := idx
                    t1 = MediaHostSlot.SIZE
                    t0 *= t1
                    addr @t1, rstate
                    t1 += RuntimeState.media_host_slots
                    t1 += t0
                    t0 = mem64[t1 + MediaHostSlot.vmo_h]
                    if t0 ~= 0 then
                        a0 := idx
                        invoke free_media_slot
                        idx += 1
                        if idx >=u MAX_MEDIA_SLOTS then
                            idx = 0
                        end
                        addr @t0, rstate
                        mem32[t0 + RuntimeState.media_next_evict] = idx:32
                        r0 = 1
                        goto .done
                    end
                    idx += 1
                    if idx >=u MAX_MEDIA_SLOTS then
                        idx = 0
                    end
                    cnt += 1
                end
                r0 = 0
            .done:
            end
            ret
        end

    // os_decode_media_raw(node_id=arg0, src_ptr=arg1, src_len=arg2, max_w=arg3, max_h=arg4, out_tmp=arg5) -> ret0 = 1 ok, 0 fail
    // Probes header-sized pixel + transient scratch VMOs, decodes media, and IMMEDIATELY frees scratch VMO before returning.
    align 4
    os_decode_media_raw:
        do
            let nid @ abi.s0, src_p @ abi.s1, src_l @ abi.s2, out_p @ abi.s3, ok @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(max_w: u32, max_h: u32, pix_bytes: u64, scr_bytes: u64, new_pix_h: u64, new_pix_va: u64, scr_h: u64, scr_va: u64, mspec: u8[rcore.MediaDecodeSpec.SIZE]), align 16
                nid := a0
                src_p := a1
                src_l := a2
                mem32[stack + frame.max_w] = a3:32
                mem32[stack + frame.max_h] = a4:32
                out_p := a5
                ok = 0
                t0 = 0
                mem64[stack + frame.pix_bytes] = t0
                mem64[stack + frame.scr_bytes] = t0
                mem64[stack + frame.new_pix_h] = t0
                mem64[stack + frame.new_pix_va] = t0
                mem64[stack + frame.scr_h] = t0
                mem64[stack + frame.scr_va] = t0

                if out_p ~= 0 then
                    mem64[out_p + DecodedMediaTmp.pix_h] = t0
                    mem64[out_p + DecodedMediaTmp.pix_va] = t0
                    mem64[out_p + DecodedMediaTmp.pix_bytes] = t0
                end

                if nid <s 0 then
                    goto .done
                end
                if src_p == 0 then
                    goto .done
                end
                if src_l == 0 then
                    goto .done
                end
                if out_p == 0 then
                    goto .done
                end

                // 1. Probe exact header-sized pixel VMO & transient scratch VMO requirements (with JPEG max_w/max_h hints)
                a0 := src_p
                a1 := src_l
                a2:32 = mem32[stack + frame.max_w]
                a3:32 = mem32[stack + frame.max_h]
                addr_stack @a4, frame.pix_bytes
                addr_stack @a5, frame.scr_bytes
                invoke rcore.probe_media_alloc
                if r0 == 0 then
                    goto .cleanup
                end

                // 2. Transactional pixel VMO allocation (with Job-quota evict-and-retry fallback)
            .alloc_pix:
                a0 = mem64[stack + frame.pix_bytes]
                invoke rt.alloc_rw_vmo
                if r0 == 0 then
                    invoke evict_one_media_slot
                    if r0 ~= 0 then
                        goto .alloc_pix
                    end
                    goto .cleanup
                end
                mem64[stack + frame.new_pix_va] = r0
                mem64[stack + frame.new_pix_h] = r1

                // 3. Optional transient decode scratch VMO (always freed immediately after decode!)
                a0 = mem64[stack + frame.scr_bytes]
                if a0 ~= 0 then
                .alloc_scr:
                    a0 = mem64[stack + frame.scr_bytes]
                    invoke rt.alloc_rw_vmo
                    if r0 == 0 then
                        invoke evict_one_media_slot
                        if r0 ~= 0 then
                            goto .alloc_scr
                        end
                        goto .cleanup
                    end
                    mem64[stack + frame.scr_va] = r0
                    mem64[stack + frame.scr_h] = r1
                end

                // 4. Decode PNG / QOI / JPEG / VEX / GRD1 icon.vex via runner_core
                addr_stack @a1, frame.mspec
                mem32[a1 + rcore.MediaDecodeSpec.node_id] = nid:32
                t0 = 0
                mem32[a1 + rcore.MediaDecodeSpec._pad0] = t0:32
                mem64[a1 + rcore.MediaDecodeSpec.src_ptr] = src_p
                mem64[a1 + rcore.MediaDecodeSpec.src_len] = src_l
                t0 = mem64[stack + frame.new_pix_va]
                mem64[a1 + rcore.MediaDecodeSpec.dst_ptr] = t0
                t0 = mem64[stack + frame.pix_bytes]
                mem64[a1 + rcore.MediaDecodeSpec.dst_cap] = t0
                t0 = mem64[stack + frame.scr_va]
                mem64[a1 + rcore.MediaDecodeSpec.scratch_ptr] = t0
                t0 = mem64[stack + frame.scr_bytes]
                mem64[a1 + rcore.MediaDecodeSpec.scratch_cap] = t0

                addr @a0, runner
                invoke rcore.decode_loaded_media
                ok := r0

                // 5. Hand off decoded pixel VMO on success (scratch VMO is ALWAYS freed in .cleanup!)
                if ok ~= 0 then
                    t0 = mem64[stack + frame.new_pix_h]
                    mem64[out_p + DecodedMediaTmp.pix_h] = t0
                    t0 = mem64[stack + frame.new_pix_va]
                    mem64[out_p + DecodedMediaTmp.pix_va] = t0
                    t0 = mem64[stack + frame.pix_bytes]
                    mem64[out_p + DecodedMediaTmp.pix_bytes] = t0
                    t0 = 0
                    mem64[stack + frame.new_pix_h] = t0
                end

            .cleanup:
                a0 = mem64[stack + frame.scr_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.scr_va]
                    a2 = mem64[stack + frame.scr_bytes]
                    invoke rt.free_vmo
                end
                a0 = mem64[stack + frame.new_pix_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.new_pix_va]
                    a2 = mem64[stack + frame.pix_bytes]
                    invoke rt.free_vmo
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_commit_media_slot(nid=arg0, tmp_ptr=arg1, max_w=arg2, max_h=arg3, fit_mode=arg4, tilt_deg10=arg5) -> ret0 = 1 ok, 0 fail
    // Called AFTER source RO file VMO and scratch VMO are already unmapped & closed!
    // Performs optional decode-time bilinear downsampling (PNG/JPEG/QOI) or load-time VEX thumbnail rasterization into a tiny VMO,
    // immediately frees full-res / raw VMO, and commits the slot into rstate.media_host_slots / rstate.media_paint_slots while preserving orig_w/orig_h in runner.media_*.
    align 4
    os_commit_media_slot:
        do
            let nid @ abi.s0, tmp_p @ abi.s1, fit_m @ abi.s2, slot_w @ abi.s3, slot_h @ abi.s4, ok @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(max_w: u32, max_h: u32, tilt_deg10: i32, slot_kind: u32, thumb_h: u64, thumb_va: u64, thumb_bytes: u64, vscr_h: u64, vscr_va: u64, tw: u32, th: u32, plan: u8[rcore.DownsamplePlan.SIZE], bsurf: u8[blit.BlitSurface.SIZE], vspec: u8[vec.RenderSpec.SIZE]), align 16
                nid := a0
                tmp_p := a1
                mem32[stack + frame.max_w] = a2:32
                mem32[stack + frame.max_h] = a3:32
                fit_m:32 := a4:32
                mem32[stack + frame.tilt_deg10] = a5:32
                ok = 0
                t0 = 0
                mem64[stack + frame.thumb_h] = t0
                mem64[stack + frame.thumb_va] = t0
                mem64[stack + frame.thumb_bytes] = t0
                mem64[stack + frame.vscr_h] = t0
                mem64[stack + frame.vscr_va] = t0

                addr @t0, runner
                slot_w:32 = mem32[t0 + rcore.RunnerState.media_w]
                slot_h:32 = mem32[t0 + rcore.RunnerState.media_h]
                t1:32 = mem32[t0 + rcore.RunnerState.media_kind]

                if t1:32 == mtypes.MEDIA_KIND_PNG then
                    t0 = mtypes.MEDIA_SLOT_RGBA
                    mem32[stack + frame.slot_kind] = t0:32
                    a0:32 := slot_w:32
                    a1:32 := slot_h:32
                    a2:32 = mem32[stack + frame.max_w]
                    a3:32 = mem32[stack + frame.max_h]
                    a4:32 := fit_m:32
                    addr_stack @a5, frame.plan
                    invoke rcore.compute_downsample_plan

                    addr_stack @t0, frame.plan
                    t1:32 = mem32[t0 + rcore.DownsamplePlan.needed]
                    if t1:32 ~= 0 then
                    .alloc_thumb:
                        addr_stack @t0, frame.plan
                        a0 = mem64[t0 + rcore.DownsamplePlan.thumb_bytes]
                        invoke rt.alloc_rw_vmo
                        if r0 == 0 then
                            invoke evict_one_media_slot
                            if r0 ~= 0 then
                                goto .alloc_thumb
                            end
                            goto .fail_free_tmp
                        end
                        mem64[stack + frame.thumb_va] = r0
                        mem64[stack + frame.thumb_h] = r1

                        a0 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                        a1:32 := slot_w:32
                        a2 = mem64[stack + frame.thumb_va]
                        addr_stack @a3, frame.plan
                        invoke rcore.downsample_rgba_pixels

                        // Immediately unmap & close full-res decoded VMO!
                        a0 = mem64[tmp_p + DecodedMediaTmp.pix_h]
                        a1 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                        a2 = mem64[tmp_p + DecodedMediaTmp.pix_bytes]
                        invoke rt.free_vmo

                        // Swap tmp to tiny thumbnail VMO and update slot dimensions
                        t0 = mem64[stack + frame.thumb_h]
                        mem64[tmp_p + DecodedMediaTmp.pix_h] = t0
                        t0 = mem64[stack + frame.thumb_va]
                        mem64[tmp_p + DecodedMediaTmp.pix_va] = t0
                        addr_stack @t0, frame.plan
                        t1 = mem64[t0 + rcore.DownsamplePlan.thumb_bytes]
                        mem64[tmp_p + DecodedMediaTmp.pix_bytes] = t1
                        slot_w:32 = mem32[t0 + rcore.DownsamplePlan.dst_w]
                        slot_h:32 = mem32[t0 + rcore.DownsamplePlan.dst_h]
                    end
                else
                    t0 = mtypes.MEDIA_SLOT_VEX
                    mem32[stack + frame.slot_kind] = t0:32
                    // Load-time .vex thumbnail rasterization when bounded (max_w > 0 and max_h > 0)
                    a0:32 = mem32[stack + frame.max_w]
                    a1:32 = mem32[stack + frame.max_h]
                    if a0:32 >u 0 then
                        if a1:32 >u 0 then
                            // Clamp target thumbnail size to [16, 256]
                            if a0:32 <u 16 then
                                a0 = 16
                            end
                            if a0:32 >u 256 then
                                a0 = 256
                            end
                            if a1:32 <u 16 then
                                a1 = 16
                            end
                            if a1:32 >u 256 then
                                a1 = 256
                            end
                            mem32[stack + frame.tw] = a0:32
                            mem32[stack + frame.th] = a1:32

                            t0 := a0
                            t0 *= a1
                            t0 <<= 2
                            t0 += 4095
                            movi @t1, typ.PAGE_MASK
                            t0 &= t1
                            mem64[stack + frame.thumb_bytes] = t0

                        .alloc_vex_thumb:
                            a0 = mem64[stack + frame.thumb_bytes]
                            invoke rt.alloc_rw_vmo
                            if r0 == 0 then
                                invoke evict_one_media_slot
                                if r0 ~= 0 then
                                    goto .alloc_vex_thumb
                                end
                                goto .vex_fallback
                            end
                            mem64[stack + frame.thumb_va] = r0
                            mem64[stack + frame.thumb_h] = r1

                        .alloc_vex_scr:
                            movi @a0, 524288
                            invoke rt.alloc_rw_vmo
                            if r0 == 0 then
                                invoke evict_one_media_slot
                                if r0 ~= 0 then
                                    goto .alloc_vex_scr
                                end
                                goto .vex_fallback
                            end
                            mem64[stack + frame.vscr_va] = r0
                            mem64[stack + frame.vscr_h] = r1

                            // Initialize BlitSurface pointing at zero-initialized thumbnail pixel VMO
                            addr_stack @a0, frame.bsurf
                            a1 = mem64[stack + frame.thumb_va]
                            a2:32 = mem32[stack + frame.tw]
                            a3:32 = mem32[stack + frame.th]
                            a4:32 := a2:32
                            invoke blit.surface_init

                            // Populate vec.RenderSpec (tint_argb = 0, flags = 0, aspect-preserving fit in tw x th)
                            addr_stack @a1, frame.vspec
                            t0 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                            mem64[a1 + vec.RenderSpec.src_ptr] = t0
                            addr @t0, runner
                            t0 = mem64[t0 + rcore.RunnerState.media_len]
                            mem64[a1 + vec.RenderSpec.src_len] = t0
                            t0 = mem64[stack + frame.vscr_va]
                            mem64[a1 + vec.RenderSpec.scratch_ptr] = t0
                            movi @t0, 524288
                            mem64[a1 + vec.RenderSpec.scratch_len] = t0
                            t0 = 0
                            mem32[a1 + vec.RenderSpec.dst_x] = t0:32
                            mem32[a1 + vec.RenderSpec.dst_y] = t0:32
                            t0:32 = mem32[stack + frame.tw]
                            mem32[a1 + vec.RenderSpec.dst_width] = t0:32
                            t0:32 = mem32[stack + frame.th]
                            mem32[a1 + vec.RenderSpec.dst_height] = t0:32
                            t0 = 0
                            mem32[a1 + vec.RenderSpec.tint_argb] = t0:32
                            mem32[a1 + vec.RenderSpec.flags] = t0:32
                            mem64[a1 + vec.RenderSpec.out_diag] = t0

                            addr_stack @a0, frame.bsurf
                            invoke vec.render
                            ok := r0

                            // Always unmap + close transient VEX scratch VMO immediately
                            a0 = mem64[stack + frame.vscr_h]
                            a1 = mem64[stack + frame.vscr_va]
                            movi @a2, 524288
                            t0 = 0
                            mem64[stack + frame.vscr_h] = t0
                            mem64[stack + frame.vscr_va] = t0
                            invoke rt.free_vmo

                            if ok == 0 then
                                // Success: free raw .vex source VMO and promote thumbnail VMO to MEDIA_SLOT_RGBA
                                a0 = mem64[tmp_p + DecodedMediaTmp.pix_h]
                                a1 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                                a2 = mem64[tmp_p + DecodedMediaTmp.pix_bytes]
                                invoke rt.free_vmo

                                t0 = mem64[stack + frame.thumb_h]
                                mem64[tmp_p + DecodedMediaTmp.pix_h] = t0
                                t0 = mem64[stack + frame.thumb_va]
                                mem64[tmp_p + DecodedMediaTmp.pix_va] = t0
                                t0 = mem64[stack + frame.thumb_bytes]
                                mem64[tmp_p + DecodedMediaTmp.pix_bytes] = t0
                                t0 = 0
                                mem64[stack + frame.thumb_h] = t0
                                mem64[stack + frame.thumb_va] = t0
                                slot_w:32 = mem32[stack + frame.tw]
                                slot_h:32 = mem32[stack + frame.th]
                                t0 = mtypes.MEDIA_SLOT_RGBA
                                mem32[stack + frame.slot_kind] = t0:32
                                goto .vex_raster_done
                            end
                            ok = 0

                        .vex_fallback:
                            // Cleanly release any partially-allocated transient VMOs and keep raw MEDIA_SLOT_VEX
                            a0 = mem64[stack + frame.vscr_h]
                            if a0 ~= 0 then
                                a1 = mem64[stack + frame.vscr_va]
                                movi @a2, 524288
                                t0 = 0
                                mem64[stack + frame.vscr_h] = t0
                                invoke rt.free_vmo
                            end
                            a0 = mem64[stack + frame.thumb_h]
                            if a0 ~= 0 then
                                a1 = mem64[stack + frame.thumb_va]
                                a2 = mem64[stack + frame.thumb_bytes]
                                t0 = 0
                                mem64[stack + frame.thumb_h] = t0
                                invoke rt.free_vmo
                            end
                        .vex_raster_done:
                        end
                    end
                end

                // Allocate or replace slot for nid
                a0 := nid
                invoke alloc_media_slot_for_node
                mem64[stack + frame.thumb_h] = r0       // reuse thumb_h as slot_idx

                a0 := r0
                invoke free_media_slot

                // Populate host slot
                t0 = mem64[stack + frame.thumb_h]
                t1 = MediaHostSlot.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.media_host_slots
                t1 += t0
                a0 = mem64[tmp_p + DecodedMediaTmp.pix_h]
                mem64[t1 + MediaHostSlot.vmo_h] = a0
                a0 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                mem64[t1 + MediaHostSlot.va] = a0
                a0 = mem64[tmp_p + DecodedMediaTmp.pix_bytes]
                mem64[t1 + MediaHostSlot.bytes] = a0

                // Populate paint slot (mtypes.MediaSlot, 32 B)
                t0 = mem64[stack + frame.thumb_h]
                t0 <<= 5
                addr @t1, rstate
                t1 += RuntimeState.media_paint_slots
                t1 += t0
                mem32[t1 + mtypes.MediaSlot.node_id] = nid:32
                a1:32 = mem32[stack + frame.slot_kind]
                if a1:32 == mtypes.MEDIA_SLOT_RGBA then
                    a2 = mtypes.MEDIA_SLOT_RGBA
                    mem8[t1 + mtypes.MediaSlot.kind] = a2
                    a2 := slot_w
                    a2 *= slot_h
                    a2 <<= 2
                    mem64[t1 + mtypes.MediaSlot.len] = a2
                else
                    a2 = mtypes.MEDIA_SLOT_VEX
                    mem8[t1 + mtypes.MediaSlot.kind] = a2
                    addr @a0, runner
                    a2 = mem64[a0 + rcore.RunnerState.media_len]
                    mem64[t1 + mtypes.MediaSlot.len] = a2
                end
                mem8[t1 + mtypes.MediaSlot.fit_mode] = fit_m
                a2:32 = mem32[stack + frame.tilt_deg10]
                mem16[t1 + mtypes.MediaSlot.tilt_deg10] = a2
                mem32[t1 + mtypes.MediaSlot.w] = slot_w:32
                mem32[t1 + mtypes.MediaSlot.h] = slot_h:32
                a2 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                mem64[t1 + mtypes.MediaSlot.data] = a2

                // Clear tmp ownership and mark repaint
                a2 = 0
                mem64[tmp_p + DecodedMediaTmp.pix_h] = a2

                // Compute center-weighted chromatic average RGB for every MEDIA_SLOT_RGBA commit
                a1:32 = mem32[stack + frame.slot_kind]
                if a1:32 == mtypes.MEDIA_SLOT_RGBA then
                    a0 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                    a1:32 := slot_w:32
                    a2:32 := slot_h:32
                    addr @a3, runner
                    movi @t0, rcore.RunnerState.media_avg_r
                    a3 += t0
                    a4 := a3
                    a4 += 4
                    a5 := a4
                    a5 += 4
                    invoke rcore.compute_avg_rgb_premul
                else
                    addr @a0, runner
                    t0 = -1
                    mem32[a0 + rcore.RunnerState.media_avg_r] = t0:32
                    mem32[a0 + rcore.RunnerState.media_avg_g] = t0:32
                    mem32[a0 + rcore.RunnerState.media_avg_b] = t0:32
                end

                addr @t0, runner
                t1 = 1
                mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full] = t1:32
                mem32[t0 + rcore.RunnerState.need_paint] = t1:32
                ok = 1
                goto .done

            .fail_free_tmp:
                a0 = mem64[tmp_p + DecodedMediaTmp.pix_h]
                if a0 ~= 0 then
                    a1 = mem64[tmp_p + DecodedMediaTmp.pix_va]
                    a2 = mem64[tmp_p + DecodedMediaTmp.pix_bytes]
                    t0 = 0
                    mem64[tmp_p + DecodedMediaTmp.pix_h] = t0
                    invoke rt.free_vmo
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_load_media(path_ptr=arg0, mload_ptr=arg1) -> ret0 = 1 ok, 0 fail
    // Passing path_len == 0 frees ONLY node_id's media slot and triggers a repaint.
    align 4
    os_load_media:
        do
            let nid @ abi.s0, p_ptr @ abi.s1, p_len @ abi.s2, fsize @ abi.s3, ok @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(max_w: u32, max_h: u32, fit_mode: u32, tilt_deg10: i32, chan_h: u64, vmo_h: u64, map_va: u64, map_len: u64, tmp: u8[DecodedMediaTmp.SIZE], info: u8[sproto.ObjectInfo.SIZE]), align 16
                p_ptr := a0
                nid = smem32[a1 + rcore.MediaLoadArgs.node_id]
                p_len = mem64[a1 + rcore.MediaLoadArgs.path_len]
                t0:32 = mem32[a1 + rcore.MediaLoadArgs.max_w]
                mem32[stack + frame.max_w] = t0:32
                t0:32 = mem32[a1 + rcore.MediaLoadArgs.max_h]
                mem32[stack + frame.max_h] = t0:32
                t0:32 = mem32[a1 + rcore.MediaLoadArgs.fit_mode]
                mem32[stack + frame.fit_mode] = t0:32
                t0:32 = mem32[a1 + rcore.MediaLoadArgs.tilt_deg10]
                mem32[stack + frame.tilt_deg10] = t0:32
                fsize = 0
                ok = 0
                t0 = 0
                mem64[stack + frame.vmo_h] = t0
                mem64[stack + frame.map_va] = t0
                mem64[stack + frame.map_len] = t0

                if nid <s 0 then
                    goto .done
                end

                // path_len == 0: free ONLY node_id's slot and repaint
                if p_len == 0 then
                    a0 := nid
                    invoke find_media_slot_for_node
                    if r0 >=s 0 then
                        a0 := r0
                        invoke free_media_slot
                    end
                    addr @t0, runner
                    t1 = mtypes.MEDIA_KIND_NONE
                    mem32[t0 + rcore.RunnerState.media_kind] = t1:32
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.media_w] = t1:32
                    mem32[t0 + rcore.RunnerState.media_h] = t1:32
                    mem64[t0 + rcore.RunnerState.media_len] = t1
                    t1 = -1
                    mem32[t0 + rcore.RunnerState.media_avg_r] = t1:32
                    mem32[t0 + rcore.RunnerState.media_avg_g] = t1:32
                    mem32[t0 + rcore.RunnerState.media_avg_b] = t1:32
                    t1 = 1
                    mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full] = t1:32
                    mem32[t0 + rcore.RunnerState.need_paint] = t1:32
                    ok = 1
                    goto .done
                end

                a0 := p_ptr
                a1 := p_len
                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                p_ptr := r0
                p_len := r1
                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .done
                end
                if p_len == 0 then
                    goto .done
                end

                // 1. Resolve file (or `.app/` directory bundle's child `icon.vex`) via storage.open_path
                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := p_ptr
                a4 := p_len
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .done
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 == sproto.OBJECT_KIND_DIRECTORY then
                    a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                    addr @t1, rstate
                    a0 = mem64[stack + frame.chan_h]
                    a1 := t1
                    a1 += RuntimeState.fs_port_h
                    addr @a3, str_icon_vex
                    a4 = 8
                    addr_stack @a5, frame.info
                    invoke storage.open_path
                    if r0 ~= err.OK then
                        goto .done
                    end
                    addr_stack @t0, frame.info
                    t1 = mem16[t0 + sproto.ObjectInfo.kind]
                end
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .done
                end
                fsize = mem64[t0 + sproto.ObjectInfo.size_bytes]
                if fsize == 0 then
                    goto .done
                end

                // 2. Map RO VMO of source file via storage.map_file_as_memory
                a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                addr @t1, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t1
                a1 += RuntimeState.fs_port_h
                addr_stack @a3, frame.vmo_h
                invoke storage.map_file_as_memory
                if r0 ~= err.OK then
                    goto .cleanup
                end

                t0 := fsize
                t0 += 4095
                movi @t1, typ.PAGE_MASK
                t0 &= t1
                mem64[stack + frame.map_len] = t0

                movi @a0, proto.HANDLE_SELF_SPACE
                a1 = 0
                a2 = mem64[stack + frame.vmo_h]
                a3 = 0
                a4 := t0
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .cleanup
                end
                mem64[stack + frame.map_va] = r0

                // 3. Decode media into full-res pixel VMO (scratch VMO is freed inside os_decode_media_raw!)
                a1 := r0
                a0 := nid
                a2 := fsize
                a3:32 = mem32[stack + frame.max_w]
                a4:32 = mem32[stack + frame.max_h]
                addr_stack @a5, frame.tmp
                invoke os_decode_media_raw
                ok := r0

            .cleanup:
                // 4. Unmap & close source file RO VMO BEFORE downsampling & thumbnail VMO allocation!
                a0 = mem64[stack + frame.vmo_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.map_va]
                    a2 = mem64[stack + frame.map_len]
                    t0 = 0
                    mem64[stack + frame.vmo_h] = t0
                    mem64[stack + frame.map_va] = t0
                    mem64[stack + frame.map_len] = t0
                    invoke rt.free_vmo
                end

                // 5. Commit slot (with optional decode-time bilinear downsampling / VEX rasterization & immediate full-res VMO release!)
                if ok ~= 0 then
                    a0 := nid
                    addr_stack @a1, frame.tmp
                    a2:32 = mem32[stack + frame.max_w]
                    a3:32 = mem32[stack + frame.max_h]
                    a4:32 = mem32[stack + frame.fit_mode]
                    a5:32 = mem32[stack + frame.tilt_deg10]
                    invoke os_commit_media_slot
                    ok := r0
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_decode_peek_thumb64(path_ptr=arg0, path_len=arg1, out_tmp=arg2, out_w=arg3, out_h=arg4) -> ret0 = 1 ok, 0 fail
    // Decodes a PNG/JPEG/QOI or .vex/.app file into a tiny <= 64x64 premultiplied ARGB8888 transient VMO.
    // All intermediate source/scratch VMOs are unmapped & closed before returning; on failure out_tmp->pix_h == 0.
    align 4
    os_decode_peek_thumb64:
        do
            let p_ptr @ abi.s0, p_len @ abi.s1, out_tmp @ abi.s2, out_w @ abi.s3, out_h @ abi.s4, ok @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(fsize: u64, chan_h: u64, vmo_h: u64, map_va: u64, map_len: u64, thumb_h: u64, thumb_va: u64, thumb_bytes: u64, vscr_h: u64, vscr_va: u64, dec_w: u32, dec_h: u32, info: u8[sproto.ObjectInfo.SIZE], plan: u8[rcore.DownsamplePlan.SIZE], bsurf: u8[blit.BlitSurface.SIZE], vspec: u8[vec.RenderSpec.SIZE]), align 16
                p_ptr := a0
                p_len := a1
                out_tmp := a2
                out_w := a3
                out_h := a4
                ok = 0

                t0 = 0
                mem64[out_tmp + DecodedMediaTmp.pix_h] = t0
                mem64[out_tmp + DecodedMediaTmp.pix_va] = t0
                mem64[out_tmp + DecodedMediaTmp.pix_bytes] = t0
                mem32[out_w] = t0:32
                mem32[out_h] = t0:32
                mem64[stack + frame.fsize] = t0
                mem64[stack + frame.chan_h] = t0
                mem64[stack + frame.vmo_h] = t0
                mem64[stack + frame.map_va] = t0
                mem64[stack + frame.map_len] = t0
                mem64[stack + frame.thumb_h] = t0
                mem64[stack + frame.thumb_va] = t0
                mem64[stack + frame.thumb_bytes] = t0
                mem64[stack + frame.vscr_h] = t0
                mem64[stack + frame.vscr_va] = t0

                if p_ptr == 0 then
                    goto .done
                end
                if p_len == 0 then
                    goto .done
                end

                a0 := p_ptr
                a1 := p_len
                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                p_ptr := r0
                p_len := r1
                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .done
                end
                if p_len == 0 then
                    goto .done
                end

                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := p_ptr
                a4 := p_len
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .done
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 == sproto.OBJECT_KIND_DIRECTORY then
                    a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                    addr @t1, rstate
                    a0 = mem64[stack + frame.chan_h]
                    a1 := t1
                    a1 += RuntimeState.fs_port_h
                    addr @a3, str_icon_vex
                    a4 = 8
                    addr_stack @a5, frame.info
                    invoke storage.open_path
                    if r0 ~= err.OK then
                        goto .done
                    end
                    addr_stack @t0, frame.info
                    t1 = mem16[t0 + sproto.ObjectInfo.kind]
                end
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .done
                end
                t1 = mem64[t0 + sproto.ObjectInfo.size_bytes]
                if t1 == 0 then
                    goto .done
                end
                mem64[stack + frame.fsize] = t1

                a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                addr @t1, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t1
                a1 += RuntimeState.fs_port_h
                addr_stack @a3, frame.vmo_h
                invoke storage.map_file_as_memory
                if r0 ~= err.OK then
                    goto .unmap_src
                end

                t0 = mem64[stack + frame.fsize]
                t0 += 4095
                movi @t1, typ.PAGE_MASK
                t0 &= t1
                mem64[stack + frame.map_len] = t0

                movi @a0, proto.HANDLE_SELF_SPACE
                a1 = 0
                a2 = mem64[stack + frame.vmo_h]
                a3 = 0
                a4 := t0
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .unmap_src
                end
                mem64[stack + frame.map_va] = r0

                a0 = 0
                a1 := r0
                a2 = mem64[stack + frame.fsize]
                a3 = 64
                a4 = 64
                a5 := out_tmp
                invoke os_decode_media_raw
                ok := r0

            .unmap_src:
                a0 = mem64[stack + frame.vmo_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.map_va]
                    a2 = mem64[stack + frame.map_len]
                    t0 = 0
                    mem64[stack + frame.vmo_h] = t0
                    mem64[stack + frame.map_va] = t0
                    mem64[stack + frame.map_len] = t0
                    invoke rt.free_vmo
                end

                if ok == 0 then
                    goto .fail_free
                end
                ok = 0

                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.media_w]
                mem32[stack + frame.dec_w] = t1:32
                t1:32 = mem32[t0 + rcore.RunnerState.media_h]
                mem32[stack + frame.dec_h] = t1:32
                t1:32 = mem32[t0 + rcore.RunnerState.media_kind]

                if t1:32 == mtypes.MEDIA_KIND_PNG then
                    a0:32 = mem32[stack + frame.dec_w]
                    a1:32 = mem32[stack + frame.dec_h]
                    a2 = 64
                    a3 = 64
                    a4 = mtypes.MEDIA_FIT_CONTAIN
                    addr_stack @a5, frame.plan
                    invoke rcore.compute_downsample_plan

                    addr_stack @t0, frame.plan
                    t1:32 = mem32[t0 + rcore.DownsamplePlan.needed]
                    if t1:32 ~= 0 then
                    .alloc_ds_thumb:
                        addr_stack @t0, frame.plan
                        a0 = mem64[t0 + rcore.DownsamplePlan.thumb_bytes]
                        mem64[stack + frame.thumb_bytes] = a0
                        invoke rt.alloc_rw_vmo
                        if r0 == 0 then
                            invoke evict_one_media_slot
                            if r0 ~= 0 then
                                goto .alloc_ds_thumb
                            end
                            goto .fail_free
                        end
                        mem64[stack + frame.thumb_va] = r0
                        mem64[stack + frame.thumb_h] = r1

                        a0 = mem64[out_tmp + DecodedMediaTmp.pix_va]
                        a1:32 = mem32[stack + frame.dec_w]
                        a2 = mem64[stack + frame.thumb_va]
                        addr_stack @a3, frame.plan
                        invoke rcore.downsample_rgba_pixels

                        // Free full-res decoded VMO immediately
                        a0 = mem64[out_tmp + DecodedMediaTmp.pix_h]
                        a1 = mem64[out_tmp + DecodedMediaTmp.pix_va]
                        a2 = mem64[out_tmp + DecodedMediaTmp.pix_bytes]
                        invoke rt.free_vmo

                        t0 = mem64[stack + frame.thumb_h]
                        mem64[out_tmp + DecodedMediaTmp.pix_h] = t0
                        t0 = mem64[stack + frame.thumb_va]
                        mem64[out_tmp + DecodedMediaTmp.pix_va] = t0
                        t0 = mem64[stack + frame.thumb_bytes]
                        mem64[out_tmp + DecodedMediaTmp.pix_bytes] = t0
                        t0 = 0
                        mem64[stack + frame.thumb_h] = t0
                        mem64[stack + frame.thumb_va] = t0

                        addr_stack @t0, frame.plan
                        t1:32 = mem32[t0 + rcore.DownsamplePlan.dst_w]
                        mem32[stack + frame.dec_w] = t1:32
                        t1:32 = mem32[t0 + rcore.DownsamplePlan.dst_h]
                        mem32[stack + frame.dec_h] = t1:32
                    end

                    t0:32 = mem32[stack + frame.dec_w]
                    mem32[out_w] = t0:32
                    t0:32 = mem32[stack + frame.dec_h]
                    mem32[out_h] = t0:32
                    ok = 1
                    goto .done
                else
                    // Rasterize .vex source into a 64x64 premul ARGB8888 VMO (16384 B = 4 pages)
                    movi @t0, 16384
                    mem64[stack + frame.thumb_bytes] = t0

                .alloc_peek_vex_thumb:
                    movi @a0, 16384
                    invoke rt.alloc_rw_vmo
                    if r0 == 0 then
                        invoke evict_one_media_slot
                        if r0 ~= 0 then
                            goto .alloc_peek_vex_thumb
                        end
                        goto .fail_free
                    end
                    mem64[stack + frame.thumb_va] = r0
                    mem64[stack + frame.thumb_h] = r1

                .alloc_peek_vex_scr:
                    movi @a0, 524288
                    invoke rt.alloc_rw_vmo
                    if r0 == 0 then
                        invoke evict_one_media_slot
                        if r0 ~= 0 then
                            goto .alloc_peek_vex_scr
                        end
                        goto .fail_free
                    end
                    mem64[stack + frame.vscr_va] = r0
                    mem64[stack + frame.vscr_h] = r1

                    addr_stack @a0, frame.bsurf
                    a1 = mem64[stack + frame.thumb_va]
                    a2 = 64
                    a3 = 64
                    a4 = 64
                    invoke blit.surface_init

                    addr_stack @a1, frame.vspec
                    t0 = mem64[out_tmp + DecodedMediaTmp.pix_va]
                    mem64[a1 + vec.RenderSpec.src_ptr] = t0
                    addr @t0, runner
                    t0 = mem64[t0 + rcore.RunnerState.media_len]
                    mem64[a1 + vec.RenderSpec.src_len] = t0
                    t0 = mem64[stack + frame.vscr_va]
                    mem64[a1 + vec.RenderSpec.scratch_ptr] = t0
                    movi @t0, 524288
                    mem64[a1 + vec.RenderSpec.scratch_len] = t0
                    t0 = 0
                    mem32[a1 + vec.RenderSpec.dst_x] = t0:32
                    mem32[a1 + vec.RenderSpec.dst_y] = t0:32
                    t0 = 64
                    mem32[a1 + vec.RenderSpec.dst_width] = t0:32
                    mem32[a1 + vec.RenderSpec.dst_height] = t0:32
                    t0 = 0
                    mem32[a1 + vec.RenderSpec.tint_argb] = t0:32
                    mem32[a1 + vec.RenderSpec.flags] = t0:32
                    mem64[a1 + vec.RenderSpec.out_diag] = t0

                    addr_stack @a0, frame.bsurf
                    invoke vec.render
                    ok := r0

                    // Always free VEX scratch and raw .vex source VMO immediately
                    a0 = mem64[stack + frame.vscr_h]
                    a1 = mem64[stack + frame.vscr_va]
                    movi @a2, 524288
                    t0 = 0
                    mem64[stack + frame.vscr_h] = t0
                    mem64[stack + frame.vscr_va] = t0
                    invoke rt.free_vmo

                    a0 = mem64[out_tmp + DecodedMediaTmp.pix_h]
                    a1 = mem64[out_tmp + DecodedMediaTmp.pix_va]
                    a2 = mem64[out_tmp + DecodedMediaTmp.pix_bytes]
                    t0 = 0
                    mem64[out_tmp + DecodedMediaTmp.pix_h] = t0
                    mem64[out_tmp + DecodedMediaTmp.pix_va] = t0
                    mem64[out_tmp + DecodedMediaTmp.pix_bytes] = t0
                    invoke rt.free_vmo

                    if ok == 0 then
                        t0 = mem64[stack + frame.thumb_h]
                        mem64[out_tmp + DecodedMediaTmp.pix_h] = t0
                        t0 = mem64[stack + frame.thumb_va]
                        mem64[out_tmp + DecodedMediaTmp.pix_va] = t0
                        t0 = mem64[stack + frame.thumb_bytes]
                        mem64[out_tmp + DecodedMediaTmp.pix_bytes] = t0
                        t0 = 0
                        mem64[stack + frame.thumb_h] = t0
                        mem64[stack + frame.thumb_va] = t0
                        t0 = 64
                        mem32[out_w] = t0:32
                        mem32[out_h] = t0:32
                        ok = 1
                        goto .done
                    end
                    ok = 0
                end

            .fail_free:
                a0 = mem64[stack + frame.vscr_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.vscr_va]
                    movi @a2, 524288
                    t0 = 0
                    mem64[stack + frame.vscr_h] = t0
                    invoke rt.free_vmo
                end
                a0 = mem64[stack + frame.thumb_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.thumb_va]
                    a2 = mem64[stack + frame.thumb_bytes]
                    t0 = 0
                    mem64[stack + frame.thumb_h] = t0
                    invoke rt.free_vmo
                end
                a0 = mem64[out_tmp + DecodedMediaTmp.pix_h]
                if a0 ~= 0 then
                    a1 = mem64[out_tmp + DecodedMediaTmp.pix_va]
                    a2 = mem64[out_tmp + DecodedMediaTmp.pix_bytes]
                    t0 = 0
                    mem64[out_tmp + DecodedMediaTmp.pix_h] = t0
                    mem64[out_tmp + DecodedMediaTmp.pix_va] = t0
                    mem64[out_tmp + DecodedMediaTmp.pix_bytes] = t0
                    invoke rt.free_vmo
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_load_folder_peek(args_ptr=arg0) -> ret0 = 1 ok, 0 fail
    // Decodes 1 or 2 sample images into transient 64x64 VMOs, composes a single size_px x size_px
    // live-peek manila folder thumbnail via mren.compose_folder_peek_rgba, immediately releases
    // both transient VMOs, and commits the thumbnail into alloc_media_slot_for_node(node_id).
    align 4
    os_load_folder_peek:
        do
            let args_p @ abi.s0, nid @ abi.s1, sz @ abi.s2, out_h @ abi.s3, out_va @ abi.s4, ok @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(out_bytes: u64, slot_idx: u64, w1: u32, h1: u32, w2: u32, h2: u32, tmp1: u8[DecodedMediaTmp.SIZE], tmp2: u8[DecodedMediaTmp.SIZE], bsurf: u8[blit.BlitSurface.SIZE], spec: u8[mren.FolderPeekSpec.SIZE]), align 16
                args_p := a0
                nid = smem32[args_p + rcore.FolderPeekArgs.node_id]
                sz:32 = mem32[args_p + rcore.FolderPeekArgs.size_px]
                out_h = 0
                out_va = 0
                ok = 0

                t0 = 0
                mem64[stack + frame.out_bytes] = t0
                mem32[stack + frame.w1] = t0:32
                mem32[stack + frame.h1] = t0:32
                mem32[stack + frame.w2] = t0:32
                mem32[stack + frame.h2] = t0:32
                addr_stack @a0, frame.tmp1
                mem64[a0 + DecodedMediaTmp.pix_h] = t0
                mem64[a0 + DecodedMediaTmp.pix_va] = t0
                mem64[a0 + DecodedMediaTmp.pix_bytes] = t0
                addr_stack @a0, frame.tmp2
                mem64[a0 + DecodedMediaTmp.pix_h] = t0
                mem64[a0 + DecodedMediaTmp.pix_va] = t0
                mem64[a0 + DecodedMediaTmp.pix_bytes] = t0

                if nid <s 0 then
                    goto .done
                end
                if sz == 0 then
                    goto .done
                end

                // 1. Decode path1 into transient <= 64x64 premul ARGB VMO
                a0 = mem64[args_p + rcore.FolderPeekArgs.path1_ptr]
                a1 = mem64[args_p + rcore.FolderPeekArgs.path1_len]
                addr_stack @a2, frame.tmp1
                addr_stack @a3, frame.w1
                addr_stack @a4, frame.h1
                invoke os_decode_peek_thumb64
                if r0 == 0 then
                    goto .cleanup
                end

                // 2. Optionally decode path2 into second transient <= 64x64 premul ARGB VMO
                a1 = mem64[args_p + rcore.FolderPeekArgs.path2_len]
                if a1 ~= 0 then
                    a0 = mem64[args_p + rcore.FolderPeekArgs.path2_ptr]
                    addr_stack @a2, frame.tmp2
                    addr_stack @a3, frame.w2
                    addr_stack @a4, frame.h2
                    invoke os_decode_peek_thumb64
                end

                // 3. Allocate single size_px x size_px RW thumbnail VMO (zero-initialized by kernel)
                t0 := sz
                t0 *= sz
                t0 <<= 2
                t0 += 4095
                movi @t1, typ.PAGE_MASK
                t0 &= t1
                mem64[stack + frame.out_bytes] = t0

            .alloc_out:
                a0 = mem64[stack + frame.out_bytes]
                invoke rt.alloc_rw_vmo
                if r0 == 0 then
                    invoke evict_one_media_slot
                    if r0 ~= 0 then
                        goto .alloc_out
                    end
                    goto .cleanup
                end
                out_va := r0
                out_h := r1

                // 4. Compose layered manila folder + tilted mini-prints via mren.compose_folder_peek_rgba
                addr_stack @a0, frame.bsurf
                a1 := out_va
                a2:32 := sz:32
                a3:32 := sz:32
                a4:32 := sz:32
                invoke blit.surface_init

                addr_stack @a0, frame.spec
                addr_stack @t0, frame.bsurf
                mem64[a0 + mren.FolderPeekSpec.dst] = t0
                addr_stack @t0, frame.tmp1
                t1 = mem64[t0 + DecodedMediaTmp.pix_va]
                mem64[a0 + mren.FolderPeekSpec.img1_px] = t1
                t1:32 = mem32[stack + frame.w1]
                mem32[a0 + mren.FolderPeekSpec.img1_w] = t1:32
                t1:32 = mem32[stack + frame.h1]
                mem32[a0 + mren.FolderPeekSpec.img1_h] = t1:32
                addr_stack @t0, frame.tmp2
                t1 = mem64[t0 + DecodedMediaTmp.pix_va]
                mem64[a0 + mren.FolderPeekSpec.img2_px] = t1
                t1:32 = mem32[stack + frame.w2]
                mem32[a0 + mren.FolderPeekSpec.img2_w] = t1:32
                t1:32 = mem32[stack + frame.h2]
                mem32[a0 + mren.FolderPeekSpec.img2_h] = t1:32
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.theme]
                mem32[a0 + mren.FolderPeekSpec.dark] = t1:32
                invoke mren.compose_folder_peek_rgba

                // 5. Immediately unmap & close BOTH transient 64x64 source VMOs
                addr_stack @t0, frame.tmp2
                a0 = mem64[t0 + DecodedMediaTmp.pix_h]
                if a0 ~= 0 then
                    a1 = mem64[t0 + DecodedMediaTmp.pix_va]
                    a2 = mem64[t0 + DecodedMediaTmp.pix_bytes]
                    t1 = 0
                    mem64[t0 + DecodedMediaTmp.pix_h] = t1
                    invoke rt.free_vmo
                end
                addr_stack @t0, frame.tmp1
                a0 = mem64[t0 + DecodedMediaTmp.pix_h]
                if a0 ~= 0 then
                    a1 = mem64[t0 + DecodedMediaTmp.pix_va]
                    a2 = mem64[t0 + DecodedMediaTmp.pix_bytes]
                    t1 = 0
                    mem64[t0 + DecodedMediaTmp.pix_h] = t1
                    invoke rt.free_vmo
                end

                // 6. Commit composed thumbnail into media slot for nid
                a0 := nid
                invoke alloc_media_slot_for_node
                mem64[stack + frame.slot_idx] = r0

                a0 := r0
                invoke free_media_slot

                t0 = mem64[stack + frame.slot_idx]
                t1 = MediaHostSlot.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.media_host_slots
                t1 += t0
                mem64[t1 + MediaHostSlot.vmo_h] = out_h
                mem64[t1 + MediaHostSlot.va] = out_va
                a0 = mem64[stack + frame.out_bytes]
                mem64[t1 + MediaHostSlot.bytes] = a0

                t0 = mem64[stack + frame.slot_idx]
                t0 <<= 5
                addr @t1, rstate
                t1 += RuntimeState.media_paint_slots
                t1 += t0
                mem32[t1 + mtypes.MediaSlot.node_id] = nid:32
                a2 = mtypes.MEDIA_SLOT_RGBA
                mem8[t1 + mtypes.MediaSlot.kind] = a2
                a2 = mtypes.MEDIA_FIT_CONTAIN
                mem8[t1 + mtypes.MediaSlot.fit_mode] = a2
                a2 = 0
                mem16[t1 + mtypes.MediaSlot.tilt_deg10] = a2
                mem32[t1 + mtypes.MediaSlot.w] = sz:32
                mem32[t1 + mtypes.MediaSlot.h] = sz:32
                mem64[t1 + mtypes.MediaSlot.data] = out_va
                a2 := sz
                a2 *= sz
                a2 <<= 2
                mem64[t1 + mtypes.MediaSlot.len] = a2

                // Transfer VMO ownership to slot and trigger repaint
                out_h = 0
                addr @t0, runner
                t1 = 1
                mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full] = t1:32
                mem32[t0 + rcore.RunnerState.need_paint] = t1:32
                ok = 1

            .cleanup:
                addr_stack @t0, frame.tmp2
                a0 = mem64[t0 + DecodedMediaTmp.pix_h]
                if a0 ~= 0 then
                    a1 = mem64[t0 + DecodedMediaTmp.pix_va]
                    a2 = mem64[t0 + DecodedMediaTmp.pix_bytes]
                    t1 = 0
                    mem64[t0 + DecodedMediaTmp.pix_h] = t1
                    invoke rt.free_vmo
                end
                addr_stack @t0, frame.tmp1
                a0 = mem64[t0 + DecodedMediaTmp.pix_h]
                if a0 ~= 0 then
                    a1 = mem64[t0 + DecodedMediaTmp.pix_va]
                    a2 = mem64[t0 + DecodedMediaTmp.pix_bytes]
                    t1 = 0
                    mem64[t0 + DecodedMediaTmp.pix_h] = t1
                    invoke rt.free_vmo
                end
                if out_h ~= 0 then
                    a0 := out_h
                    a1 := out_va
                    a2 = mem64[stack + frame.out_bytes]
                    out_h = 0
                    invoke rt.free_vmo
                end
            .done:
                r0 := ok
            end
            ret
        end

    // ---- Non-Blocking Async Lazy DataOffer & Zero-Copy Reader Engine (DT-M4) ----

    // os_data_request(offer_id, mime_ptr, mime_len, req_tag) -> ret0 = 1 ok, 0 busy/error
    align 4
    os_data_request:
        do
            let oid @ abi.s0, mp @ abi.s1, ml @ abi.s2, rtag @ abi.s3, slot_i @ abi.s4, rx_h @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(pair: u64[2], tx_h: u64, deadline: u64), align 16
                oid := a0
                mp := a1
                ml := a2
                rtag := a3
                rx_h = 0
                t0 = 0
                mem64[stack + frame.tx_h] = t0

                if oid == 0 then
                    goto .fail
                end
                if mp == 0 then
                    goto .fail
                end
                if ml == 0 then
                    goto .fail
                end

                // 1. Find free InflightTransfer slot (0..MAX_INFLIGHT_TRANSFERS-1)
                slot_i = 0
            .find_slot:
                if slot_i >=u MAX_INFLIGHT_TRANSFERS then
                    goto .fail
                end
                t0 := slot_i
                t1 = InflightTransfer.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.xfers
                t1 += t0
                t0 = mem64[t1 + InflightTransfer.rx_h]
                if t0 == 0 then
                    goto .got_slot
                end
                slot_i += 1
                goto .find_slot

            .got_slot:
                // 2. Create 1-slot direct peer-to-peer channel pair (tx_end, rx_end)
                a0 = sc.SYS_CHAN_CREATE
                movi @a1, proto.HANDLE_SELF_JOB
                a2 = 1
                a3 = 0
                addr_stack @a4, frame.pair
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .fail
                end

                addr_stack @t0, frame.pair
                t1 = mem64[t0 + 0]
                mem64[stack + frame.tx_h] = t1
                rx_h = mem64[t0 + 8]

                // 3. Send MSG_DATA_REQUEST moving tx_end (attenuated to RIGHT_WRITE | RIGHT_TRANSFER)
                addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                a1 := oid
                a2 := mp
                a3:32 := ml:32
                a4 = mem64[stack + frame.tx_h]
                invoke window.send_data_request
                if r0 ~= err.OK then
                    // Close both ends on send error
                    a1 = mem64[stack + frame.tx_h]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    if rx_h ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := rx_h
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .fail
                end
                t0 = 0
                mem64[stack + frame.tx_h] = t0          // moved atomically to Porygon -> source

                // 4. Bind rx_end to rstate.port_h with KEY_DATA_RX_0 + slot_i
                a0 = sc.SYS_PORT_BIND
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                a2 := rx_h
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 := slot_i
                a4 += KEY_DATA_RX_0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rx_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    goto .fail
                end

                // 5. Arm 5-second one-shot timeout timer (KEY_DATA_TO_0 + slot_i)
                invoke usys.u_clock_monotonic
                movi @t0, DATA_XFER_TIMEOUT_NS
                r0 += t0
                mem64[stack + frame.deadline] = r0

                a0 = sc.SYS_PORT_TIMER
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                a2 = mem64[stack + frame.deadline]
                a3 := slot_i
                a3 += KEY_DATA_TO_0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 = 0
                end

                // 6. Commit InflightTransfer slot
                t0 := slot_i
                t1 = InflightTransfer.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.xfers
                t1 += t0
                mem64[t1 + InflightTransfer.rx_h] = rx_h
                mem64[t1 + InflightTransfer.timer_id] = r0
                mem64[t1 + InflightTransfer.req_tag] = rtag
                r0 = 1
                goto .done

            .fail:
                r0 = 0
            .done:
            end
            ret
        end

    // os_data_reply_inline(data_ptr, data_len) -> ret0 = 1 ok, 0 fail
    // Sends DATA_MODE_INLINE payload to rstate.pending_send_tx and closes pending_send_tx.
    align 4
    os_data_reply_inline:
        do
            let tx_h @ abi.s0, ok @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0

            frame save abi.lr, abi.s0, abi.s1, align 16
                ok = 0
                addr @t0, rstate
                tx_h = mem64[t0 + RuntimeState.pending_send_tx]
                if tx_h == 0 then
                    goto .done
                end
                a2:32 := a1:32
                a1 := a0
                a0 := tx_h
                invoke window.send_data_payload_inline
                if r0 == err.OK then
                    ok = 1
                end

                addr @t0, rstate
                a1 = 0
                mem64[t0 + RuntimeState.pending_send_tx] = a1
                a0 = sc.SYS_HANDLE_CLOSE
                a1 := tx_h
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            .done:
                r0 := ok
            end
            ret
        end

    // os_data_reply_file(path_ptr, path_len) -> ret0 = 1 ok, 0 fail
    // Zero-copy 2 GiB file transfer: derives an attenuated single-file RO Storage ChannelEnd and moves it directly to peer!
    align 4
    os_data_reply_file:
        do
            let tx_h @ abi.s0, p_ptr @ abi.s1, p_len @ abi.s2, fsize @ abi.s3, der_ch @ abi.s4, ok @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(chan_h: u64, info: u8[sproto.ObjectInfo.SIZE]), align 16
                ok = 0
                der_ch = 0
                addr @t0, rstate
                tx_h = mem64[t0 + RuntimeState.pending_send_tx]
                if tx_h == 0 then
                    goto .done
                end

                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                p_ptr := r0
                p_len := r1
                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .close_tx
                end
                if p_len == 0 then
                    goto .close_tx
                end

                // 1. Resolve file via storage.open_path
                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := p_ptr
                a4 := p_len
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .close_tx
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .close_tx
                end
                fsize = mem64[t0 + sproto.ObjectInfo.size_bytes]
                a2 = mem64[t0 + sproto.ObjectInfo.object_id]

                // 2. Mint attenuated single-file RO Storage ChannelEnd via storage.derive_root
                addr @t0, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t0
                a1 += RuntimeState.fs_port_h
                movi @a3, typ.RIGHT_READ | typ.RIGHT_INSPECT
                invoke storage.derive_root
                if r1 ~= err.OK then
                    goto .close_tx
                end
                der_ch := r0
                if der_ch == 0 then
                    goto .close_tx
                end

                // 3. Move derived RO Storage ChannelEnd directly to peer (0 bytes copied!)
                a0 := tx_h
                a1 = proto.DATA_MODE_STORAGE_FILE
                a2 := fsize
                a3 := der_ch
                movi @a4, typ.RIGHT_READ | typ.RIGHT_WRITE | typ.RIGHT_TRANSFER
                invoke window.send_data_payload_handle
                if r0 == err.OK then
                    der_ch = 0          // moved atomically to peer
                    ok = 1
                end

            .close_tx:
                if der_ch ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := der_ch
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                addr @t0, rstate
                t1 = 0
                mem64[t0 + RuntimeState.pending_send_tx] = t1
                a0 = sc.SYS_HANDLE_CLOSE
                a1 := tx_h
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
            .done:
                r0 := ok
            end
            ret
        end

    // os_reader_read(rid, off, req_len, vm_ptr, nargs) -> nret (1: string or nil)
    align 4
    os_reader_read:
        do
            let rptr @ abi.s0, off_v @ abi.s1, rlen @ abi.s2, vm_p @ abi.s3, nargs_v @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, align 16
                off_v := a1
                rlen := a2
                vm_p := a3
                nargs_v:32 := a4:32

                if a0 <s 1 then
                    goto .push_nil
                end
                if a0 >s MAX_READERS then
                    goto .push_nil
                end
                t0 := a0
                t0 -= 1
                t1 = OpenReader.SIZE
                t0 *= t1
                addr @rptr, rstate
                rptr += RuntimeState.readers
                rptr += t0

                t0:32 = mem32[rptr + OpenReader.kind]
                if t0:32 == READER_KIND_NONE then
                    goto .push_nil
                end
                if off_v <s 0 then
                    goto .push_nil
                end
                if rlen <=s 0 then
                    goto .push_nil
                end
                t1 = mem64[rptr + OpenReader.size_bytes]
                if off_v >=u t1 then
                    // EOF -> return empty string ""
                    a0 := vm_p
                    a1 := nargs_v
                    addr @a2, str_reader_read
                    a3 = 0
                    invoke rcore.push_str_result
                    goto .done
                end
                t1 -= off_v
                if rlen >u t1 then
                    rlen := t1
                end

                if t0:32 == READER_KIND_FILE then
                    movi @t1, 3840
                    if rlen >u t1 then
                        rlen := t1
                    end
                    a0 = mem64[rptr + OpenReader.handle]
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.port_h]
                    a2 := off_v
                    addr @a3, dir_list_buf
                    a4 := rlen
                    movi @a5, UNTRUSTED_FS_TIMEOUT_NS
                    invoke storage.read_untrusted_file_chunk
                    if r0 ~= err.OK then
                        goto .push_nil
                    end
                    a3 := r1
                    a0 := vm_p
                    a1 := nargs_v
                    addr @a2, dir_list_buf
                    invoke rcore.push_str_result
                    goto .done
                elseif t0:32 == READER_KIND_VMO then
                    t0 = mem64[rptr + OpenReader.map_va]
                    if t0 == 0 then
                        goto .push_nil
                    end
                    movi @t1, 65536
                    if rlen >u t1 then
                        rlen := t1
                    end
                    a2 := t0
                    a2 += off_v
                    a0 := vm_p
                    a1 := nargs_v
                    a3 := rlen
                    invoke rcore.push_str_result
                    goto .done
                end

            .push_nil:
                a0 := vm_p
                a1 := nargs_v
                a2 = 0
                a3 = 0
                invoke rcore.push_str_result
            .done:
            end
            ret
        end

    // os_reader_load_media(rid, node_id) -> ret0 = 1 ok, 0 fail
    // Renders a received RO_STORAGE_FILE or RO_VMO directly into a <vector> media node (0 bytes through Lua heap!).
    align 4
    os_reader_load_media:
        do
            let rptr @ abi.s0, nid @ abi.s1, fsize @ abi.s2, tmp_h @ abi.s3, tmp_va @ abi.s4, ok @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(tmp_len: u64, dtmp: u8[DecodedMediaTmp.SIZE]), align 16
                nid := a1
                ok = 0
                tmp_h = 0
                tmp_va = 0
                t0 = 0
                mem64[stack + frame.tmp_len] = t0

                if nid <s 0 then
                    goto .done
                end
                if a0 <s 1 then
                    goto .done
                end
                if a0 >s MAX_READERS then
                    goto .done
                end
                t0 := a0
                t0 -= 1
                t1 = OpenReader.SIZE
                t0 *= t1
                addr @rptr, rstate
                rptr += RuntimeState.readers
                rptr += t0

                t0:32 = mem32[rptr + OpenReader.kind]
                fsize = mem64[rptr + OpenReader.size_bytes]
                if fsize == 0 then
                    goto .done
                end
                movi @t1, rt.MAX_ASSET_BYTES
                if fsize >u t1 then
                    goto .done
                end

                if t0:32 == READER_KIND_VMO then
                    a1 = mem64[rptr + OpenReader.map_va]
                    if a1 == 0 then
                        goto .done
                    end
                    a0 := nid
                    a2 := fsize
                    a3 = 0
                    a4 = 0
                    addr_stack @a5, frame.dtmp
                    invoke os_decode_media_raw
                    if r0 ~= 0 then
                        a0 := nid
                        addr_stack @a1, frame.dtmp
                        a2 = 0
                        a3 = 0
                        a4 = mtypes.MEDIA_FIT_CONTAIN
                        a5 = 0
                        invoke os_commit_media_slot
                        ok := r0
                    end
                elseif t0:32 == READER_KIND_FILE then
                    t0 := fsize
                    t0 += 4095
                    movi @t1, typ.PAGE_MASK
                    t0 &= t1
                    mem64[stack + frame.tmp_len] = t0
                    a0 := t0
                    invoke rt.alloc_rw_vmo
                    if r0 == 0 then
                        goto .done
                    end
                    tmp_va := r0
                    tmp_h := r1

                    a0 = mem64[rptr + OpenReader.handle]
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.port_h]
                    a2 = 0
                    a3 := tmp_va
                    a4 := fsize
                    movi @a5, UNTRUSTED_FS_TIMEOUT_NS
                    invoke storage.read_untrusted_file_chunk
                    if r0 == err.OK then
                        if r1 >u 0 then
                            a2 := r1
                            a0 := nid
                            a1 := tmp_va
                            a3 = 0
                            a4 = 0
                            addr_stack @a5, frame.dtmp
                            invoke os_decode_media_raw
                            ok := r0
                        end
                    end

                    a0 := tmp_h
                    a1 := tmp_va
                    a2 = mem64[stack + frame.tmp_len]
                    invoke rt.free_vmo

                    if ok ~= 0 then
                        a0 := nid
                        addr_stack @a1, frame.dtmp
                        a2 = 0
                        a3 = 0
                        a4 = mtypes.MEDIA_FIT_CONTAIN
                        a5 = 0
                        invoke os_commit_media_slot
                        ok := r0
                    end
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_reader_close(rid) -> ret0 = 1 ok, 0 fail
    align 4
    os_reader_close:
        do
            let rptr @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, align 16
                if a0 <s 1 then
                    r0 = 0
                    goto .done
                end
                if a0 >s MAX_READERS then
                    r0 = 0
                    goto .done
                end
                t0 := a0
                t0 -= 1
                t1 = OpenReader.SIZE
                t0 *= t1
                addr @rptr, rstate
                rptr += RuntimeState.readers
                rptr += t0

                t0:32 = mem32[rptr + OpenReader.kind]
                if t0:32 == READER_KIND_NONE then
                    r0 = 0
                    goto .done
                end
                if t0:32 == READER_KIND_VMO then
                    a0 = mem64[rptr + OpenReader.handle]
                    a1 = mem64[rptr + OpenReader.map_va]
                    a2 = mem64[rptr + OpenReader.map_len]
                    invoke rt.free_vmo
                elseif t0:32 == READER_KIND_FILE then
                    a1 = mem64[rptr + OpenReader.handle]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end
                a0 := rptr
                a1 = OpenReader.SIZE
                invoke mem.zero
                r0 = 1
            .done:
            end
            ret
        end

    // handle_data_rx_event(slot_idx, is_timeout)
    // Processes completed or timed-out non-blocking DataOffer transfers on KEY_DATA_RX_i / KEY_DATA_TO_i.
    align 4
    handle_data_rx_event:
        do
            let rx_h @ abi.s0, rtag @ abi.s1, rx_obj @ abi.s2, mode_v @ abi.s3, tot_b @ abi.s4, rid @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(is_to: u64, tid: u64, blen: u64, mva: u64, mlen: u64), align 16
                mem64[stack + frame.is_to] = a1
                rx_obj = 0
                rid = 0

                if a0 >=u MAX_INFLIGHT_TRANSFERS then
                    goto .done
                end
                t0 := a0
                t1 = InflightTransfer.SIZE
                t0 *= t1
                addr @t1, rstate
                t1 += RuntimeState.xfers
                t1 += t0

                rx_h = mem64[t1 + InflightTransfer.rx_h]
                if rx_h == 0 then
                    goto .done
                end
                t0 = mem64[t1 + InflightTransfer.timer_id]
                mem64[stack + frame.tid] = t0
                rtag = mem64[t1 + InflightTransfer.req_tag]

                // Clear transfer slot immediately before invoking Lua (re-entrancy safe!)
                t0 = 0
                mem64[t1 + InflightTransfer.rx_h] = t0
                mem64[t1 + InflightTransfer.timer_id] = t0
                mem64[t1 + InflightTransfer.req_tag] = t0

                // Cancel 5s timeout timer if this was a data-ready wakeup
                t0 = mem64[stack + frame.is_to]
                if t0 == 0 then
                    a2 = mem64[stack + frame.tid]
                    if a2 ~= 0 then
                        a0 = sc.SYS_PORT_CANCEL
                        addr @t1, rstate
                        a1 = mem64[t1 + RuntimeState.port_h]
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                else
                    // Timeout: close rx_h and report error to Lua
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rx_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    goto .report_err
                end

                // Read 1-shot MSG_DATA_PAYLOAD from rx_h and close rx_h
                a0 := rx_h
                addr @a1, ev_rx_buf
                movi @a2, ipc.CHAN_MAX_MSG_BYTES
                addr @a3, rx_handle
                invoke window.receive_event
                mem64[stack + frame.blen] = r0
                mode_v := r1

                a0 = sc.SYS_HANDLE_CLOSE
                a1 := rx_h
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5

                addr @t0, rx_handle
                rx_obj = mem64[t0]
                t1 = 0
                mem64[t0] = t1

                if mode_v ~= err.OK then
                    goto .report_err
                end
                t0 = mem64[stack + frame.blen]
                if t0 <u proto.DataPayloadHeader.SIZE then
                    goto .report_err
                end
                addr @t0, ev_rx_buf
                t1 = mem16[t0 + proto.Header.kind]
                if t1 ~= proto.MSG_DATA_PAYLOAD then
                    goto .report_err
                end

                mode_v:32 = mem32[t0 + proto.Header.aux]
                tot_b = mem64[t0 + proto.DataPayloadHeader.total_bytes]

                if mode_v:32 == proto.DATA_MODE_INLINE then
                    // Close any unexpected handle
                    if rx_obj ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a1 := rx_obj
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                        rx_obj = 0
                    end
                    t0 = mem64[stack + frame.blen]
                    t0 -= proto.DataPayloadHeader.SIZE
                    if tot_b <u t0 then
                        t0 := tot_b
                    end
                    // Binary-safe direct Kahlua string push via kstr_new (ZERO cb_buf escaping!)
                    addr @a0, kahlua_vm
                    addr @a1, str_sdk_xfer_data
                    a2 = 15
                    addr @a3, ev_rx_buf
                    a3 += proto.DataPayloadHeader.SIZE
                    a4 := t0
                    invoke rcore.set_vm_global_bytes

                    a0 := rtag
                    a1 = 1
                    a2 = 0
                    a3 = 0
                    addr @a4, cb_buf
                    movi @a5, CALLBACK_BUF_CAP
                    invoke rcore.format_transfer_done_callback
                    if r0 ~= 0 then
                        a1 := r0
                        addr @a0, cb_buf
                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                        invoke eval_kahlua_checked
                    end
                    goto .done

                elseif mode_v:32 == proto.DATA_MODE_STORAGE_FILE then
                    if rx_obj == 0 then
                        goto .report_err
                    end
                    // Inspect rx_obj -> must be OBJ_CHANNEL_END
                    a0 = sc.SYS_HANDLE_INSPECT
                    a1 := rx_obj
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        goto .report_err
                    end
                    r0 &= 0xFFFF
                    if r0 ~= typ.OBJ_CHANNEL_END then
                        goto .report_err
                    end

                    // Verify real file size via bounded 2 s untrusted RPC
                    a0 := rx_obj
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.port_h]
                    movi @a2, UNTRUSTED_FS_TIMEOUT_NS
                    invoke storage.inspect_untrusted_file_size
                    if r0 ~= err.OK then
                        goto .report_err
                    end
                    tot_b := r1

                    // Allocate free OpenReader slot (1..MAX_READERS)
                    rid = 1
                .find_fr:
                    if rid >u MAX_READERS then
                        goto .report_err
                    end
                    t0 := rid
                    t0 -= 1
                    t1 = OpenReader.SIZE
                    t0 *= t1
                    addr @t1, rstate
                    t1 += RuntimeState.readers
                    t1 += t0
                    t0:32 = mem32[t1 + OpenReader.kind]
                    if t0:32 == READER_KIND_NONE then
                        t0 = READER_KIND_FILE
                        mem32[t1 + OpenReader.kind] = t0:32
                        mem64[t1 + OpenReader.handle] = rx_obj
                        mem64[t1 + OpenReader.size_bytes] = tot_b
                        t0 = 0
                        mem64[t1 + OpenReader.map_va] = t0
                        mem64[t1 + OpenReader.map_len] = t0
                        rx_obj = 0
                        goto .notify_file
                    end
                    rid += 1
                    goto .find_fr

                .notify_file:
                    a0 := rtag
                    a1 = 2
                    a2 := rid
                    a3 := tot_b
                    addr @a4, cb_buf
                    movi @a5, CALLBACK_BUF_CAP
                    invoke rcore.format_transfer_done_callback
                    if r0 ~= 0 then
                        a1 := r0
                        addr @a0, cb_buf
                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                        invoke eval_kahlua_checked
                    end
                    goto .done

                elseif mode_v:32 == proto.DATA_MODE_VMO_RO then
                    if rx_obj == 0 then
                        goto .report_err
                    end
                    // Verify OBJ_VMOBJ AND VMO_F_SEALED_RO (proving write_maps == 0!)
                    a0 = sc.SYS_HANDLE_INSPECT
                    a1 := rx_obj
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 ~= err.OK then
                        goto .report_err
                    end
                    t0 := r0
                    t0 &= 0xFFFF
                    if t0 ~= typ.OBJ_VMOBJ then
                        goto .report_err
                    end
                    t0 := r0
                    t0 >>= 48
                    t0 &= mm.VMO_F_SEALED_RO
                    if t0 == 0 then
                        goto .report_err
                    end

                    // Map RO if non-empty and within MAX_ASSET_BYTES
                    t0 = 0
                    mem64[stack + frame.mva] = t0
                    mem64[stack + frame.mlen] = t0
                    if tot_b >u 0 then
                        movi @t1, rt.MAX_ASSET_BYTES
                        if tot_b >u t1 then
                            goto .report_err
                        end
                        t0 := tot_b
                        t0 += 4095
                        movi @t1, typ.PAGE_MASK
                        t0 &= t1
                        mem64[stack + frame.mlen] = t0

                        movi @a0, proto.HANDLE_SELF_SPACE
                        a1 = 0
                        a2 := rx_obj
                        a3 = 0
                        a4 := t0
                        a5 = mm.VM_PROT_READ
                        invoke usys.u_sys_vm_map
                        if r1 ~= err.OK then
                            goto .report_err
                        end
                        mem64[stack + frame.mva] = r0
                    end

                    // Allocate free OpenReader slot (1..MAX_READERS)
                    rid = 1
                .find_vr:
                    if rid >u MAX_READERS then
                        a0 := rx_obj
                        a1 = mem64[stack + frame.mva]
                        a2 = mem64[stack + frame.mlen]
                        invoke rt.free_vmo
                        rx_obj = 0
                        goto .report_err
                    end
                    t0 := rid
                    t0 -= 1
                    t1 = OpenReader.SIZE
                    t0 *= t1
                    addr @t1, rstate
                    t1 += RuntimeState.readers
                    t1 += t0
                    t0:32 = mem32[t1 + OpenReader.kind]
                    if t0:32 == READER_KIND_NONE then
                        t0 = READER_KIND_VMO
                        mem32[t1 + OpenReader.kind] = t0:32
                        mem64[t1 + OpenReader.handle] = rx_obj
                        mem64[t1 + OpenReader.size_bytes] = tot_b
                        t0 = mem64[stack + frame.mva]
                        mem64[t1 + OpenReader.map_va] = t0
                        t0 = mem64[stack + frame.mlen]
                        mem64[t1 + OpenReader.map_len] = t0
                        rx_obj = 0
                        goto .notify_vmo
                    end
                    rid += 1
                    goto .find_vr

                .notify_vmo:
                    a0 := rtag
                    a1 = 3
                    a2 := rid
                    a3 := tot_b
                    addr @a4, cb_buf
                    movi @a5, CALLBACK_BUF_CAP
                    invoke rcore.format_transfer_done_callback
                    if r0 ~= 0 then
                        a1 := r0
                        addr @a0, cb_buf
                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                        invoke eval_kahlua_checked
                    end
                    goto .done
                end

            .report_err:
                if rx_obj ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rx_obj
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                a0 := rtag
                a1 = 0
                a2 = 0
                a3 = 0
                addr @a4, cb_buf
                movi @a5, CALLBACK_BUF_CAP
                invoke rcore.format_transfer_done_callback
                if r0 ~= 0 then
                    a1 := r0
                    addr @a0, cb_buf
                    movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                    invoke eval_kahlua_checked
                end
            .done:
            end
            ret
        end

    // os_set_wallpaper(path_ptr=arg0, path_len=arg1, fit_mode=arg2) -> ret0 = 1 ok, 0 fail
    // Supports builtin selectors ("default:auto"/"day"/"night"/"solid"), fit-only ("fit:zoom"/"centered"/"spanned"),
    // solid hex ("solid:#RRGGBB"), and GFS image/VEX paths (fsize >= 8, moved as RO VMO) with trailing spec bytes (<= 128 B).
    align 4
    os_set_wallpaper:
        do
            let p_ptr @ abi.s0, p_len @ abi.s1, fsize @ abi.s2, ok @ abi.s3, orig_p @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(chan_h: u64, vmo_h: u64, info: u8[sproto.ObjectInfo.SIZE], winfo: u8[rcore.WallpaperTargetInfo.SIZE], msg_buf: u8[proto.Header.SIZE + 128], desc: u8[ipc.ChanMsgDesc.SIZE], grant: u8[st.HandleGrant.SIZE]), align 16
                p_ptr := a0
                orig_p := a0
                p_len := a1
                fsize = 0
                ok = 0
                t0 = 0
                mem64[stack + frame.vmo_h] = t0

                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.settings_h]
                if t1 == 0 then
                    goto .done
                end
                if p_len == 0 then
                    goto .done
                end

                // Classify target string via runner_core
                a0 := p_ptr
                a1 := p_len
                // a2 already holds fit_mode
                addr_stack @a3, frame.winfo
                invoke rcore.classify_wallpaper_target

                addr_stack @t0, frame.winfo
                t1:32 = mem32[t0 + rcore.WallpaperTargetInfo.kind]
                if t1:32 == 0 then
                    goto .done
                end

                // Copy trailing spec bytes (0..128) into msg_buf[16 .. 16 + spec_len)
                a2:32 = mem32[t0 + rcore.WallpaperTargetInfo.spec_len]
                if a2:32 ~= 0 then
                    addr_stack @a0, frame.msg_buf
                    a0 += proto.Header.SIZE
                    a1 := orig_p
                    invoke mem.copy
                end

                addr_stack @t0, frame.winfo
                t1:32 = mem32[t0 + rcore.WallpaperTargetInfo.kind]
                if t1:32 == 1 then
                    // Built-in / solid:#RRGGBB / fit:* (0 handles)
                    addr_stack @a0, frame.msg_buf
                    a1 = proto.SHELL_SET_WALLPAPER
                    mem16[a0 + proto.Header.kind] = a1
                    a1:32 = mem32[t0 + rcore.WallpaperTargetInfo.flags]
                    a1 &= 3
                    mem16[a0 + proto.Header.flags] = a1
                    a1:32 = mem32[t0 + rcore.WallpaperTargetInfo.spec_len]
                    a1 += proto.Header.SIZE
                    mem32[a0 + proto.Header.size] = a1:32
                    a2 = 0
                    mem32[a0 + proto.Header.serial] = a2:32
                    a2:32 = mem32[t0 + rcore.WallpaperTargetInfo.aux]
                    mem32[a0 + proto.Header.aux] = a2:32

                    addr_stack @t1, frame.desc
                    mem64[t1 + ipc.ChanMsgDesc.bytes_ptr] = a0
                    mem32[t1 + ipc.ChanMsgDesc.bytes_len] = a1:32
                    a2 = 0
                    mem64[t1 + ipc.ChanMsgDesc.handles_ptr] = a2
                    mem32[t1 + ipc.ChanMsgDesc.handles_len] = a2:32
                    mem32[t1 + ipc.ChanMsgDesc.flags] = a2:32
                    mem32[t1 + ipc.ChanMsgDesc.pad] = a2:32

                    a0 = sc.SYS_CHAN_SEND
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.settings_h]
                    addr_stack @a2, frame.desc
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        ok = 1
                    end
                    goto .done
                end

                // Custom GFS file path: resolve target channel (storage_h or volumes_h)
                a0 := p_ptr
                a1 := p_len
                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                p_ptr := r0
                p_len := r1
                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .done
                end
                if p_len == 0 then
                    goto .done
                end

                // 1. Resolve file via storage.open_path
                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := p_ptr
                a4 := p_len
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .done
                end
                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .done
                end
                fsize = mem64[t0 + sproto.ObjectInfo.size_bytes]
                if fsize <u 8 then
                    goto .done
                end

                // 2. Snapshot RO VMO via storage.map_file_as_memory
                a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                addr @t1, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t1
                a1 += RuntimeState.fs_port_h
                addr_stack @a3, frame.vmo_h
                invoke storage.map_file_as_memory
                if r0 ~= err.OK then
                    goto .cleanup
                end

                // 3. Build SHELL_SET_WALLPAPER header + trailing path + GRANT_MOVE descriptor
                addr_stack @t0, frame.msg_buf
                addr_stack @t1, frame.winfo
                a0 = proto.SHELL_SET_WALLPAPER
                mem16[t0 + proto.Header.kind] = a0
                a0:32 = mem32[t1 + rcore.WallpaperTargetInfo.flags]
                a0 &= 3
                mem16[t0 + proto.Header.flags] = a0
                a1:32 = mem32[t1 + rcore.WallpaperTargetInfo.spec_len]
                a1 += proto.Header.SIZE
                mem32[t0 + proto.Header.size] = a1:32
                a0 = 0
                mem32[t0 + proto.Header.serial] = a0:32
                mem32[t0 + proto.Header.aux] = fsize:32

                addr_stack @a0, frame.grant
                t1 = mem64[stack + frame.vmo_h]
                mem64[a0 + st.HandleGrant.src_handle] = t1
                t1 = 0
                mem32[a0 + st.HandleGrant.dst_slot] = t1:32
                movi @t1, typ.RIGHT_READ | typ.RIGHT_MAP | typ.RIGHT_INSPECT | typ.RIGHT_TRANSFER
                mem32[a0 + st.HandleGrant.rights_mask] = t1:32
                t1 = st.GRANT_MOVE
                mem32[a0 + st.HandleGrant.flags] = t1:32
                t1 = 0
                mem32[a0 + st.HandleGrant.pad] = t1:32

                addr_stack @t1, frame.desc
                mem64[t1 + ipc.ChanMsgDesc.bytes_ptr] = t0
                mem32[t1 + ipc.ChanMsgDesc.bytes_len] = a1:32
                mem64[t1 + ipc.ChanMsgDesc.handles_ptr] = a0
                a1 = 1
                mem32[t1 + ipc.ChanMsgDesc.handles_len] = a1:32
                a1 = 0
                mem32[t1 + ipc.ChanMsgDesc.flags] = a1:32
                mem32[t1 + ipc.ChanMsgDesc.pad] = a1:32

                a0 = sc.SYS_CHAN_SEND
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.settings_h]
                addr_stack @a2, frame.desc
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    t0 = 0
                    mem64[stack + frame.vmo_h] = t0     // moved atomically to Emerald -> Porygon
                    ok = 1
                end

            .cleanup:
                a1 = mem64[stack + frame.vmo_h]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            .done:
                r0 := ok
            end
            ret
        end

    // os_set_font(path_ptr, path_len, role_hint) -> ret0 = 1 ok, 0 fail
    // Requires granted system_settings / shell-control channel (rstate.settings_h).
    // Validates via rcore.validate_font_path (rejects >= 128 B, NUL/control/DEL/'\"'/'\\', "..", slash-only).
    // Empty string "" or "default" sends path_len = 0 to restore the bundled default system font.
    align 4
    os_set_font:
        do
            let p_ptr @ abi.s0, p_len @ abi.s1, r_hint @ abi.s2, ok @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, locals(req: u8[proto.FontRequest.SIZE]), align 16
                p_ptr := a0
                p_len := a1
                r_hint:32 := a2:32
                ok = 0

                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.settings_h]
                if t1 == 0 then
                    goto .done
                end

                a0 := p_ptr
                a1 := p_len
                invoke rcore.validate_font_path
                if r0 <s 0 then
                    goto .done
                end
                p_len := r0

                addr_stack @a0, frame.req
                a1 = proto.FontRequest.SIZE
                invoke mem.zero

                addr_stack @t0, frame.req
                t1 = proto.SHELL_SET_FONT
                mem16[t0 + proto.Header.kind] = t1
                t1 = proto.FontRequest.SIZE
                mem32[t0 + proto.Header.size] = t1:32
                mem32[t0 + proto.FontRequest.path_len] = p_len:32
                mem32[t0 + proto.FontRequest.role_hint] = r_hint:32

                if p_len ~= 0 then
                    a0 := t0
                    a0 += proto.FontRequest.path
                    a1 := p_ptr
                    a2 := p_len
                    invoke mem.copy
                end

                addr @t0, rstate
                a0 = mem64[t0 + RuntimeState.settings_h]
                addr_stack @a1, frame.req
                a2 = proto.FontRequest.SIZE
                a3 = 0
                invoke window.send_raw
                if r0 == err.OK then
                    ok = 1
                end

            .done:
                r0 := ok
            end
            ret
        end

    // sync_cursor_if_changed() — delegates to shared rt.sync_cursor
    align 4
    sync_cursor_if_changed:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, t0 @ abi.t0
            addr @t0, runner
            a2 = mem8[t0 + rcore.RunnerState.tree + mtypes.Tree.active_cursor]
            addr @a0, rstate
            addr @a1, rstate
                    a1 = mem64[a1 + RuntimeState.cur_win_ch]
            tail_invoke rt.sync_cursor
        end

    // flush_pending_ipc() — sends pending appearance, clipboard, app launch, notify, and prefs via window.*
    align 4
    flush_pending_ipc:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, locals(nreq: u8[proto.NotifyMessage.SIZE], preq: u8[proto.PrefsRequest.SIZE]), align 16
                // 1. Clipboard copy (MSG_CLIPBOARD_SET on HANDLE_WINDOW)
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.clip_copy_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.clip_copy_pending] = t1:32
                    addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                    addr @a1, runner
                    a2:32 = mem32[a1 + rcore.RunnerState.clip_out_len]
                    movi @t1, rcore.RunnerState.clip_out_buf
                    a1 += t1
                    invoke window.clipboard_set
                end

                // 2. Clipboard get (MSG_CLIPBOARD_GET on HANDLE_WINDOW)
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.clip_get_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.clip_get_pending] = t1:32
                    addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                    invoke window.clipboard_get
                end

                // 2b. Programmatic window resize (MSG_SET_SIZE on HANDLE_WINDOW)
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.win_resize_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.win_resize_pending] = t1:32
                    a1:32 = mem32[t0 + rcore.RunnerState.win_resize_w]
                    a2:32 = mem32[t0 + rcore.RunnerState.win_resize_h]
                    addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                    invoke window.set_size
                end

                // Remaining shell-control messages require granted system_settings ChannelEnd
                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.settings_h]
                if t1 == 0 then
                    addr @t0, runner
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.appear_pending] = t1:32
                    mem32[t0 + rcore.RunnerState.launch_pending] = t1:32
                    mem32[t0 + rcore.RunnerState.notify_pending] = t1:32
                    mem32[t0 + rcore.RunnerState.prefs_pending] = t1:32
                    goto .done
                end

                // 3. SHELL_SET_APPEARANCE via window.send_appearance
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.appear_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.appear_pending] = t1:32
                    a1:32 = mem32[t0 + rcore.RunnerState.appear_theme]
                    a2:32 = mem32[t0 + rcore.RunnerState.appear_accent]
                    a3:32 = mem32[t0 + rcore.RunnerState.appear_scale]
                    addr @t0, rstate
                    a0 = mem64[t0 + RuntimeState.settings_h]
                    invoke window.send_appearance
                end

                // 4. SHELL_LAUNCH_APP / SHELL_LAUNCH_APP_ARGS via window.send_launch_app[_args]
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.launch_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.launch_pending] = t1:32
                    a4:32 = mem32[t0 + rcore.RunnerState.launch_arg_out_len]
                    a2:32 = mem32[t0 + rcore.RunnerState.launch_len]
                    a1 := t0
                    movi @t1, rcore.RunnerState.launch_buf
                    a1 += t1
                    if a4:32 ~= 0 then
                        a3 := t0
                        movi @t1, rcore.RunnerState.launch_arg_out
                        a3 += t1
                        addr @t0, rstate
                        a0 = mem64[t0 + RuntimeState.settings_h]
                        invoke window.send_launch_app_args
                    else
                        addr @t0, rstate
                        a0 = mem64[t0 + RuntimeState.settings_h]
                        invoke window.send_launch_app
                    end
                end

                // 5. SHELL_NOTIFY via window.send_notify
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.notify_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.notify_pending] = t1:32
                    addr_stack @a0, frame.nreq
                    a1 = proto.NotifyMessage.SIZE
                    invoke mem.zero
                    addr_stack @t0, frame.nreq
                    t1 = 1
                    mem32[t0 + proto.NotifyMessage.urgency] = t1:32

                    addr @a1, runner
                    a2:32 = mem32[a1 + rcore.RunnerState.notify_title_len]
                    if a2 >u 47 then
                        a2 = 47
                    end
                    mem16[t0 + proto.NotifyMessage.title_len] = a2
                    a0 := t0
                    a0 += proto.NotifyMessage.title
                    movi @t1, rcore.RunnerState.notify_title
                    a1 += t1
                    invoke mem.copy

                    addr_stack @t0, frame.nreq
                    addr @a1, runner
                    a2:32 = mem32[a1 + rcore.RunnerState.notify_body_len]
                    if a2 >u 95 then
                        a2 = 95
                    end
                    mem16[t0 + proto.NotifyMessage.body_len] = a2
                    a0 := t0
                    a0 += proto.NotifyMessage.body
                    movi @t1, rcore.RunnerState.notify_body
                    a1 += t1
                    invoke mem.copy

                    addr_stack @t0, frame.nreq
                    addr @a1, runner
                    a2:32 = mem32[a1 + rcore.RunnerState.notify_icon_len]
                    if a2 >u 47 then
                        a2 = 47
                    end
                    mem16[t0 + proto.NotifyMessage.icon_len] = a2
                    a0 := t0
                    a0 += proto.NotifyMessage.icon
                    movi @t1, rcore.RunnerState.notify_icon
                    a1 += t1
                    invoke mem.copy

                    addr @t0, rstate
                    a0 = mem64[t0 + RuntimeState.settings_h]
                    addr_stack @a1, frame.nreq
                    invoke window.send_notify
                end

                // 6. SHELL_SET_PREFS via window.send_prefs
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.prefs_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.prefs_pending] = t1:32
                    addr_stack @a0, frame.preq
                    a1 = proto.PrefsRequest.SIZE
                    invoke mem.zero
                    addr_stack @t0, frame.preq
                    addr @a0, runner
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_night_light]
                    mem32[t0 + proto.PrefsRequest.night_light] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_hot_corners]
                    mem32[t0 + proto.PrefsRequest.hot_corners] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_dock_intellihide]
                    mem32[t0 + proto.PrefsRequest.dock_intellihide] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_onboarding_done]
                    mem32[t0 + proto.PrefsRequest.onboarding_done] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_clock_24h]
                    mem32[t0 + proto.PrefsRequest.clock_24h] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_dnd]
                    mem32[t0 + proto.PrefsRequest.dnd_enabled] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_dock_icon_size]
                    mem32[t0 + proto.PrefsRequest.dock_icon_size] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_text_scale]
                    mem32[t0 + proto.PrefsRequest.text_scale] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_natural_scroll]
                    mem32[t0 + proto.PrefsRequest.natural_scroll] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_reduce_motion]
                    mem32[t0 + proto.PrefsRequest.reduce_motion] = t1:32
                    t1:32 = mem32[a0 + rcore.RunnerState.prefs_flags]
                    mem16[t0 + proto.Header.flags] = t1

                    addr @t0, rstate
                    a0 = mem64[t0 + RuntimeState.settings_h]
                    addr_stack @a1, frame.preq
                    invoke window.send_prefs
                end

                // 7. SHELL_SET_KEYMAP via window.send_header
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.keymap_pending]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.keymap_pending] = t1:32
                    a3:32 = mem32[t0 + rcore.RunnerState.keymap_req_id]
                    addr @t0, rstate
                    a0 = mem64[t0 + RuntimeState.settings_h]
                    if a0 ~= 0 then
                        a1 = proto.SHELL_SET_KEYMAP
                        a2 = 0
                        invoke window.send_header
                    end
                end
            .done:
            end
            ret
        end

    // reload_chooser_dir() — lists runner.tree.chooser.dir_path via Slot 8 Storage Protocol v1 (if granted) and populates entries
    align 4
    reload_chooser_dir:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                addr @a0, runner
                invoke rcore.chooser_list_begin

                // Pass 1: directories first
                addr @t0, runner
                movi @t1, rcore.RunnerState.tree + mtypes.Tree.chooser + mtypes.OverlayFileChooser.dir_len
                t0 += t1
                a1 = mem16[t0]
                addr @a0, runner
                movi @t1, rcore.RunnerState.tree + mtypes.Tree.chooser + mtypes.OverlayFileChooser.dir_path
                a0 += t1
                a2 = 0
                a3 = 1
                invoke os_list_dir

                // Pass 2: regular files second
                addr @t0, runner
                movi @t1, rcore.RunnerState.tree + mtypes.Tree.chooser + mtypes.OverlayFileChooser.dir_len
                t0 += t1
                a1 = mem16[t0]
                addr @a0, runner
                movi @t1, rcore.RunnerState.tree + mtypes.Tree.chooser + mtypes.OverlayFileChooser.dir_path
                a0 += t1
                a2 = 0
                a3 = 2
                invoke os_list_dir

                addr @a0, runner
                invoke rcore.chooser_list_finish
            end
            ret
        end

    // os_user_op_rpc(subop=arg0, req_ptr=arg1, req_len=arg2, rep_buf=arg3, timeout_ms=arg4)
    // -> (status=ret0: 0=ok, 1=denied, 2=invalid/exists, -1=timeout; rep_len=ret1)
    align 4
    os_user_op_rpc:
        do
            let subop @ abi.s0, rep_p @ abi.s1, dline @ abi.s2, sh @ abi.s3, st_v @ abi.s4, alen @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(tx: u8[proto.UserOpMsg.SIZE]), align 16
                subop := a0
                rep_p := a3
                dline := a4             // temporarily hold timeout_ms
                st_v := a1              // temporarily hold req_ptr
                alen := a2              // temporarily hold req_len

                addr @t0, rstate
                sh = mem64[t0 + RuntimeState.settings_h]
                if sh == 0 then
                    r0 = 1
                    r1 = 0
                    goto .done
                end

                if alen >u 251 then
                    r0 = 2
                    r1 = 0
                    goto .done
                end

                addr_stack @a0, frame.tx
                movi @a1, proto.UserOpMsg.SIZE
                invoke mem.zero

                addr_stack @t0, frame.tx
                t1 = proto.SHELL_USER_OP
                mem16[t0 + proto.UserOpMsg.header + proto.Header.kind] = t1
                mem32[t0 + proto.UserOpMsg.header + proto.Header.aux] = subop:32
                mem32[t0 + proto.UserOpMsg.arg_len] = alen:32

                if alen >u 0 then
                    if st_v ~= 0 then
                        addr_stack @a0, frame.tx
                        a0 += proto.UserOpMsg.payload
                        a1 := st_v
                        a2 := alen
                        invoke mem.copy
                    end
                end

                a0 := sh
                addr_stack @a1, frame.tx
                movi @a2, proto.UserOpMsg.SIZE
                a3 = 0
                invoke window.send_raw
                st_v := r0

                // Immediately scrub stack tx buffer via mem.secure_zero!
                addr_stack @a0, frame.tx
                movi @a1, proto.UserOpMsg.SIZE
                invoke mem.secure_zero

                if st_v ~= err.OK then
                    r0 = 1
                    r1 = 0
                    goto .done
                end

                // Compute absolute monotonic deadline_ns = now + timeout_ms * 1_000_000
                invoke usys.u_clock_monotonic
                movi @t0, 1000000
                dline *= t0
                dline += r0

            .rx_loop:
                a0 := sh
                addr @a1, ev_rx_buf
                movi @a2, ipc.CHAN_MAX_MSG_BYTES
                a3 = 0
                invoke window.receive_event
                t0 = err.ERR_AGAIN
                if r1 == t0 then
                    a0 := sh
                    movi @a1, ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                    a2 := dline
                    invoke storage.wait_channel_signal_deadline
                    t0 = err.ERR_TIMED_OUT
                    if r0 == t0 then
                        movi @r0, -1
                        r1 = 0
                        goto .done
                    end
                    if r0 ~= err.OK then
                        r0 = 1
                        r1 = 0
                        goto .done
                    end
                    goto .rx_loop
                end
                if r1 ~= err.OK then
                    r0 = 1
                    r1 = 0
                    goto .done
                end

                alen := r0              // received byte length
                if alen >=u proto.UserOpMsg.SIZE then
                    addr @t0, ev_rx_buf
                    a0 = mem16[t0 + proto.UserOpMsg.header + proto.Header.kind]
                    if a0 == proto.SHELL_USER_OP then
                        a1:32 = mem32[t0 + proto.UserOpMsg.header + proto.Header.aux]
                        if a1:32 == subop:32 then
                            st_v:32 = mem32[t0 + proto.UserOpMsg.status]
                            alen:32 = mem32[t0 + proto.UserOpMsg.arg_len]
                            if alen >u 251 then
                                alen = 251
                            end
                            if alen >u 0 then
                                if rep_p ~= 0 then
                                    a0 := rep_p
                                    addr @a1, ev_rx_buf
                                    a1 += proto.UserOpMsg.payload
                                    a2 := alen
                                    invoke mem.copy
                                end
                            end
                            addr @a0, ev_rx_buf
                            movi @a1, proto.UserOpMsg.SIZE
                            invoke mem.secure_zero
                            r0 := st_v
                            r1 := alen
                            goto .done
                        end
                    end
                end

                // Drain interleaved SHELL_SET_PREFS / SHELL_DISPLAY_INFO cleanly
                addr @a0, runner
                addr @a1, ev_rx_buf
                a2 := alen
                invoke rcore.apply_live_prefs
                goto .rx_loop

            .done:
            end
            ret
        end

    // os_lock_session() -> ret0 = 1 on success, 0 otherwise
    align 4
    os_lock_session:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, locals(lreq: u8[proto.LockSessionRequest.SIZE]), align 16
                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.settings_h]
                if t1 == 0 then
                    r0 = 0
                    goto .done
                end
                addr_stack @a0, frame.lreq
                movi @a1, proto.LockSessionRequest.SIZE
                invoke mem.zero

                addr_stack @t0, frame.lreq
                t1 = proto.SHELL_LOCK_SESSION
                mem16[t0 + proto.LockSessionRequest.header + proto.Header.kind] = t1
                t1 = proto.LockSessionRequest.SIZE
                mem32[t0 + proto.LockSessionRequest.header + proto.Header.size] = t1:32
                t1 = 0
                mem32[t0 + proto.LockSessionRequest.header + proto.Header.aux] = t1:32

                addr @t0, rstate
                a0 = mem64[t0 + RuntimeState.settings_h]
                addr_stack @a1, frame.lreq
                movi @a2, proto.LockSessionRequest.SIZE
                a3 = 0
                invoke window.send_raw
                if r0 == err.OK then
                    r0 = 1
                else
                    r0 = 0
                end
            .done:
            end
            ret
        end

    // host_dispatch(vm_ptr=arg0, nat_id=arg1, nargs=arg2) -> nret=ret0
    // Invoked synchronously by Kahlua VM via rt.rt_host_call for all registered `ui_*` & `fs_*` natives.
    align 4
    host_dispatch:
        do
            let vmp @ abi.s0, nid @ abi.s1, nargs @ abi.s2, nret @ abi.s3, p1_l @ abi.s4, p2_l @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(vol_sum: u8[rcore.StorageVolumeSummary.SIZE], vol_info: u8[sproto.VolumeInfo.SIZE], root_info: u8[sproto.ObjectInfo.SIZE], offer_req: u8[proto.DataOfferRequest.SIZE], mload: u8[rcore.MediaLoadArgs.SIZE], fpeek: u8[rcore.FolderPeekArgs.SIZE], audio_start_ms: u64, tilt_nid: i32, tilt_val: i32, drag_cnt: u32), align 16
                vmp := a0
                nid:32 := a1:32
                nargs:32 := a2:32

                if nid:32 == rcore.NAT_UI_LIST_DIR then
                    a0 := vmp
                    a1 := nargs
                    addr @a2, dir_path_buf
                    movi @a3, 1023
                    invoke rcore.extract_dir_path
                    p1_l := r0

                    a0 := vmp
                    invoke rcore.dir_list_begin
                    p2_l := r0

                    if p2_l ~= 0 then
                        addr @a0, dir_path_buf
                        a1 := p1_l
                        a2 := vmp
                        a3 := p2_l
                        invoke os_list_dir
                    end

                    a0 := vmp
                    a1 := nargs
                    a2 := p2_l
                    invoke rcore.dir_list_finish
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_MKDIR then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    a1 := r0
                    addr @a0, dir_path_buf
                    invoke os_fs_mkdir
                    p1_l := r0
                    if p1_l ~= 0 then
                        addr @a0, dir_path_buf
                        invoke str.len
                        a1 := r0
                        addr @a0, dir_path_buf
                        invoke notify_if_apps_mutated
                    end
                    a2 := p1_l
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_DELETE then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    p1_l := r0
                    a1 := p1_l
                    addr @a0, dir_path_buf
                    invoke os_fs_delete
                    p2_l := r0
                    if p2_l ~= 0 then
                        addr @a0, dir_path_buf
                        a1 := p1_l
                        invoke notify_if_apps_mutated
                    end
                    a2 := p2_l
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_RENAME then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    addr @a3, dir_path_buf2
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    p2_l := r0
                    addr @a0, dir_path_buf
                    a1 := p1_l
                    addr @a2, dir_path_buf2
                    a3 := p2_l
                    invoke os_fs_rename
                    nret := r0
                    if nret ~= 0 then
                        addr @a0, dir_path_buf
                        a1 := p1_l
                        invoke notify_if_apps_mutated
                        addr @a0, dir_path_buf2
                        a1 := p2_l
                        invoke notify_if_apps_mutated
                    end
                    a2 := nret
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_COPY then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    addr @a3, dir_path_buf2
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    p2_l := r0
                    addr @a0, dir_path_buf
                    a1 := p1_l
                    addr @a2, dir_path_buf2
                    a3 := p2_l
                    invoke os_fs_copy
                    nret := r0
                    if nret ~= 0 then
                        addr @a0, dir_path_buf2
                        a1 := p2_l
                        invoke notify_if_apps_mutated
                    end
                    a2 := nret
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_VOLUME_INFO then
                    // Query real total_bytes, free_bytes, preferred_block_bytes via storage.get_volume_info
                    // and recursive root file/dir counts via storage.get_object_info(0)
                    addr_stack @a0, frame.vol_sum
                    a1 = rcore.StorageVolumeSummary.SIZE
                    invoke mem.zero

                    addr @t0, rstate
                    t1 = mem64[t0 + RuntimeState.storage_h]
                    if t1 ~= 0 then
                        a0 := t1
                        a1 := t0
                        a1 += RuntimeState.fs_port_h
                        addr_stack @a2, frame.vol_info
                        invoke storage.get_volume_info
                        if r0 == err.OK then
                            addr_stack @t0, frame.vol_info
                            addr_stack @t1, frame.vol_sum
                            a0 = mem64[t0 + sproto.VolumeInfo.total_bytes]
                            a1 = mem64[t0 + sproto.VolumeInfo.free_bytes]
                            mem64[t1 + rcore.StorageVolumeSummary.total_bytes] = a0
                            mem64[t1 + rcore.StorageVolumeSummary.free_bytes] = a1
                            if a0 >=u a1 then
                                a0 -= a1
                            else
                                a0 = 0
                            end
                            mem64[t1 + rcore.StorageVolumeSummary.used_bytes] = a0
                            a0:32 = mem32[t0 + sproto.VolumeInfo.preferred_block_bytes]
                            mem64[t1 + rcore.StorageVolumeSummary.preferred_block_bytes] = a0
                        end

                        addr @t0, rstate
                        a0 = mem64[t0 + RuntimeState.storage_h]
                        a1 := t0
                        a1 += RuntimeState.fs_port_h
                        a2 = 0
                        addr_stack @a3, frame.root_info
                        invoke storage.get_object_info
                        if r0 == err.OK then
                            addr_stack @t0, frame.root_info
                            addr_stack @t1, frame.vol_sum
                            a0 = mem64[t0 + sproto.ObjectInfo.descendant_files]
                            mem64[t1 + rcore.StorageVolumeSummary.files] = a0
                            a0 = mem64[t0 + sproto.ObjectInfo.descendant_directories]
                            mem64[t1 + rcore.StorageVolumeSummary.dirs] = a0
                        end
                    end

                    a0 := vmp
                    a1 := nargs
                    addr_stack @a2, frame.vol_sum
                    invoke rcore.push_volume_info_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_SHOW_FILE_CHOOSER then
                    addr @t0, rstate
                    t1 = mem64[t0 + RuntimeState.storage_h]
                    if t1 ~= 0 then
                        a0 := vmp
                        a1 := nargs
                        invoke picker_open_from_lua
                        a2 := r0
                    else
                        addr @a0, runner
                        a1 := vmp
                        a2 := nargs
                        invoke rcore.open_file_chooser_from_lua
                        if r0 ~= 0 then
                            invoke reload_chooser_dir
                            a2 = 1
                        else
                            a2 = 0
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_LOAD_MEDIA then
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    addr_stack @a5, frame.mload
                    invoke rcore.extract_media_load_args
                    if r0 ~= 0 then
                        addr @a0, dir_path_buf
                        addr_stack @a1, frame.mload
                        invoke os_load_media
                        a3 := r0
                    else
                        a3 = 0
                    end
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    invoke rcore.push_media_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_SET_MEDIA_FIT then
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    invoke rcore.extract_media_fit_args
                    p1_l := r0
                    p2_l := r1
                    a0 := p1_l
                    invoke find_media_slot_for_node
                    if r0 >=s 0 then
                        t0 := r0
                        t0 <<= 5
                        addr @t1, rstate
                        t1 += RuntimeState.media_paint_slots
                        t1 += t0
                        mem8[t1 + mtypes.MediaSlot.fit_mode] = p2_l
                        addr @t0, runner
                        t1 = 1
                        mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full] = t1:32
                        mem32[t0 + rcore.RunnerState.need_paint] = t1:32
                        a2 = 1
                    else
                        a2 = 0
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_SET_MEDIA_TILT then
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    addr_stack @a3, frame.tilt_nid
                    addr_stack @a4, frame.tilt_val
                    invoke rcore.extract_media_tilt_args
                    if r0 ~= 0 then
                        a0 = smem32[stack + frame.tilt_nid]
                        invoke find_media_slot_for_node
                        if r0 >=s 0 then
                            t0 := r0
                            t0 <<= 5
                            addr @t1, rstate
                            t1 += RuntimeState.media_paint_slots
                            t1 += t0
                            a0:32 = mem32[stack + frame.tilt_val]
                            mem16[t1 + mtypes.MediaSlot.tilt_deg10] = a0
                            addr @t0, runner
                            t1 = 1
                            mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full] = t1:32
                            mem32[t0 + rcore.RunnerState.need_paint] = t1:32
                            a2 = 1
                        else
                            a2 = 0
                        end
                    else
                        a2 = 0
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_LOAD_FOLDER_PEEK then
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    addr_stack @a3, frame.fpeek
                    invoke rcore.extract_folder_peek_args
                    if r0 ~= 0 then
                        addr_stack @a0, frame.fpeek
                        invoke os_load_folder_peek
                        a2 := r0
                    else
                        a2 = 0
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_SET_WALLPAPER then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    invoke rcore.extract_wallpaper_fit_arg
                    p2_l := r0
                    addr @a0, dir_path_buf
                    a1 := p1_l
                    a2 := p2_l
                    invoke os_set_wallpaper
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_SET_FONT then
                    a0 := vmp
                    a1 := nargs
                    addr @a2, dir_path_buf
                    a3 = 127
                    invoke rcore.extract_font_path_arg
                    if r0 <s 0 then
                        a0 := vmp
                        a1 := nargs
                        a2 = 0
                        invoke rcore.push_bool_result
                        nret := r0
                    else
                        p1_l := r0
                        a0 := vmp
                        a1 := nargs
                        a2 = 1
                        a3 = 0xFF
                        invoke rcore.extract_int_arg
                        p2_l := r0
                        addr @a0, dir_path_buf
                        a1 := p1_l
                        a2 := p2_l
                        invoke os_set_font
                        a2 := r0
                        a0 := vmp
                        a1 := nargs
                        invoke rcore.push_bool_result
                        nret := r0
                    end

                elseif nid:32 == rcore.NAT_UI_FONT_INFO then
                    addr @t0, rstate
                    t1:32 = mem32[t0 + RuntimeState.fonts_ready]
                    if t1:32 ~= 0 then
                        addr @a2, font_svc
                    else
                        a2 = 0
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_font_info_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_SYS_TELEMETRY then
                    p1_l = 0
                    p2_l = 0
                    addr @t0, rstate
                    t1:32 = mem32[t0 + RuntimeState.has_telemetry]
                    if t1:32 ~= 0 then
                        a0 = sc.SYS_DEV_CONTROL
                        movi @a1, rcore.HANDLE_TELEMETRY
                        a2 = devt.DEV_OP_TELEM_SYSTEM
                        addr @a3, telem_sys_buf
                        movi @a4, devt.SysTelemetry.SIZE
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 == err.OK then
                            movi @t0, devt.SysTelemetry.SIZE
                            if r0 >=u t0 then
                                addr @p1_l, telem_sys_buf
                                a0 = sc.SYS_DEV_CONTROL
                                movi @a1, rcore.HANDLE_TELEMETRY
                                a2 = devt.DEV_OP_TELEM_CPUS
                                addr @a3, telem_cpu_buf
                                movi @a4, TELEM_CPUS_CAP
                                a5 = 0
                                invoke usys.u_syscall5
                                if r1 == err.OK then
                                    p2_l := r0
                                end
                            end
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    a2 := p1_l
                    if p2_l ~= 0 then
                        addr @a3, telem_cpu_buf
                    else
                        a3 = 0
                    end
                    a4 := p2_l
                    invoke rcore.push_sys_telemetry_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_PROC_LIST then
                    a2 = 0
                    a3 = 0
                    addr @t0, rstate
                    t1:32 = mem32[t0 + RuntimeState.has_telemetry]
                    if t1:32 ~= 0 then
                        a0 = sc.SYS_DEV_CONTROL
                        movi @a1, rcore.HANDLE_TELEMETRY
                        a2 = devt.DEV_OP_TELEM_PROCS
                        addr @a3, telem_proc_buf
                        movi @a4, devt.TELEM_MAX_PROCS
                        a5 = 0
                        invoke usys.u_syscall5
                        if r1 == err.OK then
                            a3 := r0
                            addr @a2, telem_proc_buf
                        else
                            a2 = 0
                            a3 = 0
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_proc_list_result
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_READ then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    a1 := r0
                    addr @a0, dir_path_buf
                    a2 := vmp
                    a3 := nargs
                    invoke os_fs_read
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_WRITE then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    invoke rcore.extract_str_span
                    a3 := r1
                    a2 := r0
                    addr @a0, dir_path_buf
                    a1 := p1_l
                    invoke os_fs_write
                    p2_l := r0
                    if p2_l ~= 0 then
                        addr @a0, dir_path_buf
                        a1 := p1_l
                        invoke notify_if_apps_mutated
                    end
                    a2 := p2_l
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_FS_STAT then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    a1 := r0
                    addr @a0, dir_path_buf
                    a2 := vmp
                    a3 := nargs
                    invoke os_fs_stat
                    nret := r0

                elseif nid:32 == rcore.NAT_DATA_OFFER then
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    addr_stack @a3, frame.offer_req
                    invoke rcore.build_data_offer_request
                    p1_l = 0
                    if r0 ~= 0 then
                        addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                        addr_stack @a1, frame.offer_req
                        invoke window.send_data_offer
                        if r0 == err.OK then
                            p1_l = 1
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    a2 := p1_l
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_DRAG_LEGACY then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    addr @a3, dir_path_buf
                    movi @a4, 255
                    invoke rcore.extract_str_arg
                    p2_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 2
                    a3 = 1
                    invoke rcore.extract_int_arg
                    if r0 <s 1 then
                        r0 = 1
                    end
                    mem32[stack + frame.drag_cnt] = r0:32
                    a2 = 0
                    if p1_l ~= 0 then
                        if p2_l ~= 0 then
                            addr @t0, runner
                            a1:32 = mem32[t0 + rcore.RunnerState.press_serial]
                            addr @a0, runner
                            invoke rcore.cancel_tree_pressed
                            addr @a0, rstate
                            a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            addr @t0, runner
                            a1:32 = mem32[t0 + rcore.RunnerState.press_serial]
                            a2:32 := p1_l:32
                            addr @a3, dir_path_buf
                            a4:32 := p2_l:32
                            a5:32 = mem32[stack + frame.drag_cnt]
                            invoke window.begin_drag_count
                            if r0 == err.OK then
                                a2 = 1
                            else
                                a2 = 0
                            end
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_DATA_REQUEST then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    addr @a3, dir_path_buf
                    movi @a4, 31
                    invoke rcore.extract_str_arg
                    p2_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 2
                    a3 = 0
                    invoke rcore.extract_int_arg
                    a3 := r0
                    a0 := p1_l
                    addr @a1, dir_path_buf
                    a2 := p2_l
                    invoke os_data_request
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_DATA_REPLY_INLINE then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    invoke rcore.extract_str_span
                    a0 := r0
                    a1 := r1
                    invoke os_data_reply_inline
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_DATA_REPLY_FILE then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    addr @a3, dir_path_buf
                    movi @a4, 1023
                    invoke rcore.extract_str_arg
                    a1 := r0
                    addr @a0, dir_path_buf
                    invoke os_data_reply_file
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_READER_READ then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p2_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 2
                    movi @a3, 3840
                    invoke rcore.extract_int_arg
                    a2 := r0
                    a0 := p1_l
                    a1 := p2_l
                    a3 := vmp
                    a4 := nargs
                    invoke os_reader_read
                    nret := r0

                elseif nid:32 == rcore.NAT_READER_LOAD_MEDIA then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p1_l := r0
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    a3 = 1
                    invoke rcore.extract_media_node_arg
                    a1 := r0
                    a0 := p1_l
                    invoke os_reader_load_media
                    a3 := r0
                    addr @a0, runner
                    a1 := vmp
                    a2 := nargs
                    invoke rcore.push_media_result
                    nret := r0

                elseif nid:32 == rcore.NAT_READER_CLOSE then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    a0 := r0
                    invoke os_reader_close
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_USER_OP then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    addr @a3, dir_path_buf
                    a4 = 243
                    invoke rcore.extract_str_arg
                    p2_l := r0
                    a0 := p1_l
                    addr @a1, dir_path_buf
                    a2 := p2_l
                    addr @a3, dir_path_buf2
                    movi @a4, 8500
                    invoke os_user_op_rpc
                    p1_l := r0
                    p2_l := r1
                    addr @a0, dir_path_buf
                    a1 = 256
                    invoke mem.secure_zero
                    a0 := vmp
                    a1 := nargs
                    a2 := p1_l
                    addr @a3, dir_path_buf2
                    a4 := p2_l
                    invoke rcore.push_user_op_result
                    nret := r0
                    addr @a0, dir_path_buf2
                    a1 = 256
                    invoke mem.secure_zero

                elseif nid:32 == rcore.NAT_UI_LOCK_SESSION then
                    invoke os_lock_session
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_NET_FETCH then
                    a0 := vmp
                    a1 := nargs
                    invoke os_net_fetch
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    a3 = 0
                    a4 = 0
                    invoke rcore.push_user_op_result
                    nret = 1

                elseif nid:32 == rcore.NAT_UI_WORKER_CORES then
                    invoke usys.u_cpu_count
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_int_result
                    nret := r0

                elseif nid:32 == rcore.NAT_UI_WORKER_SUBMIT then
                    a0 := vmp
                    a1 := nargs
                    invoke os_worker_submit
                    a2 := r0
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_result
                    nret := r0

                elseif nid:32 == rcore.NAT_WIN_OPEN then
                    a0 := vmp
                    a1 := nargs
                    addr @a2, win_open_spec
                    invoke rcore.extract_win_open_spec
                    if r0 ~= 0 then
                        addr @a0, win_open_spec
                        invoke win_open_new
                        if r0 ~= 0 then
                            a2 := r0
                            a0 := vmp
                            a1 := nargs
                            invoke rcore.push_int_ret
                            nret := r0
                        else
                            a0 := vmp
                            a1 := nargs
                            invoke rcore.push_nil_ret
                            nret := r0
                        end
                    else
                        a0 := vmp
                        a1 := nargs
                        invoke rcore.push_nil_ret
                        nret := r0
                    end

                elseif nid:32 == rcore.NAT_WIN_SELECT then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    a0 := r0
                    invoke win_find_slot_by_id
                    if r0 >=s 0 then
                        addr @t0, rstate
                        p1_l:32 = mem32[t0 + RuntimeState.cur_win_id]
                        a0 := r0
                        invoke win_switch_slot
                        a0 := vmp
                        a1 := nargs
                        a2 := p1_l
                        invoke rcore.push_int_ret
                        nret := r0
                    else
                        a0 := vmp
                        a1 := nargs
                        invoke rcore.push_nil_ret
                        nret := r0
                    end

                elseif nid:32 == rcore.NAT_WIN_CLOSE then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    if r0 == 0 then
                        addr @t0, rstate
                        r0:32 = mem32[t0 + RuntimeState.cur_win_id]
                    end
                    a0 := r0
                    invoke win_find_slot_by_id
                    p1_l = 0
                    if r0 >=s 0 then
                        p2_l := r0
                        a0 := p2_l
                        invoke win_slot_ptr
                        if r0 ~= 0 then
                            t1 = 1
                            mem32[r0 + WinSlot.pending_close] = t1:32
                            addr @t0, rstate
                            t0:32 = mem32[t0 + RuntimeState.cur_win_slot]
                            if t0:32 == p2_l:32 then
                                addr @t0, runner
                                mem32[t0 + rcore.RunnerState.should_exit] = t1:32
                            end
                            p1_l = 1
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    a2 := p1_l
                    invoke rcore.push_bool_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_WIN_STATE then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p1_l := r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    a3 = 0
                    invoke rcore.extract_int_arg
                    p2_l := r0
                    if p1_l == 0 then
                        addr @t0, rstate
                        p1_l:32 = mem32[t0 + RuntimeState.cur_win_id]
                    end
                    a0 := p1_l
                    invoke win_find_slot_by_id
                    a2 = 0
                    if r0 >=s 0 then
                        a0 := r0
                        invoke win_slot_ptr
                        if r0 ~= 0 then
                            a0 = mem64[r0 + WinSlot.channel_h]
                            if a0 ~= 0 then
                                a1 := p2_l
                                invoke window.request_state
                                a2 = 1
                            end
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_WIN_LIST then
                    addr @t0, rstate
                    p1_l:32 = mem32[t0 + RuntimeState.win_table_cap]
                    p2_l = 0
                    a3 = 0
                    while a3 <u p1_l do
                        if p2_l >=u 128 then
                            break
                        end
                        a0 := a3
                        invoke win_slot_ptr
                        if r0 ~= 0 then
                            t0:32 = mem32[r0 + WinSlot.in_use]
                            if t0:32 ~= 0 then
                                t0:32 = mem32[r0 + WinSlot.pending_close]
                                if t0:32 == 0 then
                                    t1:32 = mem32[r0 + WinSlot.win_id]
                                    addr @t0, win_ids_tmp
                                    mem32[t0 + p2_l * 4] = t1:32
                                    p2_l += 1
                                end
                            end
                        end
                        a3 += 1
                    end
                    a0 := vmp
                    a1 := nargs
                    addr @a2, win_ids_tmp
                    a3 := p2_l
                    invoke rcore.push_win_list_table
                    nret := r0

                elseif nid:32 == rcore.NAT_WIN_ACTIVE then
                    addr @t0, rstate
                    a2:32 = mem32[t0 + RuntimeState.cur_win_id]
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_int_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_APP_QUIT then
                    addr @t0, rstate
                    t1 = 1
                    mem32[t0 + RuntimeState.quit_requested] = t1:32
                    addr @t0, runner
                    mem32[t0 + rcore.RunnerState.should_exit] = t1:32
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_nil_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_APP_INFO then
                    a0 := vmp
                    a1 := nargs
                    addr @a2, bfiles
                    invoke rcore.build_app_info_table
                    nret := r0

                elseif nid:32 == rcore.NAT_WIN_SET_MENU then
                    // Initialize MenuBuilder pointers over scratch BSS
                    addr @t0, gmenu_builder
                    addr @t1, gmenu_sec_buf
                    mem64[t0 + gmenu.MenuBuilder.sections_ptr] = t1
                    t1 = GMENU_SEC_CAP
                    mem32[t0 + gmenu.MenuBuilder.sections_cap] = t1:32
                    addr @t1, gmenu_item_buf
                    mem64[t0 + gmenu.MenuBuilder.items_ptr] = t1
                    t1 = GMENU_ITEM_CAP
                    mem32[t0 + gmenu.MenuBuilder.items_cap] = t1:32
                    addr @t1, gmenu_str_buf
                    mem64[t0 + gmenu.MenuBuilder.strings_ptr] = t1
                    movi @t1, GMENU_STR_CAP
                    mem32[t0 + gmenu.MenuBuilder.strings_cap] = t1:32

                    a0 := vmp
                    a1 := nargs
                    addr @a2, gmenu_builder
                    addr @a3, gmenu_out_buf
                    movi @a4, proto.GLOBAL_MENU_MAX_BYTES
                    invoke rcore.build_gmnu_from_lua
                    p1_l := r0

                    // Target optional arg1 win_id (or current active window if omitted/0)
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    a3 = 0
                    invoke rcore.extract_int_arg
                    if r0 ~= 0 then
                        a0 := r0
                        invoke win_find_slot_by_id
                        if r0 >=s 0 then
                            a0 := r0
                            invoke win_slot_ptr
                            a0 = mem64[r0 + WinSlot.channel_h]
                        else
                            a0 = 0
                        end
                    else
                        addr @t0, rstate
                        a0 = mem64[t0 + RuntimeState.cur_win_ch]
                    end
                    a2 = 0
                    if a0 ~= 0 then
                        addr @a1, gmenu_out_buf
                        a2 := p1_l
                        invoke window.set_menu
                        if r0 == err.OK then
                            a2 = 1
                        else
                            a2 = 0
                        end
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_EDIT_ACTION then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    invoke rcore.extract_str_span
                    a2 := r1
                    a1 := r0
                    addr @a0, runner
                    invoke rcore.handle_edit_action
                    p1_l := r0
                    invoke flush_pending_ipc
                    if p1_l == 2 then
                        invoke dispatch_kahlua_callback
                    end
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    if p1_l ~= 0 then
                        a2 = 1
                    end
                    invoke rcore.push_bool_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_WIN_BUNDLE_VIEW then
                    addr @t0, bfiles
                    a2 = mem64[t0 + rcore.BundleFiles.view_ptr]
                    a3 = mem64[t0 + rcore.BundleFiles.view_len]
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_str_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_PLAY_SYNTH then
                    // audio_play_synth(track_idx [, start_ms]) -> bool
                    invoke audio_cancel_timer
                    invoke audio_free_wav_vmo
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    if r0 <s 0 then
                        r0 = 0
                    end
                    addr @t1, audio_eng
                    mem32[t1 + aeng.AudioEngine.track_id] = r0:32
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    a3 = 0
                    invoke rcore.extract_int_arg
                    if r0 <s 0 then
                        r0 = 0
                    end
                    a2 := r0
                    addr @a0, audio_eng
                    a1:32 = mem32[a0 + aeng.AudioEngine.track_id]
                    invoke aeng.play_synth
                    invoke audio_open_stream_if_needed
                    if r0 ~= 0 then
                        movi @a0, AUDIO_PREFILL_FRAMES
                        a1 = 1
                        invoke audio_fill_ring
                    else
                        invoke usys.u_clock_monotonic
                        addr @t0, astate
                        mem64[t0 + AudioRuntime.last_tick_ns] = r0
                    end
                    invoke audio_arm_timer
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    invoke rcore.push_bool_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_PLAY_FILE then
                    // audio_play_file(path [, start_ms]) -> bool (also aliased as audio_play_wav)
                    a0 := vmp
                    a1 := nargs
                    a2 = 1
                    a3 = 0
                    invoke rcore.extract_int_arg
                    if r0 <s 0 then
                        r0 = 0
                    end
                    mem64[stack + frame.audio_start_ms] = r0
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    invoke rcore.extract_str_span
                    if r0 == 0 then
                        a2 = 0
                    elseif r1 == 0 then
                        a2 = 0
                    else
                        a0 := r0
                        a1 := r1
                        a2 = mem64[stack + frame.audio_start_ms]
                        invoke audio_play_file_path
                        a2 := r0
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_bool_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_PAUSE then
                    invoke audio_cancel_timer
                    addr @a0, audio_eng
                    invoke aeng.pause
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_nil_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_RESUME then
                    addr @a0, audio_eng
                    invoke aeng.resume
                    addr @t0, audio_eng
                    t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                    if t1:32 ~= 0 then
                        invoke audio_open_stream_if_needed
                        if r0 ~= 0 then
                            movi @a0, AUDIO_PREFILL_FRAMES
                            a1 = 1
                            invoke audio_fill_ring
                        else
                            invoke usys.u_clock_monotonic
                            addr @t0, astate
                            mem64[t0 + AudioRuntime.last_tick_ns] = r0
                        end
                        invoke audio_arm_timer
                    end
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_nil_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_STOP then
                    invoke audio_close_stream
                    invoke audio_free_wav_vmo
                    addr @a0, audio_eng
                    invoke aeng.stop
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_nil_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_SEEK then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 0
                    invoke rcore.extract_int_arg
                    if r0 <s 0 then
                        r0 = 0
                    end
                    a1 := r0
                    addr @a0, audio_eng
                    invoke aeng.seek_ms
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_nil_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_SET_VOLUME then
                    a0 := vmp
                    a1 := nargs
                    a2 = 0
                    a3 = 80
                    invoke rcore.extract_int_arg
                    if r0 <s 0 then
                        r0 = 0
                    end
                    if r0 >s 100 then
                        r0 = 100
                    end
                    a1:32 := r0:32
                    addr @a0, audio_eng
                    invoke aeng.set_volume
                    a0 := vmp
                    a1 := nargs
                    invoke rcore.push_nil_ret
                    nret := r0

                elseif nid:32 == rcore.NAT_AUDIO_STATUS then
                    a0 := vmp
                    a1 := nargs
                    addr @a2, audio_eng
                    invoke rcore.push_audio_status_result
                    nret := r0

                else
                    addr @a0, runner
                    a1 := vmp
                    a2 := nid
                    a3 := nargs
                    invoke rcore.handle_native
                    nret := r0
                    if nid:32 == rcore.NAT_UI_CLEAR then
                        invoke scrub_dead_media_slots
                    end
                    invoke flush_pending_ipc
                end

                r0 := nret
            end
            ret
        end

    // register_kahlua_bindings() — registers all 28 plain-English `ui_*` & `fs_*` host bindings
    align 4
    register_kahlua_bindings:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            frame save abi.lr, align 16
                addr @a0, kahlua_vm
                addr @a1, host_dispatch
                invoke kvm.kahlua_vm_set_host_dispatch

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_text
                a2 = 11
                a3 = rcore.NAT_UI_SET_TEXT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_value
                a2 = 12
                a3 = rcore.NAT_UI_SET_VALUE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_checked
                a2 = 14
                a3 = rcore.NAT_UI_SET_CHECKED
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_add_class
                a2 = 12
                a3 = rcore.NAT_UI_ADD_CLASS
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_remove_class
                a2 = 15
                a3 = rcore.NAT_UI_REMOVE_CLASS
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_active
                a2 = 13
                a3 = rcore.NAT_UI_SET_ACTIVE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_show_toast
                a2 = 13
                a3 = rcore.NAT_UI_SHOW_TOAST
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_appearance
                a2 = 17
                a3 = rcore.NAT_UI_SET_APPEARANCE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_sys_info
                a2 = 11
                a3 = rcore.NAT_UI_SYS_INFO
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_list_dir
                a2 = 11
                a3 = rcore.NAT_UI_LIST_DIR
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_close
                a2 = 8
                a3 = rcore.NAT_UI_CLOSE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_clear
                a2 = 8
                a3 = rcore.NAT_UI_CLEAR
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_add
                a2 = 6
                a3 = rcore.NAT_UI_ADD
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_icon
                a2 = 11
                a3 = rcore.NAT_UI_SET_ICON
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_disabled
                a2 = 15
                a3 = rcore.NAT_UI_SET_DISABLED
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_tooltip
                a2 = 14
                a3 = rcore.NAT_UI_SET_TOOLTIP
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_show_menu
                a2 = 12
                a3 = rcore.NAT_UI_SHOW_MENU
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_show_dialog
                a2 = 14
                a3 = rcore.NAT_UI_SHOW_DIALOG
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_clipboard_copy
                a2 = 17
                a3 = rcore.NAT_UI_CLIPBOARD_COPY
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_clipboard_paste
                a2 = 18
                a3 = rcore.NAT_UI_CLIPBOARD_PASTE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_launch_app
                a2 = 13
                a3 = rcore.NAT_UI_LAUNCH_APP
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_notify
                a2 = 9
                a3 = rcore.NAT_UI_NOTIFY
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_prefs
                a2 = 12
                a3 = rcore.NAT_UI_SET_PREFS
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_keymap
                a2 = 13
                a3 = rcore.NAT_UI_SET_KEYMAP
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_get_keymap
                a2 = 13
                a3 = rcore.NAT_UI_GET_KEYMAP
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_mkdir
                a2 = 8
                a3 = rcore.NAT_FS_MKDIR
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_rename
                a2 = 9
                a3 = rcore.NAT_FS_RENAME
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_delete
                a2 = 9
                a3 = rcore.NAT_FS_DELETE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_copy
                a2 = 7
                a3 = rcore.NAT_FS_COPY
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_volume_info
                a2 = 14
                a3 = rcore.NAT_FS_VOLUME_INFO
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_show_file_chooser
                a2 = 20
                a3 = rcore.NAT_UI_SHOW_FILE_CHOOSER
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_focus
                a2 = 8
                a3 = rcore.NAT_UI_FOCUS
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_scroll_to
                a2 = 12
                a3 = rcore.NAT_UI_SCROLL_TO
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_load_media
                a2 = 13
                a3 = rcore.NAT_UI_LOAD_MEDIA
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_media_fit
                a2 = 16
                a3 = rcore.NAT_UI_SET_MEDIA_FIT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_media_tilt
                a2 = 17
                a3 = rcore.NAT_UI_SET_MEDIA_TILT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_load_folder_peek
                a2 = 19
                a3 = rcore.NAT_UI_LOAD_FOLDER_PEEK
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_text_insert
                a2 = 14
                a3 = rcore.NAT_UI_TEXT_INSERT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_text_wrap
                a2 = 12
                a3 = rcore.NAT_UI_TEXT_WRAP
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_text_backspace
                a2 = 17
                a3 = rcore.NAT_UI_TEXT_BACKSPACE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_window_size
                a2 = 18
                a3 = rcore.NAT_UI_SET_WINDOW_SIZE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_wallpaper
                a2 = 16
                a3 = rcore.NAT_UI_SET_WALLPAPER
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_font
                a2 = 11
                a3 = rcore.NAT_UI_SET_FONT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_font_info
                a2 = 12
                a3 = rcore.NAT_UI_FONT_INFO
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_graph
                a2 = 12
                a3 = rcore.NAT_UI_SET_GRAPH
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_preview
                a2 = 14
                a3 = rcore.NAT_UI_SET_PREVIEW
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_interval
                a2 = 15
                a3 = rcore.NAT_UI_SET_INTERVAL
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_sys_telemetry
                a2 = 16
                a3 = rcore.NAT_UI_SYS_TELEMETRY
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_proc_list
                a2 = 12
                a3 = rcore.NAT_UI_PROC_LIST
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_show_popover
                a2 = 15
                a3 = rcore.NAT_UI_SHOW_POPOVER
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_hide_popover
                a2 = 15
                a3 = rcore.NAT_UI_HIDE_POPOVER
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_is_popover_open
                a2 = 18
                a3 = rcore.NAT_UI_IS_POPOVER_OPEN
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_class
                a2 = 12
                a3 = rcore.NAT_UI_SET_CLASS
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_launch_args
                a2 = 14
                a3 = rcore.NAT_UI_LAUNCH_ARGS
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_header_scheme
                a2 = 20
                a3 = mbridge.NAT_UI_SET_HEADER_SCHEME
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_set_node_stripes
                a2 = 19
                a3 = mbridge.NAT_UI_SET_NODE_STRIPES
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_read
                a2 = 7
                a3 = rcore.NAT_FS_READ
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_write
                a2 = 8
                a3 = rcore.NAT_FS_WRITE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_fs_stat
                a2 = 7
                a3 = rcore.NAT_FS_STAT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_data_offer
                a2 = 12
                a3 = rcore.NAT_DATA_OFFER
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_drag_legacy
                a2 = 13
                a3 = rcore.NAT_DRAG_LEGACY
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_data_request
                a2 = 14
                a3 = rcore.NAT_DATA_REQUEST
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_data_reply_inline
                a2 = 19
                a3 = rcore.NAT_DATA_REPLY_INLINE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_data_reply_file
                a2 = 17
                a3 = rcore.NAT_DATA_REPLY_FILE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_reader_read
                a2 = 13
                a3 = rcore.NAT_READER_READ
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_reader_load_media
                a2 = 19
                a3 = rcore.NAT_READER_LOAD_MEDIA
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_reader_close
                a2 = 14
                a3 = rcore.NAT_READER_CLOSE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_user_op
                a2 = 9
                a3 = rcore.NAT_USER_OP
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_lock_session
                a2 = 15
                a3 = rcore.NAT_UI_LOCK_SESSION
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_net_fetch
                a2 = 12
                a3 = rcore.NAT_UI_NET_FETCH
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_worker_cores
                a2 = 15
                a3 = rcore.NAT_UI_WORKER_CORES
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_ui_worker_submit
                a2 = 16
                a3 = rcore.NAT_UI_WORKER_SUBMIT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_open
                a2 = 10
                a3 = rcore.NAT_WIN_OPEN
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_select
                a2 = 12
                a3 = rcore.NAT_WIN_SELECT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_close
                a2 = 11
                a3 = rcore.NAT_WIN_CLOSE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_state
                a2 = 11
                a3 = rcore.NAT_WIN_STATE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_list
                a2 = 10
                a3 = rcore.NAT_WIN_LIST
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_active
                a2 = 12
                a3 = rcore.NAT_WIN_ACTIVE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_app_quit
                a2 = 10
                a3 = rcore.NAT_APP_QUIT
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_app_info
                a2 = 10
                a3 = rcore.NAT_APP_INFO
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_set_menu
                a2 = 14
                a3 = rcore.NAT_WIN_SET_MENU
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_edit_action
                a2 = 13
                a3 = rcore.NAT_EDIT_ACTION
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_win_bundle_view
                a2 = 17
                a3 = rcore.NAT_WIN_BUNDLE_VIEW
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_play_synth
                a2 = 16
                a3 = rcore.NAT_AUDIO_PLAY_SYNTH
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_play_file
                a2 = 15
                a3 = rcore.NAT_AUDIO_PLAY_FILE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_play_wav
                a2 = 14
                a3 = rcore.NAT_AUDIO_PLAY_FILE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_pause
                a2 = 11
                a3 = rcore.NAT_AUDIO_PAUSE
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_resume
                a2 = 12
                a3 = rcore.NAT_AUDIO_RESUME
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_stop
                a2 = 10
                a3 = rcore.NAT_AUDIO_STOP
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_seek
                a2 = 10
                a3 = rcore.NAT_AUDIO_SEEK
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_set_volume
                a2 = 16
                a3 = rcore.NAT_AUDIO_SET_VOLUME
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                addr @a1, str_audio_status
                a2 = 12
                a3 = rcore.NAT_AUDIO_STATUS
                invoke kvm.kahlua_vm_register_native

                addr @a0, kahlua_vm
                invoke rcore.register_kahlua_globals
            end
            ret
        end

    // eval_kahlua_checked(src_ptr=arg0, src_len=arg1, fuel=arg2)
    // Evaluates Kahlua source in kahlua_vm and surfaces any compile/runtime/fuel/OOM error loudly via toast!
    align 4
    eval_kahlua_checked:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, align 16
                a3 := a2
                a2 := a1
                a1 := a0
                addr @a0, kahlua_vm
                addr @a4, kahlua_out
                movi @a5, KAHLUA_OUT_CAP
                invoke kvm.kahlua_vm_eval
                if r1:32 ~= 0 then
                    a3:32 := r1:32
                    a2 := r0
                    addr @a0, runner
                    addr @a1, kahlua_out
                    invoke rcore.show_eval_error
                    addr @t0, rstate
                    a2 = mem64[t0 + RuntimeState.toast_timer_id]
                    if a2 ~= 0 then
                        t1 = 0
                        mem64[t0 + RuntimeState.toast_timer_id] = t1
                        a0 = sc.SYS_PORT_CANCEL
                        a1 = mem64[t0 + RuntimeState.port_h]
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end
            end
            ret
        end

    // os_net_fetch(vmp, nargs) -> ret0 = 0 on OK or negative error
    // ui_net_fetch(req_id, method_code, url, headers_str, body_str, max_bytes)
    align 4
    os_net_fetch:
        do
            let vmp @ abi.s0, nargs @ abi.s1, off @ abi.s2, tlen @ abi.s3
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, align 16
                vmp := a0
                nargs := a1
                addr @t0, rstate
                t1:32 = mem32[t0 + RuntimeState.has_network]
                if t1:32 == 0 then
                    r0 = err.ERR_ACCESS
                    goto .done
                end
                if nargs <u 3 then
                    r0 = err.ERR_INVAL
                    goto .done
                end

                addr @t0, http_buf
                movi @t1, 0x50545448
                mem32[t0 + 0] = t1:32
                t1 = 1
                mem16[t0 + 4] = t1
                mem16[t0 + 6] = t1
                t1 = 0
                mem32[t0 + 16] = t1:32

                a0 := vmp
                a1 := nargs
                a2 = 0
                a3 = 0
                invoke rcore.extract_int_arg
                addr @t0, http_buf
                mem32[t0 + 8] = r0:32

                a0 := vmp
                a1 := nargs
                a2 = 1
                a3 = 0
                invoke rcore.extract_int_arg
                r0 &= 0x0F
                r0 <<= 8
                addr @t0, http_buf
                mem32[t0 + 12] = r0:32

                a0 := vmp
                a1 := nargs
                a2 = 5
                a3 = 0
                invoke rcore.extract_int_arg
                addr @t0, http_buf
                mem32[t0 + 28] = r0:32

                // Copy URL (arg 2), headers (arg 3), body (arg 4) inline into http_buf[32..]
                off = 32
                a0 := vmp
                a1 := nargs
                a2 = 2
                invoke rcore.extract_str_span
                if r0 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                if r1 == 0 then
                    r0 = err.ERR_INVAL
                    goto .done
                end
                movi @t1, 2048
                if r1 >u t1 then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                addr @t0, http_buf
                mem16[t0 + 20] = r1
                a2 := r1
                a1 := r0
                a0 := t0
                a0 += off
                off += a2
                invoke mem.copy

                a0 := vmp
                a1 := nargs
                a2 = 3
                invoke rcore.extract_str_span
                tlen := r1
                t0 := off
                t0 += tlen
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                if t0 >u t1 then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                addr @t0, http_buf
                mem16[t0 + 22] = tlen
                if tlen >u 0 then
                    a1 := r0
                    a0 := t0
                    a0 += off
                    a2 := tlen
                    off += tlen
                    invoke mem.copy
                end

                a0 := vmp
                a1 := nargs
                a2 = 4
                invoke rcore.extract_str_span
                tlen := r1
                t0 := off
                t0 += tlen
                movi @t1, ipc.CHAN_MAX_MSG_BYTES
                if t0 >u t1 then
                    r0 = err.ERR_RANGE
                    goto .done
                end
                addr @t0, http_buf
                mem32[t0 + 24] = tlen:32
                if tlen >u 0 then
                    a1 := r0
                    a0 := t0
                    a0 += off
                    a2 := tlen
                    off += tlen
                    invoke mem.copy
                end

                movi @a0, rcore.HANDLE_NETWORK
                addr @a1, http_buf
                a2 := off
                a3 = 0
                invoke window.send_raw
            .done:
            end
            ret
        end

    // handle_net_http_event() — drains async HttpRespHdr (+ optional moved RO VmObj) on HANDLE_NETWORK
    align 4
    handle_net_http_event:
        do
            let nbytes @ abi.s0, hlen @ abi.s1, blen @ abi.s2, rxh @ abi.s3, mva @ abi.s4, mlen @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1
            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(rxh_slot: u64), align 16
            .drain:
                t0 = 0
                mem64[stack + frame.rxh_slot] = t0
                movi @a0, rcore.HANDLE_NETWORK
                addr @a1, http_buf
                movi @a2, ipc.CHAN_MAX_MSG_BYTES
                addr_stack @a3, frame.rxh_slot
                invoke window.receive_event
                if r1 ~= err.OK then
                    goto .done
                end
                nbytes := r0
                rxh = mem64[stack + frame.rxh_slot]
                if nbytes <u 24 then
                    goto .close_vmo
                end
                addr @t0, http_buf
                t1:32 = mem32[t0 + 0]
                movi @a0, 0x50545448
                if t1:32 ~= a0:32 then
                    goto .close_vmo
                end

                hlen:32 = mem32[t0 + 16]
                blen:32 = mem32[t0 + 20]
                t1 := nbytes
                t1 -= 24
                if hlen >u t1 then
                    hlen := t1
                end
                if hlen >u 1024 then
                    hlen = 1024
                end

                // Stage _http_m (24B HttpRespHdr) and _http_h (inline headers) into Kahlua _ENV
                addr @a0, kahlua_vm
                addr @a1, str_http_m
                a2 = 7
                addr @a3, http_buf
                a4 = 24
                invoke rcore.set_vm_global_bytes

                addr @a0, kahlua_vm
                addr @a1, str_http_h
                a2 = 7
                addr @a3, http_buf
                a3 += 24
                a4 := hlen
                invoke rcore.set_vm_global_bytes

                if rxh ~= 0 then
                    movi @t1, 1048576
                    if blen >u t1 then
                        blen := t1
                    end
                    mlen := blen
                    if mlen == 0 then
                        movi @mlen, typ.PAGE_SIZE
                    end
                    movi @t1, typ.PAGE_OFFSET_MASK
                    mlen += t1
                    movi @t1, typ.PAGE_MASK
                    mlen &= t1
                    movi @a0, proto.HANDLE_SELF_SPACE
                    a1 = 0
                    a2 := rxh
                    a3 = 0
                    a4 := mlen
                    a5 = mm.VM_PROT_READ
                    invoke usys.u_sys_vm_map
                    mva = 0
                    if r1 == err.OK then
                        mva := r0
                    else
                        blen = 0
                    end
                    addr @a0, kahlua_vm
                    addr @a1, str_http_b
                    a2 = 7
                    a3 := mva
                    a4 := blen
                    invoke rcore.set_vm_global_bytes
                    if mva ~= 0 then
                        a0 = sc.SYS_VM_UNMAP
                        movi @a1, proto.HANDLE_SELF_SPACE
                        a2 := mva
                        a3 := mlen
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rxh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    rxh = 0
                else
                    t1 := nbytes
                    t1 -= 24
                    t1 -= hlen
                    if blen >u t1 then
                        blen := t1
                    end
                    addr @a0, kahlua_vm
                    addr @a1, str_http_b
                    a2 = 7
                    addr @a3, http_buf
                    a3 += 24
                    a3 += hlen
                    a4 := blen
                    invoke rcore.set_vm_global_bytes
                end

                addr @a0, str_http_cb
                addr @a1, str_http_cb_end
                a1 -= a0
                movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                invoke eval_kahlua_checked
                goto .drain

            .close_vmo:
                if rxh ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rxh
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                goto .drain
            .done:
            end
            ret
        end

    // =========================================================================
    // Multi-Core Isolated-VM Workers Runtime (Lazy-Init, Coalesced Doorbell)
    // =========================================================================

    // wrk_atomic_load_u32(arg0=addr) -> ret0=val (acquire)
    align 4
    wrk_atomic_load_u32:
if_arch x86
        mov eax, dword [rdi]
        ret
elseif_arch aarch64
        ldar w0, [x0]
        ret
end

    // wrk_atomic_store_u32(arg0=addr, arg1=val) (release)
    align 4
    wrk_atomic_store_u32:
if_arch x86
        mov dword [rdi], esi
        ret
elseif_arch aarch64
        stlr w1, [x0]
        ret
end

    // wrk_atomic_xchg_u32(arg0=addr, arg1=new_val) -> ret0=old_val (full seq_cst barrier)
    align 4
    wrk_atomic_xchg_u32:
if_arch x86
        mov eax, esi
        xchg dword [rdi], eax
        ret
elseif_arch aarch64
        mov x9, x0
    .a64_xchg_retry:
        ldaxr w0, [x9]
        stlxr w10, w1, [x9]
        cbnz w10, .a64_xchg_retry
        dmb ish
        ret
end

    // worker_lazy_init() -> ret0 (1 ok, 0 fail)
    // Allocates ONE single RW VmObj [16 JobSlots | Worker VMs | num_w * 512 KiB Heaps],
    // ONE doorbell channel pair bound to rstate.port_h at KEY_WORKER, and spawns num_w workers.
    align 4
    worker_lazy_init:
        do
            let nwrk @ abi.s0, arena_b @ abi.s1, arena_va @ abi.s2, arena_vmo @ abi.s3, tx_h @ abi.s4, rx_h @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, wstate
            t1:32 = mem32[t0 + WorkerRuntime.initialized]
            if t1:32 ~= 0 then
                r0 = 1
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(pair: u64[2]), align 16
                arena_va = 0
                arena_vmo = 0
                tx_h = 0
                rx_h = 0

                // num_w = clamp(cpus > 1 ? cpus - 1 : 1, 1, WORKER_MAX_THREADS)
                invoke usys.u_cpu_count
                if r0 >u 1 then
                    r0 -= 1
                else
                    r0 = 1
                end
                if r0 >u WORKER_MAX_THREADS then
                    r0 = WORKER_MAX_THREADS
                end
                nwrk := r0

                // arena_bytes = WORKER_HEAPS_OFF + nwrk * 512 KiB
                arena_b := nwrk
                arena_b <<= 19
                movi @t0, WORKER_HEAPS_OFF
                arena_b += t0

                a0 := arena_b
                invoke rt.alloc_rw_vmo
                if r0 == 0 then
                    goto .fail
                end
                arena_va := r0
                arena_vmo := r1

                // Create 4-slot coalesced doorbell ChannelEnd pair (tx_h, rx_h)
                a0 = sc.SYS_CHAN_CREATE
                movi @a1, proto.HANDLE_SELF_JOB
                a2 = 4
                a3 = 0
                addr_stack @a4, frame.pair
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .fail
                end
                addr_stack @t0, frame.pair
                tx_h = mem64[t0 + 0]
                rx_h = mem64[t0 + 8]

                // Bind rx_h onto rstate.port_h at KEY_WORKER = 70
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                if a1 == 0 then
                    goto .fail
                end
                a0 = sc.SYS_PORT_BIND
                a2 := rx_h
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_WORKER
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .fail
                end

                // Populate wstate BEFORE spawning workers so workers observe valid arena_va / tx_h
                addr @t0, wstate
                mem32[t0 + WorkerRuntime.num_workers] = nwrk:32
                t1 = 0
                mem32[t0 + WorkerRuntime.wake_pending] = t1:32
                mem64[t0 + WorkerRuntime.arena_vmo_h] = arena_vmo
                mem64[t0 + WorkerRuntime.arena_va] = arena_va
                mem64[t0 + WorkerRuntime.arena_bytes] = arena_b
                mem64[t0 + WorkerRuntime.rx_h] = rx_h
                mem64[t0 + WorkerRuntime.tx_h] = tx_h

                addr @a0, worker_pool
                a1 := nwrk
                invoke workers.init
                if r0 ~= 0 then
                    goto .fail
                end

                addr @t0, wstate
                t1 = 1
                mem32[t0 + WorkerRuntime.initialized] = t1:32
                r0 = 1
                goto .done

            .fail:
                if tx_h ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := tx_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if rx_h ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := rx_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if arena_vmo ~= 0 then
                    a0 := arena_vmo
                    a1 := arena_va
                    a2 := arena_b
                    invoke rt.free_vmo
                end
                addr @t0, wstate
                t1 = 0
                mem32[t0 + WorkerRuntime.initialized] = t1:32
                mem32[t0 + WorkerRuntime.num_workers] = t1:32
                mem64[t0 + WorkerRuntime.arena_vmo_h] = t1
                mem64[t0 + WorkerRuntime.arena_va] = t1
                mem64[t0 + WorkerRuntime.arena_bytes] = t1
                mem64[t0 + WorkerRuntime.rx_h] = t1
                mem64[t0 + WorkerRuntime.tx_h] = t1
                r0 = 0
            .done:
            end
            ret
        end

    // worker_exec_job(arg0=slot_idx, arg1=tag, arg2=worker_id, arg3=notify_chan_h) -> ret0=0
    // Runs on a background worker thread using its exclusively-owned isolated Kahlua VM & 512 KiB heap.
    align 4
    worker_exec_job:
        do
            let slot_p @ abi.s0, wvm_p @ abi.s1, wheap_p @ abi.s2, widx @ abi.s3, res_p @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(dummy: u64, desc: u8[ipc.ChanMsgDesc.SIZE]), align 16
                // Compute 0-based worker index from worker_id (1..num_workers)
                widx = 0
                if a2 >u 0 then
                    widx := a2
                    widx -= 1
                end
                addr @t0, wstate
                t1:32 = mem32[t0 + WorkerRuntime.num_workers]
                if widx >=u t1 then
                    widx = 0
                end

                // Compute slot_p = arena_va + slot_idx * WorkerJobSlot.SIZE
                slot_p = mem64[t0 + WorkerRuntime.arena_va]
                movi @t1, WorkerJobSlot.SIZE
                while a0 >u 0 do
                    slot_p += t1
                    a0 -= 1
                end

                // Compute wvm_p = arena_va + WORKER_VMS_OFF + widx * KAHLUA_VM_SIZE (256)
                wvm_p = mem64[t0 + WorkerRuntime.arena_va]
                movi @t1, WORKER_VMS_OFF
                wvm_p += t1
                t1 := widx
                t1 <<= 8
                wvm_p += t1

                // Compute wheap_p = arena_va + WORKER_HEAPS_OFF + widx * WORKER_HEAP_BYTES (512 KiB)
                wheap_p = mem64[t0 + WorkerRuntime.arena_va]
                movi @t1, WORKER_HEAPS_OFF
                wheap_p += t1
                t1 := widx
                t1 <<= 19
                wheap_p += t1

                // res_p = slot_p + WorkerJobSlot.res_buf
                res_p := slot_p
                movi @t1, WorkerJobSlot.res_buf
                res_p += t1

                // 1. Initialize fresh isolated Kahlua VM (zero host UI/FS/Net bindings, JIT disabled)
                a0 := wvm_p
                a1 := wheap_p
                movi @a2, WORKER_HEAP_BYTES
                invoke kvm.kahlua_vm_init
                if r0 ~= 0 then
                    a0 := res_p
                    addr @a1, str_wrk_err_init
                    a2 = 21
                    invoke mem.copy
                    t0 = 0
                    mem32[slot_p + WorkerJobSlot.ok] = t0:32
                    t0 = 21
                    mem32[slot_p + WorkerJobSlot.res_len] = t0:32
                    goto .finish
                end

                // 2. Stage _ENV._code and _ENV._arg
                a0 := wvm_p
                addr @a1, str_wrk_code
                a2 = 5
                a3 := slot_p
                a3 += WorkerJobSlot.code_buf
                a4:32 = mem32[slot_p + WorkerJobSlot.code_len]
                invoke rcore.set_vm_global_bytes

                a0 := wvm_p
                addr @a1, str_wrk_arg
                a2 = 4
                a3 := slot_p
                movi @t0, WorkerJobSlot.arg_buf
                a3 += t0
                a4:32 = mem32[slot_p + WorkerJobSlot.arg_len]
                invoke rcore.set_vm_global_bytes

                // 3. Evaluate worker bootstrap wrapper directly into slot.res_buf for error capture
                a0 := wvm_p
                addr @a1, str_worker_boot
                addr @a2, str_worker_boot_end
                a2 -= a1
                a3:32 = mem32[slot_p + WorkerJobSlot.fuel]
                a4 := res_p
                movi @a5, WORKER_RES_CAP
                invoke kvm.kahlua_vm_eval
                if r1:32 ~= 0 then
                    t0 = 0
                    mem32[slot_p + WorkerJobSlot.ok] = t0:32
                    movi @t1, WORKER_RES_CAP
                    if r0 >u t1 then
                        r0 := t1
                    end
                    if r0 == 0 then
                        if r1:32 == 3 then
                            a0 := res_p
                            addr @a1, str_wrk_err_fuel
                            a2 = 20
                            invoke mem.copy
                            r0 = 20
                        else
                            a0 := res_p
                            addr @a1, str_wrk_err_fail
                            a2 = 23
                            invoke mem.copy
                            r0 = 23
                        end
                    end
                    mem32[slot_p + WorkerJobSlot.res_len] = r0:32
                    goto .finish
                end

                // 4. Read _ENV._res directly from wvm.env (bypasses KAHLUA_OUT_CAP!)
                a0 := wvm_p
                addr @a1, str_wrk_res
                a2 = 4
                a3 := res_p
                movi @a4, WORKER_RES_CAP
                invoke rcore.copy_vm_global_bytes
                if r1:32 == 2 then
                    a0 := res_p
                    addr @a1, str_wrk_err_ovf
                    a2 = 34
                    invoke mem.copy
                    t0 = 0
                    mem32[slot_p + WorkerJobSlot.ok] = t0:32
                    t0 = 34
                    mem32[slot_p + WorkerJobSlot.res_len] = t0:32
                else
                    t0 = 1
                    mem32[slot_p + WorkerJobSlot.ok] = t0:32
                    mem32[slot_p + WorkerJobSlot.res_len] = r0:32
                end

            .finish:
                // Release-store slot.state = 2 (done)
                a0 := slot_p
                a1 = 2
                invoke wrk_atomic_store_u32

                // Coalesced atomic wake doorbell: send 8B message ONLY on 0 -> 1 transition!
                addr @a0, wstate
                a0 += WorkerRuntime.wake_pending
                a1 = 1
                invoke wrk_atomic_xchg_u32
                if r0 == 0 then
                    addr_stack @t0, frame.dummy
                    a3 = 1
                    mem64[t0] = a3

                    addr_stack @t1, frame.desc
                    mem64[t1 + ipc.ChanMsgDesc.bytes_ptr] = t0
                    a3 = 0
                    mem64[t1 + ipc.ChanMsgDesc.handles_ptr] = a3
                    a4 = 8
                    mem32[t1 + ipc.ChanMsgDesc.bytes_len] = a4:32
                    mem32[t1 + ipc.ChanMsgDesc.handles_len] = a3:32
                    mem32[t1 + ipc.ChanMsgDesc.flags] = a3:32
                    mem32[t1 + ipc.ChanMsgDesc.pad] = a3:32

                    a0 = sc.SYS_CHAN_SEND
                    addr @t0, wstate
                    a1 = mem64[t0 + WorkerRuntime.tx_h]
                    a2 := t1
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                r0 = 0
            end
            ret
        end

    // os_worker_submit(arg0=vmp, arg1=nargs) -> ret0 (1 submitted, 0 busy/error)
    // ui_worker_submit(job_id, code_str, arg_str, fuel_opt) -> boolean
    align 4
    os_worker_submit:
        do
            let vmp @ abi.s0, nargs @ abi.s1, slot_i @ abi.s2, slot_p @ abi.s3, c_ptr @ abi.s4, c_len @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(jid: u64, a_ptr: u64, a_len: u64, fuel: u64), align 16
                vmp := a0
                nargs := a1

                // Lazy-init worker pool on very first submission (zero overhead if never called!)
                invoke worker_lazy_init
                if r0 == 0 then
                    r0 = 0
                    goto .done
                end

                // Extract & validate arguments before claiming a slot
                a0 := vmp
                a1 := nargs
                a2 = 0
                a3 = 0
                invoke rcore.extract_int_arg
                mem64[stack + frame.jid] = r0

                a0 := vmp
                a1 := nargs
                a2 = 1
                invoke rcore.extract_str_span
                c_ptr := r0
                c_len := r1
                if c_ptr == 0 then
                    r0 = 0
                    goto .done
                end
                if c_len == 0 then
                    r0 = 0
                    goto .done
                end
                movi @t0, WORKER_CODE_CAP
                if c_len >u t0 then
                    r0 = 0
                    goto .done
                end

                a0 := vmp
                a1 := nargs
                a2 = 2
                invoke rcore.extract_str_span
                mem64[stack + frame.a_ptr] = r0
                mem64[stack + frame.a_len] = r1
                movi @t0, WORKER_ARG_CAP
                if r1 >u t0 then
                    r0 = 0
                    goto .done
                end

                a0 := vmp
                a1 := nargs
                a2 = 3
                movi @a3, WORKER_DEFAULT_FUEL
                invoke rcore.extract_int_arg
                if r0 <=s 0 then
                    movi @r0, WORKER_DEFAULT_FUEL
                end
                movi @t0, WORKER_MAX_FUEL
                if r0 >u t0 then
                    r0 := t0
                end
                mem64[stack + frame.fuel] = r0

                // Scan slots[0..15] for a free slot (state == 0)
                addr @t0, wstate
                slot_p = mem64[t0 + WorkerRuntime.arena_va]
                slot_i = 0
            .find_slot:
                if slot_i >=u WORKER_MAX_INFLIGHT then
                    r0 = 0
                    goto .done
                end
                a0 := slot_p
                invoke wrk_atomic_load_u32
                if r0 == 0 then
                    goto .got_slot
                end
                movi @t0, WorkerJobSlot.SIZE
                slot_p += t0
                slot_i += 1
                goto .find_slot

            .got_slot:
                t0 = mem64[stack + frame.jid]
                mem64[slot_p + WorkerJobSlot.job_id] = t0
                t0 = 0
                mem32[slot_p + WorkerJobSlot.ok] = t0:32
                mem32[slot_p + WorkerJobSlot.res_len] = t0:32
                t0 = mem64[stack + frame.fuel]
                mem32[slot_p + WorkerJobSlot.fuel] = t0:32
                mem32[slot_p + WorkerJobSlot.code_len] = c_len:32
                t0 = mem64[stack + frame.a_len]
                mem32[slot_p + WorkerJobSlot.arg_len] = t0:32

                a0 := slot_p
                a0 += WorkerJobSlot.code_buf
                a1 := c_ptr
                a2 := c_len
                invoke mem.copy

                a2 = mem64[stack + frame.a_len]
                a1 = mem64[stack + frame.a_ptr]
                if a2 ~= 0 then
                    if a1 ~= 0 then
                        a0 := slot_p
                        movi @t0, WorkerJobSlot.arg_buf
                        a0 += t0
                        invoke mem.copy
                    end
                end

                // Release-store slot.state = 1 (queued/running)
                a0 := slot_p
                a1 = 1
                invoke wrk_atomic_store_u32

                // Submit to background worker pool (notify_chan_h = 0 -> coalesced doorbell)
                addr @a0, worker_pool
                addr @a1, worker_exec_job
                a2 := slot_i
                a3 = 0
                a4 = 0
                invoke workers.submit
                if r0 == 0 then
                    a0 := slot_p
                    a1 = 0
                    invoke wrk_atomic_store_u32
                    r0 = 0
                    goto .done
                end

                r0 = 1
            .done:
            end
            ret
        end

    // handle_worker_event() — drains coalesced doorbell, harvests completed WorkerJobSlots into Lua
    align 4
    handle_worker_event:
        do
            let slot_i @ abi.s0, slot_p @ abi.s1, jid @ abi.s2, ok_v @ abi.s3, rlen @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, wstate
            t1:32 = mem32[t0 + WorkerRuntime.initialized]
            if t1:32 == 0 then
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, locals(dummy: u64, rx_h_tmp: u64), align 16
                // 1. Drain all pending doorbell messages
            .drain_db:
                addr @t0, wstate
                a0 = mem64[t0 + WorkerRuntime.rx_h]
                if a0 == 0 then
                    goto .done
                end
                addr_stack @a1, frame.dummy
                a2 = 8
                addr_stack @a3, frame.rx_h_tmp
                invoke window.receive_event
                if r1 == err.OK then
                    goto .drain_db
                end

                // 2. Clear wake_pending with full atomic barrier BEFORE scanning slots (zero lost wakeups!)
                addr @a0, wstate
                a0 += WorkerRuntime.wake_pending
                a1 = 0
                invoke wrk_atomic_xchg_u32

                // 3. Scan slots[0..15] for completed jobs (state == 2)
                addr @t0, wstate
                slot_p = mem64[t0 + WorkerRuntime.arena_va]
                slot_i = 0
            .scan_loop:
                if slot_i >=u WORKER_MAX_INFLIGHT then
                    goto .done
                end
                a0 := slot_p
                invoke wrk_atomic_load_u32
                if r0 == 2 then
                    jid = mem64[slot_p + WorkerJobSlot.job_id]
                    ok_v:32 = mem32[slot_p + WorkerJobSlot.ok]
                    rlen:32 = mem32[slot_p + WorkerJobSlot.res_len]
                    movi @t0, WORKER_RES_CAP
                    if rlen >u t0 then
                        rlen := t0
                    end

                    // Stage (_wrk_id, _wrk_ok, _wrk_res) into main Kahlua VM
                    addr @a0, kahlua_vm
                    addr @a1, str_wrk_id
                    a2 = 7
                    a3 := jid
                    invoke rcore.set_vm_global_int

                    addr @a0, kahlua_vm
                    addr @a1, str_wrk_ok
                    a2 = 7
                    a3 := ok_v
                    invoke rcore.set_vm_global_int

                    addr @a0, kahlua_vm
                    addr @a1, str_wrk_res_g
                    a2 = 8
                    a3 := slot_p
                    movi @t0, WorkerJobSlot.res_buf
                    a3 += t0
                    a4 := rlen
                    invoke rcore.set_vm_global_bytes

                    // Release slot BEFORE invoking Lua so _sdk_on_worker_done() can pump FIFO queue into it!
                    a0 := slot_p
                    a1 = 0
                    invoke wrk_atomic_store_u32

                    addr @a0, str_wrk_cb
                    addr @a1, str_wrk_cb_end
                    a1 -= a0
                    movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                    invoke eval_kahlua_checked

                    addr @t0, runner
                    t1:32 = mem32[t0 + rcore.RunnerState.should_exit]
                    if t1:32 ~= 0 then
                        goto .done
                    end
                end
                movi @t0, WorkerJobSlot.SIZE
                slot_p += t0
                slot_i += 1
                goto .scan_loop

            .done:
            end
            ret
        end

    // worker_shutdown_if_init() — cleanly stops background worker threads & frees VMO/channels on exit
    align 4
    worker_shutdown_if_init:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            addr @t0, wstate
            t1:32 = mem32[t0 + WorkerRuntime.initialized]
            if t1:32 == 0 then
                ret
            end

            frame save abi.lr, align 16
                addr @a0, worker_pool
                invoke workers.shutdown

                addr @t0, wstate
                a1 = mem64[t0 + WorkerRuntime.tx_h]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                addr @t0, wstate
                a1 = mem64[t0 + WorkerRuntime.rx_h]
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                addr @t0, wstate
                a0 = mem64[t0 + WorkerRuntime.arena_vmo_h]
                a1 = mem64[t0 + WorkerRuntime.arena_va]
                a2 = mem64[t0 + WorkerRuntime.arena_bytes]
                invoke rt.free_vmo

                addr @t0, wstate
                t1 = 0
                mem32[t0 + WorkerRuntime.initialized] = t1:32
                mem64[t0 + WorkerRuntime.arena_vmo_h] = t1
                mem64[t0 + WorkerRuntime.arena_va] = t1
                mem64[t0 + WorkerRuntime.arena_bytes] = t1
                mem64[t0 + WorkerRuntime.rx_h] = t1
                mem64[t0 + WorkerRuntime.tx_h] = t1
            end
            ret
        end

    // =========================================================================
    // Audio Engine & AUD1 Hardware Stream Runtime (Slot 13 HANDLE_AUDIO)
    // =========================================================================

    // audio_rpc(op=arg0, arg0=arg1, arg1=arg2, out_resp=arg3, out_rxh=arg4) -> ret0 (err.OK or negative)
    align 4
    audio_rpc:
        do
            let op_v @ abi.s0, arg0_v @ abi.s1, arg1_v @ abi.s2, out_resp @ abi.s3, out_rxh @ abi.s4, seq_v @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(req: u8[paud.AudReq.SIZE], ev: u8[ipc.PortEvent.SIZE], rxh: u64, ddl: u64, pt: u64, discard: u8[paud.AudResp.SIZE]), align 16
                op_v := a0
                arg0_v := a1
                arg1_v := a2
                out_resp := a3
                out_rxh := a4
                if out_rxh ~= 0 then
                    t0 = 0
                    mem64[out_rxh] = t0
                end

                addr @t0, astate
                t1 = mem64[t0 + AudioRuntime.port_h]
                if t1 == 0 then
                    r0 = err.ERR_NOT_FOUND
                    goto .done
                end
                mem64[stack + frame.pt] = t1

                // Drain any stale leftover replies before sending a synchronous request
            .drain_stale:
                t0 = 0
                mem64[stack + frame.rxh] = t0
                movi @a0, rcore.HANDLE_AUDIO
                addr_stack @a1, frame.discard
                a2 = paud.AudResp.SIZE
                addr_stack @a3, frame.rxh
                invoke window.receive_event
                if r1 == err.OK then
                    a1 = mem64[stack + frame.rxh]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .drain_stale
                end

                addr @t0, astate
                seq_v = mem64[t0 + AudioRuntime.req_seq]
                seq_v += 1
                mem64[t0 + AudioRuntime.req_seq] = seq_v

                addr_stack @t0, frame.req
                movi @t1, paud.AUD_MAGIC
                mem32[t0 + paud.AudReq.magic] = t1:32
                t1 = paud.AUD_PROTO_VERSION
                mem16[t0 + paud.AudReq.version] = t1
                mem16[t0 + paud.AudReq.op] = op_v
                mem64[t0 + paud.AudReq.seq] = seq_v
                mem32[t0 + paud.AudReq.arg0] = arg0_v:32
                mem32[t0 + paud.AudReq.arg1] = arg1_v:32
                t1 = 0
                mem32[t0 + paud.AudReq.arg2] = t1:32
                mem32[t0 + paud.AudReq.arg3] = t1:32

                movi @a0, rcore.HANDLE_AUDIO
                addr_stack @a1, frame.req
                a2 = paud.AudReq.SIZE
                a3 = 0
                invoke window.send_raw
                if r0 ~= err.OK then
                    goto .done
                end

                invoke usys.u_clock_monotonic
                movi @t0, AUDIO_RPC_TIMEOUT_NS
                r0 += t0
                mem64[stack + frame.ddl] = r0

            .wait_reply:
                a0 = sc.SYS_PORT_WAIT
                a1 = mem64[stack + frame.pt]
                addr_stack @a2, frame.ev
                a3 = 1
                a4 = mem64[stack + frame.ddl]
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    r0 := r1
                    goto .done
                end
                if r0 == 0 then
                    r0 = err.ERR_TIMED_OUT
                    goto .done
                end

            .recv_reply:
                t0 = 0
                mem64[stack + frame.rxh] = t0
                movi @a0, rcore.HANDLE_AUDIO
                a1 := out_resp
                a2 = paud.AudResp.SIZE
                addr_stack @a3, frame.rxh
                invoke window.receive_event
                t0 = err.ERR_AGAIN
                if r1 == t0 then
                    goto .wait_reply
                end
                if r1 ~= err.OK then
                    // Preserve receive_event error code across handle close (a1 aliases r1 on aapcs64)
                    seq_v := r1
                    a1 = mem64[stack + frame.rxh]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    r0 := seq_v
                    goto .done
                end
                if r0 <u paud.AudResp.SIZE then
                    a1 = mem64[stack + frame.rxh]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .recv_reply
                end
                t1:32 = mem32[out_resp + paud.AudResp.magic]
                movi @t0, paud.AUD_MAGIC
                if t1:32 ~= t0:32 then
                    a1 = mem64[stack + frame.rxh]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .recv_reply
                end
                t1 = mem64[out_resp + paud.AudResp.seq]
                if t1 ~= seq_v then
                    a1 = mem64[stack + frame.rxh]
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .recv_reply
                end

                a1 = mem64[stack + frame.rxh]
                if out_rxh ~= 0 then
                    mem64[out_rxh] = a1
                elseif a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                r0 = err.OK
            .done:
            end
            ret
        end

    // audio_probe_startup() — probes optional Slot 13 HANDLE_AUDIO without failing if absent
    align 4
    audio_probe_startup:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, locals(resp: u8[paud.AudResp.SIZE]), align 16
                addr @a0, audio_eng
                invoke aeng.init

                a0 = sc.SYS_HANDLE_INSPECT
                movi @a1, rcore.HANDLE_AUDIO
                a2 = 0
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .done
                end
                r0 &= 0xFFFF
                if r0 ~= typ.OBJ_CHANNEL_END then
                    goto .done
                end

                // Create small dedicated Port (cap 4) for synchronous bounded-timeout AUD1 RPC
                a0 = sc.SYS_PORT_CREATE
                movi @a1, proto.HANDLE_SELF_JOB
                a2 = 4
                a3 = 0
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .done
                end
                addr @t0, astate
                mem64[t0 + AudioRuntime.port_h] = r0

                a1 := r0
                a0 = sc.SYS_PORT_BIND
                movi @a2, rcore.HANDLE_AUDIO
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = 1
                a5 = 0
                invoke usys.u_syscall5
                if r1 ~= err.OK then
                    goto .close_port
                end

                a0 = paud.AUD_OP_GET_STATE
                a1 = 0
                a2 = 0
                addr_stack @a3, frame.resp
                a4 = 0
                invoke audio_rpc
                if r0 ~= err.OK then
                    goto .close_port
                end
                addr_stack @t0, frame.resp
                t1 = smem32[t0 + paud.AudResp.status]
                if t1 ~= err.OK then
                    goto .close_port
                end

                addr @t0, astate
                t1 = 1
                mem32[t0 + AudioRuntime.has_audio] = t1:32
                addr @t0, audio_eng
                mem32[t0 + aeng.AudioEngine.hardware_active] = t1:32
                goto .done

            .close_port:
                addr @t0, astate
                a1 = mem64[t0 + AudioRuntime.port_h]
                t1 = 0
                mem64[t0 + AudioRuntime.port_h] = t1
                if a1 ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            .done:
            end
            ret
        end

    // audio_cancel_timer() — disarms KEY_AUDIO_TIMER for strict 0% idle CPU when paused/stopped
    align 4
    audio_cancel_timer:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            addr @t0, astate
            a2 = mem64[t0 + AudioRuntime.timer_id]
            t1 = 0
            mem64[t0 + AudioRuntime.timer_id] = t1
            mem32[t0 + AudioRuntime.timer_armed] = t1:32
            if a2 == 0 then
                ret
            end

            frame save abi.lr, align 16
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                if a1 ~= 0 then
                    a0 = sc.SYS_PORT_CANCEL
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
            end
            ret
        end

    // audio_arm_timer() — arms one-shot KEY_AUDIO_TIMER (+40 ms) on rstate.port_h
    align 4
    audio_arm_timer:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
                invoke audio_cancel_timer
                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.port_h]
                if t1 == 0 then
                    goto .done
                end
                invoke usys.u_clock_monotonic
                movi @t0, AUDIO_TIMER_NS
                a2 := r0
                a2 += t0

                a0 = sc.SYS_PORT_TIMER
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                a3 = KEY_AUDIO_TIMER
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    addr @t0, astate
                    mem64[t0 + AudioRuntime.timer_id] = r0
                    t1 = 1
                    mem32[t0 + AudioRuntime.timer_armed] = t1:32
                end
            .done:
            end
            ret
        end

    // audio_open_stream_if_needed() -> ret0 (1 if hardware ring stream open, 0 for headless fallback)
    align 4
    audio_open_stream_if_needed:
        do
            let vmo_h @ abi.s0, rva @ abi.s1, sid @ abi.s2
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, astate
            t1:32 = mem32[t0 + AudioRuntime.has_audio]
            if t1:32 == 0 then
                r0 = 0
                ret
            end
            t1:32 = mem32[t0 + AudioRuntime.stream_open]
            if t1:32 ~= 0 then
                r0 = 1
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, abi.s2, locals(resp: u8[paud.AudResp.SIZE], rxh: u64), align 16
                vmo_h = 0
                rva = 0
                t0 = 0
                mem64[stack + frame.rxh] = t0

                a0 = paud.AUD_OP_OPEN_STREAM
                a1 = 0
                a2 = 0
                addr_stack @a3, frame.resp
                addr_stack @a4, frame.rxh
                invoke audio_rpc
                vmo_h = mem64[stack + frame.rxh]
                if r0 ~= err.OK then
                    goto .fail
                end
                addr_stack @t0, frame.resp
                t1 = smem32[t0 + paud.AudResp.status]
                if t1 ~= err.OK then
                    goto .fail
                end
                sid:32 = mem32[t0 + paud.AudResp.stream_id]
                if sid:32 == 0 then
                    goto .fail
                end
                if vmo_h == 0 then
                    goto .fail
                end

                // Map 64 KiB shared PCM ring VmObj RW
                movi @a0, proto.HANDLE_SELF_SPACE
                a1 = 0
                a2 := vmo_h
                a3 = 0
                movi @a4, paud.AUD_RING_VMO_BYTES
                a5 = mm.VM_PROT_READ | mm.VM_PROT_WRITE
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .fail
                end
                rva := r0

                // Verify AUD_RING_MAGIC ("AUDR")
                t1:32 = mem32[rva + paud.AudRingHeader.magic]
                movi @t0, paud.AUD_RING_MAGIC
                if t1:32 ~= t0:32 then
                    goto .fail
                end

                // Sync local_write_idx to server read_idx (acquire)
                a0 := rva
                a0 += paud.AudRingHeader.read_idx
                invoke wrk_atomic_load_u32

                addr @t0, astate
                mem32[t0 + AudioRuntime.local_write_idx] = r0:32
                mem32[t0 + AudioRuntime.stream_id] = sid:32
                mem64[t0 + AudioRuntime.ring_vmo_h] = vmo_h
                mem64[t0 + AudioRuntime.ring_va] = rva
                t1 = 1
                mem32[t0 + AudioRuntime.stream_open] = t1:32
                addr @t0, audio_eng
                mem32[t0 + aeng.AudioEngine.hardware_active] = t1:32
                r0 = 1
                goto .done

            .fail:
                if rva ~= 0 then
                    a0 = sc.SYS_VM_UNMAP
                    movi @a1, proto.HANDLE_SELF_SPACE
                    a2 := rva
                    movi @a3, paud.AUD_RING_VMO_BYTES
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                if vmo_h ~= 0 then
                    a0 = sc.SYS_HANDLE_CLOSE
                    a1 := vmo_h
                    a2 = 0
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end
                r0 = 0
            .done:
            end
            ret
        end

    // audio_close_stream() — cancels timer, sends AUD_OP_CLOSE_STREAM, unmaps & closes ring VmObj
    align 4
    audio_close_stream:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, locals(resp: u8[paud.AudResp.SIZE]), align 16
                invoke audio_cancel_timer
                addr @t0, astate
                t1:32 = mem32[t0 + AudioRuntime.stream_open]
                if t1:32 == 0 then
                    goto .done
                end

                t1:32 = mem32[t0 + AudioRuntime.has_audio]
                if t1:32 ~= 0 then
                    a1:32 = mem32[t0 + AudioRuntime.stream_id]
                    if a1:32 ~= 0 then
                        a0 = paud.AUD_OP_CLOSE_STREAM
                        a2 = 0
                        addr_stack @a3, frame.resp
                        a4 = 0
                        invoke audio_rpc
                    end
                end

                addr @t0, astate
                a0 = mem64[t0 + AudioRuntime.ring_vmo_h]
                a1 = mem64[t0 + AudioRuntime.ring_va]
                movi @a2, paud.AUD_RING_VMO_BYTES
                invoke rt.free_vmo

                addr @t0, astate
                t1 = 0
                mem32[t0 + AudioRuntime.stream_open] = t1:32
                mem32[t0 + AudioRuntime.stream_id] = t1:32
                mem32[t0 + AudioRuntime.local_write_idx] = t1:32
                mem64[t0 + AudioRuntime.ring_vmo_h] = t1
                mem64[t0 + AudioRuntime.ring_va] = t1
            .done:
            end
            ret
        end

    // audio_free_wav_vmo() — unmaps & closes any active RO .wav VmObj
    align 4
    audio_free_wav_vmo:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let t0 @ abi.t0, t1 @ abi.t1

            addr @t0, astate
            a0 = mem64[t0 + AudioRuntime.wav_vmo_h]
            if a0 == 0 then
                ret
            end

            frame save abi.lr, align 16
                addr @t0, astate
                a0 = mem64[t0 + AudioRuntime.wav_vmo_h]
                a1 = mem64[t0 + AudioRuntime.wav_va]
                a2 = mem64[t0 + AudioRuntime.wav_map_len]
                invoke rt.free_vmo

                addr @t0, astate
                t1 = 0
                mem64[t0 + AudioRuntime.wav_vmo_h] = t1
                mem64[t0 + AudioRuntime.wav_va] = t1
                mem64[t0 + AudioRuntime.wav_map_len] = t1
                mem64[t0 + AudioRuntime.wav_size] = t1
            end
            ret
        end

    // audio_fill_ring(target_frames=arg0, force_kick=arg1)
    // Refills shared 64 KiB PCM ring up to target_frames, release-stores write_idx, and kicks DMA if needed.
    align 4
    audio_fill_ring:
        do
            let target @ abi.s0, do_kick @ abi.s1, rva @ abi.s2, widx @ abi.s3, ridx @ abi.s4, buf_f @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(resp: u8[paud.AudResp.SIZE]), align 16
                target:32 := a0:32
                do_kick:32 := a1:32

                addr @t0, astate
                t1:32 = mem32[t0 + AudioRuntime.stream_open]
                if t1:32 == 0 then
                    goto .done
                end
                rva = mem64[t0 + AudioRuntime.ring_va]
                if rva == 0 then
                    goto .done
                end
                addr @t0, audio_eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 == 0 then
                    goto .done
                end

                // Acquire-load server read_idx
                a0 := rva
                a0 += paud.AudRingHeader.read_idx
                invoke wrk_atomic_load_u32
                ridx:32 := r0:32

                addr @t0, astate
                widx:32 = mem32[t0 + AudioRuntime.local_write_idx]
                buf_f:32 := widx:32
                buf_f:32 -= ridx:32
                movi @t1, paud.AUD_RING_CAP_FRAMES
                if buf_f:32 >u t1:32 then
                    // Resync if server advanced past or ring reset
                    widx:32 := ridx:32
                    buf_f = 0
                end

                movi @t1, AUDIO_LOW_WATER
                if buf_f:32 <u t1:32 then
                    do_kick = 1
                end

                if buf_f:32 <u target:32 then
                    a4:32 := target:32
                    a4:32 -= buf_f:32
                    movi @t1, paud.AUD_RING_CAP_FRAMES
                    t1:32 -= buf_f:32
                    if a4:32 >u t1:32 then
                        a4:32 := t1:32
                    end
                    if a4:32 >u 0 then
                        addr @a0, audio_eng
                        a1 := rva
                        a1 += paud.AUD_RING_HEADER_BYTES
                        movi @a2, paud.AUD_RING_CAP_FRAMES
                        a3:32 := widx:32
                        invoke aeng.render_into_ring
                        widx:32 := r0:32

                        // Release-store producer write_idx so audio.exe observes completed PCM frames
                        a0 := rva
                        a0 += paud.AudRingHeader.write_idx
                        a1:32 := widx:32
                        invoke wrk_atomic_store_u32

                        addr @t0, astate
                        mem32[t0 + AudioRuntime.local_write_idx] = widx:32
                    end
                end

                if do_kick:32 ~= 0 then
                    addr @t0, astate
                    a1:32 = mem32[t0 + AudioRuntime.stream_id]
                    if a1:32 ~= 0 then
                        a0 = paud.AUD_OP_KICK
                        a2 = 0
                        addr_stack @a3, frame.resp
                        a4 = 0
                        invoke audio_rpc
                    end
                end
            .done:
            end
            ret
        end

    // audio_ensure_workspace() -> ret0 = mapped 1 MiB RW CodecWorkspace VA (0 on OOM)
    // Lazily allocated on first audio_play_file call so apps that never play audio files pay 0 B RAM.
    align 4
    audio_ensure_workspace:
        do
            let a0 @ abi.arg0, r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0
            addr @t0, astate
            r0 = mem64[t0 + AudioRuntime.ws_va]
            if r0 ~= 0 then
                ret
            end
            frame save abi.lr, align 16
                movi @a0, acodecs.WORKSPACE_BYTES
                invoke rt.alloc_rw_vmo
                if r0 ~= 0 then
                    addr @t0, astate
                    mem64[t0 + AudioRuntime.ws_va] = r0
                    mem64[t0 + AudioRuntime.ws_vmo_h] = r1
                end
            end
            ret
        end

    // audio_play_file_path(path_ptr=arg0, path_len=arg1, start_ms=arg2) -> ret0 (1 ok, 0 fail)
    // Maps entire audio file RO via storage (zero artificial 4 MiB cap) and transactionally opens
    // multi-codec decoder (WAV/AIFF/AU/ADPCM/QOA/FLAC/MP3/Ogg Vorbis/Opus).
    align 4
    audio_play_file_path:
        do
            let p_ptr @ abi.s0, p_len @ abi.s1, start_ms @ abi.s2, fsize @ abi.s3, ok @ abi.s4, ws_va @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(chan_h: u64, vmo_h: u64, map_va: u64, map_len: u64, info: u8[sproto.ObjectInfo.SIZE]), align 16
                start_ms := a2
                ok = 0
                ws_va = 0
                t0 = 0
                mem64[stack + frame.chan_h] = t0
                mem64[stack + frame.vmo_h] = t0
                mem64[stack + frame.map_va] = t0
                mem64[stack + frame.map_len] = t0

                addr_stack @a2, frame.chan_h
                invoke resolve_storage_target
                p_ptr := r0
                p_len := r1
                a0 = mem64[stack + frame.chan_h]
                if a0 == 0 then
                    goto .fail
                end
                if p_len == 0 then
                    goto .fail
                end

                addr @t0, rstate
                a1 := t0
                a1 += RuntimeState.fs_port_h
                a2 = 0
                a3 := p_ptr
                a4 := p_len
                addr_stack @a5, frame.info
                invoke storage.open_path
                if r0 ~= err.OK then
                    goto .fail
                end

                addr_stack @t0, frame.info
                t1 = mem16[t0 + sproto.ObjectInfo.kind]
                if t1 ~= sproto.OBJECT_KIND_FILE then
                    goto .fail
                end
                fsize = mem64[t0 + sproto.ObjectInfo.size_bytes]
                if fsize <u 12 then
                    goto .fail
                end
                movi @t1, AUDIO_FILE_MAX_ALIGN
                if fsize >u t1 then
                    goto .fail
                end

                a2 = mem64[t0 + sproto.ObjectInfo.object_id]
                addr @t1, rstate
                a0 = mem64[stack + frame.chan_h]
                a1 := t1
                a1 += RuntimeState.fs_port_h
                addr_stack @a3, frame.vmo_h
                invoke storage.map_file_as_memory
                if r0 ~= err.OK then
                    goto .fail
                end

                t0 := fsize
                t0 += 4095
                movi @t1, typ.PAGE_MASK
                t0 &= t1
                mem64[stack + frame.map_len] = t0

                movi @a0, proto.HANDLE_SELF_SPACE
                a1 = 0
                a2 = mem64[stack + frame.vmo_h]
                a3 = 0
                a4 := t0
                a5 = mm.VM_PROT_READ
                invoke usys.u_sys_vm_map
                if r1 ~= err.OK then
                    goto .fail
                end
                mem64[stack + frame.map_va] = r0

                // Lazily map 1 MiB CodecWorkspace on first file playback (0 B idle RAM)
                invoke audio_ensure_workspace
                if r0 == 0 then
                    goto .fail
                end
                ws_va := r0

                // Read-only probe before disturbing any currently playing track
                a0 := ws_va
                a1 = mem64[stack + frame.map_va]
                a2 := fsize
                invoke acodecs.codecs_probe
                if r0 == 0 then
                    goto .fail
                end

                // Transactional switch: pause timer, attempt decode open + resampler init;
                // only free previous track VMO & commit once open succeeds.
                invoke audio_cancel_timer

                a0 := ws_va
                a1 = mem64[stack + frame.map_va]
                a2 := fsize
                invoke acodecs.codecs_open
                if r0 == 0 then
                    // Workspace scratch was touched; cleanly stop prior track so nothing dangles
                    invoke audio_free_wav_vmo
                    addr @a0, audio_eng
                    invoke aeng.stop
                    goto .fail
                end

                // Commit: free previous track RO VMO and transfer ownership of candidate VMO to astate
                invoke audio_free_wav_vmo

                addr @t0, astate
                t1 = mem64[stack + frame.vmo_h]
                mem64[t0 + AudioRuntime.wav_vmo_h] = t1
                t1 = mem64[stack + frame.map_va]
                mem64[t0 + AudioRuntime.wav_va] = t1
                t1 = mem64[stack + frame.map_len]
                mem64[t0 + AudioRuntime.wav_map_len] = t1
                mem64[t0 + AudioRuntime.wav_size] = fsize

                addr @a0, audio_eng
                a1 := ws_va
                invoke aeng.attach_opened_file

                if start_ms >u 0 then
                    addr @a0, audio_eng
                    a1 := start_ms
                    invoke aeng.seek_ms
                end

                invoke audio_open_stream_if_needed
                if r0 ~= 0 then
                    movi @a0, AUDIO_PREFILL_FRAMES
                    a1 = 1
                    invoke audio_fill_ring
                else
                    invoke usys.u_clock_monotonic
                    addr @t0, astate
                    mem64[t0 + AudioRuntime.last_tick_ns] = r0
                end
                invoke audio_arm_timer
                ok = 1
                goto .done

            .fail:
                a0 = mem64[stack + frame.vmo_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.map_va]
                    a2 = mem64[stack + frame.map_len]
                    invoke rt.free_vmo
                end
                ok = 0
            .done:
                r0 := ok
            end
            ret
        end

    // dispatch_audio_timer(req_id=arg0) — refills PCM ring or advances headless fallback every 40 ms
    align 4
    dispatch_audio_timer:
        do
            let dt_ns @ abi.s0, now_ns @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, astate
            t1 = mem64[t0 + AudioRuntime.timer_id]
            if t1 == 0 then
                ret
            end
            if a0 ~= t1 then
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, align 16
                addr @t0, astate
                t1 = 0
                mem64[t0 + AudioRuntime.timer_id] = t1
                mem32[t0 + AudioRuntime.timer_armed] = t1:32

                addr @t0, audio_eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 == 0 then
                    goto .done
                end

                addr @t0, astate
                t1:32 = mem32[t0 + AudioRuntime.stream_open]
                if t1:32 ~= 0 then
                    movi @a0, AUDIO_REFILL_TARGET
                    a1 = 0
                    invoke audio_fill_ring
                else
                    // Headless fallback: advance playhead + compute bars[0..15] from monotonic clock
                    invoke usys.u_clock_monotonic
                    now_ns := r0
                    addr @t0, astate
                    t1 = mem64[t0 + AudioRuntime.last_tick_ns]
                    mem64[t0 + AudioRuntime.last_tick_ns] = now_ns
                    if now_ns >u t1 then
                        dt_ns := now_ns
                        dt_ns -= t1
                    else
                        movi @dt_ns, AUDIO_TIMER_NS
                    end
                    addr @a0, audio_eng
                    a1 := dt_ns
                    invoke aeng.advance_headless_ns
                end

                // Re-arm +40 ms ONLY if still playing (auto-disarms at end of track -> 0% idle CPU!)
                addr @t0, audio_eng
                t1:32 = mem32[t0 + aeng.AudioEngine.playing]
                if t1:32 ~= 0 then
                    invoke audio_arm_timer
                end
            .done:
            end
            ret
        end

    // audio_shutdown() — clean process exit: closes hardware stream, frees audio & workspace VMOs, closes audio port
    align 4
    audio_shutdown:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, align 16
                invoke audio_close_stream
                invoke audio_free_wav_vmo
                addr @t0, astate
                a0 = mem64[t0 + AudioRuntime.ws_vmo_h]
                if a0 ~= 0 then
                    a1 = mem64[t0 + AudioRuntime.ws_va]
                    movi @a2, acodecs.WORKSPACE_BYTES
                    invoke rt.free_vmo
                    addr @t0, astate
                    t1 = 0
                    mem64[t0 + AudioRuntime.ws_vmo_h] = t1
                    mem64[t0 + AudioRuntime.ws_va] = t1
                end
                addr @t0, astate
                a1 = mem64[t0 + AudioRuntime.port_h]
                t1 = 0
                mem64[t0 + AudioRuntime.port_h] = t1
                if a1 ~= 0 then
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

    // dispatch_kahlua_callback() — runs fuel-metered (500,000) Kahlua handler for tree.last_event
    align 4
    dispatch_kahlua_callback:
        do
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2
            let r0 @ abi.ret0
            frame save abi.lr, align 16
                addr @a0, runner
                addr @a1, cb_buf
                movi @a2, CALLBACK_BUF_CAP
                invoke rcore.format_event_callback
                if r0 ~= 0 then
                    a1 := r0
                    addr @a0, cb_buf
                    movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                    invoke eval_kahlua_checked
                end
            end
            ret
        end

    // arm_toast_timer_if_needed() — cancels prior toast timer & arms one-shot Port timer for RunnerState.toast_duration_ms (0 = sticky)
    align 4
    arm_toast_timer_if_needed:
        do
            let deadline @ abi.s0, ms_val @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, runner
            t1:32 = mem32[t0 + rcore.RunnerState.toast_arm_timer]
            if t1:32 == 0 then
                ret
            end
            t1 = 0
            mem32[t0 + rcore.RunnerState.toast_arm_timer] = t1:32

            frame save abi.lr, abi.s0, abi.s1, align 16
                addr @t0, rstate
                a2 = mem64[t0 + RuntimeState.toast_timer_id]
                if a2 ~= 0 then
                    t1 = 0
                    mem64[t0 + RuntimeState.toast_timer_id] = t1
                    a0 = sc.SYS_PORT_CANCEL
                    a1 = mem64[t0 + RuntimeState.port_h]
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                addr @t0, runner
                ms_val:32 = mem32[t0 + rcore.RunnerState.toast_duration_ms]
                if ms_val:32 ~= 0 then
                    invoke usys.u_clock_monotonic
                    deadline := r0
                    movi @t0, 1000000
                    ms_val *= t0
                    deadline += ms_val

                    a0 = sc.SYS_PORT_TIMER
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.port_h]
                    a2 := deadline
                    a3 = KEY_TOAST_TIMER
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        addr @t0, rstate
                        mem64[t0 + RuntimeState.toast_timer_id] = r0
                    end
                end
            end
            ret
        end

    // arm_app_timer_if_needed() — cancels prior app interval timer and arms next one-shot Port timer if interval_ms > 0 (0% idle CPU when unarmed)
    align 4
    arm_app_timer_if_needed:
        do
            let deadline @ abi.s0, ms_val @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, runner
            t1:32 = mem32[t0 + rcore.RunnerState.interval_dirty]
            if t1:32 == 0 then
                ret
            end
            addr @t0, rstate
            t1 = mem64[t0 + RuntimeState.port_h]
            if t1 == 0 then
                ret
            end
            addr @t0, runner
            t1 = 0
            mem32[t0 + rcore.RunnerState.interval_dirty] = t1:32

            frame save abi.lr, abi.s0, abi.s1, align 16
                addr @t0, rstate
                a2 = mem64[t0 + RuntimeState.app_timer_id]
                if a2 ~= 0 then
                    t1 = 0
                    mem64[t0 + RuntimeState.app_timer_id] = t1
                    a0 = sc.SYS_PORT_CANCEL
                    a1 = mem64[t0 + RuntimeState.port_h]
                    a3 = 0
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                end

                addr @t0, runner
                ms_val:32 = mem32[t0 + rcore.RunnerState.interval_ms]
                if ms_val:32 ~= 0 then
                    invoke usys.u_clock_monotonic
                    deadline := r0
                    movi @t0, 1000000
                    ms_val *= t0
                    deadline += ms_val

                    a0 = sc.SYS_PORT_TIMER
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.port_h]
                    a2 := deadline
                    a3 = KEY_APP_TIMER
                    a4 = 0
                    a5 = 0
                    invoke usys.u_syscall5
                    if r1 == err.OK then
                        addr @t0, rstate
                        mem64[t0 + RuntimeState.app_timer_id] = r0
                    end
                end
            end
            ret
        end

    // arm_anim_timer_if_needed() — arms one-shot KEY_ANIM_TIMER ONLY while an animation or hover delay is active (0% idle CPU!)
    align 4
    arm_anim_timer_if_needed:
        do
            let now_ns @ abi.s0, delay_ns @ abi.s1
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, rstate
            t1 = mem64[t0 + RuntimeState.port_h]
            if t1 == 0 then
                ret
            end

            frame save abi.lr, abi.s0, abi.s1, locals(w_i: u64, w_cap: u64), align 16
                invoke usys.u_clock_monotonic
                now_ns := r0

                // Compute minimum non-zero animation delay across ALL open windows (0 = 0% idle CPU!)
                invoke win_save_current
                delay_ns = 0
                addr @t0, rstate
                a0:32 = mem32[t0 + RuntimeState.win_table_cap]
                mem64[stack + frame.w_cap] = a0
                a0 = 0
                mem64[stack + frame.w_i] = a0
                a1 = mem64[stack + frame.w_cap]
                while a0 <u a1 do
                    invoke win_slot_ptr
                    if r0 ~= 0 then
                        t0:32 = mem32[r0 + WinSlot.in_use]
                        if t0:32 ~= 0 then
                            t0:32 = mem32[r0 + WinSlot.pending_close]
                            if t0:32 == 0 then
                                a0 := r0
                                a0 += WinSlot.runner
                                mem64[a0 + rcore.RunnerState.tree + mtypes.Tree.clock_ns] = now_ns
                                a1 := now_ns
                                invoke rcore.next_anim_delay_ns
                                if r0 ~= 0 then
                                    if delay_ns == 0 then
                                        delay_ns := r0
                                    elseif r0 <u delay_ns then
                                        delay_ns := r0
                                    end
                                end
                            end
                        end
                    end
                    a0 = mem64[stack + frame.w_i]
                    a0 += 1
                    mem64[stack + frame.w_i] = a0
                    a1 = mem64[stack + frame.w_cap]
                end
                addr @t0, runner
                mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.clock_ns] = now_ns

                addr @t0, rstate
                t1:32 = mem32[t0 + RuntimeState.anim_timer_armed]
                if t1:32 ~= 0 then
                    if delay_ns == 0 then
                        // All animations settled -> cancel stale timer for strict 0% idle CPU
                        a2 = mem64[t0 + RuntimeState.anim_timer_id]
                        t1 = 0
                        mem32[t0 + RuntimeState.anim_timer_armed] = t1:32
                        mem64[t0 + RuntimeState.anim_timer_id] = t1
                        mem32[t0 + RuntimeState.anim_timer_is_long] = t1:32
                        mem64[t0 + RuntimeState.anim_timer_deadline] = t1
                        if a2 ~= 0 then
                            a0 = sc.SYS_PORT_CANCEL
                            a1 = mem64[t0 + RuntimeState.port_h]
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                        goto .done
                    end
                    t1:32 = mem32[t0 + RuntimeState.anim_timer_is_long]
                    if t1:32 == 0 then
                        goto .done
                    end
                    a3 := now_ns
                    a3 += delay_ns
                    a4 = mem64[t0 + RuntimeState.anim_timer_deadline]
                    movi @t1, ANIM_FRAME_NS
                    a5 = 0
                    if delay_ns <=u t1 then
                        // Upgrade long hover wait to 16 ms frame tick immediately
                        a5 = 1
                    elseif a3 ~= a4 then
                        // Long deadline shifted (earlier e.g. 650 ms hold -> 260 ms tooltip, or later on new hover target): cancel & re-arm
                        a5 = 1
                    end
                    if a5 == 0 then
                        goto .done
                    end
                    a2 = mem64[t0 + RuntimeState.anim_timer_id]
                    t1 = 0
                    mem32[t0 + RuntimeState.anim_timer_armed] = t1:32
                    mem64[t0 + RuntimeState.anim_timer_id] = t1
                    mem32[t0 + RuntimeState.anim_timer_is_long] = t1:32
                    mem64[t0 + RuntimeState.anim_timer_deadline] = t1
                    if a2 ~= 0 then
                        a0 = sc.SYS_PORT_CANCEL
                        a1 = mem64[t0 + RuntimeState.port_h]
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                end

                if delay_ns == 0 then
                    goto .done
                end

                a2 := now_ns
                a2 += delay_ns
                a0 = sc.SYS_PORT_TIMER
                addr @t0, rstate
                a1 = mem64[t0 + RuntimeState.port_h]
                a3 = KEY_ANIM_TIMER
                a4 = 0
                a5 = 0
                invoke usys.u_syscall5
                if r1 == err.OK then
                    addr @t0, rstate
                    mem64[t0 + RuntimeState.anim_timer_id] = r0
                    t1 := now_ns
                    t1 += delay_ns
                    mem64[t0 + RuntimeState.anim_timer_deadline] = t1
                    t1 = 1
                    mem32[t0 + RuntimeState.anim_timer_armed] = t1:32
                    movi @t1, ANIM_FRAME_NS
                    if delay_ns >u t1 then
                        t1 = 1
                    else
                        t1 = 0
                    end
                    mem32[t0 + RuntimeState.anim_timer_is_long] = t1:32
                end
            .done:
            end
            ret
        end

    // flush_ui_updates() — updates window title, arms timers, repaints full OR dirty rects only!
    align 4
    flush_ui_updates:
        do
            let slot_i @ abi.s0, nw @ abi.s1, nh @ abi.s2, dcnt @ abi.s3, idx @ abi.s4, out_n @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(bsurf: u8[blit.BlitSurface.SIZE], pctx: u8[mtypes.PaintContext.SIZE], dmgs: u8[proto.MAX_DAMAGE_RECTS * proto.DamageRect.SIZE], rx0: u64, ry0: u64, rx1: u64, ry1: u64, now_ns: u64, vex_tmp_h: u64, vex_tmp_va: u64, vex_tmp_len: u64), align 16
                t0 = 0
                mem64[stack + frame.vex_tmp_h] = t0
                mem64[stack + frame.vex_tmp_va] = t0
                mem64[stack + frame.vex_tmp_len] = t0
                // 1. Update Porygon window title if root <window> text changed
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.title_dirty]
                if t1:32 ~= 0 then
                    t1 = 0
                    mem32[t0 + rcore.RunnerState.title_dirty] = t1:32
                    addr @a0, runner
                    invoke rcore.get_window_title
                    if r0 ~= 0 then
                        a2 := r1
                        a1 := r0
                        addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                        invoke window.set_title
                    end
                end

                // 2. Arm toast auto-dismiss timer, optional app interval timer, and 0%-idle animation timer
                invoke arm_toast_timer_if_needed
                invoke arm_app_timer_if_needed
                invoke arm_anim_timer_if_needed

                // 3. Check if backing VMO is ready and anything is dirty
                addr @t0, rstate
                t1 = mem64[t0 + RuntimeState.pool + rt.SurfacePool.vmo_va]
                if t1 == 0 then
                    goto .done
                end

                addr @t0, runner
                a0:32 = mem32[t0 + rcore.RunnerState.need_paint]
                a1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full]
                a2:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_count]
                a0 |= a1
                a0 |= a2
                if a0:32 == 0 then
                    goto .done
                end

                // 3b. 1-frame-in-flight pacing: defer painting (keeping dirty flags intact!) until EVENT_FRAME_SHOWN
                invoke usys.u_clock_monotonic
                mem64[stack + frame.now_ns] = r0
                a1 := r0
                addr @a0, rstate
                invoke rt.pool_can_present
                if r0 == 0 then
                    goto .done
                end

                // 4. Resolve CSS & re-layout if needed
                addr @a0, runner
                addr @t0, rstate
                t1:32 = mem32[t0 + RuntimeState.fonts_ready]
                if t1:32 ~= 0 then
                    addr @a1, font_svc
                else
                    a1 = 0
                end
                invoke rcore.prepare_paint

                // 5. Prepare PaintContext
                addr_stack @a0, frame.pctx
                addr_stack @t0, frame.bsurf
                mem64[a0 + mtypes.PaintContext.surface] = t0
                addr @t0, rstate
                t1:32 = mem32[t0 + RuntimeState.fonts_ready]
                if t1:32 ~= 0 then
                    addr @t1, font_svc
                else
                    t1 = 0
                end
                mem64[a0 + mtypes.PaintContext.fonts] = t1
                t1 = mem64[t0 + RuntimeState.icons_data_ptr]
                mem64[a0 + mtypes.PaintContext.icons_pack] = t1
                t1 = mem64[t0 + RuntimeState.icons_data_len]
                mem64[a0 + mtypes.PaintContext.icons_len] = t1

                addr @t0, runner
                t1 = mem64[t0 + rcore.RunnerState.vec_scratch_ptr]
                mem64[a0 + mtypes.PaintContext.scratch] = t1
                t1 = mem64[t0 + rcore.RunnerState.vec_scratch_len]
                mem64[a0 + mtypes.PaintContext.scratch_len] = t1
                t1 = mem64[t0 + rcore.RunnerState.icon_vex_ptr]
                mem64[a0 + mtypes.PaintContext.vector_src] = t1
                t1 = mem64[t0 + rcore.RunnerState.icon_vex_len]
                mem64[a0 + mtypes.PaintContext.vector_len] = t1
                t1 = 0
                mem64[a0 + mtypes.PaintContext.media_data] = t1
                mem64[a0 + mtypes.PaintContext.media_len] = t1
                mem32[a0 + mtypes.PaintContext.media_kind] = t1:32
                mem32[a0 + mtypes.PaintContext.media_w] = t1:32
                mem32[a0 + mtypes.PaintContext.media_h] = t1:32
                t1 = -1
                mem32[a0 + mtypes.PaintContext.media_node] = t1:32
                addr @t1, rstate
                t1 += RuntimeState.media_paint_slots
                mem64[a0 + mtypes.PaintContext.media_slots] = t1
                t1 = MAX_MEDIA_SLOTS
                mem32[a0 + mtypes.PaintContext.media_slot_count] = t1:32
                t1 = 0
                mem32[a0 + mtypes.PaintContext.backend_kind] = t1:32
                mem64[a0 + mtypes.PaintContext.quad_batch] = t1

                addr @t0, rstate
                nw:32 = mem32[t0 + RuntimeState.pool + rt.SurfacePool.native_w]
                nh:32 = mem32[t0 + RuntimeState.pool + rt.SurfacePool.native_h]

                // Full repaint vs damage-only repaint
                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full]
                dcnt:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_count]
                addr @a0, rstate
                a1:32 = mem32[a0 + RuntimeState.pool + rt.SurfacePool.fresh_pool]
                if t1:32 == 0 then
                    if a1:32 == 0 then
                        if dcnt:32 == 0 then
                            goto .clear_and_done
                        end
                    end
                end

                // On-demand transient RW scratch for large VEX media nodes (> base arena vec_scratch_len)
                addr @a0, runner
                addr @a1, rstate
                a1 += RuntimeState.media_paint_slots
                a2 = MAX_MEDIA_SLOTS
                invoke rcore.media_vex_scratch_needed
                if r0 ~= 0 then
                    mem64[stack + frame.vex_tmp_len] = r0
                    a0 := r0
                    invoke rt.alloc_rw_vmo
                    if r0 ~= 0 then
                        mem64[stack + frame.vex_tmp_va] = r0
                        mem64[stack + frame.vex_tmp_h] = r1
                        addr_stack @t0, frame.pctx
                        mem64[t0 + mtypes.PaintContext.scratch] = r0
                        t1 = mem64[stack + frame.vex_tmp_len]
                        mem64[t0 + mtypes.PaintContext.scratch_len] = t1
                    end
                end

                addr @t0, runner
                t1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.dirty_full]
                addr @a0, rstate
                a1:32 = mem32[a0 + RuntimeState.pool + rt.SurfacePool.fresh_pool]
                if t1:32 ~= 0 then
                    goto .do_full
                end
                if a1:32 ~= 0 then
                    goto .do_full
                end

                // ---- Partial Damage-Only Repaint into synced back_slot (NEVER mutate live cur_slot!) ----
                addr @a0, rstate
                invoke rt.pool_sync_back_slot
                if r1 == 0 then
                    goto .done
                end
                slot_i:32 := r0:32
                a1 := r1
                addr_stack @a0, frame.bsurf
                a2 := nw
                a3 := nh
                a4 := nw
                invoke blit.surface_init

                idx = 0
                out_n = 0
                while idx <u dcnt do
                    if idx >=u proto.MAX_DAMAGE_RECTS then
                        goto .partial_present
                    end
                    // Read dirty_rects[idx] (16B Rect: x, y, w, h) with portable sign extension
                    t0 := idx
                    t0 <<= 4
                    addr @t1, runner
                    t1 += rcore.RunnerState.tree + mtypes.Tree.dirty_rects
                    t1 += t0
                    a0 = smem32[t1 + mtypes.Rect.x]
                    a1 = smem32[t1 + mtypes.Rect.y]
                    a2 = smem32[t1 + mtypes.Rect.w]
                    a3 = smem32[t1 + mtypes.Rect.h]
                    a2 += a0                    // x1
                    a3 += a1                    // y1
                    if a0 <s 0 then
                        a0 = 0
                    end
                    if a1 <s 0 then
                        a1 = 0
                    end
                    if a2 >s nw then
                        a2 := nw
                    end
                    if a3 >s nh then
                        a3 := nh
                    end
                    if a2 >s a0 then
                        if a3 >s a1 then
                            mem64[stack + frame.rx0] = a0
                            mem64[stack + frame.ry0] = a1
                            mem64[stack + frame.rx1] = a2
                            mem64[stack + frame.ry1] = a3

                            // Record DamageRect
                            t0 := out_n
                            t0 <<= 4
                            addr_stack @t1, frame.dmgs
                            t1 += t0
                            mem32[t1 + proto.DamageRect.x] = a0:32
                            mem32[t1 + proto.DamageRect.y] = a1:32
                            a4 := a2
                            a4 -= a0
                            mem32[t1 + proto.DamageRect.width] = a4:32
                            a4 := a3
                            a4 -= a1
                            mem32[t1 + proto.DamageRect.height] = a4:32
                            out_n += 1

                            // Clipped repaint of just this dirty rect
                            addr_stack @a0, frame.bsurf
                            a1 = mem64[stack + frame.rx0]
                            a2 = mem64[stack + frame.ry0]
                            a3 = mem64[stack + frame.rx1]
                            a4 = mem64[stack + frame.ry1]
                            invoke blit.set_clip

                            addr @a0, runner
                            a0 += rcore.RunnerState.tree
                            addr_stack @a1, frame.pctx
                            invoke milotic.paint

                            addr @a0, runner
                            addr_stack @a1, frame.pctx
                            invoke rcore.paint_toast_fallback

                            addr @a0, runner
                            invoke rcore.root_is_translucent
                            if r0 ~= 0 then
                                addr_stack @a0, frame.pctx
                                invoke msink.premul_clip
                            end
                        end
                    end
                    idx += 1
                end

            .partial_present:
                if out_n ~= 0 then
                    addr @a0, rstate
                    a3:32 = mem32[a0 + RuntimeState.config_serial]
                    addr @a1, rstate
                    a1 = mem64[a1 + RuntimeState.cur_win_ch]
                    a2:32 := slot_i:32
                    addr_stack @a4, frame.dmgs
                    a5:32 := out_n:32
                    invoke rt.pool_present
                    if r0 ~= err.OK then
                        goto .done
                    end
                end
                goto .clear_and_done

                // ---- Full Double-Buffered Repaint into inactive back_slot ----
            .do_full:
                addr @a0, rstate
                invoke rt.pool_acquire_back_slot
                if r1 == 0 then
                    goto .done
                end
                slot_i:32 := r0:32
                a1 := r1
                addr_stack @a0, frame.bsurf
                a2 := nw
                a3 := nh
                a4 := nw
                invoke blit.surface_init

                addr @a0, runner
                a0 += rcore.RunnerState.tree
                addr_stack @a1, frame.pctx
                invoke milotic.paint

                addr @a0, runner
                addr_stack @a1, frame.pctx
                invoke rcore.paint_toast_fallback

                addr @a0, runner
                invoke rcore.root_is_translucent
                if r0 ~= 0 then
                    addr_stack @a0, frame.pctx
                    invoke msink.premul_clip
                end

                // Present full surface (damage_count = 0)
                addr @a0, rstate
                a3:32 = mem32[a0 + RuntimeState.config_serial]
                addr @a1, rstate
                    a1 = mem64[a1 + RuntimeState.cur_win_ch]
                a2:32 := slot_i:32
                a4 = 0
                a5 = 0
                invoke rt.pool_present
                if r0 ~= err.OK then
                    goto .done
                end

            .clear_and_done:
                addr @a0, runner
                a0 += rcore.RunnerState.tree
                invoke mtypes.clear_dirty
                addr @t0, runner
                t1 = 0
                mem32[t0 + rcore.RunnerState.need_paint] = t1:32
            .done:
                a0 = mem64[stack + frame.vex_tmp_h]
                if a0 ~= 0 then
                    a1 = mem64[stack + frame.vex_tmp_va]
                    a2 = mem64[stack + frame.vex_tmp_len]
                    invoke rt.free_vmo
                end
            end
            ret
        end

    // handle_porygon_event(buf_ptr, blen, rx_handle)
    align 4
    handle_porygon_event:
        do
            let bufp @ abi.s0, blen @ abi.s1, kind @ abi.s2, lx @ abi.s3, ly @ abi.s4, rxh @ abi.s5
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            frame save abi.lr, abi.s0, abi.s1, abi.s2, abi.s3, abi.s4, abi.s5, locals(new_va: u64, new_mlen: u64), align 16
                bufp := a0
                blen := a1
                rxh := a2
                if blen <u proto.Header.SIZE then
                    goto .done
                end
                kind = mem16[bufp + proto.Header.kind]

                if kind == proto.EVENT_CONFIGURED then
                    if blen <u proto.ConfigureEvent.SIZE then
                        goto .done
                    end
                    addr @t0, rstate
                    t1:32 = mem32[bufp + proto.Header.serial]
                    mem32[t0 + RuntimeState.config_serial] = t1:32
                    // Record Porygon surface_id for this window slot (used by ROLE_DIALOG parent_id!)
                    a0:32 = mem32[t0 + RuntimeState.cur_win_slot]
                    invoke win_slot_ptr
                    if r0 ~= 0 then
                        t1:32 = mem32[bufp + proto.Header.aux]
                        mem32[r0 + WinSlot.surface_id] = t1:32
                    end
                    t1:32 = mem32[bufp + proto.Header.serial]

                    addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                    a1 := t1
                    invoke window.ack_configure

                    addr @a0, rstate
                    addr @a1, rstate
                    a1 = mem64[a1 + RuntimeState.cur_win_ch]
                    a2:32 = mem32[bufp + proto.ConfigureEvent.native_width]
                    a3:32 = mem32[bufp + proto.ConfigureEvent.native_height]
                    a4 = 64
                    a5 = 64
                    invoke rt.ensure_pool_size
                    if r0 ~= 0 then
                        invoke usys.u_clock_monotonic
                        addr @t0, runner
                        mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.clock_ns] = r0

                        addr @a0, runner
                        a1 := bufp
                        addr @t0, rstate
                        t1:32 = mem32[t0 + RuntimeState.fonts_ready]
                        if t1:32 ~= 0 then
                            addr @a2, font_svc
                        else
                            a2 = 0
                        end
                        invoke rcore.apply_configure
                        blen := r0
                        if blen ~= 0 then
                            addr @t0, rstate
                            t1 = mem64[t0 + RuntimeState.kheap_va]
                            if t1 ~= 0 then
                                t0 := blen
                                t0 &= 1
                                if t0 ~= 0 then
                                    addr @a0, runner
                                    addr @a1, cb_buf
                                    movi @a2, CALLBACK_BUF_CAP
                                    invoke rcore.format_appearance_callback
                                    if r0 ~= 0 then
                                        a1 := r0
                                        addr @a0, cb_buf
                                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                                        invoke eval_kahlua_checked
                                    end
                                end
                                t0 := blen
                                t0 &= 2
                                if t0 ~= 0 then
                                    addr @a0, runner
                                    addr @a1, cb_buf
                                    movi @a2, CALLBACK_BUF_CAP
                                    invoke rcore.format_resize_callback
                                    if r0 ~= 0 then
                                        a1 := r0
                                        addr @a0, cb_buf
                                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                                        invoke eval_kahlua_checked
                                    end
                                end
                            end
                        end
                    end

                elseif kind == proto.EVENT_FRAME_SHOWN then
                    addr @a0, rstate
                    a1:32 = mem32[bufp + proto.Header.serial]
                    invoke rt.pool_on_frame_shown_serial

                elseif kind == proto.EVENT_BUFFER_RELEASED then
                    addr @a0, rstate
                    invoke rt.retire_old_pool

                elseif kind == proto.EVENT_FOCUS then
                    addr @a0, runner
                    a1:32 = mem32[bufp + proto.Header.aux]
                    invoke rcore.apply_focus

                elseif kind == proto.EVENT_POINTER then
                    if blen <u proto.PointerEvent.SIZE then
                        goto .done
                    end
                    invoke usys.u_clock_monotonic
                    addr @t0, runner
                    mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.clock_ns] = r0

                    // Convert Q24.8 surface-local coordinates to integer logical points
                    lx = smem32[bufp + proto.PointerEvent.x_q8]
                    ly = smem32[bufp + proto.PointerEvent.y_q8]
                    lx >>>= 8
                    ly >>>= 8

                    t0:32 = mem32[bufp + proto.PointerEvent.kind]
                    if t0:32 == proto.POINTER_MOVE then
                        addr @a0, runner
                        a0 += rcore.RunnerState.tree
                        a1 := lx
                        a2 := ly
                        invoke milotic.on_pointer_move
                        if r0 ~= mtypes.EVENT_NONE then
                            invoke dispatch_kahlua_callback
                        end
                        addr @a0, runner
                        a1 := lx
                        a2 := ly
                        addr @a3, cb_buf
                        movi @a4, CALLBACK_BUF_CAP
                        invoke rcore.check_drag_hysteresis
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    elseif t0:32 == proto.POINTER_ENTER then
                        addr @a0, runner
                        a0 += rcore.RunnerState.tree
                        a1 := lx
                        a2 := ly
                        invoke milotic.on_pointer_move
                    elseif t0:32 == proto.POINTER_LEAVE then
                        addr @a0, runner
                        a0 += rcore.RunnerState.tree
                        invoke milotic.on_pointer_leave
                        addr @a0, runner
                        addr @a1, cb_buf
                        movi @a2, CALLBACK_BUF_CAP
                        invoke rcore.format_drag_leave_callback
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    elseif t0:32 == proto.POINTER_DRAG_MOVE then
                        addr @a0, runner
                        a1 := lx
                        a2 := ly
                        addr @a3, cb_buf
                        movi @a4, CALLBACK_BUF_CAP
                        invoke rcore.format_drag_motion_callback
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    elseif t0:32 == proto.POINTER_CANCEL then
                        addr @a0, runner
                        invoke rcore.cancel_tree_pressed
                    elseif t0:32 == proto.POINTER_SCROLL then
                        addr @a0, runner
                        a1 := lx
                        a2 := ly
                        a3 = smem32[bufp + proto.PointerEvent.scroll_y]
                        invoke rcore.on_scroll
                    elseif t0:32 == proto.POINTER_DOWN then
                        addr @a0, runner
                        a1 := lx
                        a2 := ly
                        a3:32 = mem32[bufp + proto.PointerEvent.button]
                        a4:32 = mem32[bufp + proto.PointerEvent.press_serial]
                        invoke rcore.on_pointer_down_track
                        invoke usys.u_clock_monotonic
                        a0 := r0
                        movi @a1, 1000000
                        invoke math.divide_signed_64
                        a4 := r0
                        addr @a0, runner
                        a1 := lx
                        a2 := ly
                        a3:32 = mem32[bufp + proto.PointerEvent.button]
                        a5:32 = mem32[bufp + proto.PointerEvent.header + proto.Header.aux]
                        invoke rcore.on_pointer_down_ex
                        if r0 == mtypes.EVENT_BEGIN_MOVE then
                            addr @a0, runner
                            invoke rcore.on_pointer_up_clear
                            addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            a1:32 = mem32[bufp + proto.PointerEvent.press_serial]
                            invoke window.begin_move
                        elseif r0 == mtypes.EVENT_BEGIN_RESIZE then
                            addr @a0, runner
                            invoke rcore.on_pointer_up_clear
                            addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            a1:32 = mem32[bufp + proto.PointerEvent.press_serial]
                            addr @t0, runner
                            a2:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.last_event + mtypes.UiEvent.aux]
                            invoke window.begin_resize
                        elseif r0 == mtypes.EVENT_TOGGLE_MAXIMIZE then
                            addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            a1 = proto.REQUEST_TOGGLE_MAX
                            invoke window.request_state
                        elseif r0 ~= mtypes.EVENT_NONE then
                            invoke dispatch_kahlua_callback
                        end
                    elseif t0:32 == proto.POINTER_UP then
                        addr @a0, runner
                        invoke rcore.on_pointer_up_clear
                        invoke usys.u_clock_monotonic
                        a0 := r0
                        movi @a1, 1000000
                        invoke math.divide_signed_64
                        a5 := r0
                        addr @a0, runner
                        a0 += rcore.RunnerState.tree
                        a1 := lx
                        a2 := ly
                        a3:32 = mem32[bufp + proto.PointerEvent.button]
                        a4 = 0
                        invoke milotic.on_pointer_button_at
                        if r0 == mtypes.EVENT_CLOSE_REQUESTED then
                            addr @t0, runner
                            t1 = 1
                            mem32[t0 + rcore.RunnerState.should_exit] = t1:32
                        elseif r0 == mtypes.EVENT_TOGGLE_MAXIMIZE then
                            addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            a1 = proto.REQUEST_TOGGLE_MAX
                            invoke window.request_state
                        elseif r0 == mtypes.EVENT_MINIMIZE_REQ then
                            addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            a1 = proto.REQUEST_MINIMIZE
                            invoke window.request_state
                        elseif r0 == mtypes.EVENT_CLIPBOARD_COPY then
                            addr @t0, runner
                            a1 = mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.strings]
                            t1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.clip_span + mtypes.Span.off]
                            a1 += t1
                            a2:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.clip_span + mtypes.Span.len]
                            addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            invoke window.clipboard_set
                            addr @t0, runner
                            t1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.last_event + mtypes.UiEvent.aux]
                            if t1:32 == 1 then
                                invoke dispatch_kahlua_callback
                            end
                        elseif r0 == mtypes.EVENT_CLIPBOARD_PASTE then
                            addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                            invoke window.clipboard_get
                        elseif r0 == mtypes.EVENT_CHOOSER_NAV then
                            invoke reload_chooser_dir
                        elseif r0 ~= mtypes.EVENT_NONE then
                            invoke dispatch_kahlua_callback
                        end
                    end

                elseif kind == proto.EVENT_KEY then
                    if blen <u proto.KeyEvent.SIZE then
                        goto .done
                    end
                    t0:32 = mem32[bufp + proto.KeyEvent.key_flags]
                    movi @t1, devt.KEY_DOWN | devt.KEY_REPEAT
                    t0 &= t1
                    if t0 == 0 then
                        goto .done
                    end
                    invoke usys.u_clock_monotonic
                    addr @t0, runner
                    mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.clock_ns] = r0

                    addr @a0, runner
                    a0 += rcore.RunnerState.tree
                    a1:32 = mem32[bufp + proto.KeyEvent.hid_code]
                    a2:32 = mem32[bufp + proto.KeyEvent.utf32]
                    a3:32 = mem32[bufp + proto.KeyEvent.modifiers]
                    a4 = 1
                    invoke milotic.on_key
                    if r0 == mtypes.EVENT_CLIPBOARD_COPY then
                        addr @t0, runner
                        a1 = mem64[t0 + rcore.RunnerState.tree + mtypes.Tree.strings]
                        t1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.clip_span + mtypes.Span.off]
                        a1 += t1
                        a2:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.clip_span + mtypes.Span.len]
                        addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                        invoke window.clipboard_set
                        addr @t0, runner
                        t1:32 = mem32[t0 + rcore.RunnerState.tree + mtypes.Tree.last_event + mtypes.UiEvent.aux]
                        if t1:32 == 1 then
                            invoke dispatch_kahlua_callback
                        end
                    elseif r0 == mtypes.EVENT_CLIPBOARD_PASTE then
                        addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                        invoke window.clipboard_get
                    elseif r0 == mtypes.EVENT_CLOSE_REQUESTED then
                        addr @t0, runner
                        t1 = 1
                        mem32[t0 + rcore.RunnerState.should_exit] = t1:32
                    elseif r0 == mtypes.EVENT_TOGGLE_MAXIMIZE then
                        addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                        a1 = proto.REQUEST_TOGGLE_MAX
                        invoke window.request_state
                    elseif r0 == mtypes.EVENT_MINIMIZE_REQ then
                        addr @a0, rstate
                        a0 = mem64[a0 + RuntimeState.cur_win_ch]
                        a1 = proto.REQUEST_MINIMIZE
                        invoke window.request_state
                    elseif r0 == mtypes.EVENT_CHOOSER_NAV then
                        invoke reload_chooser_dir
                    elseif r0 ~= mtypes.EVENT_NONE then
                        invoke dispatch_kahlua_callback
                    else
                        // Standard macOS Global Menu keyboard shortcuts (respects per-app visible/enabled!)
                        a1:32 = mem32[bufp + proto.KeyEvent.hid_code]
                        a2:32 = mem32[bufp + proto.KeyEvent.modifiers]
                        a3 = 0
                        if a2:32 == 2 then                  // MOD_CTRL only
                            if a1:32 == 0x14 then           // Ctrl+Q -> Quit
                                a3 = proto.MENU_ACT_QUIT
                            elseif a1:32 == 0x36 then       // Ctrl+, -> Preferences
                                a3 = proto.MENU_ACT_PREFERENCES
                            elseif a1:32 == 0x1A then       // Ctrl+W -> Close Window
                                a3 = proto.MENU_ACT_CLOSE_WINDOW
                            elseif a1:32 == 0x11 then       // Ctrl+N -> New Window
                                a3 = proto.MENU_ACT_NEW_WINDOW
                            elseif a1:32 == 0x10 then       // Ctrl+M -> Minimize
                                a3 = proto.MENU_ACT_MINIMIZE
                            end
                        elseif a2:32 == 0 then
                            if a1:32 == 0x3A then           // F1 -> Help
                                a3 = proto.MENU_ACT_HELP
                            end
                        end
                        if a3 ~= 0 then
                            addr @t0, rstate
                            t1 = mem64[t0 + RuntimeState.kheap_va]
                            if t1 ~= 0 then
                                a0:32 = mem32[t0 + RuntimeState.cur_win_id]
                                a1 := a3
                                addr @a2, cb_buf
                                movi @a3, CALLBACK_BUF_CAP
                                invoke rcore.format_menu_action_callback
                                if r0 ~= 0 then
                                    a1 := r0
                                    addr @a0, cb_buf
                                    movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                                    invoke eval_kahlua_checked
                                end
                            end
                        end
                    end

                elseif kind == proto.EVENT_CLIPBOARD_DATA then
                    lx := bufp
                    lx += proto.Header.SIZE
                    ly := blen
                    ly -= proto.Header.SIZE
                    t0:32 = mem32[bufp + proto.Header.aux]
                    if t0 <u ly then
                        ly := t0
                    end
                    addr @a0, runner
                    a1 := lx
                    a2 := ly
                    invoke rcore.store_clipboard_data

                    addr @a0, runner
                    a0 += rcore.RunnerState.tree
                    a1 := lx
                    a2 := ly
                    invoke milotic.paste_text
                    if r0 ~= mtypes.EVENT_NONE then
                        invoke dispatch_kahlua_callback
                    end

                    addr @a0, runner
                    addr @a1, cb_buf
                    movi @a2, CALLBACK_BUF_CAP
                    invoke rcore.format_clipboard_callback
                    if r0 ~= 0 then
                        a1 := r0
                        addr @a0, cb_buf
                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                        invoke eval_kahlua_checked
                    end

                elseif kind == proto.EVENT_FONT_CHANGED then
                    if rxh ~= 0 then
                        a0 := rxh
                        movi @a1, rt.MAGIC_GLYF
                        a2 = 48
                        a3 = 1
                        addr_stack @a4, frame.new_va
                        addr_stack @a5, frame.new_mlen
                        invoke rt.map_ro_vmo_ex
                        if r0 ~= 0 then
                            a2 := r1
                            a1 := r0
                            addr @a0, font_svc
                            addr @t1, rstate
                            a3 = mem64[t1 + RuntimeState.font_cache_va]
                            movi @a4, rcore.FONT_CACHE_CAP
                            invoke font.init
                            if r0 == font.OK then
                                addr @t0, rstate
                                t1 = 1
                                mem32[t0 + RuntimeState.fonts_ready] = t1:32

                                // Always attach initial Slot 4 bundled pack as fallback
                                a1 = mem64[t0 + RuntimeState.fonts_va]
                                a2 = mem64[t0 + RuntimeState.fonts_map_len]
                                if a1 ~= 0 then
                                    if a2 ~= 0 then
                                        addr @a0, font_svc
                                        invoke font.set_fallback
                                    end
                                end

                                // Unmap & close previous custom font VMO if any, then adopt new mapping
                                addr @t0, rstate
                                a0 = mem64[t0 + RuntimeState.custom_font_vmo]
                                a1 = mem64[t0 + RuntimeState.custom_font_va]
                                a2 = mem64[t0 + RuntimeState.custom_font_mlen]
                                invoke rt.free_vmo

                                addr @t0, rstate
                                mem64[t0 + RuntimeState.custom_font_vmo] = rxh
                                t1 = mem64[stack + frame.new_va]
                                mem64[t0 + RuntimeState.custom_font_va] = t1
                                t1 = mem64[stack + frame.new_mlen]
                                mem64[t0 + RuntimeState.custom_font_mlen] = t1
                                rxh = 0

                                // Mark UI tree dirty for full relayout + repaint & notify Lua on_font_changed()
                                addr @a0, runner
                                invoke rcore.mark_font_dirty

                                addr @t0, rstate
                                t1 = mem64[t0 + RuntimeState.kheap_va]
                                if t1 ~= 0 then
                                    addr @a0, cb_buf
                                    movi @a1, CALLBACK_BUF_CAP
                                    invoke rcore.format_font_changed_callback
                                    if r0 ~= 0 then
                                        a1 := r0
                                        addr @a0, cb_buf
                                        movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                                        invoke eval_kahlua_checked
                                    end
                                end
                            else
                                // Atomic font.init failed: unmap & close new VMO without mutating active font_svc
                                a0 := rxh
                                a1 = mem64[stack + frame.new_va]
                                a2 = mem64[stack + frame.new_mlen]
                                invoke rt.free_vmo
                                rxh = 0
                            end
                        else
                            a0 := rxh
                            a1 = 0
                            a2 = 0
                            invoke rt.free_vmo
                            rxh = 0
                        end
                    end

                elseif kind == proto.EVENT_DATA_OFFER then
                    if blen >=u proto.DataOfferEvent.SIZE then
                        t0:32 = mem32[bufp + proto.Header.aux]
                        if t0:32 == proto.OFFER_DRAG then
                            addr @a0, runner
                            addr @a1, cb_buf
                            movi @a2, CALLBACK_BUF_CAP
                            invoke rcore.format_drag_leave_callback
                            if r0 ~= 0 then
                                a1 := r0
                                addr @a0, cb_buf
                                movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                                invoke eval_kahlua_checked
                            end
                        end
                        addr @a0, runner
                        a1 := bufp
                        addr @a2, cb_buf
                        movi @a3, CALLBACK_BUF_CAP
                        invoke rcore.store_data_offer_event
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    end

                elseif kind == proto.EVENT_DROP then
                    if blen >=u proto.DropEvent.SIZE then
                        addr @a0, runner
                        addr @a1, cb_buf
                        movi @a2, CALLBACK_BUF_CAP
                        invoke rcore.format_drag_leave_callback
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                        lx := bufp
                        lx += proto.DropEvent.SIZE
                        ly := blen
                        ly -= proto.DropEvent.SIZE
                        t0:32 = mem32[bufp + proto.DropEvent.payload_len]
                        if t0 <u ly then
                            ly := t0
                        end
                        a0 := bufp
                        a1 := lx
                        a2 := ly
                        addr @a3, cb_buf
                        movi @a4, CALLBACK_BUF_CAP
                        invoke rcore.format_legacy_drop_callback
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    end

                elseif kind == proto.EVENT_DATA_SEND then
                    if blen >=u proto.DataSendEvent.SIZE then
                        if rxh ~= 0 then
                            addr @t0, rstate
                            mem64[t0 + RuntimeState.pending_send_tx] = rxh
                            rxh = 0
                            a0 := bufp
                            addr @a1, cb_buf
                            movi @a2, CALLBACK_BUF_CAP
                            invoke rcore.format_data_send_callback
                            if r0 ~= 0 then
                                a1 := r0
                                addr @a0, cb_buf
                                movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                                invoke eval_kahlua_checked
                            end
                            // Always close unfulfilled pending_send_tx so peer wakes with SIG_PEER_CLOSED!
                            addr @t0, rstate
                            a1 = mem64[t0 + RuntimeState.pending_send_tx]
                            if a1 ~= 0 then
                                t1 = 0
                                mem64[t0 + RuntimeState.pending_send_tx] = t1
                                a0 = sc.SYS_HANDLE_CLOSE
                                a2 = 0
                                a3 = 0
                                a4 = 0
                                a5 = 0
                                invoke usys.u_syscall5
                            end
                        end
                    end

                elseif kind == proto.EVENT_MENU_ACTION then
                    addr @t0, rstate
                    t1 = mem64[t0 + RuntimeState.kheap_va]
                    if t1 ~= 0 then
                        a0:32 = mem32[t0 + RuntimeState.cur_win_id]
                        a1:32 = mem32[bufp + proto.Header.serial]
                        addr @a2, cb_buf
                        movi @a3, CALLBACK_BUF_CAP
                        invoke rcore.format_menu_action_callback
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    end

                elseif kind == proto.EVENT_CLOSE_REQUESTED then
                    addr @t0, runner
                    t1 = 1
                    mem32[t0 + rcore.RunnerState.should_exit] = t1:32
                end
            .done:
                if rxh ~= 0 then
                    a0 := rxh
                    a1 = 0
                    a2 = 0
                    invoke rt.free_vmo
                end
            end
            ret
        end

    // drain_settings_channel() — drains queued SHELL_SET_PREFS messages from Slot 7 settings_h,
    // updates runner.live_*, and notifies Lua via on_prefs_changed() (coalesced flush runs per batch).
    align 4
    drain_settings_channel:
        do
            let any_changed @ abi.s0
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            addr @t0, rstate
            t1 = mem64[t0 + RuntimeState.settings_h]
            if t1 == 0 then
                ret
            end

            frame save abi.lr, abi.s0, align 16
                any_changed = 0
            .drain:
                addr @t0, rstate
                a0 = mem64[t0 + RuntimeState.settings_h]
                if a0 == 0 then
                    goto .drained
                end
                addr @a1, ev_rx_buf
                movi @a2, ipc.CHAN_MAX_MSG_BYTES
                a3 = 0
                invoke window.receive_event
                t0 = err.ERR_AGAIN
                if r1 == t0 then
                    goto .drained
                end
                if r1 ~= err.OK then
                    // Peer closed or error: close and clear settings_h so port won't spin
                    addr @t0, rstate
                    a1 = mem64[t0 + RuntimeState.settings_h]
                    t1 = 0
                    mem64[t0 + RuntimeState.settings_h] = t1
                    if a1 ~= 0 then
                        a0 = sc.SYS_HANDLE_CLOSE
                        a2 = 0
                        a3 = 0
                        a4 = 0
                        a5 = 0
                        invoke usys.u_syscall5
                    end
                    goto .drained
                end
                a2 := r0
                addr @a0, runner
                addr @a1, ev_rx_buf
                invoke rcore.apply_live_prefs
                if r0 ~= 0 then
                    any_changed = 1
                end
                goto .drain

            .drained:
                if any_changed ~= 0 then
                    addr @t0, rstate
                    t1 = mem64[t0 + RuntimeState.kheap_va]
                    if t1 ~= 0 then
                        addr @a0, runner
                        addr @a1, cb_buf
                        movi @a2, CALLBACK_BUF_CAP
                        invoke rcore.format_prefs_callback
                        if r0 ~= 0 then
                            a1 := r0
                            addr @a0, cb_buf
                            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
                            invoke eval_kahlua_checked
                        end
                    end
                end
            end
            ret
        end

    // ========================================================================
    // Entry Point
    // ========================================================================

    align 4
    _start:
        do
            let drained @ abi.s0, i @ abi.s1, ev_ptr @ abi.s2, key @ abi.s3, ev_closed @ abi.s4
            let a0 @ abi.arg0, a1 @ abi.arg1, a2 @ abi.arg2, a3 @ abi.arg3, a4 @ abi.arg4, a5 @ abi.arg5
            let r0 @ abi.ret0, r1 @ abi.ret1, t0 @ abi.t0, t1 @ abi.t1

            // 1. Inspect canonical Slot 7 (HANDLE_EXTRA: system_settings ChannelEnd),
            //    Slot 8 (HANDLE_STORAGE: Storage Protocol v1 ChannelEnd), and
            //    Slot 9 (HANDLE_TELEMETRY: read-only DEV_KIND_TELEMETRY OBJ_DEVICE)
            addr @t0, rstate
            t1 = 0
            mem32[t0 + RuntimeState.extra_kind] = t1:32
            mem64[t0 + RuntimeState.settings_h] = t1
            mem64[t0 + RuntimeState.storage_h] = t1
            mem64[t0 + RuntimeState.volumes_h] = t1
            mem64[t0 + RuntimeState.app_timer_id] = t1
            mem32[t0 + RuntimeState.has_telemetry] = t1:32

            a0 = sc.SYS_HANDLE_INSPECT
            movi @a1, rcore.HANDLE_EXTRA
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 == err.OK then
                r0 &= 0xFFFF
                addr @t0, rstate
                if r0 == typ.OBJ_CHANNEL_END then
                    movi @t1, rcore.HANDLE_EXTRA
                    mem64[t0 + RuntimeState.settings_h] = t1
                    t1:32 = mem32[t0 + RuntimeState.extra_kind]
                    t1 |= rcore.EXTRA_SETTINGS
                    mem32[t0 + RuntimeState.extra_kind] = t1:32
                end
            end

            a0 = sc.SYS_HANDLE_INSPECT
            movi @a1, rcore.HANDLE_STORAGE
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 == err.OK then
                r0 &= 0xFFFF
                addr @t0, rstate
                if r0 == typ.OBJ_CHANNEL_END then
                    movi @t1, rcore.HANDLE_STORAGE
                    mem64[t0 + RuntimeState.storage_h] = t1
                    t1:32 = mem32[t0 + RuntimeState.extra_kind]
                    t1 |= rcore.EXTRA_STORAGE
                    mem32[t0 + RuntimeState.extra_kind] = t1:32
                end
            end

            a0 = sc.SYS_HANDLE_INSPECT
            movi @a1, rcore.HANDLE_VOLUMES
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 == err.OK then
                r0 &= 0xFFFF
                if r0 == typ.OBJ_CHANNEL_END then
                    addr @t0, rstate
                    movi @t1, rcore.HANDLE_VOLUMES
                    mem64[t0 + RuntimeState.volumes_h] = t1
                end
            end

            a0 = sc.SYS_HANDLE_INSPECT
            movi @a1, rcore.HANDLE_TELEMETRY
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 == err.OK then
                r0 &= 0xFFFF
                if r0 == typ.OBJ_DEVICE then
                    addr @t0, rstate
                    t1 = 1
                    mem32[t0 + RuntimeState.has_telemetry] = t1:32
                end
            end

            a0 = sc.SYS_HANDLE_INSPECT
            movi @a1, rcore.HANDLE_NETWORK
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 == err.OK then
                r0 &= 0xFFFF
                if r0 == typ.OBJ_CHANNEL_END then
                    addr @t0, rstate
                    t1 = 1
                    mem32[t0 + RuntimeState.has_network] = t1:32
                end
            end

            // Probe optional Slot 13 HANDLE_AUDIO (zero failure if absent; falls back to headless playhead)
            invoke audio_probe_startup

            // 2. Allocate private 1.50 MiB RW VmObj for Milotic arenas
            movi @a0, rcore.ARENA_TOTAL_BYTES
            invoke rt.alloc_rw_vmo
            if r0 == 0 then
                goto .exit_fail
            end
            addr @t0, rstate
            mem64[t0 + RuntimeState.arena_va] = r0
            mem64[t0 + RuntimeState.arena_vmo_h] = r1

            // 3. Initialize RunnerState with SysPage VA and Extra capability kind
            a1 := r0
            addr @a0, runner
            movi @a2, typ.SYSPAGE_VA
            a3:32 = mem32[t0 + RuntimeState.extra_kind]
            invoke rcore.init

            // 3b. Consume optional Slot 10 HANDLE_LAUNCH_ARGS (closed immediately after copy)
            addr @a0, runner
            movi @t0, rcore.RunnerState.launch_arg
            a0 += t0
            a1 = 255
            invoke rt.read_launch_arg
            addr @t0, runner
            mem32[t0 + rcore.RunnerState.launch_arg_len] = r0:32

            // 4. Allocate process-wide FontService glyph cache (survives closing Window 0!) & map Slot 4 fonts.glyf
            movi @a0, rcore.FONT_CACHE_CAP
            invoke rt.alloc_rw_vmo
            if r0 == 0 then
                goto .exit_fail
            end
            addr @t0, rstate
            mem64[t0 + RuntimeState.font_cache_va] = r0
            mem64[t0 + RuntimeState.font_cache_vmo] = r1

            movi @a0, proto.HANDLE_FONTS
            movi @a1, rt.MAGIC_GLYF
            a2 = 32
            a3 = 1
            invoke rt.map_ro_asset_vmo
            if r0 ~= 0 then
                addr @t0, rstate
                mem64[t0 + RuntimeState.fonts_va] = r0
                mem64[t0 + RuntimeState.fonts_map_len] = r1
                a2 := r1
                a1 := r0
                addr @a0, font_svc
                addr @t1, rstate
                a3 = mem64[t1 + RuntimeState.font_cache_va]
                movi @a4, rcore.FONT_CACHE_CAP
                invoke font.init_trusted
                if r0 == 0 then
                    addr @t0, rstate
                    t1 = 1
                    mem32[t0 + RuntimeState.fonts_ready] = t1:32
                end
            end

            // 5. Map Slot 5 (HANDLE_ICONS: icons.vpk / core_icons.vpk)
            movi @a0, proto.HANDLE_ICONS
            movi @a1, rt.MAGIC_VPK2
            a2 = 32
            a3 = 1
            invoke rt.map_ro_asset_vmo
            if r0 ~= 0 then
                addr @t0, rstate
                mem64[t0 + RuntimeState.icons_data_ptr] = r0
                mem64[t0 + RuntimeState.icons_data_len] = r1
            end

            // 6. Inspect Slot 6 (HANDLE_BUNDLE):
            //    - OBJ_CHANNEL_END: real macOS-style `.app/` directory bundle (Storage Protocol v1)
            //    - OBJ_VMOBJ:       legacy flat GRD1 archive bundle (initrd fallback)
            a0 = sc.SYS_HANDLE_INSPECT
            movi @a1, proto.HANDLE_BUNDLE
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                goto .exit_fail
            end
            r0 &= 0xFFFF
            if r0 == typ.OBJ_CHANNEL_END then
                movi @a0, proto.HANDLE_BUNDLE
                invoke load_bundle_dir
                if r0 == 0 then
                    goto .exit_fail
                end
            elseif r0 == typ.OBJ_VMOBJ then
                movi @a0, proto.HANDLE_BUNDLE
                movi @a1, rt.MAGIC_GRD1
                movi @a2, 4096
                a3 = 1
                invoke rt.map_ro_asset_vmo
                if r0 == 0 then
                    goto .exit_fail
                end
                addr @t0, rstate
                mem64[t0 + RuntimeState.bundle_data_ptr] = r0
                mem64[t0 + RuntimeState.bundle_data_len] = r1

                a0 := r0
                a1 := r1
                addr @a2, bfiles
                invoke rcore.load_bundle_files
                if r0 == 0 then
                    goto .exit_fail
                end
            else
                goto .exit_fail
            end

            // 7. Parse view.uiml + embedded system.css + optional style.css
            addr @a0, runner
            addr @a1, bfiles
            addr @a2, sys_css_start
            addr @a3, sys_css_end
            a3 -= a2
            invoke rcore.load_document
            if r0 ~= mtypes.OK then
                goto .exit_fail
            end

            // 8. Allocate private 1 MiB Kahlua heap VmObj & initialize isolated Kahlua 5.5 VM
            movi @a0, rcore.KAHLUA_HEAP_BYTES
            invoke rt.alloc_rw_vmo
            if r0 == 0 then
                goto .exit_fail
            end
            addr @t0, rstate
            mem64[t0 + RuntimeState.kheap_va] = r0
            mem64[t0 + RuntimeState.kheap_vmo_h] = r1

            a1 := r0
            addr @a0, kahlua_vm
            movi @a2, rcore.KAHLUA_HEAP_BYTES
            invoke kvm.kahlua_vm_init
            if r0 ~= 0 then
                goto .exit_fail
            end

            invoke register_kahlua_bindings

            // 8b. Create single Port (cap 64 for multi-window binds!) BEFORE evaluating sdk.lua / main.lua
            a0 = sc.SYS_PORT_CREATE
            movi @a1, proto.HANDLE_SELF_JOB
            a2 = 64
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                goto .exit_fail
            end
            addr @t0, rstate
            mem64[t0 + RuntimeState.port_h] = r0

            // 8c. Initialize growable multi-window table with Primary Window Slot 0 (win_id = 1, HANDLE_WINDOW)
            a0 = WIN_INIT_CAP
            invoke win_ensure_cap
            if r0 == 0 then
                goto .exit_fail
            end
            addr @t0, rstate
            movi @t1, proto.HANDLE_WINDOW
            mem64[t0 + RuntimeState.cur_win_ch] = t1
            t1 = 0
            mem32[t0 + RuntimeState.cur_win_slot] = t1:32
            mem32[t0 + RuntimeState.quit_requested] = t1:32
            t1 = 1
            mem32[t0 + RuntimeState.cur_win_id] = t1:32
            mem32[t0 + RuntimeState.open_win_count] = t1:32
            t1 = 2
            mem32[t0 + RuntimeState.next_win_id] = t1:32
            a0 = 0
            invoke win_slot_ptr
            t1 = 1
            mem32[r0 + WinSlot.in_use] = t1:32
            mem32[r0 + WinSlot.win_id] = t1:32
            t1 = 0
            mem32[r0 + WinSlot.pending_close] = t1:32
            mem32[r0 + WinSlot.surface_id] = t1:32
            invoke win_save_current

            // 9a. Evaluate embedded RO portable Milotic UI SDK prelude (sdk_ui.lua),
            //     then Ruby/Emerald OS extensions (sdk.lua)
            addr @a0, sdk_ui_lua_start
            addr @a1, sdk_ui_lua_end
            a1 -= a0
            if a1 ~= 0 then
                movi @a2, rcore.KAHLUA_INIT_FUEL
                invoke eval_kahlua_checked
            end
            addr @a0, sdk_lua_start
            addr @a1, sdk_lua_end
            a1 -= a0
            if a1 ~= 0 then
                movi @a2, rcore.KAHLUA_INIT_FUEL
                invoke eval_kahlua_checked
            end

            // 9b. Evaluate bundle's main.lua (initializes handlers & live initial state)
            addr @t0, bfiles
            a0 = mem64[t0 + rcore.BundleFiles.script_ptr]
            a1 = mem64[t0 + rcore.BundleFiles.script_len]
            if a0 ~= 0 then
                if a1 ~= 0 then
                    movi @a2, rcore.KAHLUA_INIT_FUEL
                    invoke eval_kahlua_checked
                end
            end

            // 10. Bind Primary Window Slot 0 (HANDLE_WINDOW) onto rstate.port_h at KEY_WINDOW_BASE + 0
            addr @t0, rstate
            a1 = mem64[t0 + RuntimeState.port_h]
            a0 = sc.SYS_PORT_BIND
            movi @a2, proto.HANDLE_WINDOW
            a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
            movi @a4, KEY_WINDOW_BASE
            a5 = 0
            invoke usys.u_syscall5

            // Bind optional Slot 7 system_settings channel (KEY_SETTINGS) and drain any initial SHELL_SET_PREFS
            addr @t0, rstate
            a2 = mem64[t0 + RuntimeState.settings_h]
            if a2 ~= 0 then
                a1 = mem64[t0 + RuntimeState.port_h]
                a0 = sc.SYS_PORT_BIND
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_SETTINGS
                a5 = 0
                invoke usys.u_syscall5
                invoke drain_settings_channel
            end

            // Bind optional Slot 12 HANDLE_NETWORK channel (KEY_NET_HTTP) for 100% async Port-driven HTTP
            addr @t0, rstate
            t1:32 = mem32[t0 + RuntimeState.has_network]
            if t1:32 ~= 0 then
                a1 = mem64[t0 + RuntimeState.port_h]
                a0 = sc.SYS_PORT_BIND
                movi @a2, rcore.HANDLE_NETWORK
                a3 = ipc.SIG_READABLE | ipc.SIG_PEER_CLOSED
                a4 = KEY_NET_HTTP
                a5 = 0
                invoke usys.u_syscall5
            end

            // 11. Build OpenRequest from <window> + app.toml and open Primary CSD window (Slot 0)
            a0 = 0
            invoke win_switch_slot
            addr @a0, runner
            addr @a1, bfiles
            addr @a2, open_req
            invoke rcore.build_open_request

            addr @a0, rstate
            a0 = mem64[a0 + RuntimeState.cur_win_ch]
            addr @a1, open_req
            invoke window.open

            // Publish sensible default macOS Global Menu if main.lua did not already call app:menu(...)
            addr @a0, str_init_default_menu
            addr @a1, str_init_default_menu_end
            a1 -= a0
            movi @a2, rcore.KAHLUA_CALLBACK_FUEL
            invoke eval_kahlua_checked

            // Arm optional app interval timer if main.lua requested ui_set_interval during init
            invoke arm_app_timer_if_needed

            // 12. Multi-Window Single-Port Event Loop (0% Idle CPU)
        .wait_loop:
            invoke reap_closed_windows
            addr @t0, rstate
            t1:32 = mem32[t0 + RuntimeState.open_win_count]
            if t1:32 == 0 then
                goto .exit_ok
            end
            t1:32 = mem32[t0 + RuntimeState.quit_requested]
            if t1:32 ~= 0 then
                goto .exit_ok
            end
            invoke arm_app_timer_if_needed
            invoke arm_anim_timer_if_needed

            a0 = sc.SYS_PORT_WAIT
            addr @t0, rstate
            a1 = mem64[t0 + RuntimeState.port_h]
            addr @a2, port_evs
            a3 = 8
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            if r1 ~= err.OK then
                goto .wait_loop
            end

            drained := r0
            i = 0
            while i <u drained do
                ev_ptr := i
                ev_ptr <<= 6                    // * 64 (ipc.PortEvent.SIZE)
                addr @t0, port_evs
                ev_ptr += t0
                key = mem64[ev_ptr + ipc.PortEvent.user_key]

                ev_closed = 0
                t0 = mem64[ev_ptr + ipc.PortEvent.result0]
                t0 &= ipc.SIG_PEER_CLOSED
                if t0 ~= 0 then
                    ev_closed = 1
                end
                t0 = mem16[ev_ptr + ipc.PortEvent.flags]
                t0 &= ipc.EV_F_PEER_CLOSED
                if t0 ~= 0 then
                    ev_closed = 1
                end

                movi @t0, KEY_WINDOW_BASE
                if key >=u t0 then
                    a0 := key
                    a0 -= t0
                    invoke win_slot_ptr
                    if r0 ~= 0 then
                        t1:32 = mem32[r0 + WinSlot.in_use]
                        if t1:32 ~= 0 then
                            t1:32 = mem32[r0 + WinSlot.pending_close]
                            if t1:32 == 0 then
                                movi @t0, KEY_WINDOW_BASE
                                a0 := key
                                a0 -= t0
                                invoke win_switch_slot
                            .drain_win:
                                // Always re-verify/re-select ev_slot in case a Lua callback switched cur_win_slot!
                                movi @t0, KEY_WINDOW_BASE
                                a0 := key
                                a0 -= t0
                                invoke win_slot_ptr
                                if r0 == 0 then
                                    goto .win_drained
                                end
                                t1:32 = mem32[r0 + WinSlot.in_use]
                                if t1:32 == 0 then
                                    goto .win_drained
                                end
                                t1:32 = mem32[r0 + WinSlot.pending_close]
                                if t1:32 ~= 0 then
                                    goto .win_drained
                                end
                                movi @t0, KEY_WINDOW_BASE
                                a0 := key
                                a0 -= t0
                                invoke win_switch_slot
                                addr @a0, rstate
                                a0 = mem64[a0 + RuntimeState.cur_win_ch]
                                if a0 == 0 then
                                    goto .win_drained
                                end
                                addr @a1, ev_rx_buf
                                movi @a2, ipc.CHAN_MAX_MSG_BYTES
                                addr @a3, rx_handle
                                invoke window.receive_event
                                t0 = err.ERR_AGAIN
                                if r1 == t0 then
                                    goto .win_drained
                                end
                                if r1 ~= err.OK then
                                    addr @t0, runner
                                    t1 = 1
                                    mem32[t0 + rcore.RunnerState.should_exit] = t1:32
                                    goto .win_drained
                                end
                                a1 := r0
                                addr @a0, ev_rx_buf
                                addr @t0, rx_handle
                                a2 = mem64[t0]
                                invoke handle_porygon_event
                                // Check should_exit on the event's own slot
                                movi @t0, KEY_WINDOW_BASE
                                a0 := key
                                a0 -= t0
                                invoke win_slot_ptr
                                if r0 == 0 then
                                    goto .win_drained
                                end
                                t1:32 = mem32[r0 + WinSlot.in_use]
                                if t1:32 == 0 then
                                    goto .win_drained
                                end
                                movi @t0, KEY_WINDOW_BASE
                                a0 := key
                                a0 -= t0
                                invoke win_switch_slot
                                addr @t0, runner
                                t1:32 = mem32[t0 + rcore.RunnerState.should_exit]
                                if t1:32 ~= 0 then
                                    goto .win_drained
                                end
                                goto .drain_win
                            .win_drained:
                                if ev_closed ~= 0 then
                                    movi @t0, KEY_WINDOW_BASE
                                    a0 := key
                                    a0 -= t0
                                    invoke win_slot_ptr
                                    if r0 ~= 0 then
                                        t1:32 = mem32[r0 + WinSlot.in_use]
                                        if t1:32 ~= 0 then
                                            movi @t0, KEY_WINDOW_BASE
                                            a0 := key
                                            a0 -= t0
                                            invoke win_switch_slot
                                            addr @t0, runner
                                            t1 = 1
                                            mem32[t0 + rcore.RunnerState.should_exit] = t1:32
                                        end
                                    end
                                end
                            end
                        end
                    end
                elseif key == KEY_TOAST_TIMER then
                    a0 = mem64[ev_ptr + ipc.PortEvent.req_id]
                    invoke dispatch_toast_timer
                elseif key == KEY_ANIM_TIMER then
                    a0 = mem64[ev_ptr + ipc.PortEvent.req_id]
                    addr @t0, rstate
                    t1 = mem64[t0 + RuntimeState.anim_timer_id]
                    if t1 ~= 0 then
                        if a0 == t1 then
                            t1 = 0
                            mem32[t0 + RuntimeState.anim_timer_armed] = t1:32
                            mem64[t0 + RuntimeState.anim_timer_id] = t1
                            mem32[t0 + RuntimeState.anim_timer_is_long] = t1:32
                            mem64[t0 + RuntimeState.anim_timer_deadline] = t1
                            invoke usys.u_clock_monotonic
                            a0 := r0
                            invoke tick_all_window_anims
                        end
                    end
                elseif key == KEY_APP_TIMER then
                    a0 = mem64[ev_ptr + ipc.PortEvent.req_id]
                    invoke dispatch_app_timer
                elseif key == KEY_AUDIO_TIMER then
                    a0 = mem64[ev_ptr + ipc.PortEvent.req_id]
                    invoke dispatch_audio_timer
                elseif key == KEY_SETTINGS then
                    invoke drain_settings_channel
                    if ev_closed ~= 0 then
                        addr @t0, rstate
                        a1 = mem64[t0 + RuntimeState.settings_h]
                        if a1 ~= 0 then
                            t1 = 0
                            mem64[t0 + RuntimeState.settings_h] = t1
                            a0 = sc.SYS_HANDLE_CLOSE
                            a2 = 0
                            a3 = 0
                            a4 = 0
                            a5 = 0
                            invoke usys.u_syscall5
                        end
                    end
                elseif key == KEY_DATA_RX_0 then
                    a0 = 0
                    a1 = 0
                    invoke handle_data_rx_event
                elseif key == KEY_DATA_RX_1 then
                    a0 = 1
                    a1 = 0
                    invoke handle_data_rx_event
                elseif key == KEY_DATA_TO_0 then
                    a0 = mem64[ev_ptr + ipc.PortEvent.req_id]
                    addr @t0, rstate
                    t1 = mem64[t0 + RuntimeState.xfers + InflightTransfer.timer_id]
                    if t1 ~= 0 then
                        if a0 == t1 then
                            a0 = 0
                            a1 = 1
                            invoke handle_data_rx_event
                        end
                    end
                elseif key == KEY_DATA_TO_1 then
                    a0 = mem64[ev_ptr + ipc.PortEvent.req_id]
                    addr @t0, rstate
                    t1 = mem64[t0 + RuntimeState.xfers + InflightTransfer.SIZE + InflightTransfer.timer_id]
                    if t1 ~= 0 then
                        if a0 == t1 then
                            a0 = 1
                            a1 = 1
                            invoke handle_data_rx_event
                        end
                    end
                elseif key == KEY_NET_HTTP then
                    invoke handle_net_http_event
                elseif key == KEY_WORKER then
                    invoke handle_worker_event
                elseif key == KEY_PICKER_WIN then
                    a0 := ev_closed
                    invoke handle_picker_events
                end
                i += 1
            end
            invoke reap_closed_windows
            addr @t0, rstate
            t1:32 = mem32[t0 + RuntimeState.open_win_count]
            if t1:32 == 0 then
                goto .exit_ok
            end
            t1:32 = mem32[t0 + RuntimeState.quit_requested]
            if t1:32 ~= 0 then
                goto .exit_ok
            end
            invoke flush_all_windows
            goto .wait_loop

        .exit_ok:
            // Cleanly close OS-native file picker dialog (if open) before releasing resources
            invoke picker_close

            // Cleanly stop any lazy-initialized background workers before releasing VMOs
            invoke worker_shutdown_if_init

            // Cleanly close active audio stream & release WAV/ring VMOs
            invoke audio_shutdown

            // Cleanly close ALL remaining open windows & release per-window backing/arena/media VMOs
            addr @t0, rstate
            t1 = 1
            mem32[t0 + RuntimeState.quit_requested] = t1:32
            invoke reap_closed_windows

            addr @t0, rstate
            a0 = mem64[t0 + RuntimeState.win_table_vmo]
            a1 = mem64[t0 + RuntimeState.win_table_va]
            a2 = mem64[t0 + RuntimeState.win_table_bytes]
            invoke rt.free_vmo

            addr @t0, rstate
            a0 = mem64[t0 + RuntimeState.font_cache_vmo]
            a1 = mem64[t0 + RuntimeState.font_cache_va]
            movi @a2, rcore.FONT_CACHE_CAP
            invoke rt.free_vmo

            addr @t0, rstate
            a0 = mem64[t0 + RuntimeState.custom_font_vmo]
            a1 = mem64[t0 + RuntimeState.custom_font_va]
            a2 = mem64[t0 + RuntimeState.custom_font_mlen]
            invoke rt.free_vmo

            a0 = sc.SYS_PROC_EXIT
            a1 = 0
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5

        .exit_fail:
            a0 = sc.SYS_PROC_EXIT
            a1 = 1
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
        .spin:
            a0 = sc.SYS_THREAD_YIELD
            a1 = 0
            a2 = 0
            a3 = 0
            a4 = 0
            a5 = 0
            invoke usys.u_syscall5
            goto .spin
        end

    // ---- Shared Library Code Emits (Zero Duplication) ----
    emit usys.text
    emit workers.text
    emit mem.text
    emit str.text
    emit toml.text
    emit grd1.text
    emit storage.text
    emit qoi.text
    emit blit.text
    emit math.text
    emit color.text
    emit motion.text
    emit surf.text
    emit effects.text
    emit font.text
    emit vec.text
    emit jpeg.text
    emit window.text
    emit gmenu.text
    emit rt.text
    emit klua.text
    // Keep Hydro modules & std/compress/gfx (which use addr.near -> AArch64 +/-1 MiB adr) adjacent to SEG_RO!
    emit mtypes.text
    emit msink.text
    emit muiml.text
    emit mcss.text
    emit mlay.text
    emit mprev.text
    emit mren.text
    emit milotic.text
    emit mbridge.text
    emit aeng.text
    emit rcore.text
    emit pui.text
    emit fpick.text
    emit deflate.text
    emit codec.text
    emit png.text
    emit acodecs.text
end
