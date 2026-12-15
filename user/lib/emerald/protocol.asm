// user/lib/emerald/protocol.asm — Emerald Desktop Protocol v1 (0 bytes emitted on import)
// Normative Spec: docs/spec/14-emerald-architecture.md §5–§6
// Pure-CSD shared-memory RO-VMO surface protocol + Layer-Shell + Popovers + Drag-and-Drop + Shell Control.
// Zero retained draw-list opcodes and zero server-side widget drawing.

// ---- Protocol Version & Hard Limits ----
VERSION                = 1
MAX_TITLE_BYTES        = 48
MAX_APP_ID_BYTES       = 48
MAX_DAMAGE_RECTS       = 16
MAX_SURFACES           = 32
MAX_WORKSPACES         = 8
MAX_WINDOW_LIST        = 24

// ---- Standard Graphical App Handle Slots (Spec 14 §5) ----
HANDLE_SELF_PROC       = (1 << 16) | 0
HANDLE_SELF_SPACE      = (1 << 16) | 1
HANDLE_SELF_JOB        = (1 << 16) | 2
HANDLE_WINDOW          = (1 << 16) | 3          // Private ChannelEnd to porygon.exe
HANDLE_FONTS           = (1 << 16) | 4          // Read-only VmObj of fonts.glyf
HANDLE_ICONS           = (1 << 16) | 5          // Read-only VmObj of icons.vpk
HANDLE_BUNDLE          = (1 << 16) | 6          // Derived Storage Protocol ChannelEnd or RO VmObj of own .app bundle
HANDLE_LAUNCH_ARGS     = (1 << 16) | 10         // Immutable RO "LARG" VmObj granted when arg_len > 0
HANDLE_LAUNCH_DOC      = (1 << 16) | 11         // Reserved for future single-file scoped handle

// ---- Launch Args, Drag-and-Drop & Lazy DataOffer Limits ----
LAUNCH_ARGS_MAGIC      = 0x4752414C             // "LARG" LE
MAX_LAUNCH_ARG         = 255
MAX_DRAG_PAYLOAD       = 255
MAX_OFFER_TYPES        = 8
MIME_TYPE_MAX          = 32

// ---- Unified Lazy DataOffer Kinds (DataOfferRequest/Event header.aux) ----
OFFER_CLIPBOARD        = 1
OFFER_DRAG             = 2

// ---- Direct Peer-to-Peer Data Payload Modes (DataPayloadHeader header.aux) ----
DATA_MODE_INLINE       = 1                      // Inline bytes (<= 4072 B) follow DataPayloadHeader
DATA_MODE_VMO_RO       = 2                      // 1 moved RO OBJ_VMOBJ handle
DATA_MODE_STORAGE_FILE = 3                      // 1 moved attenuated Storage ChannelEnd handle
DATA_MODE_STREAM       = 4                      // 1 moved OBJ_BYTE_STREAM handle

// ---- Surface Roles ----
ROLE_WINDOW            = 1                      // Toplevel CSD application window
ROLE_PANEL             = 2                      // Desktop layer surface (Wingull top, Pelipper bottom, overlay)
ROLE_POPOVER           = 3                      // Anchored transient popover / menu / tooltip
ROLE_DIALOG            = 4                      // Transient modal dialog sheet

// ---- Panel Anchor Edges (for ROLE_PANEL OpenRequest.anchor) ----
ANCHOR_NONE            = 0
ANCHOR_TOP             = 1
ANCHOR_BOTTOM          = 2
ANCHOR_OVERLAY         = 3

// ---- Surface Capability / Visual Flags ----
FLAG_RESIZABLE         = 0x0001
FLAG_CLOSABLE          = 0x0002
FLAG_MAXIMIZABLE       = 0x0004
FLAG_PREMUL_ALPHA      = 0x0008                 // Pixel buffer carries premultiplied ARGB8888 alpha
FLAG_ROUNDED_CLIP      = 0x0010                 // Porygon applies AA rounded-corner clip
FLAG_NO_SHADOW         = 0x0020                 // Suppress Porygon outer elevation drop shadow
FLAG_BACKDROP_BLUR     = 0x0040                 // Frosted backdrop blur behind translucent surface
FLAG_KEY_GRAB          = 0x0080                 // Panel/popover requests active keyboard focus

// ---- Authoritative Surface States (ConfigureEvent.states) ----
STATE_FOCUSED          = 0x0001
STATE_MAXIMIZED        = 0x0002
STATE_MINIMIZED        = 0x0004
STATE_TILED_LEFT       = 0x0008
STATE_TILED_RIGHT      = 0x0010
STATE_RESIZING         = 0x0020
STATE_OVERVIEW         = 0x0040

// ---- ConfigureEvent Flags (ConfigureEvent.flags) ----
CFG_FLAG_REDUCE_MOTION        = 1
CFG_FLAG_TEXT_SCALE_SHIFT     = 1               // bits 1..2: 0=Default(100%), 1=Large(115%), 2=Larger(130%)
CFG_FLAG_TEXT_SCALE_MASK      = 6
CFG_FLAG_WINCTRL_RIGHT        = 0x08            // bit 3: 0=Left, 1=Right
CFG_FLAG_WINCTRL_ORDER_SHIFT  = 4               // bits 4..6: WINCTRL_ORDER_* (0..5)
CFG_FLAG_WINCTRL_ORDER_MASK   = 0x70

// ---- PrefsRequest Header Flags (SHELL_SET_PREFS header.flags) ----
PREF_FLAG_DIM_WALLPAPER       = 1               // bit 0: 0=off, 1=dim wallpaper in Dark style
PREF_FLAG_DIM_VALID           = 2               // bit 1: 1=apply dim_wallpaper, 0=unchanged (legacy/VOPR safe)
PREF_FLAG_WINCTRL_VALID       = 0x0004          // bit 2: 1=apply window control side & order, 0=unchanged
PREF_FLAG_WINCTRL_RIGHT       = 0x0008          // bit 3: 0=Left, 1=Right
PREF_FLAG_WINCTRL_ORDER_SHIFT = 4               // bits 4..6: WINCTRL_ORDER_* (0..5)
PREF_FLAG_WINCTRL_ORDER_MASK  = 0x0070

// ---- Window Control Button Orders (0..5) ----
WINCTRL_ORDER_CMM             = 0               // close,minimize,maximize (macOS Left default)
WINCTRL_ORDER_MMC             = 1               // minimize,maximize,close (Right classic)
WINCTRL_ORDER_CXM             = 2               // close,maximize,minimize
WINCTRL_ORDER_XMC             = 3               // maximize,minimize,close
WINCTRL_ORDER_MCM             = 4               // minimize,close,maximize
WINCTRL_ORDER_XCM             = 5               // maximize,close,minimize

// ---- Wallpaper Fit Modes (SHELL_SET_WALLPAPER header.flags bits 0..1) ----
WP_FIT_ZOOM               = 0
WP_FIT_CENTERED           = 1
WP_FIT_SPANNED            = 2

// ---- Wallpaper Builtin / Solid / Control Aux Codes (SHELL_SET_WALLPAPER header.aux when handle == 0) ----
WP_AUX_AUTO               = 0
WP_AUX_DAY                = 1
WP_AUX_NIGHT              = 2
WP_AUX_SOLID_ACCENT       = 3
WP_AUX_FIT_ONLY           = 0xFE000000          // update fit mode only (flags & 3), preserve active wallpaper
WP_AUX_SOLID_RGB_MASK     = 0xFF000000          // when (aux & 0xFF000000) == 0xFF000000, aux is 0xFFRRGGBB solid color

// ---- Pixel Formats ----
PIXEL_XRGB8888         = 0
PIXEL_ARGB8888_PREMUL  = 1
PIXEL_RGBA8888         = 2
PIXEL_BGRA8888         = 3
PIXEL_RGBA16F          = 4

// ---- 3D Swapchain Present Modes, Limits & Flags ----
PRESENT_MODE_VSYNC         = 0
PRESENT_MODE_MAILBOX       = 1
SWAP_MAX_SLOTS             = 4

SWAP_FLAG_ZERO_COPY        = 1
SWAP_FLAG_HDR_TONEMAP      = 2
SWAP_FLAG_SUBSURFACE_3D    = 4

// PresentRequest.header.aux bit 31 routes MSG_PRESENT to the underlay 3D subsurface
// without colliding with 31-bit config_serial values.
PRESENT_FLAG_SUBSURFACE_3D = 0x80000000

// ---- Resize Edge Bitmask (MSG_BEGIN_RESIZE header.aux) ----
EDGE_TOP               = 0x01
EDGE_BOTTOM            = 0x02
EDGE_LEFT              = 0x04
EDGE_RIGHT             = 0x08

// ---- Window State Requests (MSG_REQUEST_STATE header.aux) ----
REQUEST_MINIMIZE       = 1
REQUEST_MAXIMIZE       = 2
REQUEST_RESTORE        = 3
REQUEST_TOGGLE_MAX     = 4

// ---- Pointer Event Kinds (PointerEvent.kind) ----
POINTER_ENTER          = 1
POINTER_MOVE           = 2
POINTER_LEAVE          = 3
POINTER_DOWN           = 4
POINTER_UP             = 5
POINTER_SCROLL         = 6
POINTER_CANCEL         = 7
POINTER_DRAG_MOVE      = 8                      // Hover-drag motion over target surface (spring-loaded folders)

// ---- Client -> Porygon Message Kinds ----
MSG_OPEN               = 1                      // OpenRequest
MSG_ATTACH_BUFFERS     = 2                      // AttachBuffersRequest + RO VmObj handle (GRANT_MOVE)
MSG_PRESENT            = 3                      // PresentRequest + DamageRect[0..16]
MSG_SET_TITLE          = 4                      // TitleRequest
MSG_BEGIN_MOVE         = 5                      // Header (serial = live press_serial)
MSG_BEGIN_RESIZE       = 6                      // Header (serial = live press_serial, aux = EDGE_*)
MSG_REQUEST_STATE      = 7                      // Header (aux = REQUEST_*)
MSG_ACK_CONFIGURE      = 8                      // Header (serial = config_serial)
MSG_BEGIN_DRAG         = 9                      // DragRequest (serial = live press_serial) + optional handle
MSG_CLOSE              = 10                     // Header (voluntary close)
MSG_SET_PANEL_ZONE     = 11                     // Header (aux = exclusive_zone_pt | (visible << 16))
MSG_SET_CURSOR         = 12                     // Header (aux = CURSOR_*)
MSG_CLIPBOARD_SET      = 13                     // Header + UTF-8 bytes (focused surface ONLY)
MSG_CLIPBOARD_GET      = 14                     // Header (focused surface ONLY -> EVENT_CLIPBOARD_DATA or EVENT_DATA_OFFER)
MSG_SET_SIZE           = 15                     // Header (aux = (w_pt << 16) | h_pt; ROLE_WINDOW programmatic resize)
MSG_DATA_OFFER         = 16                     // DataOfferRequest (aux = OFFER_CLIPBOARD | OFFER_DRAG)
MSG_DATA_REQUEST       = 17                     // DataRequest + moved attenuated tx_end OBJ_CHANNEL_END
MSG_CREATE_WINDOW      = 18                     // Header + 1 moved OBJ_CHANNEL_END (same-process multi-window)
MSG_SET_MENU           = 19                     // Header (aux = gmnu_bytes) + inline GMNU (<= 3840 B) OR 1 moved RO VmObj (0 clears)
MSG_ATTACH_SWAPCHAIN   = 20                     // AttachSwapchainRequest + RO VmObj handle (GRANT_MOVE)
MSG_SET_BLUR_RECTS     = 21                     // BlurRectsRequest (atomic latch on next MSG_PRESENT; device px)

// ---- Dynamic VEX Cursor Kinds (MSG_SET_CURSOR header.aux) ----
CURSOR_DEFAULT         = 0
CURSOR_POINTER         = 1
CURSOR_TEXT            = 2
CURSOR_MOVE            = 3
CURSOR_EW_RESIZE       = 4
CURSOR_NS_RESIZE       = 5
CURSOR_NWSE_RESIZE     = 6
CURSOR_NESW_RESIZE     = 7
CURSOR_GRAB            = 8
CURSOR_GRABBING        = 9
CURSOR_CROSSHAIR       = 10
CURSOR_COPY            = 11
CURSOR_NOT_ALLOWED     = 12
CURSOR_WAIT            = 13
CURSOR_PROGRESS        = 14
CURSOR_HELP            = 15
CURSOR_ALIAS           = 16
CURSOR_CELL            = 17
CURSOR_CONTEXT_MENU    = 18
CURSOR_NO_DROP         = 19
CURSOR_ALL_SCROLL      = 20
CURSOR_VERTICAL_TEXT   = 21
CURSOR_ZOOM_IN         = 22
CURSOR_ZOOM_OUT        = 23

// ---- Porygon -> Client Event Kinds ----
EVENT_CONFIGURED       = 101                    // ConfigureEvent (size, scale, theme, accent, states)
EVENT_FOCUS            = 102                    // Header (aux = 1 focused, 0 unfocused)
EVENT_POINTER          = 103                    // PointerEvent (Q24.8 local coords + press_serial)
EVENT_KEY              = 104                    // KeyEvent (HID usage + UTF-32 + mods + flags)
EVENT_DROP             = 105                    // DropEvent + optional attenuated file/bundle handle
EVENT_FRAME_SHOWN      = 106                    // FrameEvent (frame presented on scanout)
EVENT_BUFFER_RELEASED  = 107                    // FrameEvent (buffer slot safe to reuse)
EVENT_CLOSE_REQUESTED  = 108                    // Header (compositor/shell requests clean close)
EVENT_CLIPBOARD_DATA   = 109                    // Header + UTF-8 clipboard bytes (focused surface ONLY)
EVENT_FONT_CHANGED     = 110                    // Porygon -> Client: Header + duplicated RO GLYF VmObj handle
EVENT_DATA_OFFER       = 111                    // Porygon -> Target: DataOfferEvent (aux = OFFER_CLIPBOARD | OFFER_DRAG)
EVENT_DATA_SEND        = 112                    // Porygon -> Source: DataSendEvent + moved attenuated tx_end OBJ_CHANNEL_END
EVENT_MENU_ACTION      = 113                    // Porygon -> Client: Header (serial = action_id, aux = flags)

// ---- Direct Peer-to-Peer Data Payload (tx_end -> rx_end; Porygon NOT involved) ----
MSG_DATA_PAYLOAD       = 120                    // DataPayloadHeader + inline bytes (<= 4072 B) OR 1 moved RO handle

// ---- Privileged Shell-Control Messages (Emerald / Wingull / Pelipper / Klink ONLY) ----
SHELL_ADD_CLIENT       = 201                    // Emerald -> Porygon: Header + ChannelEnd handle (aux = SHELL_CLIENT_FLAG_*)
SHELL_CLIENT_FLAG_PANEL = 1                     // aux bit 0: trusted compositor panel (may open ROLE_PANEL + FLAG_KEY_GRAB)
SHELL_WINDOW_LIST      = 202                    // Porygon -> Shell: WindowListHeader + WindowSummary[N]
SHELL_ACTIVATE_WINDOW  = 203                    // Shell -> Porygon: Header (aux = surface_id)
SHELL_MINIMIZE_WINDOW  = 204                    // Shell -> Porygon: Header (aux = surface_id)
SHELL_CLOSE_WINDOW     = 205                    // Shell -> Porygon: Header (aux = surface_id)
SHELL_SWITCH_WORKSPACE = 206                    // Shell -> Porygon: Header (aux = workspace_index)
SHELL_TOGGLE_OVERVIEW  = 207                    // Shell -> Porygon: Header (Multitasking View toggle)
SHELL_SET_APPEARANCE   = 208                    // Shell -> Porygon: AppearanceRequest (theme, accent, scale)
SHELL_LAUNCH_APP       = 209                    // Wingull/Pelipper -> Emerald: LaunchRequest
SHELL_POWER_OFF        = 210                    // Wingull -> Emerald -> Overseer: clean shutdown
SHELL_SET_WALLPAPER    = 211                    // Shell -> Porygon: Header + RO PNG VmObj handle
SHELL_NOTIFY           = 212                    // Any approved app -> Emerald -> Wingull: NotifyMessage
SHELL_APP_CATALOG      = 213                    // Emerald -> Wingull/Pelipper: AppCatalogHeader + AppCatalogEntry[N]
SHELL_SET_PREFS        = 214                    // Klink/Onboarding -> Emerald -> Porygon: PrefsRequest (night_light, hot_corners, onboarding_done, dock_mode)
SHELL_DESKTOP_MENU     = 215                    // Porygon -> Wingull: Header (aux = (x << 16) | y on right-click empty desktop)
SHELL_DOCK_SHORTCUT    = 216                    // Porygon -> Pelipper: Header (aux = 0..8 for Super+1..9)
SHELL_TOGGLE_LAUNCHER  = 217                    // Porygon -> Emerald -> Wingull: Header (toggles Applications menu on bare Super / Super+Space)
SHELL_REBOOT           = 218                    // Wingull -> Emerald -> Overseer: clean reboot via SYS_POWER_CONTROL
SHELL_PIN_APP          = 219                    // Wingull -> Emerald -> Pelipper: LaunchRequest (pins app bundle path to dock)
SHELL_SET_FONT         = 220                    // Klink -> Emerald: FontRequest (GeodeFS path); Emerald -> Porygon: Header + RO GLYF VmObj handle
SHELL_DISPLAY_INFO     = 221                    // Porygon -> Emerald -> Settings: DisplayInfoMsg (live hardware EDID monitor telemetry)
SHELL_LAUNCH_APP_ARGS  = 222                    // Approved app/shell -> Emerald: LaunchArgsRequest (app path + sanitized launch arg)
SHELL_LOCK_SESSION     = 223                    // Emerald -> Porygon: LockSessionRequest (lock/greeter/idle config)
SHELL_UNLOCK_ATTEMPT   = 224                    // Porygon -> Emerald: UnlockAttemptMsg (username + password bytes)
SHELL_UNLOCK_RESULT    = 225                    // Emerald -> Porygon: Header (aux: 0=unlock, 1=error, 2=rate-limited; serial=cooldown_ms)
SHELL_LOG_OUT          = 226                    // Wingull / Porygon lock screen -> Emerald: clean session logout / switch user
SHELL_USER_OP          = 227                    // Settings -> Emerald -> Overseer -> Settings: UserOpMsg (info/passwd/create/list)
SHELL_SCREENSHOT_READY = 228                    // Porygon -> Emerald: ScreenshotReadyMsg + moved sealed RO XRGB8888 VmObj
SHELL_SET_KEYMAP       = 229                    // Porygon/Wingull/Klink <-> Emerald: Header (aux = KEYMAP_* 0..6, or KEYMAP_CYCLE)
SHELL_SCREENSHOT_CLIP  = 230                    // Emerald -> Porygon: Header (aux = png_bytes) + moved sealed RO image/png VmObj
SHELL_AUDIO_SET        = 231                    // Wingull/Settings -> Emerald: Header (aux = (mute << 8) | vol_pct; vol_pct 0..100, mute 0|1)
SHELL_AUDIO_STATE      = 232                    // Emerald -> Wingull/Settings: Header (aux = (present << 16) | (mute << 8) | vol_pct)
SHELL_SET_REMOTE       = 233                    // Emerald -> Porygon: Header (aux = REMOTE_CAP_*) + 1 moved ChannelEnd (or 0 handles to revoke)
SHELL_ACTIVE_MENU      = 234                    // Porygon -> Emerald -> Wingull: ActiveMenuHeader + inline GMNU (<= 3840 B) OR 1 moved RO VmObj
SHELL_MENU_ACTION      = 235                    // Wingull -> Emerald -> Porygon: Header (serial = action_id, aux = target_surface_id)
SHELL_REFRESH_CATALOG  = 236                    // Wingull/Pelipper/App -> Emerald: Header (aux: 0=change-check, 1=force rescan)
SHELL_SET_DOCK_PINS    = 237                    // Emerald <-> Pelipper: DockPinsHeader + NUL-separated bundle paths (inline <= 3840 B or RO VmObj)

// ---- Remote Desktop & Control Protocol (HANDLE_REMOTE, Wave 3 M3.2) ----
REMOTE_CAP_VIEW        = 1
REMOTE_CAP_INPUT       = 2
REMOTE_CAP_INSPECT     = 4
REMOTE_CAP_CLIPBOARD   = 8
REMOTE_CAP_UNLOCK      = 16

REMOTE_HELLO                = 240               // remote -> porygon: Header (aux = requested_caps)
REMOTE_SCANOUT_ATTACH       = 241               // porygon -> remote: RemoteScanoutAttach (serial = scanout_gen) + moved RO VmObj
REMOTE_FRAME_DAMAGE         = 242               // porygon -> remote: RemoteFrameDamage (serial = frame_seq, aux = scanout_gen) + DamageRect[0..16]
REMOTE_FRAME_ACK            = 243               // remote -> porygon: Header (serial = acked_frame_seq)
REMOTE_INJECT_INPUT         = 244               // remote -> porygon: RemoteInputMsg
REMOTE_STATE_SNAPSHOT_REQ   = 245               // remote -> porygon: Header
REMOTE_STATE_SNAPSHOT_RESP  = 246               // porygon -> remote: RemoteSnapshotHeader + RemoteWindowEntry[0..32]
REMOTE_HIT_TEST_REQ         = 247               // remote -> porygon: RemoteHitTestReq
REMOTE_HIT_TEST_RESP        = 248               // porygon -> remote: RemoteHitTestResp
REMOTE_CLIPBOARD_SET        = 249               // remote -> porygon: Header (aux = len) + UTF-8 bytes
REMOTE_CLIPBOARD_GET        = 250               // remote -> porygon: Header
REMOTE_CLIPBOARD_DATA       = 251               // porygon -> remote: Header (aux = len) + UTF-8 bytes
REMOTE_WAIT_IDLE_REQ        = 252               // remote -> porygon: Header (aux = timeout_ms)
REMOTE_WAIT_IDLE_RESP       = 253               // porygon -> remote: Header (aux = 1 if idle else 0, serial = present_seq)

REMOTE_DMG_LOCKED           = 1
REMOTE_DMG_CURSOR_MOVED     = 2
REMOTE_DMG_FULL_FRAME       = 4

REMOTE_IN_ABS_PTR           = 1
REMOTE_IN_REL_PTR           = 2
REMOTE_IN_BTN               = 3
REMOTE_IN_SCROLL            = 4
REMOTE_IN_KEY               = 5
REMOTE_IN_RELEASE_ALL       = 6

REMOTE_SNAP_LOCKED          = 1
REMOTE_SNAP_OVERVIEW        = 2
REMOTE_SNAP_DPMS            = 4
REMOTE_SNAP_ANIM_ACTIVE     = 8

REMOTE_CFG_MAGIC            = 0x46434D52        // "RMCF" LE
REMOTE_CFG_VERSION          = 1
REMOTE_CFG_ENABLED          = 1
REMOTE_CFG_DEV_MODE         = 2
REMOTE_CFG_PAIRING_ACTIVE   = 4
REMOTE_MAX_WINDOWS          = 32

// ---- Keyboard Layout IDs (SHELL_SET_KEYMAP header.aux) ----
KEYMAP_US              = 0
KEYMAP_UK              = 1
KEYMAP_DE              = 2
KEYMAP_FR              = 3
KEYMAP_ES              = 4
KEYMAP_DVORAK          = 5
KEYMAP_COLEMAK         = 6
KEYMAP_COUNT           = 7
KEYMAP_CYCLE           = 0xFFFFFFFF

// ---- Display Info Flags (DisplayInfoMsg.flags) ----
DISPLAY_FLAG_HAS_EDID  = 0x0001

// ---- Frozen Wire Structs ----

struct Header, layout=c
    kind:              u16                      // +0x00 MSG_* / EVENT_* / SHELL_*
    flags:             u16                      // +0x02
    size:              u32                      // +0x04 total message byte length
    serial:            u32                      // +0x08 monotonic event / frame / config serial
    aux:               u32                      // +0x0C extra small argument
end
assert Header.SIZE == 16

struct DamageRect, layout=c
    x:                 u32                      // +0x00 damage left (surface physical px)
    y:                 u32                      // +0x04 damage top (surface physical px)
    width:             u32                      // +0x08 damage width (px)
    height:            u32                      // +0x0C damage height (px)
end
assert DamageRect.SIZE == 16

struct OpenRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    role:              u32                      // +0x10 ROLE_*
    anchor:            u32                      // +0x14 ANCHOR_* (for ROLE_PANEL) or anchor_x (ROLE_POPOVER)
    exclusive_zone:    u32                      // +0x18 reserved height pt (ROLE_PANEL) or anchor_y (ROLE_POPOVER)
    corner_radius:     u32                      // +0x1C logical corner radius pt (default 6 for windows)
    width:             u32                      // +0x20 requested logical width (pt)
    height:            u32                      // +0x24 requested logical height (pt)
    min_width:         u32                      // +0x28 minimum logical width (pt)
    min_height:        u32                      // +0x2C minimum logical height (pt)
    surface_flags:     u32                      // +0x30 FLAG_*
    title_len:         u32                      // +0x34 bytes in title (0..47)
    app_id_len:        u32                      // +0x38 bytes in app_id (0..47)
    parent_id:         u32                      // +0x3C parent surface id (for ROLE_POPOVER / ROLE_DIALOG)
    title:             u8[48]                   // +0x40 UTF-8 title
    app_id:            u8[48]                   // +0x70 UTF-8 app identifier (e.g. "ruby.showcase")
end
assert OpenRequest.SIZE == 160

struct AttachBuffersRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    width:             u32                      // +0x10 backing physical pixel width
    height:            u32                      // +0x14 backing physical pixel height
    stride_bytes:      u32                      // +0x18 bytes per row (>= width * 4)
    buffer_count:      u32                      // +0x1C 1 or 2 slots inside attached VmObj
    slot_stride:       u64                      // +0x20 byte stride between slot 0 and slot 1
    pixel_format:      u32                      // +0x28 PIXEL_*
    pool_generation:   u32                      // +0x2C monotonic client pool generation
end
assert AttachBuffersRequest.SIZE == 48

struct AttachSwapchainRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    width:             u32                      // +0x10 backing physical pixel width
    height:            u32                      // +0x14 backing physical pixel height
    stride_bytes:      u32                      // +0x18 bytes per row (>= width * bpp)
    slot_count:        u32                      // +0x1C 2..SWAP_MAX_SLOTS (4) slots inside attached VmObj
    slot_stride:       u64                      // +0x20 byte stride between consecutive slots
    pixel_format:      u32                      // +0x28 PIXEL_* (0..4)
    present_mode:      u32                      // +0x2C PRESENT_MODE_VSYNC (0) / PRESENT_MODE_MAILBOX (1)
    pool_generation:   u32                      // +0x30 monotonic client pool generation
    swap_flags:        u32                      // +0x34 SWAP_FLAG_* bitmask
    viewport_x:        i32                      // +0x38 underlay 3D viewport X (relative to window origin)
    viewport_y:        i32                      // +0x3C underlay 3D viewport Y (relative to window origin)
    viewport_w:        u32                      // +0x40 underlay 3D viewport width (px)
    viewport_h:        u32                      // +0x44 underlay 3D viewport height (px)
end
assert AttachSwapchainRequest.SIZE == 72
assert AttachSwapchainRequest.ALIGN == 8
assert AttachSwapchainRequest.slot_stride == 0x20
assert AttachSwapchainRequest.viewport_x == 0x38

struct PresentRequest, layout=c
    header:            Header                   // +0x00 (16 B; serial=frame_id, aux=config_serial)
    slot:              u32                      // +0x10 buffer slot (0 or 1)
    damage_count:      u32                      // +0x14 0..16 inline DamageRect entries following struct
end
assert PresentRequest.SIZE == 24

struct TitleRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    title_len:         u32                      // +0x10 0..47
    title:             u8[48]                   // +0x14 UTF-8 title
end
assert TitleRequest.SIZE == 68

struct ConfigureEvent, layout=c
    header:            Header                   // +0x00 (16 B; serial = config_serial, aux = surface_id)
    width:             u32                      // +0x10 authoritative logical width (pt)
    height:            u32                      // +0x14 authoritative logical height (pt)
    scale_q16:         u32                      // +0x18 Q16.16 display scale (65536 = 1.0x, 131072 = 2.0x)
    native_width:      u32                      // +0x1C exact physical backing width (px)
    native_height:     u32                      // +0x20 exact physical backing height (px)
    theme:             u32                      // +0x24 THEME_LIGHT / THEME_DARK
    accent:            u32                      // +0x28 ACCENT_BLUE..ACCENT_GRAPHITE
    states:            u32                      // +0x2C STATE_* bitmask
    workspace:         u32                      // +0x30 active workspace index
    flags:             u32                      // +0x34 bit 0 = CFG_FLAG_REDUCE_MOTION
end
assert ConfigureEvent.SIZE == 56

struct PointerEvent, layout=c
    header:            Header                   // +0x00 (16 B)
    kind:              u32                      // +0x10 POINTER_*
    x_q8:              i32                      // +0x14 surface-local logical X in Q24.8 points
    y_q8:              i32                      // +0x18 surface-local logical Y in Q24.8 points
    button:            u32                      // +0x1C 1 = left, 2 = right, 3 = middle
    modifiers:         u32                      // +0x20 keyboard modifier bitmask
    press_serial:      u32                      // +0x24 authoritative press serial for move/resize/drag
    scroll_y:          i32                      // +0x28 vertical wheel delta (for POINTER_SCROLL)
end
assert PointerEvent.SIZE == 44

struct KeyEvent, layout=c
    header:            Header                   // +0x00 (16 B)
    hid_code:          u32                      // +0x10 USB HID usage code
    utf32:             u32                      // +0x14 translated Unicode scalar (0 if non-printable)
    modifiers:         u32                      // +0x18 modifier bitmask (devt.MOD_*)
    key_flags:         u32                      // +0x1C devt.KEY_DOWN / KEY_REPEAT / 0=up
    timestamp_ns:      u64                      // +0x20 monotonic timestamp
end
assert KeyEvent.SIZE == 40

struct DropEvent, layout=c
    header:            Header                   // +0x00 (16 B)
    x_q8:              i32                      // +0x10 surface-local drop X (Q24.8)
    y_q8:              i32                      // +0x14 surface-local drop Y (Q24.8)
    kind:              u32                      // +0x18 1 = app bundle, 2 = file, 3 = text
    payload_len:       u32                      // +0x1C bytes following struct (or 0)
    _reserved:         u64                      // +0x20 0
end
assert DropEvent.SIZE == 40

struct FrameEvent, layout=c
    header:            Header                   // +0x00 (16 B; serial = frame_id, aux = slot)
    timestamp_ns:      u64                      // +0x10 monotonic scanout / release timestamp
end
assert FrameEvent.SIZE == 24

struct AppearanceRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    theme:             u32                      // +0x10 THEME_LIGHT / THEME_DARK (0xFFFFFFFF = unchanged)
    accent:            u32                      // +0x14 ACCENT_* (0xFFFFFFFF = unchanged)
    scale_q16:         u32                      // +0x18 Q16.16 scale (0 = unchanged)
end
assert AppearanceRequest.SIZE == 28

struct WindowListHeader, layout=c
    header:            Header                   // +0x00 (16 B)
    window_count:      u32                      // +0x10 number of WindowSummary entries following
    active_workspace:  u32                      // +0x14 current workspace index (0..MAX_WORKSPACES-1)
    workspace_count:   u32                      // +0x18 total active workspaces
    has_maximized:     u32                      // +0x1C 1 if any visible window on active workspace is maximized
    overview_active:   u32                      // +0x20 1 if Multitasking View is open
    theme:             u32                      // +0x24 current THEME_*
    accent:            u32                      // +0x28 current ACCENT_*
    scale_q16:         u32                      // +0x2C current Q16.16 display scale
end
assert WindowListHeader.SIZE == 48

struct WindowSummary, layout=c
    surface_id:        u32                      // +0x00 unique surface id
    workspace:         u32                      // +0x04 workspace index
    states:            u32                      // +0x08 STATE_* bitmask
    title_len:         u16                      // +0x0C bytes in title
    app_id_len:        u16                      // +0x0E bytes in app_id
    title:             u8[32]                   // +0x10 short UTF-8 title
    app_id:            u8[32]                   // +0x30 short UTF-8 app_id
end
assert WindowSummary.SIZE == 80

struct LaunchRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    path_len:          u32                      // +0x10 bytes in path (0..63)
    _pad:              u32                      // +0x14 0
    path:              u8[64]                   // +0x18 e.g. "/Applications/Showcase.app"
end
assert LaunchRequest.SIZE == 88

struct LaunchArgsHeader, layout=c
    magic:             u32                      // +0x00 LAUNCH_ARGS_MAGIC ("LARG")
    version:           u32                      // +0x04 1
    flags:             u32                      // +0x08 0
    arg_len:           u32                      // +0x0C 0..255 UTF-8 bytes following header
end
assert LaunchArgsHeader.SIZE == 16

struct LaunchArgsRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    path_len:          u16                      // +0x10 bytes in path (1..63)
    arg_len:           u16                      // +0x12 bytes in arg (0..255)
    flags:             u32                      // +0x14 0
    path:              u8[64]                   // +0x18 e.g. "/Applications/Code.app"
    arg:               u8[256]                  // +0x58 UTF-8 launch argument (e.g. "/Home/Projects/main.lua")
end
assert LaunchArgsRequest.SIZE == 344

struct DragRequest, layout=c
    header:            Header                   // +0x00 (16 B; serial = live press_serial, aux = optional drag_count: 0/1=single, >=2=multi-item stack)
    kind:              u32                      // +0x10 1=app_bundle, 2=file, 3=text
    payload_len:       u32                      // +0x14 0..255
    payload:           u8[256]                  // +0x18 e.g. "/Applications/Showcase.app" or "/Home/Documents/readme.txt"
end
assert DragRequest.SIZE == 280

struct NotifyMessage, layout=c
    header:            Header                   // +0x00 (16 B)
    urgency:           u32                      // +0x10 0=low, 1=normal, 2=critical
    title_len:         u16                      // +0x14 0..47
    body_len:          u16                      // +0x16 0..95
    icon_len:          u16                      // +0x18 0..47
    _pad:              u16                      // +0x1A 0
    title:             u8[48]                   // +0x1C UTF-8 title
    body:              u8[96]                   // +0x4C UTF-8 body
    icon:              u8[48]                   // +0xAC icon name in icons.vpk
end
assert NotifyMessage.SIZE == 220

struct PrefsRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    night_light:       u32                      // +0x10 0..100 (0xFFFFFFFF = unchanged)
    hot_corners:       u32                      // +0x14 packed 4x u8 (TL|TR<<8|BL<<16|BR<<24; 0xFFFFFFFF = unchanged)
    dock_intellihide:  u32                      // +0x18 0/1 (0xFFFFFFFF = unchanged)
    onboarding_done:   u32                      // +0x1C 0/1 (0xFFFFFFFF = unchanged)
    clock_24h:         u32                      // +0x20 0/1 (0xFFFFFFFF = unchanged)
    dnd_enabled:       u32                      // +0x24 0/1 (0xFFFFFFFF = unchanged)
    dock_icon_size:    u32                      // +0x28 36..64 pt (default 48; 0xFFFFFFFF = unchanged)
    text_scale:        u32                      // +0x2C 0=Default, 1=Large, 2=Larger (0xFFFFFFFF = unchanged)
    natural_scroll:    u32                      // +0x30 0=classic [default], 1=natural (0xFFFFFFFF = unchanged)
    reduce_motion:     u32                      // +0x34 0=smooth [default], 1=reduce motion (0xFFFFFFFF = unchanged)
end
assert PrefsRequest.SIZE == 56

struct FontRequest, layout=c
    header:            Header                   // +0x00 (16 B)
    path_len:          u32                      // +0x10 0..127 (0 = restore bundled default system font)
    role_hint:         u32                      // +0x14 0xFF = auto-detect, 0 = sans, 2 = mono
    path:              u8[128]                  // +0x18 UTF-8 GeodeFS path (e.g. "Home/Fonts/Custom.ttf" or "Settings/Fonts/custom.glyf")
end
assert FontRequest.SIZE == 152

CATALOG_FLAG_PINNED    = 0x0001                 // AppCatalogEntry.flags: pinned on Pelipper dock

struct AppCatalogHeader, layout=c
    header:            Header                   // +0x00 (16 B; aux = total_bytes in RO VmObj if handle attached, else 0 for inline)
    entry_count:       u32                      // +0x10 number of AppCatalogEntry records (uncapped when RO VmObj attached)
    _pad:              u32                      // +0x14 0
end
assert AppCatalogHeader.SIZE == 24

struct AppCatalogEntry, layout=c
    name_len:          u16                      // +0x00 0..31
    category_len:      u16                      // +0x02 0..23
    path_len:          u16                      // +0x04 0..47
    icon_len:          u16                      // +0x06 0..39
    name:              u8[32]                   // +0x08 e.g. "Showcase"
    category:          u8[24]                   // +0x28 e.g. "Development"
    path:              u8[48]                   // +0x40 e.g. "Applications/Showcase.app"
    icon:              u8[40]                   // +0x70 e.g. "applications-development"
    app_id_len:        u16                      // +0x98 0..43
    flags:             u16                      // +0x9A CATALOG_FLAG_*
    app_id:            u8[44]                   // +0x9C e.g. "ruby.showcase"
end
assert AppCatalogEntry.SIZE == 200

struct DisplayInfoMsg, layout=c
    header:            Header                   // +0x00 (16 B)
    width_px:          u32                      // +0x10 physical width (px)
    height_px:         u32                      // +0x14 physical height (px)
    refresh_mhz:       u32                      // +0x18 refresh rate in millihertz (e.g. 60000 = 60 Hz; 0 if unknown)
    phys_w_mm:         u32                      // +0x1C physical width in mm (0 if unknown)
    phys_h_mm:         u32                      // +0x20 physical height in mm (0 if unknown)
    ppi:               u32                      // +0x24 computed pixels per inch (0 if unknown)
    flags:             u32                      // +0x28 bit0 = DISPLAY_FLAG_HAS_EDID
    model_len:         u32                      // +0x2C bytes in model (0..31)
    model:             u8[32]                   // +0x30 NUL-terminated EDID model / manufacturer string
end
assert DisplayInfoMsg.SIZE == 80

// ---- Unified Lazy Typed DataOffer Wire Structs (Clipboard + Drag-and-Drop) ----

struct DataOfferRequest, layout=c
    header:            Header                   // +0x00 (16 B; aux = OFFER_*, serial = press_serial for OFFER_DRAG)
    type_count:        u32                      // +0x10 1..MAX_OFFER_TYPES (8)
    reserved:          u32                      // +0x14 optional drag_count for OFFER_DRAG (0/1=single, >=2=multi-item stack; 0 for clipboard)
    types:             u8[256]                  // +0x18 8 x 32-byte NUL-padded ASCII MIME strings
    ghost_icon:        u8[32]                   // +0x118 optional drag ghost icon name
    ghost_label:       u8[64]                   // +0x138 optional drag ghost label
end
assert DataOfferRequest.SIZE == 376

struct DataOfferEvent, layout=c
    header:            Header                   // +0x00 (16 B; kind = EVENT_DATA_OFFER, aux = OFFER_*)
    offer_id:          u64                      // +0x10 monotonic compositor offer id
    x_q8:              i32                      // +0x18 surface-local drop X (Q24.8; 0 for clipboard)
    y_q8:              i32                      // +0x1C surface-local drop Y (Q24.8; 0 for clipboard)
    type_count:        u32                      // +0x20 1..MAX_OFFER_TYPES (8)
    source_surface_id: u32                      // +0x24 source surface_id (enables local self-paste/self-drop short-circuit)
    types:             u8[256]                  // +0x28 8 x 32-byte NUL-padded ASCII MIME strings
end
assert DataOfferEvent.SIZE == 296

struct DataRequest, layout=c
    header:            Header                   // +0x00 (16 B; kind = MSG_DATA_REQUEST)
    offer_id:          u64                      // +0x10 target offer_id from EVENT_DATA_OFFER
    mime_type:         u8[32]                   // +0x18 NUL-padded ASCII MIME string
end
assert DataRequest.SIZE == 56

struct DataSendEvent, layout=c
    header:            Header                   // +0x00 (16 B; kind = EVENT_DATA_SEND)
    offer_id:          u64                      // +0x10 matched offer_id
    mime_type:         u8[32]                   // +0x18 NUL-padded ASCII MIME string
end
assert DataSendEvent.SIZE == 56

struct DataPayloadHeader, layout=c
    header:            Header                   // +0x00 (16 B; kind = MSG_DATA_PAYLOAD, aux = DATA_MODE_*)
    total_bytes:       u64                      // +0x10 total payload byte length
end
assert DataPayloadHeader.SIZE == 24

// ---- Session Lock / Greeter Wire Structs ----

struct LockSessionRequest, layout=c
    header:            Header                   // +0x00 (16 B; aux = mode: 0=lock, 1=greeter, 2=configure_idle_only)
    idle_lock_sec:     u32                      // +0x10 0 = disabled
    user_len:          u16                      // +0x14 0..31
    display_len:       u16                      // +0x16 0..63
    flags:             u32                      // +0x18 bit0 = passwordless_ok
    _pad:              u32                      // +0x1C 0
    username:          u8[32]                   // +0x20 UTF-8 username
    display_name:      u8[64]                   // +0x40 UTF-8 display name
    hint:              u8[16]                   // +0x80 optional short hint
end
assert LockSessionRequest.SIZE == 144

struct UnlockAttemptMsg, layout=c
    header:            Header                   // +0x00 (16 B; aux = action: 0=unlock, 1=switch_user)
    user_len:          u16                      // +0x10 0..31
    pass_len:          u16                      // +0x12 0..71
    _pad:              u32                      // +0x14 0
    username:          u8[32]                   // +0x18 UTF-8 username
    password:          u8[72]                   // +0x38 UTF-8 password bytes (scrubbed immediately by sender)
end
assert UnlockAttemptMsg.SIZE == 128

struct UserOpMsg, layout=c
    header:            Header                   // +0x00 (16 B; aux = subop: 0=info, 1=set_password, 2=create_user, 3=list_users)
    arg_len:           u32                      // +0x10 0..251
    status:            i32                      // +0x14 0=ok, 1=denied, 2=invalid/exists
    payload:           u8[252]                  // +0x18 UTF-8 request args or reply body (scrubbed immediately when carrying secrets)
end
assert UserOpMsg.SIZE == 276

// ---- Clean Screenshot Capture Wire Structs ----

SCREENSHOT_FLAG_WINDOW = 0x0001

struct ScreenshotReadyMsg, layout=c
    header:            Header                   // +0x00 (16 B; kind = SHELL_SCREENSHOT_READY)
    width_px:          u32                      // +0x10 physical width in pixels
    height_px:         u32                      // +0x14 physical height in pixels
    stride_bytes:      u32                      // +0x18 row stride in bytes (>= width_px * 4)
    flags:             u32                      // +0x1C bit 0 = window_capture
end
assert ScreenshotReadyMsg.SIZE == 32

// ---- Remote Desktop & Control Wire Structs (HANDLE_REMOTE, Wave 3 M3.2) ----

struct RemoteScanoutAttach, layout=c
    header:            Header                   // +0x00 (16 B; kind = REMOTE_SCANOUT_ATTACH, serial = scanout_gen)
    width:             u32                      // +0x10 physical scanout width (px)
    height:            u32                      // +0x14 physical scanout height (px)
    stride_bytes:      u32                      // +0x18 scanout row stride (bytes)
    scale_q16:         u32                      // +0x1C Q16.16 display scale
    pixel_format:      u32                      // +0x20 PIXEL_*
    flags:             u32                      // +0x24 reserved (0)
end
assert RemoteScanoutAttach.SIZE == 40

struct RemoteFrameDamage, layout=c
    header:            Header                   // +0x00 (16 B; kind = REMOTE_FRAME_DAMAGE, serial = frame_seq, aux = scanout_gen)
    flags:             u32                      // +0x10 bit0=locked, bit1=cursor_moved, bit2=full_frame
    cursor_x_pt:       i16                      // +0x14 logical cursor X (pt)
    cursor_y_pt:       i16                      // +0x16 logical cursor Y (pt)
    cursor_kind:       u16                      // +0x18 proto.CURSOR_*
    rect_count:        u16                      // +0x1A 0..16 DamageRect entries following
end
assert RemoteFrameDamage.SIZE == 28

struct RemoteInputMsg, layout=c
    header:            Header                   // +0x00 (16 B; kind = REMOTE_INJECT_INPUT)
    kind:              u8                       // +0x10 1=ABS_PTR, 2=REL_PTR, 3=BTN, 4=SCROLL, 5=KEY, 6=RELEASE_ALL
    button_or_mods:    u8                       // +0x11 button (1..3 for BTN) or modifiers (for KEY)
    keycode:           u16                      // +0x12 down flag (0|1 for BTN) or HID usage code (for KEY)
    x_or_dx:           i32                      // +0x14 logical X / dx / key_flags
    y_or_dy:           i32                      // +0x18 logical Y / dy / scroll_y
    utf32:             u32                      // +0x1C optional Unicode scalar
end
assert RemoteInputMsg.SIZE == 32

struct RemoteSnapshotHeader, layout=c
    header:            Header                   // +0x00 (16 B; kind = REMOTE_STATE_SNAPSHOT_RESP)
    logical_w:         u32                      // +0x10 logical screen width (pt)
    logical_h:         u32                      // +0x14 logical screen height (pt)
    native_w:          u32                      // +0x18 physical screen width (px)
    native_h:          u32                      // +0x1C physical screen height (px)
    scale_q16:         u32                      // +0x20 Q16.16 display scale
    active_workspace:  u32                      // +0x24
    workspace_count:   u32                      // +0x28
    focused_id:        u32                      // +0x2C (0 when redacted)
    capture_id:        u32                      // +0x30 (0 when redacted)
    hover_id:          u32                      // +0x34 (0 when redacted)
    cursor_kind:       u32                      // +0x38
    theme:             u32                      // +0x3C
    accent:            u32                      // +0x40
    flags:             u32                      // +0x44 bit0=locked, bit1=overview, bit2=dpms, bit3=anim_active
    frame_seq:         u32                      // +0x48
    window_count:      u32                      // +0x4C 0..32 (0 when redacted)
end
assert RemoteSnapshotHeader.SIZE == 80

struct RemoteWindowEntry, layout=c
    surface_id:        u32                      // +0x00
    role:              u32                      // +0x04
    workspace:         u32                      // +0x08
    states:            u32                      // +0x0C
    surface_flags:     u32                      // +0x10
    z_order:           u32                      // +0x14
    x_pt:              i32                      // +0x18
    y_pt:              i32                      // +0x1C
    w_pt:              i32                      // +0x20
    h_pt:              i32                      // +0x24
    title_len:         u16                      // +0x28
    app_id_len:        u16                      // +0x2A
    title:             u8[32]                   // +0x2C
    app_id:            u8[32]                   // +0x4C
end
assert RemoteWindowEntry.SIZE == 108

struct RemoteHitTestReq, layout=c
    header:            Header                   // +0x00 (16 B; kind = REMOTE_HIT_TEST_REQ)
    x_pt:              i32                      // +0x10
    y_pt:              i32                      // +0x14
end
assert RemoteHitTestReq.SIZE == 24

struct RemoteHitTestResp, layout=c
    header:            Header                   // +0x00 (16 B; kind = REMOTE_HIT_TEST_RESP)
    surface_id:        u32                      // +0x10
    role:              u32                      // +0x14
    halo_edges:        u32                      // +0x18
    local_x_q8:        i32                      // +0x1C
    local_y_q8:        i32                      // +0x20
end
assert RemoteHitTestResp.SIZE == 36

struct RemoteConfigVmo, layout=c
    magic:             u32                      // +0x00 REMOTE_CFG_MAGIC ("RMCF")
    version:           u32                      // +0x04 REMOTE_CFG_VERSION (1)
    flags:             u32                      // +0x08 bit0=enabled, bit1=dev_mode, bit2=pairing_active
    port:              u16                      // +0x0C TCP listen port (default 7070)
    pad:               u16                      // +0x0E 0
    cap_mask:          u32                      // +0x10 REMOTE_CAP_*
    pin_digits:        u8[8]                    // +0x14 6-8 ASCII digits (NUL-padded)
    host_sk:           u8[32]                   // +0x1C Ed25519 host secret seed
    paired_count:      u32                      // +0x3C 0..4
    paired_keys:       u8[128]                  // +0x40 4 x 32-byte Ed25519 client public keys
end
assert RemoteConfigVmo.SIZE == 192

// ---- Global Menu Bar Wire Format ("GMNU" v1) & Standard Action IDs ----
GLOBAL_MENU_MAGIC          = 0x554E4D47         // "GMNU" LE
GLOBAL_MENU_VERSION        = 1
GLOBAL_MENU_MAX_BYTES      = 32768              // 32 KiB security bound (>1000 items per surface)
GLOBAL_MENU_INLINE_MAX     = 3840               // Inline threshold inside 4 KiB channel message

// GlobalMenuSection.flags
MENU_SEC_APP_TITLE         = 0x0001             // Bold primary app menu (first menu in Wingull bar)

// GlobalMenuItem.flags
MENU_ITEM_ENABLED          = 0x0001
MENU_ITEM_CHECKED          = 0x0002
MENU_ITEM_SEPARATOR        = 0x0004
MENU_ITEM_DESTRUCTIVE      = 0x0008

// Standard Global Menu Action IDs (1..999 reserved; >= 1000 custom app actions)
MENU_ACT_ABOUT             = 1
MENU_ACT_PREFERENCES       = 2
MENU_ACT_HIDE              = 3
MENU_ACT_QUIT              = 4

MENU_ACT_NEW_WINDOW        = 10
MENU_ACT_NEW_TAB           = 11
MENU_ACT_OPEN              = 12
MENU_ACT_SAVE              = 13
MENU_ACT_SAVE_AS           = 14
MENU_ACT_CLOSE_WINDOW      = 15

MENU_ACT_UNDO              = 20
MENU_ACT_REDO              = 21
MENU_ACT_CUT               = 22
MENU_ACT_COPY              = 23
MENU_ACT_PASTE             = 24
MENU_ACT_SELECT_ALL        = 25
MENU_ACT_FIND              = 26

MENU_ACT_ZOOM_IN           = 30
MENU_ACT_ZOOM_OUT          = 31
MENU_ACT_ZOOM_RESET        = 32
MENU_ACT_TOGGLE_SIDEBAR    = 33
MENU_ACT_FULLSCREEN        = 34
MENU_ACT_REFRESH           = 35

MENU_ACT_MINIMIZE          = 40
MENU_ACT_ZOOM_WINDOW       = 41
MENU_ACT_NEXT_WINDOW       = 42

MENU_ACT_HELP              = 50
MENU_ACT_SHORTCUTS         = 51

MENU_ACT_CUSTOM_BASE       = 1000

struct GlobalMenuHeader, layout=c
    magic:             u32                      // +0x00 GLOBAL_MENU_MAGIC ("GMNU")
    version:           u16                      // +0x04 GLOBAL_MENU_VERSION (1)
    flags:             u16                      // +0x06 reserved (0)
    total_bytes:       u32                      // +0x08 exact serialized byte length
    menu_count:        u16                      // +0x0C number of GlobalMenuSection entries
    item_count:        u16                      // +0x0E total GlobalMenuItem entries
    sections_off:      u32                      // +0x10 byte offset to GlobalMenuSection[menu_count]
    items_off:         u32                      // +0x14 byte offset to GlobalMenuItem[item_count]
    strings_off:       u32                      // +0x18 byte offset to UTF-8 string pool
    strings_bytes:     u32                      // +0x1C byte length of string pool
end
assert GlobalMenuHeader.SIZE == 32

struct GlobalMenuSection, layout=c
    title_off:         u32                      // +0x00 byte offset in string pool
    title_len:         u16                      // +0x04 UTF-8 byte length
    flags:             u16                      // +0x06 MENU_SEC_*
    first_item:        u16                      // +0x08 first index in GlobalMenuItem[]
    item_count:        u16                      // +0x0A number of items in this section
end
assert GlobalMenuSection.SIZE == 12

struct GlobalMenuItem, layout=c
    action_id:         u32                      // +0x00 MENU_ACT_* (non-zero unless MENU_ITEM_SEPARATOR)
    label_off:         u32                      // +0x04 byte offset in string pool
    shortcut_off:      u32                      // +0x08 byte offset in string pool
    label_len:         u16                      // +0x0C UTF-8 byte length
    shortcut_len:      u16                      // +0x0E UTF-8 byte length (0 = none)
    flags:             u32                      // +0x10 MENU_ITEM_*
end
assert GlobalMenuItem.SIZE == 20

struct ActiveMenuHeader, layout=c
    header:            Header                   // +0x00 (16 B; kind=SHELL_ACTIVE_MENU, serial=menu_gen, aux=gmnu_bytes)
    target_surface_id: u32                      // +0x10 active app surface_id (0 if desktop/no active app)
    app_name_len:      u16                      // +0x14 0..47
    app_id_len:        u16                      // +0x16 0..47
    app_name:          u8[48]                   // +0x18 non-truncated display name / title fallback
    app_id:            u8[48]                   // +0x48 app_id of active window
end
assert ActiveMenuHeader.SIZE == 120

struct DockPinsHeader, layout=c
    header:            Header                   // +0x00 (16 B; kind=SHELL_SET_DOCK_PINS, aux=payload_bytes)
    pin_count:         u32                      // +0x10 number of NUL-terminated paths following (or in RO VmObj)
    flags:             u32                      // +0x14 bit0 = DOCK_PINS_FLAG_PERSIST (user-initiated change)
end
assert DockPinsHeader.SIZE == 24
DOCK_PINS_FLAG_PERSIST = 0x0001

// ---- Per-Surface Multi-Rect Backdrop Blur (MSG_SET_BLUR_RECTS = 21) ----
// Coordinates are surface-buffer device pixels relative to surface origin (avoids Q16.16 +/-1px Retina drift).
// Latched atomically on the surface's next MSG_PRESENT so blur rects never desync from rendered frames.
MAX_BLUR_RECTS = 4

struct BlurRect, layout=c
    x:                 i32                      // +0x00 surface-local left (device px)
    y:                 i32                      // +0x04 surface-local top (device px)
    width:             i32                      // +0x08 width (device px, > 0)
    height:            i32                      // +0x0C height (device px, > 0)
    corner_radius:     u32                      // +0x10 outer rounded corner radius (device px)
    alpha_u8:          u32                      // +0x14 0..255 (0 = inactive/skip)
end
assert BlurRect.SIZE == 24

struct BlurRectsRequest, layout=c
    header:            Header                   // +0x00 (16 B; kind=MSG_SET_BLUR_RECTS)
    count:             u32                      // +0x10 0..MAX_BLUR_RECTS (0 clears active blur rects)
    flags:             u32                      // +0x14 reserved (0)
    rects:             BlurRect[4]              // +0x18 (96 B)
end
assert BlurRectsRequest.SIZE == 120
assert BlurRectsRequest.rects == 24
