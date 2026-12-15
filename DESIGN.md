# DESIGN.md — Ruby Default Design System

This document is the authoritative visual, token, layout, and interaction specification for **Ruby OS**, **Emerald** (`Porygon`, `Wingull`, `Pelipper`), **Milotic** (`user/lib/milotic/`), and every first-party and third-party `.app` bundle. **Every Ruby GUI application must be built primarily on Milotic (UIML + CSS)** — escaping to native Hydro only for truly performance-critical hot-path canvas engines (`paint_tree` → native canvas → `paint_overlays`), never hand-painting bespoke window chrome. All humans and coding agents must follow this contract and keep `user/lib/milotic/styles/system.css`, `user/lib/milotic/css.hydro`, `user/lib/milotic/render.hydro`, and `user/apps/showcase/` synchronized with it.

---

## 1. Design Identity & Material Contract

Ruby pairs **tactile matte desktop craft** (12-bit linear-light bevels, subtle vertical surface gradients, crisp 1px translucent hairlines, recessed troughs, and calibrated two-layer elevation shadows) with **direct-manipulation HIG ergonomics** (release-inside button tracking, forgiving dialogs, plain-English copy, predictable keyboard focus).

### Semantic Material Hierarchy (Tactile Opaque Matte vs. Flat Vibrant Glass)
Translucency (`backdrop-filter`) is a **semantic material indicating hierarchy and context**, never a decorative visual effect — and Ruby maintains **one clean lighting model per material** (following OS X Yosemite HIG):
1. **Primary Document & App Content — Tactile Opaque Matte Aluminum (Light) / Charcoal (Dark):**
   - Standard application windows, header bars, cards, and primary content views are **opaque** surfaces drawn from semantic `@color` tokens to protect text legibility and visual grounding.
   - Opaque surfaces communicate depth through subtle vertical gradients (`@window-bg-top → @window-bg-bottom`, `@card-bg-top → @card-bg-bottom`, `@header-bg-top → @header-bg-bottom`), 4-sided outset bevels (`@inner-highlight`), recessed inset rims (`@entry-inset-shadow` + `@catch-light`), and two-layer contact/ambient shadows (`@shadow-subtle`, `@shadow-elevated`).
2. **Contextual & Transient Chrome — Flat Vibrant Optical Glass (`backdrop-filter`):**
   - Real W3C CSS `backdrop-filter: blur(<pt>) saturate(<num|%>) brightness(<num|%>)` (linear-light Gaussian pyramid + BT.709 linear saturation/brightness grading, cached in Porygon) communicates **desktop context, floating navigation chrome, or transient elevation**: **Pelipper** dock, **Wingull** popovers/menus and maximized bar, and opt-in contextual sidebars or utility panels (`.glass`).
   - **Borderless Flat Glass Rule (No Competing 3D Effects or Shadow Bleed):** Because behind-window blur + vibrancy already supply real depth and ambient luminance variation, glass surfaces must stay **flat and borderless** — uniform translucent tint (`@glass-bg`, **zero** vertical gradients), modest corner rounding (`6pt`/`8pt`/`14pt`), **zero** outer border or bevel bar (`@glass-border = transparent`, `@glass-highlight = transparent`), soft diffused shadow painted strictly **after** `backdrop-filter` blur (outside the rounded cutout so shadows never bleed into the blurred glass background), and **flat translucent inner controls** (`@glass-control-bg` / `-hover` / `-active`). On **Pelipper**, app icons cast soft 12-bit linear-light ambient pools of their dominant icon color onto the frosted glass capsule beneath them (brightening smoothly on running/focused/hover states).
   - **Calm Mineral Linear-Light Glass Calibration:** Because Ruby composites in 12-bit linear light (where white carries ~60× the radiance of dark surfaces), Light glass uses a restrained, glare-free mineral frosted tint (`0x92E2E4EA`, `~57%` linear) with `22pt` Gaussian blur, gentle `128%` BT.709 saturation (zero neon energy spill), and `96%` brightness roll-off; Dark glass uses `0x8E1E2026` with `145%` saturation and `76%` brightness.
   - **Rounded Parent Interior Clipping:** Any rounded container (`border-radius > 0`) that clips children (`overflow: clip/scroll`, `<scroll-view>`, `.card`, Wingull popovers/menus, Pelipper dock/menus) must analytically mask all interior child elements to the parent's concentric inner rounded corners via `surface.corner_clip_save` / `surface.corner_clip_restore` so no child fill, hover strip, image, or text ever bleeds past parent rounding.
   - Apps must **never** apply translucency decoratively over primary document text or silently override default chrome with hardcoded light/dark RGBA glass or manual `.dark` class hacks.
3. **12-Bit Linear-Light Blending & 160 ms Theme Morphing:**
   - All built-in `@color` tokens interpolate smoothly in 12-bit linear light over `160 ms` (`ANIM_APPEAR_NS`) when switching Light ↔ Dark mode or changing Aqua accents.
   - Hardcoded RGB/RGBA literals break linear-light transitions and Dark Mode contrast and are forbidden for semantic UI surfaces, borders, and text.

---

## 2. Canonical Semantic Color Tokens

`user/lib/milotic/css.hydro` and `user/lib/milotic/styles/system.css` are the single source of truth. Both `system.css` and `render.hydro` must resolve every UI color through these tokens (zero drifted hex literals).

### 2.1 Eight Aqua 5-Shade Accent Ramps (`user/lib/gfx/color.asm`)

| Accent | `100` (Dark Text) | `300` (Highlight) | `500` (Primary `@accent`) | `700` (Light Text / Fill Bottom) | `900` (High-Contrast) | `@accent-on-fill` |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Blue** (default) | `#8CD5FF` | `#64BAFF` | `#3689E6` | `#0D52BF` | `#002E99` | `#FFFFFF` |
| **Purple** | `#E4C6FA` | `#CD9EF7` | `#A56DE2` | `#7239B3` | `#452981` | `#FFFFFF` |
| **Pink** | `#FE9AB8` | `#F4679D` | `#DE3E80` | `#BC245D` | `#910E38` | `#FFFFFF` |
| **Red** | `#FF8C82` | `#ED5353` | `#C6262E` | `#A10705` | `#7A0000` | `#FFFFFF` |
| **Orange** | `#FFC27D` | `#FFA154` | `#F37329` | `#CC3B02` | `#A62100` | `#1A1A1A` |
| **Yellow** | `#FFF394` | `#FFE16B` | `#F9C440` | `#D48E15` | `#AD5F00` | `#1A1A1A` |
| **Green** | `#D1FF82` | `#9BDB4D` | `#68B723` | `#3A9104` | `#206B00` | `#1A1A1A` |
| **Graphite** | `#95A3AB` | `#667885` | `#485A6C` | `#273445` | `#0E141F` | `#FFFFFF` |

### 2.2 Derived Accent Tokens

| Token | Light Mode | Dark Mode | Purpose |
| :--- | :--- | :--- | :--- |
| `@accent`, `@accent-500` | `shade(500)` | `shade(500)` | Primary accent fill top, focus accent |
| `@accent-100`, `-300`, `-700`, `-900` | `shade(100..900)` | `shade(100..900)` | Direct ramp stops |
| `@accent-on-fill` | `contrast_ink(500)` | `contrast_ink(500)` | Text/icons over solid `@accent` fills (WCAG AA) |
| `@accent-text` | `shade(900)` (Yellow/Green) / `shade(700)` | `shade(100)` | Accent text on neutral surfaces |
| `@accent-strong` | `shade(900)` (Yellow/Green) / `shade(700)` | `shade(300)` | Opaque high-emphasis accent stroke/fill |
| `@accent-bg` | `shade(500)` @ `27.8%` (`0x47`) | `shade(300)` @ `22.0%` (`0x38`) | Selected row, badge, active linked/mode segment |
| `@accent-border` | `shade(700)` @ `78.4%` (`0xC8`) | `shade(300)` @ `80.0%` (`0xCC`) | Border for `@accent-bg` selections & badges |
| `@accent-focus` | `shade(500)` (`700` Yellow) @ `72.2%` (`0xB8`) | `shade(500)` @ `50.2%` (`0x80`) | Canonical 2pt keyboard focus ring |
| `@suggested-hover-top` | `shade(500)` | `shade(500)` | Suggested action hover top |
| `@suggested-hover-bottom` | `lerp_linear(500, 700, 65%)` | `lerp_linear(500, 700, 65%)` | Suggested action hover bottom |

### 2.3 Surfaces, Chrome, Borders, Text & Semantic Status Tokens

| Category | Token | Light Mode | Dark Mode | Usage |
| :--- | :--- | :--- | :--- | :--- |
| **Window** | `@window-bg` | `#D8DAE0` | `#2E3035` | Flat window fallback (calm brushed aluminum Light / charcoal Dark) |
| | `@window-bg-top` / `@window-bg-bottom` | `#DCDEE4` → `#D3D5DC` | `#313338` → `#2A2C31` | Default `<window>` vertical gradient |
| **Content** | `@view-bg` | `#F5F6F8` | `#232529` | Soft glare-free document/entry/active-tab surface |
| | `@sidebar-bg` | `#C7CAD2` | `#27292E` | Recessed wells, neutral info-bars |
| | `@sidebar-bg-top` / `@sidebar-bg-bottom` | `#CCCFD7` → `#C2C5CE` | `#292B30` → `#25272C` | `.sidebar` vertical gradient |
| | `@card-bg-top` / `@card-bg-bottom` | `#ECEDF0` → `#E3E5EA` | `#37393F` → `#32343A` | `.card` & opaque dialog surfaces |
| **Header** | `@header-bg` | `#D1D4DC` | `#303237` | Flat header fallback |
| | `@header-bg-top` / `@header-bg-bottom` | `#DBDDE3` → `#C6C9D1` | `#35373C` → `#2C2E33` | `<header-bar>` active chrome |
| | `@header-backdrop-bg` | `#E2E4EA` | `#323439` | `<header-bar>:backdrop` unfocused chrome |
| **Buttons** | `@button-bg-top` / `@button-bg-bottom` | `#F2F3F6` → `#DDDFE5` | `#46484E` → `#3C3E44` | Resting tactile satin control gradient |
| | `@button-hover-top` / `@button-hover-bottom` | `#E7E9EF` → `#D0D3DC` | `#505259` → `#45474E` | Hovered tactile control gradient |
| | `@button-active-bg` | `#C5C8D2` | `#303238` | Pressed recessed control fill |
| **Tabs / Troughs** | `@tab-well-bg` / `@tab-hover-bg` | `#BDC0C9` / `#B1B5C0` | `#222429` / `#2B2D33` | `.tab-bar` recessed well & hover |
| | `@trough-bg` | `#A4A8B3` | `#1E2024` | Canonical borderless trough (`switch`, `slider`, `progress-bar`) |
| **Borders & Depth** | `@border-subtle` | `rgba(0,0,0,0.290)` (`0x4A`) | `rgba(0,0,0,0.329)` (`0x54`) | Default Yosemite 1pt hairline border, dividers, unchecked toggles |
| | `@border-strong` | `rgba(0,0,0,0.424)` (`0x6C`) | `rgba(0,0,0,0.471)` (`0x78`) | Hover/active border upgrade |
| | `@inner-highlight` | `rgba(255,255,255,0.251)` (`0x40`) | `rgba(176,176,176,0.063)` (`0x10`) | Calm satin outset top/side bevel catch (zero white glare) |
| | `@fill-highlight` | `rgba(255,255,255,0.094)` (`0x18`) | `rgba(176,176,176,0.063)` (`0x10`) | Subtle top glint on colored fills |
| | `@entry-inset-shadow` | `rgba(0,0,0,0.220)` (`0x38`) | `rgba(0,0,0,0.220)` (`0x38`) | Crisp recessed inset top rim on entries, troughs, pressed controls |
| | `@catch-light` | `rgba(255,255,255,0.220)` (`0x38`) | `rgba(176,176,176,0.043)` (`0x0B`) | Subtle outer bottom catch-light under recessed wells/separators |
| | `@shadow-subtle` / `@shadow-elevated` | `0x26000000` / `0x3A000000` | `0x24000000` / `0x44000000` | Whisper Yosemite control contact and airy elevation layers |
| **Interaction** | `@hover-tint` / `@active-tint` | `0x1A000000` / `0x2C000000` | `0x14B0B0B0` / `0x24B0B0B0` | Flat button & list-row hover/press tints |
| **Text** | `@text-primary` | `#1E1F22` | `#F0F0F0` | Primary ink (WCAG AAA) |
| | `@text-secondary` | `#4E5056` | `#B0B0B0` | Captions, placeholders, secondary metadata |
| | `@text-backdrop` | `#63656C` | `#8F8F8F` | Unfocused window ink |
| | `@text-disabled` | `#7B7E86` | `#6B6B6B` | Disabled labels/menu items |
| **Overlays** | `@toast-bg` / `@toast-text` | `rgba(34,34,34,0.92)` / `#FFFFFF` | `rgba(24,24,24,0.94)` / `#FFFFFF` | Floating toasts & tooltips |
| **Destructive** | `@destructive` / `@destructive-strong` | `#C6262E` / `#7A0000` | `#C6262E` / `#7A0000` | Destructive action fill top & pressed border |
| | `@destructive-hover-top` / `@destructive-hover-bottom` | `#CE2F37` → `#AF1315` | `#CE2F37` → `#AF1315` | Destructive hover lift |
| | `@destructive-bg` / `@destructive-text` / `@destructive-border` | `0x42C6262E` / `#A10705` / `0xC0C6262E` | `0x38ED5353` / `#FF8C82` / `0xBFED5353` | Error info-bar, badge, inline validation |
| **Warning** | `@warning-bg` / `@warning-text` / `@warning-border` | `0x4DF9C440` / `#7A4E00` / `0xA6D48E15` | `0x33F9C440` / `#FFE16B` / `0x99F9C440` | Warning info-bar & badge |
| **Success** | `@success-bg` / `@success-text` / `@success-border` | `0x3D68B723` / `#206B00` / `0xA63A9104` | `0x3368B723` / `#D1FF82` / `0x999BDB4D` | Success info-bar, status pills & badges |
| **Flat Glass** | `@glass-bg` | `rgba(226,228,234,0.573)` (`0x92`) | `rgba(30,32,38,0.557)` (`0x8E`) | Uniform flat borderless frosted mineral glass surface |
| | `@glass-border` / `@glass-highlight` | `0x00000000` / `0x00000000` | `0x00000000` / `0x00000000` | Borderless glass (zero outer border or bevel rim) |
| | `@glass-control-bg` / `-hover` / `-active` | `0x1C` / `0x2E` / `0x42` black | `0x17` / `0x29` / `0x3D` white | Flat translucent controls & wells inside glass panels |

---

## 3. Geometry, Spacing & Radius Ladders

All dimensions are expressed in logical **points (`pt`)** and scaled live via Q16.16 Retina scaling (`1.0×`–`3.0×`).

### 3.1 Spacing Rhythm (6pt / 12pt HIG Grid)
- **Micro (`2pt`, `4pt`):** List-row gaps, tab gaps, compact inner margins.
- **Tight (`6pt`, `8pt`):** `.tight`, control icon-to-label gap (`6pt` in buttons, `8pt` in lists/menus/toggles), card inner gap (`8pt`), grid chip gaps.
- **Standard (`12pt`):** `.spaced`, `.padded`, `.card` padding, section rhythm.
- **Generous (`18pt`, `24pt`):** `.content-area` outer padding (`18pt`), `.placeholder` empty-state padding (`24pt`).

### 3.2 Canonical Control Heights
Every horizontal inline control sits on **one unified `28pt` baseline** so header bars, toolbars, and form rows align pixel-for-pixel:

| Control | Canonical Height | Notes |
| :--- | :--- | :--- |
| `button`, `back-button`, `mode-buttons`, `text-field`, `search-field`, `spin-button`, `.icon-btn` | **`28pt`** | Unified row & toolbar height (`.icon-btn` is `28×28pt`) |
| `<header-bar>` (default) | **`44pt`** | Standard app CSD header bar (`padding: 0pt 10pt; gap: 6pt`) |
| `<header-bar class="compact">` | **`38pt`** | Compact utility chrome (Calculator, minimal inspectors) |
| `.tab-bar` / `.tab` | **`32pt`** / **`26pt`** | Recessed tab well (`3pt 4pt` padding) |
| `list-box > box` | **`32pt`** | Sidebar & selectable list rows (`padding: 6pt 10pt`) |
| `switch` | **`24pt`** (`44pt` wide) | Identical in Milotic & Wingull (`44×24pt`) |
| `check-box`, `radio-button`, `slider` | **`22pt`** | `16pt` indicator box/circle or `16pt` slider thumb |
| `progress-bar` | **`6pt`** | Full-pill recessed trough (`radius: 3pt`) |
| Wingull top bar | **`28pt`** | Global desktop panel |

### 3.3 Five-Tier Corner Radius Ladder

| Tier | Radius | Components |
| :--- | :--- | :--- |
| **Micro** | **`3pt`** | `check-box` 16pt indicator, `.keycap`, `progress-bar` (`h=6pt`) |
| **Control** | **`5pt`** | `button`, `back-button`, `mode-buttons`, `text-field`, `search-field`, `spin-button`, `.icon-btn`, `.tab`, `list-box > box`, `.linked` outer ends, menu item hover, top-bar active pills |
| **Surface** | **`6pt` / `8pt`** | `<window>` default clip & tooltips (`6pt`); `.card`, `.glass`, frosted context menus, Wingull popovers, dialogs & sheets (`8pt`) |
| **Pill** | **`h / 2`** | `switch` (`12pt`, borderless pill trough), `radio-button` (`8pt`), `.badge` (`10pt`), `.toast` (`18pt`, borderless), scrollbars |
| *Shell Dock* | *`14pt`* | *Pelipper floating frosted desktop dock capsule only* |

---

## 4. Typography Scale (Inter + Roboto Mono)

System fonts are served from read-only shared `VmObj` (`fonts.glyf`) and obey the user's `text_scale` setting (`100%` / `115%` / `130%`). Off-scale sizes (`10pt`, `12pt` on buttons, `14pt` modal headings) are prohibited.

| Role / Class | Family | Size | Weight | Color |
| :--- | :--- | :--- | :--- | :--- |
| `.title-1` | Inter (`sans`) | `24pt` | `bold` (700) | `@text-primary` |
| `.title-2` | Inter (`sans`) | `18pt` | `semibold` (600) | `@text-primary` |
| `.title-3`, Dialog / Chooser Title | Inter (`sans`) | `15pt` | `semibold` (600) | `@text-primary` |
| `.title-4` | Inter (`sans`) | `13pt` | `semibold` (600) | `@text-secondary` |
| `<header-bar>` Title | Inter (`sans`) | `13pt` | `semibold` (600) | `@text-primary` (`@text-backdrop` unfocused) |
| Standard Controls (`button`, `back-button`, `mode-buttons`, `.tab`, `.toast`) | Inter (`sans`) | `13pt` | `medium` (500) | `@text-primary` / `@accent-on-fill` / `@toast-text` |
| Body (`label`, `text-field`, `check-box`, `list-box`) | Inter (`sans`) | `13pt` | `regular` (400) | `@text-primary` |
| `.caption`, `.badge`, Graph Axis Labels | Inter (`sans`) | `11pt` | `regular` (`.badge`: `semibold`) | `@text-secondary` (`.badge`: semantic) |
| `.monospace`, `.keycap` | Roboto Mono (`mono`) | `12pt` | `regular` (`.keycap`: `medium`) | `@text-primary` |

---

## 5. Tactile Physics & Interactive States

All interactive widgets share **one consistent physical language**:

1. **Outset Controls** (`button`, `back-button`, `mode-buttons`, dialog/chooser buttons, `.tab.active`, `.card`):
   - `BOX_FLAG_OUTSET_BEVEL` (`@inner-highlight`), `@border-subtle`, and 2-layer contact shadow (`0pt 1pt 1pt @shadow-subtle, 0pt 1pt 2pt @shadow-subtle`).
   - **`:hover`:** Subtle gradient shift (`@button-hover-*`) and border upgrade to `@border-strong`.
   - **`:active`:** Depressed solid fill (`@button-active-bg`), `BOX_FLAG_INSET_RIM` (`@entry-inset-shadow`), bottom `@catch-light` (drop shadow collapses).
2. **Recessed Wells & Troughs** (`text-field`, `search-field`, `spin-button`, `switch` off, `slider` track, `progress-bar` track, `.tab-bar`):
   - `@view-bg` (entries) or `@trough-bg` (troughs), `BOX_FLAG_INSET_RIM` (`@entry-inset-shadow`), `@border-subtle`, and outer bottom `@catch-light`.
   - Filled track segments (`switch` on, `slider` fill, `progress-bar` fill) use `eff_acc500 → eff_acc700` vertical gradient + `@fill-highlight`.
3. **Selection Accent Highlight** (`list-box > box:checked`, `mode-buttons` active segment, `.linked > button:checked`, `.badge`):
   - `@accent-bg` fill, `@accent-text` ink, `1pt @accent-border` — softening to `@hover-tint` + `@text-backdrop` + `@border-subtle` on `:backdrop`.
4. **Disabled (`:disabled`):**
   - Uniform `opacity: 0.45`, `shadow: none`, `cursor: default` across every control (`button`, `back-button`, `mode-buttons`, `switch`, `check-box`, `radio-button`, `text-field`, `search-field`, `slider`, `progress-bar`, `spin-button`, `list-box > box`, `.tab`).
5. **Unfocused Window (`:backdrop`):**
   - Header bar softens to `@header-backdrop-bg` (`inner-highlight: none; shadow: none`), header controls dim to `opacity: 0.65; shadow: none`, and ALL accent indicators (`suggested`, `destructive`, `switch`, `check-box`, `radio-button`, `slider`, `progress-bar`, `mode-buttons`, `text-field` caret/selection) desaturate cleanly via `color.dim_for_backdrop` or neutral chrome.
6. **Keyboard Focus (`:focus`):**
   - Uniform 2pt inset focus ring in `@accent-focus` drawn via `paint_focus_ring` (including modal dialog & FileChooser inputs).

---

## 6. Window Chrome & Emerald Shell Ownership

| Layer | Component | Owns |
| :--- | :--- | :--- |
| **Compositor** | **Porygon** | Window rounded clip (`6pt` floating, `0pt` maximized/tiled), `backdrop-filter` blur pyramid evaluated **before** elevation shadow so shadows never bleed into blurred glass, Yosemite-calibrated focus-interpolated two-layer window elevation shadow (`SHADOW_MARGIN_PT = 48`), `1px` outer hairline border on opaque windows (`0x5C000000` + `0x0CB0B0B0` inner rim Dark; `0x42000000 → 0x58000000` Light; omitted on `FLAG_BACKDROP_BLUR` glass surfaces). |
| **Client Chrome** | **Milotic** | Client-side `<header-bar>` (`44pt` default / `38pt` `.compact` / `.flat`), traffic-light window controls (`#FF5F57`, `#FEBC2E`, `#28C840`, respecting user layout preference), `:backdrop` dimming, all in-window widgets & overlays. |
| **Top Panel** | **Wingull** | `28pt` dynamic transparent-scrim → solid-black top bar, `13pt` Inter SemiBold labels, `10pt` popover shell panels sharing canonical `css.hydro` Light/Dark palette, `44×24pt` switches, and unified hover tints. |
| **Dock** | **Pelipper** | `14pt` floating frosted-glass capsule, `6pt` tooltips, `6pt` context menus, running dots, intellihide. |

---

## 7. Motion Timings (`user/lib/milotic/types.hydro`)

All transitions respect `reduce_motion` (instant snap to final state) and settle strictly to **0% idle CPU**.

| Transition | Duration |
| :--- | :--- |
| Theme / Accent 12-bit linear morph | `160 ms` |
| `<switch>` knob & track slide | `110 ms` |
| Tooltip hover-intent delay / warm handoff | `260 ms` / `220 ms` |
| Tooltip fade in / out | `100 ms` / `80 ms` |
| Context / dropdown menu open / close | `105 ms` / `80 ms` |
| Anchored `<popover>` open / close | `115 ms` / `85 ms` |
| Modal dialog / FileChooser / Toast open / close | `120 ms` / `90–95 ms` |
| Scrollbar active hold / settle fade | `650 ms` / `220 ms` |

---

## 8. Shared `system.css` Component & Utility Classes

Apps must reuse built-in `system.css` primitives before adding local CSS:
- **Layout helpers:** `.row`, `.col`, `.spaced` (`12pt`), `.tight` (`6pt`), `.padded` (`12pt`), `.content-area` (`18pt` pad, `12pt` gap, `grow: 1`), `.between`, `.grow-col`, `.wrap-row`, `.wrap-text`.
- **Surfaces:** `.view`, `.card`, `.sidebar`, `.separator`, `.placeholder`.
- **Buttons:** `button`, `button.flat`, `button.suggested`, `button.destructive`, `button.icon-btn` (`28×28pt`), `.linked` (supports `:checked`), `<back-button>`, `<mode-buttons>`.
- **Navigation & Feedback:** `.tab-bar` / `.tab` / `.tab.active`, `.info-bar` (`.info`, `.success`, `.warning`, `.error`, `.question`), `.badge` (`.neutral`, `.success`, `.warning`, `.destructive`), `.keycap`, `.toast`.

---

## 9. Interaction Ergonomics & Executable HIG Contracts (VAPOR-Enforced)

Ruby's HIG rules are not advisory prose — they are **executable interaction contracts** continuously perturbed and proven by **`make test-vapor-hig`** (`tools/vapor/vapor_hig.hydro`) across focus changes, pointer movement, display reconfiguration, process termination, and input timing:

### 9.1 Architectural Interaction Rules
- **Activation-Only Click-Through by Default:** Clicking an unfocused window activates it without firing interior controls (`POINTER_FLAG_ACTIVATING`). Window chrome (`<header-bar>` drag, traffic lights) and explicitly designated safe controls (`first-click="true"` / `WFLAG_FIRST_CLICK`) may accept the activating click. Destructive controls (`.destructive` / `.destructive-action`) **never** accept an activating click.
- **Window-Scoped Sheets vs. App/System Alerts:** Window/document-scoped decisions (`DIALOG_SCOPE_WINDOW`, including `OverlayFileChooser`) present as **titlebar-attached sheets** flush below `<header-bar>` (`0pt` top / `8pt` bottom radius, un-scrimmed header bar). Application-wide (`DIALOG_SCOPE_APP`) and system-wide (`DIALOG_SCOPE_SYSTEM`) alerts remain distinct centered dialogs.
- **Spatial Memory by `(app_id, window_role)`:** Porygon remembers window geometry independently per `(app_id, window_role)` (distinguishing main windows, documents, utility/inspector panels, and dialogs) and clamps every restored or post-hotplug window to intersect the accessible work area.
- **Centralized Editing in Milotic:** Undo/Redo (`Ctrl+Z` / `Ctrl+Shift+Z`), word-boundary double-click, triple-click Select All, `Alt`/`Ctrl + Left/Right` word navigation, clipboard actions, and `ListBox`/`FileChooser` arrow + type-ahead navigation live centrally in `user/lib/milotic/` so every application inherits mature editing automatically.

### 9.2 The 7 Executable HIG Contracts (VAPOR Invariants)
| ID | Contract | Enforcement Point |
| :--- | :--- | :--- |
| **C1** | **An activating click cannot invoke a destructive command** (and non-opted-in interior controls absorb activation). | `porygon/input.asm` (`POINTER_FLAG_ACTIVATING`) + `milotic.hydro` (`on_pointer_down_ex`) |
| **C2** | **An unmodified `Enter` cannot implicitly confirm a destructive dialog** (`Cancel` is default focus when `destructive != 0`). | `milotic.hydro` (`OverlayDialog` key handler) |
| **C3** | **A canceled pointer gesture cannot mutate application state** (drag-off release, `POINTER_CANCEL`, or `Esc` during drag). | `milotic.hydro` (`on_pointer_up` / `on_pointer_cancel`) + `wingull_core.hydro` |
| **C4** | **Disabled menu items cannot dispatch commands** (pointer click, keyboard `Enter`, or shortcut). | `milotic.hydro` (`OverlayMenu`) + `wingull_core.hydro` |
| **C5** | **Restored and post-reconfiguration windows must intersect the accessible work area** (`y >= work_y`, reachable header strip). | `porygon/state.asm` & `porygon/porygon.asm` (`clamp_window_to_work_area`) |
| **C6** | **Modal input cannot leak into the underlying window** (pointer, wheel, and keyboard trapped while modal dialog/sheet/chooser active). | `porygon/input.asm` + `milotic.hydro` |
| **C7** | **Keyboard navigation (`Esc`) must always permit escaping transient UI** (menus, popovers, dialogs, sheets, file choosers, tooltips, active drags). | `porygon/input.asm` + `milotic.hydro` + `wingull_core.hydro` |

---

## 10. Agent & App Compliance Checklist

Before merging any UI change across Ruby, Emerald, Milotic, or any `.app`:
1. **Inherit `system.css` first.** Do not override `window`, `header-bar`, `.sidebar`, or `.card` chrome unless a design spec explicitly requires semantic translucency.
2. **Zero hardcoded Light/Dark hex colors** and zero manual `.dark` class toggles for standard surfaces, borders, text, or status pills — use `@color` tokens so 160 ms morphing and all 8 Aqua accents work automatically.
3. **Stick to the ladders:** `28pt` controls, `44pt` (`38pt` `.compact`) header bars, `3/4/6/8/pill` radii, `24/18/15/13/11pt` Inter + `12pt` Mono, `6pt`/`12pt` spacing.
4. **Verify in `Showcase.app` & VAPOR:** Every built-in widget, token, and state must have a clean specimen in `user/apps/showcase/` (verified in Light & Dark Mode) and pass `make test-milotic` + `make test-vapor-hig`.
