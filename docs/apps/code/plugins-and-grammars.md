# Code — Themes, Language Grammars & Lua Plugin Architecture

This document defines the clean, extensible customization formats supported by Ruby's native `Code.app` (`user/apps/code/`):

1. **TOML Color Themes** (with automatic HeaderBar & window chrome synchronization)
2. **Ruby Grammar Format (`grammar = 1`)** — our clean, declarative, multi-line-aware TOML grammar format (including `[intel]` code-intelligence rules)
3. **TextMate Grammar Support (`.tmLanguage.json`)** — compiled into the same unified grammar IR
4. **Sandboxed Lua 5.5 Plugins** — powered by Kahlua with strict instruction fuel metering (including `code.intel.*` language providers)
5. **Declarative `[open_with]` File & Folder Registration** — discovered automatically by `Files.app`
6. **Zero-Network Code Intelligence (`intel.hydro`)** — linting, formatting, autocomplete, codebase-wide intellisense, and token-accurate rename refactoring without JSON-RPC or external language server daemons

---

## 1. TOML Color Themes

**Locations:**
- Bundled defaults (18 curated Light & Dark themes): `/Applications/Code.app/themes/*.toml`
- User custom themes & overrides (matched by `id`): `/Settings/Code/themes/*.toml`
- Persisted selection & editor preferences: `/Settings/Code/settings.toml`

**HeaderBar & Chrome Synchronization:**
Every theme drives the **entire window chrome** — HeaderBar gradient (`header_top`, `header_bottom`, `header_border`, `header_fg`, `header_muted`), TabBar, Project Sidebar, StatusBar, Popovers, and Welcome canvas — not just the code viewport. Unfocused windows flatten the HeaderBar softly in 12-bit linear light while staying in the theme's exact color family.

**Minimal Theme Example** (omitted `[chrome]` and editor fields derive harmonically from `editor.bg` and `editor.fg`):
```toml
id = "cobalt"
name = "Cobalt"
appearance = "dark"          # optional; auto-detected from editor.bg luminance if omitted

[editor]
bg = "#193549"
fg = "#FFFFFF"

[syntax]
comment = "#0088FF"
keyword = "#FF9D00"
string = "#3AD900"
number = "#FF628C"
type = "#80FFBB"
function = "#FFC600"
operator = "#FF9D00"
tag = "#9EFFFF"
property = "#FFEE80"
error = "#FF2600"
```

**Full Optional `[chrome]` Table:**
`header_top`, `header_bottom`, `header_border`, `header_fg`, `header_muted`, `sidebar_bg`, `sidebar_border`, `tab_bar_bg`, `status_bg`, `popover_bg`. All colors accept CSS-order `#RGB`, `#RRGGBB`, or `#RRGGBBAA`.

---

## 2. Ruby Grammar Format (`grammar = 1`)

**Locations:**
- Bundled grammars: `/Applications/Code.app/grammars/*.toml`
- User grammars: `/Settings/Code/grammars/*.toml`

Designed to replace unreadable PList/XML and sprawling escaped regex soups with a flat, human-readable TOML file that compiles into an O(1) hashed keyword table + bounded bytecode regex VM with full **per-line multi-line state tracking** (block comments, multi-line strings, and `begin`/`end` spans):

```toml
grammar = 1
id = "rust"
name = "Rust"
extensions = [".rs"]
filenames = ["Cargo.toml"]
case_sensitive = true

[comments]
line = ["//"]
block_open = ["/*"]
block_close = ["*/"]

[[strings]]
open = "\""
close = "\""
escape = "\\"
multiline = false

[identifiers]
extra = "_"
call = "function"            # highlight identifier before '(' as function
method_prefix = ""           # optional e.g. ":" for Lua methods

[numbers]
enabled = true
hex = true
binary = true
octal = true
float = true
underscores = true
suffixes = true

[words]
keyword = ["fn", "let", "mut", "pub", "struct", "enum", "impl", "match", "if", "else", "return"]
type = ["u8", "u32", "u64", "usize", "bool", "str", "String", "Option", "Result"]
constant = ["true", "false", "Some", "None", "Ok", "Err"]
function = []
property = []
operator = []
tag = []

[[rules]]
match = "#!?\\[[^\\]]*\\]"
token = "property"
```

The `[comments]` metadata also powers `Ctrl+/` (**Toggle Comment**) automatically for every loaded grammar.

---

## 3. TextMate Grammar Support (`.tmLanguage.json`)

Drop any standard TextMate `.tmLanguage.json` file into `/Settings/Code/grammars/` (or bundled in `/Applications/Code.app/grammars/`, e.g. `json.tmLanguage.json`).

- Parsed via `std/json.asm` and compiled into the exact same unified `GrammarDef` IR.
- Resolves `repository` `#include` chains with cycle & max-depth (`12`) protection.
- Supports `match`, `begin`/`end` multi-line spans, character classes `[...]` / `[^...]`, shorthands `\d \w \s \b`, anchors `^ $`, groups `(?:...)`, alternation `|`, quantifiers `* + ? {n,m}` (greedy & lazy), `(?i)` flags, and lookaheads `(?=...)` / `(?!...)`.
- **ReDoS-proof:** the iterative bytecode VM enforces a hard `4096`-step ceiling per match attempt and zero recursion.
- Standard TextMate scopes (`comment.*`, `string.*`, `keyword.*`, `storage.*`, `constant.*`, `entity.name.*`, `support.*`, `variable.other.property.*`, `invalid.*`) map cleanly to Code's 10 semantic token roles.

---

## 4. Lua 5.5 Plugin API (Kahlua Sandbox)

**Locations:**
- Bundled plugins: `/Applications/Code.app/plugins/*.lua` (ships `word-count.lua`)
- User plugins: `/Settings/Code/plugins/*.lua`
- Invoke commands via **`Ctrl+P`** or **Settings → Plugin Commands…** (includes **Reload Lua Plugins**).

**Isolation Invariants:**
- Runs in a dedicated 512 KiB heap VmObj with zero raw syscall or filesystem access.
- Strict instruction fuel metering (`1,000,000` init / `250,000` per hook or command): runaway or infinite-loop scripts abort cleanly with `KAHLUA_ERR_FUEL` without ever freezing the editor.

**`code` API Reference:**
- `code.version()` → `"0.2.0"`
- `code.status(message)` → updates the StatusBar message
- `code.theme()` / `code.set_theme(name_or_id)` / `code.themes()` → inspect or switch active theme live
- `code.register_command(id, title, fn)` → registers a command in the Plugin Commands palette (`Ctrl+P`)
- `code.on(event, fn)` → subscribes to `"buffer_open"`, `"buffer_save"`, `"buffer_change"`, `"theme_change"`, `"language_change"`, `"folder_open"`
- `code.register_theme_toml(toml_str)` / `code.register_grammar_toml(toml_str)` / `code.register_textmate_json(json_str)` → live extensibility
- `code.buffer.text()`, `set_text(s)`, `insert(s)`, `line(n)`, `line_count()`, `path()`, `language()`, `set_language(id)`, `cursor()` → `(line, col)`, `set_cursor(line, col)`, `selection()`

---

## 5. Project Folders, New Empty Windows & Files Integration

- **Open Folder / Project (`Ctrl+Shift+O`, Welcome → Open Folder, or Sidebar header button):** mounts any directory as the active project with directories-first expandable tree navigation.
- **New Empty Window (`Ctrl+Shift+N`, Settings → New Window, or `--new-window` launch arg):** spawns an isolated Code window with 0 tabs open and no active project loaded.
- **Declarative `"Open with Code"` in `Files.app`:** declared in `user/apps/code/app.toml` under `[open_with]` (`folders = true`, `bundles = true`, `any_text_file = true`, `extensions`, `filenames`) and automatically discovered by `Files.app` for item context menus, folder background context menus, and the Miller inspector.

---

## 6. Zero-Network Code Intelligence (`intel.hydro`)

Code ships a reusable, OS-agnostic, caller-arena-backed code intelligence engine (`user/apps/code/intel.hydro`) that delivers LSP-grade tooling with **zero networking, zero JSON-RPC, and zero external language server processes**:

- **Caller-Owned Arena Scaling:** `WorkspaceIndex` proportionally partitions any caller-provided arena (2 MiB RW `VmObj` in `Code.app`) across documents, symbols, hash buckets, references, and separate compactable string pools. FNV-1a 64-bit content hashing skips unchanged files in O(1), and automatic in-place tombstone + string-pool compaction keeps long editing sessions zero-leak.
- **Tokenizer-Driven Accuracy:** Symbol extraction, linting, formatting, and renaming walk `grammar.tokenize_line` spans (with multi-line comment/string state propagation), so comments and string literals never produce false positives or corrupted refactors.
- **Declarative `[intel]` Grammar Extension:** Any Ruby TOML grammar can unlock language-aware indexing and formatting with zero engine code changes:

```toml
[intel]
block = "braces"             # "braces" | "end" | "indent" | "none"
func = ["fn"]
type = ["struct", "enum", "trait", "type", "impl", "mod"]
var = ["let", "const", "static"]
import = ["use", "extern"]
indent_open = []             # for block = "end" (e.g. Lua/Hydro/Kyogre)
indent_close = []
indent_mid = []              # e.g. ["else", "elseif"]
```

- **Built-in Capabilities & Shortcuts:**
  - **`Ctrl+Space` — Autocomplete:** Ranked multi-source completions (current-file symbols, workspace symbols, grammar keywords/types) with kind badges and live signatures.
  - **`F12` — Go to Definition:** Instant same-file and cross-file jump across all open tabs and indexed project folders (including nested subdirectories).
  - **`Shift+F12` — Find All References:** Lists every real code reference across the workspace and jumps on click.
  - **`Ctrl+Shift+M` — Workspace Symbols:** Fuzzy/prefix jump to any function, type, constant, label, or TOML section in the project.
  - **`F2` — Rename Symbol:** Token-accurate refactoring across all open tabs (with atomic undo) and indexed non-open project files (atomic GFS writes + immediate re-index), strictly ignoring comments and strings.
  - **`F8` / `Shift+F8` & StatusBar Diagnostics Pill — Real-Time Linting:** Inline gutter dots, underlines, and diagnostics list covering mismatched/unclosed brackets, unclosed quotes/block comments, plus native `std/toml.asm` and `std/json.asm` syntax validation.
  - **`Alt+Shift+F` — Format Document:** Brace-style and `end`-keyword structural re-indentation with trailing-whitespace cleanup, preserving multi-line strings and block comments verbatim.

- **Lua Intelligence Provider API (`code.intel.*`):**
  Plugins can register custom language-specific (or `"*"` wildcard) providers inside the fuel-metered Kahlua sandbox:
  - `code.intel.register_linter(lang_id, fn)` — runs after built-in lint; emit diagnostics via `code.intel.add_diagnostic(line, col, severity, message)` (`"error"` | `"warning"` | `"info"`).
  - `code.intel.register_completer(lang_id, fn)` — appends custom completion items via `code.intel.add_completion(label, kind, detail)` (`"func"` | `"type"` | `"var"` | `"const"` | `"keyword"`).
  - `code.intel.register_formatter(lang_id, fn)` — overrides built-in formatting for `lang_id` by mutating `code.buffer.set_text(...)`.
  - `code.intel.symbols(prefix)` — queries live indexed workspace symbol names matching `prefix`.
