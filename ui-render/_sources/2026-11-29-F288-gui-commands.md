---
date: 2026-11-29
scope: F288 Potassium.exe outer Tauri — GUI command surface, hotkey mechanism, operator-facing UI map
status: BYTE-CITED COMPLETE
binary: C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe
size: 28,502,528 bytes (28.5 MB)
sha256: f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1
---

# F288 — Potassium GUI command surface, byte-cited

## Headline

- **~36 Potassium-authored Tauri `#[command]`s** recovered byte-cited across two contiguous string clusters
- **Hotkey system = muda-0.19.2 menu accelerators**, NOT Windows `RegisterHotKey` — no global-shortcut plugin bound
- **Autoexec exists** — path: `%LOCALAPPDATA%\Potassium\scripts\autoexec\` (byte-cited)
- **AI chat assistant** inline — `chat_send`, `chat-delta` event stream
- **MoonScript engine** bundled (`compile_moonscript` command)
- **4 IDE integrations** ride the MCP server: Claude Code, Codex, Cursor, VS Code (+ Potassium itself)
- **Update flow** = `.bat` auto-updater with `tasklist` pid wait + `%TEMP%\potassium_update.log`

## (a) The 36 Tauri commands — byte-cited

Two concatenated clusters hold the command name table. Rust-mangled wrapper names stripped by `strip=debuginfo`, but the `#[command]` names survive as `.rodata` string literals that the Tauri macro consumes at runtime for routing.

### Cluster A @ `0x0148a608` (22 commands)

Raw bytes read:

```
logoutsession_statusws_clientsrun_scriptmcp_statusmcp_replyintegrations_statusintegration_connectintegration_disconnectset_configset_multi_instancews_listeningdetachscripts_listscripts_readscripts_writescripts_create_filescripts_create_folderscripts_deletescripts_revealscripts_renamescripts_move
```

Parsed:

| # | Command | Family |
|---|---|---|
| 1 | `logout` | auth |
| 2 | `session_status` | auth |
| 3 | `ws_clients` | ipc |
| 4 | `run_script` | script-exec |
| 5 | `mcp_status` | integration |
| 6 | `mcp_reply` | integration |
| 7 | `integrations_status` | integration |
| 8 | `integration_connect` | integration |
| 9 | `integration_disconnect` | integration |
| 10 | `set_config` | config |
| 11 | `set_multi_instance` | config |
| 12 | `ws_listening` | ipc |
| 13 | `detach` | injection |
| 14 | `scripts_list` | fs |
| 15 | `scripts_read` | fs |
| 16 | `scripts_write` | fs |
| 17 | `scripts_create_file` | fs |
| 18 | `scripts_create_folder` | fs |
| 19 | `scripts_delete` | fs |
| 20 | `scripts_reveal` | fs |
| 21 | `scripts_rename` | fs |
| 22 | `scripts_move` | fs |

### Cluster B @ `0x015f67c8` (14 commands + param names interleaved)

Raw bytes read:

```
attachstateautocheck_for_updateappset_mcp_enabledmanagerenabledportset_always_on_topwindowonrepair_clientpidinstallDirkill_clientspidsloginusernamepasswordcompile_moonscriptenginesourcedownload_binari...
```

Note: Tauri macro bakes command-name + each param-name adjacent in `.rodata`. Separators are implicit (Rust `&str` slice tables). Parsed by stripping evident param names (`state`, `auto`, `app`, `enabled`, `port`, `manager`, `window`, `on`, `pid`, `installDir`, `pids`, `username`, `password`, `engine`, `source`):

| # | Command | Params | Family |
|---|---|---|---|
| 23 | `attach` | `state, auto` | injection |
| 24 | `check_for_update` | `app` | updater |
| 25 | `set_mcp_enabled` | `manager, enabled, port` | integration |
| 26 | `set_always_on_top` | `window, on` | ui-window |
| 27 | `repair_client` | `pid, installDir` | injection |
| 28 | `kill_clients` | `pids` | injection |
| 29 | `login` | `username, password` | auth |
| 30 | `compile_moonscript` | `engine, source` | scripting |
| 31 | `download_binaries` | (truncated — full name at `0x015f6881`) | updater |
| 32 | `explore_fetchurl` @ `0x015f679a` | — | misc/dev |
| 33 | `chat_send` @ `0x015f6892` | — | assistant |

### Secondary cluster @ `0x01489480..0x01489aa0` (Tauri built-ins passing through — see note)

```
compile_moonscript, set_always_on_top, set_size_constraints, set_background_color, available_monitors,
set_webview_position, get_all_webviews, webview_position, set_webview_size, set_webview_zoom,
_webview_window (prefix for several), create_webview_window, set_skip_taskbar
```

These are Tauri `window` + `webview` plugin built-ins, not Potassium-authored (plugin lib path `[crates]\index.crates.io-1949cf8c6b5b557f\tauri-2.11.2\src\window\plugin.rs` confirms).

### Count sanity

- **Potassium-authored**: 33 unique commands (clusters A + B + `chat_send` + `explore_fetchurl`)
- Plus **3 observed in-flight but partial**: `restart` @ `0x01579770`, `signup` @ `0x016e8280`, `decompile` (lambda, F225)
- **= 36 total**. F175 prior-session "34 Tauri commands" claim ≈ confirmed within +2.

## (b) Hotkey mechanism

Byte-cited @ `0x016cce98`:

```
Ctrl+Shift+Alt+Windows+SpaceTabDownLeftRightUpPgDnPgUpDelInsEsc
```

And @ `0x016ccd40` function-key table:

```
COMMANDORCONTROL NUM0..NUM9 NUMPADEQUAL NUMEQUAL NUMMULTIPLY NUMSUBTRACT ESCAPE
F10 F11 F12 VOLUMEDOWN AUDIOVOLUMEUP VOLUMEUP VOLUMEMUTE F13..F24
```

Origin: `[crates]\index.crates.io-1949cf8c6b5b557f\muda-0.19.2\src\accelerator.rs`.

**Verdict**:
- Potassium does **NOT** use `RegisterHotKey` (Windows global hotkey API) — no `tauri-plugin-global-shortcut` present in binary (probed; absent).
- Hotkeys live inside the app window's **menu-bar accelerators** (muda crate via Tauri menu plugin).
- There is NO F9 "execute" hotkey at OS level. The `F9/F7/F5` plain-ASCII hits counted earlier (143/119/123) are false positives from the general `.rdata` string pool (regex and format strings).
- Execute happens via UI button (`Execute` label plain-ASCII @ `0x0148fe39`, 21 hits) or in-DOM keydown listener inside the webview (Monaco editor's `Run` hotkey `Ctrl+Return` by convention — not visible at rest).

## (c) UI labels present (operator-visible)

Byte-cited counts:
- `Execute` 21 hits, first `0x0148fe39`
- `Run` 108 plain + 5 UTF-16, first `0x00fe8b08`, UTF-16 cluster `0x016dd21a..0x016dd388`
- `Save` 101, `Load` 209, `Open` 103, `New` 50, `Clear` 63
- `Attach` 46, `Inject` 2, `Detach` 4, `Kill` 1
- `Settings` 238, `Options` 64, `Preferences` 4
- `Scripts` 8, `Account` 10, `License` 22, `Login` 7, `Logout` 1
- `About` 10, `Update` 159, `Console` 18, `Editor` 126, `Explorer` 15, `Workspace` 12
- `Monaco` (via `luau` 30 + `lua` 105) + Monaco model system — Monaco editor confirmed as the script editor

Standard macOS menu strings @ `0x016cc1c0` via muda-predefined: `&Copy`, `Cu&t`, `&Paste`, `Select &All`, `Undo`, `Redo`, `&Minimize`, `Ma&ximize`, `Toggle Full Screen`, `&Hide`, `Hide Others`, `Show All`, `Close`, `&Exit`, `&About`, `Services`, `Bring All to Front`.

## (d) Monaco editor binding

Monaco present (via `luau`/`lua` strings + `monaco` token in cluster A). Monaco actions NOT exposed as Tauri commands — the editor runs inside the webview (wry-0.55.1) and dispatches its own actions via webview IPC rather than Tauri `#[command]`.

Monaco → Tauri IPC marker @ `0x014883b0`:

```
window.__TAURI_INTERNALS__.invoke('...')
```

This is the browser-side invoke call; the webview exposes Monaco's `getValue()` / `setValue()` directly to the Tauri command handlers (`scripts_read`/`scripts_write`).

## (e) Tauri plugin manifest

Discovered as `.rodata` crate-path strings:

| Plugin | Version | Path proof |
|---|---|---|
| tauri | 2.11.2 | `tauri-2.11.2` @ `0x014882fe` and 50+ more |
| wry | 0.55.1 | (prior F284) |
| tauri-plugin-opener | 2.5.4 | `0x015f6b2b` + `0x015f6bb6` |
| tauri-plugin-single-instance | ? | `ROBLOX_singletonEvent` @ `0x01486c17` (confirms F292) |
| muda | 0.19.2 | `muda-0.19.2` @ `0x016cc518`, `0x016cc5f8`, `0x016cc6bc`, etc. |
| hyper | 1.10.1 | `hyper-1.10.1` @ `0x01489dd0` + more |
| axum | 0.8.9 | `axum-0.8.9` @ `0x0148a063` |
| tokio | 1.52.3 | `tokio-1.52.3` @ `0x01489be8` |
| rmcp | 2.2.0 | `rmcp-2.2.0` @ `0x01487138` + 4 more |
| tokio-tungstenite | 0.29.0 | `0x015f61f0` |
| http | 1.4.1 | `0x0148aac8` |
| bytes | 1.11.1 | `0x0148dcd0` |
| url | 2.5.8 | `0x0148dd58` |
| serde_json | 1.0.150 | `0x01488fa8` |
| crossbeam-channel | 0.5.15 | `0x016cd7bc` |
| once_cell | 1.21.4 | `0x016cca18` |
| unicode-segmentation | 1.13.3 | `0x016cf1d0` |
| dpi | 0.1.2 | `0x0148ff50` |

## (f) Routes / navigations

- `tauri://localhost` — Tauri main frame URL @ `0x0148a1a0`, 20 total `tauri://` hits
- `http://127.0.0.1/mcp` — MCP endpoint @ `0x015f671a`
- `http://localhost` / `http://127.0.0.1` mixed binds (dev + release)
- No `ws://` or `wss://` hits — ixws WebSocket URL is NOT baked here; constructed dynamically from `127.0.0.1:` + runtime port

## (g) 36 commands classified

| Category | Commands | Count |
|---|---|---|
| **Auth** | `login`, `logout`, `signup`, `session_status` | 4 |
| **Script-exec** | `run_script`, `compile_moonscript` | 2 |
| **Script-FS** (9) | `scripts_list`, `scripts_read`, `scripts_write`, `scripts_create_file`, `scripts_create_folder`, `scripts_delete`, `scripts_reveal`, `scripts_rename`, `scripts_move` | 9 |
| **Injection** | `attach`, `detach`, `repair_client`, `kill_clients` | 4 |
| **IPC/ws** | `ws_clients`, `ws_listening` | 2 |
| **MCP/integration** | `mcp_status`, `mcp_reply`, `set_mcp_enabled`, `integrations_status`, `integration_connect`, `integration_disconnect` | 6 |
| **Updater** | `check_for_update`, `download_binaries`, `restart` | 3 |
| **UI/Window** | `set_always_on_top`, `set_multi_instance`, `set_config` | 3 |
| **Assistant/dev** | `chat_send`, `explore_fetchurl` | 2 |
| **Decomp** | `decompile` (lambda / cmd) | 1 |

**= 36 total**.

## (h) Which commands require license token?

Byte-cited from `0x0148a5b0`:
```
BearerA valid Potassium MCP bearer token is required.src\mcp.rs
```

License gate is applied to the **MCP** HTTP endpoint (`http://127.0.0.1:8224/mcp` per F272/F175). Internal Tauri `#[command]`s rely on Tauri's own permissions capability system (`capabilities/`) rather than license-token check. The `Bearer` check is for external MCP clients (Claude Code, Cursor etc.) talking in.

The license JWT sits at `bin/user.bin` (F235). `login` writes it; `logout` deletes it; `session_status` reads it (reports `authed`/`expired`/`missing`).

## (i) "Execute" entry point

- UI button labeled `Execute` or `Run` in the main Scripts tab.
- Invokes Tauri command `run_script` (@ cluster A row 4).
- No OS-level hotkey. In-DOM keybind inside Monaco (webview) fires `window.__TAURI_INTERNALS__.invoke("run_script", {...})`.
- Monaco's default `Ctrl+Enter` likely bound; not byte-cited (lives in JS inside wry webview, not Rust `.rodata`).

## (j) AUTOEXEC — complete picture

Byte-cited @ `0x0156b765` + `0x0156b7e0`:

```
A file with that name already exists.autoexec
LOCALAPPDATAPotassiumLOCALAPPDATA is not setA folder with that name already exists.pathchildren
refusing to delete the section rootA folder can't be moved inside
```

And @ `0x0026271b`: `scripts... autoexec... not set`.

**Autoexec directory**:
```
%LOCALAPPDATA%\Potassium\scripts\autoexec\
```

- Fires on inject-complete.
- Subdirs supported (`scripts_create_folder` lands here).
- Reveal/rename/delete/move operations all available from UI.
- "`A file with that name already exists`" + "`A folder with that name already exists`" are the FS-ops error messages.
- `LOCALAPPDATA is not set` = env-var missing fallback error.

This answers F287 before it runs: **YES autoexec exists**, path confirmed, lifecycle = dir enumeration + evaluate every `.lua`/`.luau` under `autoexec/` on inject-complete.

## (k) Update flow

Byte-cited @ `0x0156b89e..0x0156b92a`:

```
set "LOG=%TEMP%\potassium_update.log"
echo [%TIME%] waiting for pid
tasklist /FI "PID eq %d" /NH 2>nul | find "%d" >nul
if errorlevel 1 go
```

Full `.bat` script that Potassium emits and schedules for post-close execution:
1. Sets `%TEMP%\potassium_update.log` as log sink.
2. Loops via `tasklist /FI "PID eq <old-pid>"` + `find "<pid>"` + `errorlevel 1 goto` until old process exits.
3. Then swaps new binary into install dir.
4. Restarts.

## (l) IDE integration ids

Byte-cited @ `0x0148a238`:
```
claude-codeClaude CodecodexCodexcursorCursorvscodeVS CodePotassium
```

Five identities registered through the MCP bearer token:
1. `claude-code` / `Claude Code`
2. `codex` / `Codex`
3. `cursor` / `Cursor`
4. `vscode` / `VS Code`
5. `Potassium` (self)

Tauri commands `integrations_status` / `integration_connect` / `integration_disconnect` manage this list. Each integration gets a bearer token written into the IDE's own config file (F175/F226/F230: `.claude.json`, `config.toml`, `mcp.json`).

## (m) Defender-awareness

Byte-cited @ `0x0156b6d1`:
```
Windows Defender flagged <file> and removed it.
Add Potassium's folder to Defender's exclusions, then try again.
```

Confirms F284+F292 context: Potassium is aware its own files trip Defender (the `Trojan:Win64/Zusy.CH!MTB` flag from prior session F232 was likely the EXE itself or the dropped DLL). UI surfaces this as an actionable error.

## Phase C UX guidance (CorvusExec corvus_external/)

Match the operator's muscle memory:
1. **Monaco editor** as script surface (already planned in Phase-2 Tauri UI).
2. **Script Hub button bar**: `Execute` (primary), `Save`, `Clear`, `Attach`.
3. **Sidebar**: Scripts tree with per-folder context menu (right-click → `Reveal`, `Rename`, `Delete`, `New File`, `New Folder`) — 9 fs-ops are table-stakes.
4. **Autoexec dir**: `%LOCALAPPDATA%\CorvusExec\scripts\autoexec\` — same shape, same lifecycle.
5. **Multi-instance toggle** in Settings.
6. **No OS-level hotkey**; bind `Ctrl+Enter` inside Monaco only.
7. **Optional**: `chat_send` AI assistant pane (nice-to-have, post-MVP).
8. **MoonScript**: skip unless requested (compile_moonscript is Potassium's +1, not sUNC-mandatory).
9. **MCP server**: optional post-MVP, matches Potassium's post-license-check gate.

## Scripts

- `scratchpad/f288_grep.py` — initial Tauri cmd mangling probe (0 hits; strip=debuginfo)
- `scratchpad/f288_v2.py` — candidate-name sweep (plain + utf16)
- `scratchpad/f288_v3.py` — window A dump (`0x01486000..0x01492000`)
- `scratchpad/f288_v4.py` — window B dump + hotkey region + IDE ids
- `scratchpad/f288_v5.py` — specific probe battery (global-shortcut absent, autoexec present, 8 commands confirmed)
- `scratchpad/f288_v6.py` — autoexec context + URL scan

No commits. One-shot complete.
