---
date: 2026-11-30
subject: Potassium.exe outer launcher — Tauri 2.11.2 + WebView2 + Monaco + rmcp MCP server
binary: C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe
size: 28,502,528 bytes (28.5 MB)
sha256: f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1
imphash: f74d89b5b630e867387f7f9e4c5b1454
sources: F87 (negative in DLL), F175, F230, F234, F288
dmca: 17 USC § 1201(f) interop research on owner-licensed Potassium install
status: COMPLETE
---

# Potassium.exe outer launcher — merged subject doc

## 0. Headline

The Potassium launcher is a **Tauri 2.11.2 + wry 0.55.1 + webview2-com 0.38.2 Rust desktop app** — NOT headless, NOT pipe-only, NOT a C++ shell. It owns its UI window, runs `index.html` from an embedded WebView2 instance, bundles **Monaco 0.24.0** as the script editor, hosts a bearer-token-authenticated **rmcp 2.2.0 streamable-HTTP MCP server** for external AI client automation (Claude Code / Cursor / Codex / VS Code), serves 36 Potassium-authored Tauri `#[command]`s (clusters A + B), and spawns Roblox + injects `Potassium.dll` via a separate dynamically-dropped Injector helper binary — never WriteProcessMemory, VirtualAllocEx, or CreateRemoteThread directly from the launcher.

WebView2 is **absent from Potassium.dll** (F87 confirmed zero references across every encoding) — WebView2 lives only in the outer launcher process. Volcano's WebView2-sideload injection vector does not apply here.

## 1. Install layout (byte-cited directory walk)

Live install dir (F230 correction of stale CLAUDE.md pointer): `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\` (with " (1)" suffix).

Stale pointer: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\` — contains only `Potassium.exe.WebView2` UserData folder, no exe at rest. Prior forks that cited the CorvusExec-prefixed path were reading from a stale pointer.

Actual layout (F175 §1, F230):

```
C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\
├── Potassium.exe              (28.5 MB — Tauri launcher, THIS doc's binary)
├── WebView2Loader.dll         (159 KB — sits beside .exe, LoadLibrary'd at runtime)
├── msvcp140.dll               (558 KB — MSVC STL, dynamic CRT)
├── vcruntime140.dll           (124 KB)
├── vcruntime140_1.dll         ( 50 KB)
├── bin\
│   ├── Potassium.dll          (10.5 MB — INTERNAL runtime, in-process-overlay.md subject)
│   ├── Decompiler.exe         (2.7 MB — Luau bytecode decompiler, NOT inside launcher)
│   ├── monaco\                (Monaco 0.24.0 code editor — see §6)
│   ├── themes\                (UI themes)
│   ├── data.json / settings.json / tabs.json / user.bin  (user state)
├── autoexec.lnk / scripts.lnk / workspace.lnk  (filesystem shortcuts)
└── Potassium.exe.WebView2\    (WebView2 user data dir — user profile, cache)
```

Note: F230 confirmed the inner `Potassium.exe` (F172's loader search target) is **absent from disk** in this install — Defender-quarantined per F175. Files mentioned under `bin\Potassium.dll` (10,582,016 B) + `Decompiler.exe` (2,788,352 B) are present.

## 2. PE imports — 28 DLLs, 517 functions (F175 §2)

Full IAT visible (not XOR-C4 encoded — this is a conventional Rust Tauri build, unlike the obfuscated Potassium.dll).

```
bcryptprimitives.dll              [1]     ProcessPrng
advapi32.dll                      [5]     RegOpenKey/RegClose/Reg*
ntdll.dll                         [9]     RtlInitUnicodeString, NtCreateNamedPipeFile, ...
kernel32.dll                     [131]    CreateProcessW, OpenProcess,
                                           CreateToolhelp32Snapshot, Process32FirstW,
                                           DuplicateHandle, LoadLibrary{A,W,ExA,ExW},
                                           GetProcAddress, ...
user32.dll                       [121]    CreateWindowExW, RegisterClassExW, SendMessageW,
                                           SetWindowPos, ShowWindow, ...
api-ms-win-core-synch-l1-2-0.dll [3]
comctl32.dll                      [4]
ole32.dll                        [10]     CoInitialize, CoInitializeEx, CoCreateInstance, ...
gdi32.dll                        [12]
dwmapi.dll                        [3]
shlwapi.dll                       [1]
shell32.dll                       [9]     SHGetKnownFolderPath, ShellExecuteW, ...
oleaut32.dll                      [4]
ws2_32.dll                       [21]     bind, listen, accept, connect, send, recv, ...
bcrypt.dll                        [1]
ADVAPI32.dll                      [5]     EventSetInformation, ...  (dup entry, casing)
api-ms-win-crt-math-l1-1-0.dll   [31]
api-ms-win-crt-string-l1-1-0.dll [26]
api-ms-win-crt-heap-l1-1-0.dll    [8]
api-ms-win-crt-stdio-l1-1-0.dll  [27]
api-ms-win-crt-runtime-l1-1-0.dll[24]
api-ms-win-crt-locale-l1-1-0.dll  [3]
api-ms-win-crt-convert-l1-1-0.dll [8]
api-ms-win-crt-environment-l1-1-0 [1]
api-ms-win-crt-time-l1-1-0.dll    [9]
api-ms-win-crt-filesystem-l1-1-0  [2]
api-ms-win-crt-utility-l1-1-0.dll [2]
MSVCP140.dll                     [36]
```

Source: `inspect_pe_imports` evidence JSON at `tool-results/mcp-rea-inspect_pe_imports-1795989048529-bhvmf2.txt`.

### 2.1 Key present / absent (F175 §2)

| API | Present? | Note |
|---|---|---|
| `WebView2Loader.dll` | **absent from IAT** | LoadLibrary'd at runtime from alongside .exe |
| `WinHTTP` / `WinInet` | **absent** | HTTP via rustls/hyper statically linked (visible in strings) |
| `CreateProcessW` | **yes** | Spawns child processes (Roblox, Decompiler) |
| `OpenProcess` | **yes** | Gets handle to Roblox |
| `CreateToolhelp32Snapshot` + `Process32FirstW` | **yes** | Finds RobloxPlayerBeta PID |
| `DuplicateHandle` | **yes** | Handle-hijack primitive candidate |
| `NtCreateNamedPipeFile` | **yes** (ntdll direct) | IPC primitive |
| `WriteProcessMemory` / `VirtualAllocEx` / `CreateRemoteThread` / `NtCreateThreadEx` | **ALL ABSENT** | Injection does NOT use classic cross-process write path |
| `NtMapViewOfSection` / `MapViewOfFile` | absent from IAT | consistent with F69 on Potassium.dll — section-mapping not direct here |
| `SetWindowsHookEx` | absent | not DLL-via-hook injection |
| `CoCreateInstance` / `CoInitializeEx` | yes | COM, needed by WebView2 |

Windows GUI stack (`user32` 121 fns + `RegisterClassExW` + `CreateWindowExW`) = real Win32 window hosting WebView2 widget.

## 3. UI stack — Rust Tauri + wry + WebView2 (F175 §3)

Byte-cited strings (sweep of 118,770 ASCII strings ≥ 6 chars):

```
Tauri_runtime_wry
wry-0.55.1\src\webview2\mod.rs
wry-0.55.1\src\webview2\util.rs
wry-0.55.1\src\webview2\drag_drop.rs
webview2-com-0.38.2\src\callback.rs
webview2-com-0.38.2\src\options.rs
tauri-2.11.2\src\manager\mod.rs
tauri-2.11.2\src\plugin.rs
tauri_plugin_opener::Opener<tauri_runtime_wry::Wry<tauri::EventLoopMessage>>
tauri::menu::plugin::MenuChannels
tauri::path::desktop::PathResolver<tauri_runtime_wry::Wry<...>>
tauri::scope::Scopes
tauri::ipc::channel::ChannelDataIpcQueue
WebView2Error
"Could not find the WebView2 Runtime."
"Make sure it is installed or download it from https://developer.microsoft.com/en-us/microsoft-edge/webview2"
"WebView2: Failed to find the app exe path."
"WebView2: Failed to find the WebView2 client dll at: "
"WebView2: Failed to find an installed WebView2 runtime or non-stable Microsoft Edge installation."
"WebView2: skipped inaccessible "
"WebView2: skipped an incompatible version "
"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER"
com.pot.potassium-tauri
http://localhost:1420/
/index.html
mainindex.html
"BrowserWindowWillNavigate: RBXScriptSignal<string>"
"failed to navigate to url "
```

Stack verdict:

- **Rust Tauri 2.11.2** (standard Tauri scaffold — `tauri_plugin_opener`, `tauri::path::desktop::PathResolver`, `tauri::ipc::channel`)
- **wry 0.55.1** webview abstraction (`wry-0.55.1\src\webview2\mod.rs`)
- **webview2-com 0.38.2** Rust COM wrapper over Microsoft Edge WebView2 runtime
- Bundle identifier: `com.pot.potassium-tauri`
- Dev URL baked in: `http://localhost:1420/` (standard Tauri dev-server port) — shipped release still carries this string; actual prod entry is `index.html` (asset served from embedded Tauri `assetsResolver`, path `mainindex.html`)
- WebView2Loader.dll resolution: Potassium uses the loader DLL sitting beside the .exe, then falls back to installed Microsoft Edge WebView2 runtime (`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` env)

NO ImGui, NO Qt, NO Dear-ImGui-renders-in-DX11-overlay, NO custom D3D shell — **Potassium's launcher UI is HTML+JS inside a browser widget**. The 64KB XOR-C4 payload at Potassium.dll `0x180470000` (per F65/F196) is the **in-process** ImGui overlay used INSIDE Roblox, orthogonal to this launcher UI.

## 4. Tauri command inventory — 36 Potassium-authored + Tauri plugin built-ins

Two merged inventories: F230's 28 + F288's 36 refinement. Final = **36 Potassium-authored commands** (clusters A + B + `chat_send` + `explore_fetchurl`).

### 4.1 Cluster A @ `0x0148a608` — 22 commands (F288 §(a), F230 §Category)

Raw bytes (concatenated `.rodata` command-name intern table):

```
logoutsession_statusws_clientsrun_scriptmcp_statusmcp_replyintegrations_statusintegration_connectintegration_disconnectset_configset_multi_instancews_listeningdetachscripts_listscripts_readscripts_writescripts_create_filescripts_create_folderscripts_deletescripts_revealscripts_renamescripts_move
```

| # | Command | Family | VA offset |
|---|---|---|---|
| 1 | `logout` | auth | `0x148A608` |
| 2 | `session_status` | auth | — |
| 3 | `ws_clients` | ipc | — |
| 4 | `run_script` | script-exec | `0x148A626` |
| 5 | `mcp_status` | integration | `0x148A630` |
| 6 | `mcp_reply` | integration | — |
| 7 | `integrations_status` | integration | `0x148A643` |
| 8 | `integration_connect` | integration | `0x148A656` |
| 9 | `integration_disconnect` | integration | `0x148A669` |
| 10 | `set_config` | config | — |
| 11 | `set_multi_instance` | config | — |
| 12 | `ws_listening` | ipc | ~`0x148A699` |
| 13 | `detach` | injection | `0x148A6A7` |
| 14 | `scripts_list` | fs | `0x148A6AD` |
| 15 | `scripts_read` | fs | `0x148A6B9` |
| 16 | `scripts_write` | fs | `0x148A6C5` |
| 17 | `scripts_create_file` | fs | `0x148A6D2` |
| 18 | `scripts_create_folder` | fs | `0x148A6E5` |
| 19 | `scripts_delete` | fs | `0x148A6FA` |
| 20 | `scripts_reveal` | fs | — |
| 21 | `scripts_rename` | fs | `0x148A716` |
| 22 | `scripts_move` | fs | `0x148A724` |

### 4.2 Cluster B @ `0x015f67c8` — 14 commands + param names interleaved (F288 §(a))

Raw bytes:

```
attachstateautocheck_for_updateappset_mcp_enabledmanagerenabledportset_always_on_topwindowonrepair_clientpidinstallDirkill_clientspidsloginusernamepasswordcompile_moonscriptenginesourcedownload_binari...
```

| # | Command | Params | Family | VA offset |
|---|---|---|---|---|
| 23 | `attach` | `state, auto` | injection | ~`0xEA1C5E` |
| 24 | `check_for_update` | `app` | updater | `0x14894A0` |
| 25 | `set_mcp_enabled` | `manager, enabled, port` | integration | — |
| 26 | `set_always_on_top` | `window, on` | ui-window | — |
| 27 | `repair_client` | `pid, installDir` | injection | — |
| 28 | `kill_clients` | `pids` | injection | — |
| 29 | `login` | `username, password` | auth | `0xEED097` |
| 30 | `compile_moonscript` | `engine, source` | scripting | `0x1489480` |
| 31 | `download_binaries` | (truncated at `0x015f6881`) | updater | `0x14894C0` |
| 32 | `explore_fetchurl` @ `0x015f679a` | — | misc/dev | — |
| 33 | `chat_send` @ `0x015f6892` | — | assistant | — |

### 4.3 Secondary cluster @ `0x01489480..0x01489aa0` — Tauri plugin built-ins passing through (NOT Potassium-authored)

```
compile_moonscript, set_always_on_top, set_size_constraints, set_background_color, available_monitors,
set_webview_position, get_all_webviews, webview_position, set_webview_size, set_webview_zoom,
_webview_window (prefix for several), create_webview_window, set_skip_taskbar
```

These are Tauri `window` + `webview` plugin built-ins, confirmed by plugin crate path `[crates]\index.crates.io-1949cf8c6b5b557f\tauri-2.11.2\src\window\plugin.rs`. Ignore for Phase-C port.

Full plugin built-in surface observed in the handler cluster (F230 §"Standard Tauri plugin commands"):

- Window: `set_always_on_top`, `set_always_on_bottom`, `set_size_constraints`, `set_background_color`, `set_title_bar_style`, `set_visible_on_all_workspaces`, `set_skip_taskbar`, `set_cursor_visible`, `set_ignore_cursor_events`, `set_cursor_position`, `set_progress_bar`, `set_overlay_icon`, `is_always_on_top`, `request_user_attention`, `monitor_from_point`, `available_monitors`, `set_content_protected`, `multiple_windows`, `supports_multiple`, `default_window_icon`
- Dock (macOS): `set_dock_visibility`, `set_as_help_menu_for_nsapp`, `set_as_windows_menu_for_nsapp`
- WebView: `create_webview_window`, `set_webview_background`, `webview_auto_resize`, `set_webview_focus`, `set_webview_position`, `set_webview_size`, `set_webview_zoom`, `get_all_webviews`, `clear_all_browsing_data`
- Data: `fetch_data_store`, `remove_data_store`, `tore_identifiers` (packed fragment)
- Misc: `set_theme`, `resolve_directory`

### 4.4 Additional partial / lambda commands (F288 §(a))

- `restart` @ `0x01579770` (updater flow)
- `signup` @ `0x016e8280` (auth)
- `decompile` (lambda per F225)

**Total: 36 Potassium-authored commands.** F175 "23" was an undercount; F230 "28" was a floor; F288's full sweep found 36.

### 4.5 Full 36-command classification (F288 §(g))

| Category | Commands | Count |
|---|---|---|
| **Auth** | `login`, `logout`, `signup`, `session_status` | 4 |
| **Script-exec** | `run_script`, `compile_moonscript` | 2 |
| **Script-FS** | `scripts_list`, `scripts_read`, `scripts_write`, `scripts_create_file`, `scripts_create_folder`, `scripts_delete`, `scripts_reveal`, `scripts_rename`, `scripts_move` | 9 |
| **Injection** | `attach`, `detach`, `repair_client`, `kill_clients` | 4 |
| **IPC/ws** | `ws_clients`, `ws_listening` | 2 |
| **MCP/integration** | `mcp_status`, `mcp_reply`, `set_mcp_enabled`, `integrations_status`, `integration_connect`, `integration_disconnect` | 6 |
| **Updater** | `check_for_update`, `download_binaries`, `restart` | 3 |
| **UI/Window** | `set_always_on_top`, `set_multi_instance`, `set_config` | 3 |
| **Assistant/dev** | `chat_send`, `explore_fetchurl` | 2 |
| **Decomp** | `decompile` (lambda / cmd) | 1 |
| | | **36** |

### 4.6 Invoke-key / plugin protocol

- `__TAURI_INVOKE_KEY__` — Tauri IPC CSRF token
- `plugin:__TAURI_C...` — plugin-call URI scheme
- Monaco → Tauri IPC marker @ `0x014883b0`: `window.__TAURI_INTERNALS__.invoke('...')`
- Tauri version: 2.11.2 + wry 0.55.1

### 4.7 23-command event-stream vocabulary (F175 §4.a)

Tauri UI → Rust IPC event names (not Tauri commands, but `window.__TAURI__.event` subscriptions):

```
client-named  client-authed  console-clear  clients-changed  console  chat-delta
```

`chat-delta` = streaming token delivery for the in-app AI assistant chat (see §5.3).

## 5. Comms channels — four orthogonal paths

### 5.1 Tauri IPC (WebView2 JS → Rust backend)

JSON-RPC over `postMessage`. 36 commands enumerated above. No named pipes here — Tauri's own `window.__TAURI__.invoke` bridge handles this.

### 5.2 WebSocket server (Rust → in-process Potassium.dll inside Roblox)

Strings (F175 §4.b):
- `ws_clients`, `ws_listening` — WS server management commands (clusters A)
- `client-named`, `client-authed`, `clients-changed` — event stream

Potassium.dll imports `winhttp.dll` — it opens a WebSocket client FROM INSIDE Roblox back to the launcher's WebSocket server. This is the **script-run channel**: user pastes Luau in the Monaco editor (WebView2), clicks Execute, Tauri `run_script` fires over Tauri-IPC to the Rust backend, backend broadcasts over WebSocket to the attached Potassium.dll inside Roblox, Potassium.dll runs the script via the cb-install chain.

### 5.3 rmcp 2.2.0 streamable-HTTP MCP server (F175 §4.c, F230 §Category D)

Strings:

```
rmcp-2.2.0\src\transport\streamable_http_server\session\local.rs
"A valid Potassium MCP bearer token is required."   src\mcp.rs
mcp_status mcp_reply
struct JsonRpcRequest  text image audio tool_use tool_result
struct JsonRpcNotification
struct Remaining struct Completion struct Diagnostic struct ChatMessage
"Your session has expired. Sign out and back in."
"That's today's messages used up. The allowance resets at midnight UTC."
"That's today's allowance used up. It resets at midnight UTC."
"Still answering the last message."
"This conversation is too long to send. Clear it and start again."
"Too many messages"
"Too much of the conversation was sent at once. Clear it and ask again."
"The assistant rejected that message."
"The model didn't answer."
"The model took too long to answer."
UnsupportedKey EmptyToken InvalidFormat
EventIdParseError SessionServiceTerminated InvalidEventId
```

Potassium embeds **rmcp 2.2.0** as a streamable-HTTP endpoint at `http://127.0.0.1:8224/mcp` (per F272/F175). Bearer-token-authenticated. Rust type paths: `potassium_tauri_lib::mcp::ListClientsOutput`, `potassium_tauri_lib::mcp::ExecuteScriptOutput` → MCP code lives in `src/mcp.rs` inside crate `potassium_tauri_lib`.

Additional MCP strings in `.text`:
- `mcp_repl` @ `0x6CB71`
- `mcp_stat` @ `0x6D669`
- `set_mcp_` @ `0x6D92C`

**MCP tool surface** (F230 §Category D) — what external AI clients can call:

| MCP tool | Output type | Output fields (byte-cited @ `0x1574299`) |
|---|---|---|
| `execute_script` | `ExecuteScriptOutput` | `targets` |
| `list_clients` | `ListClientsOutput` | `clients`, `count` |
| `read_console` | `ReadConsoleOutput` | `entries`, `next_cursor`, `latest_cursor`, `truncated` |
| `clear_console` | `ClearConsoleOutput` | `console_cursor` |

MCP description at `0x1573D7E`:
> "List every currently connected and authenticated Potassium client. Call this before choosing a PID for execute_script."

And at `0x1574660`:
> "Return entries after this cursor. Use the cursor from `execute_script`"

The ChatMessage / allowance / model strings suggest Potassium ALSO consumes an LLM backend (its own hosted model or user-supplied key) for in-UI assistant features (`chat_send` command + `chat-delta` event stream).

### 5.4 Injector (launcher → Roblox via dropped helper binary)

Strings (F175 §4.d):

```
src\injector.rs
"No Roblox client found. Start the game, then attach."
"Injector not found. Turn off your antivirus and restart Potassium."
"Injection failed (exit code "
```

The injector is a **separate executable** — "Injector not found" (file-not-present error, not API-not-found) + "exit code" (child process exit) = injection happens via `CreateProcessW` launching a helper binary. NOT embedded in Potassium.exe body (observed `.rsrc` is only 512 B, too small for the injector itself). The "Injector" is downloaded/dropped at runtime, or embedded as a resource and written to disk before launch (classic drop-and-exec pattern; the AV guidance suggests the injector trips Defender heuristics).

Rust ownership: `src\injector.rs` present in launcher but just the orchestrator (find Roblox, spawn injector, capture exit code). Actual IAT lacks WPM/VAE/CRT → confirmed the HEAVY lift is in the child.

Candidate injector mechanism (consistent with CorvusExec's own loader/notoken handle-hijack path): spawn Roblox suspended, DuplicateHandle a signed-shim handle, TP_DIRECT work-item queued into Roblox's worker pool, section-mapped Potassium.dll gets executed via existing handle pathway. Or simpler: spawn Roblox, enumerate via Toolhelp, ping the injector-child binary with Roblox's PID.

### 5.5 Other comms primitives (F175 §4.e)

- `NtCreateNamedPipeFile` (ntdll direct) → named-pipe IPC exists but no specific `\\.\pipe\XXX` string found in launcher — likely used for Tauri's internal stdio-to-webview capture.
- `ws2_32.dll` 21 fns → Winsock for the WebSocket + MCP HTTP servers.
- `bcryptprimitives.dll!ProcessPrng` → Windows RNG for token/nonce generation.

## 6. Monaco editor bundle (F234)

### 6.1 Headline

- **Total**: 4.4 MB, 33 files, 16 directories.
- **Monaco version**: `0.24.0` (commit `afaa4944045c8ccfac90521f349bce7684b89fba`) — byte-cited at `vs/editor/editor.main.js:3` `/*! Copyright (c) Microsoft ... Version: 0.24.0(afaa4944...) Released under the MIT license */`. Released March 2021 (VSCode 1.56 era), 5 years old.
- **Patches**: `grep -i potassium` across `index.html` / `vs/loader.js` / `vs/basic-languages/lua/lua.js` → **zero hits**. Monaco core is **unmodified**. All Potassium-specific content lives under `vs/basic-languages/lua/autocompletes/`.
- **Mode**: Monaco standalone + its own WebWorker (`vs/base/worker/workerMain.js`, 179 KB). No VSCode extension host, no language server protocol.

### 6.2 Top-level layout

```
bin/monaco/
├── Fonts/
│   ├── JetBrainsMono-Regular.ttf     (171,876 B)
│   └── JetBrainsMono-Regular.woff2   ( 58,268 B)
├── index.html                        ( 18,773 B)   ← editor wrapper + Tauri bridge API
└── vs/
    ├── base/
    │   ├── browser/ui/codicons/codicon/codicon.ttf  (70,964 B)
    │   └── worker/workerMain.js                     (179,067 B)  ← single WebWorker
    ├── basic-languages/
    │   ├── lua/                      ← ONLY language shipped, with Potassium extensions
    │   └── monaco.contribution.js    ( 29,076 B)
    ├── editor/
    │   ├── editor.main.css           ( 70,199 B)
    │   ├── editor.main.js            (2,522,520 B) ← Monaco core
    │   ├── editor.main.nls.js        ( 62,953 B)   ← English (default)
    │   └── editor.main.nls.{de,es,fr,it,ja,ko,ru,zh-cn,zh-tw}.js  ← 11 NLS packs
    └── loader.js                     ( 32,170 B)   ← AMD loader
```

### 6.3 Language support — Lua only

**Only Lua.** No TypeScript, JavaScript, Python, JSON, Markdown, or any other `basic-language` shipped. Confirms Potassium ships Monaco purely as a Lua script editor — not a general code editor.

```
vs/basic-languages/
├── lua/
│   ├── lua.js                       ( 24,809 B)  ← monarch tokenizer + language config
│   ├── autocompletes.js             (  2,519 B)  ← registry bootstrapper
│   └── autocompletes/
│       ├── globals.js               ← top-level identifiers
│       ├── keywords.js
│       ├── modules.js               ← module → library bindings
│       ├── modules-table.js         (  5,798 B)  ← table.* namespace
│       ├── snippets.js              (  1,841 B)
│       ├── libraries/
│       │   ├── crypt.js             (  8,664 B)  ← AES stack
│       │   ├── Drawing.js           (  1,739 B)  ← Drawing.new + Fonts
│       │   ├── oth.js               (  3,270 B)  ← Off-Thread hooking
│       │   ├── raknet.js            (  2,857 B)  ← RakNet packet manip
│       │   ├── regex.js             (  1,466 B)  ← Regex.new / .Escape
│       │   └── table.js             (  5,269 B)  ← table extras
│       └── params/
│           └── DrawingTypes.js      (  4,400 B)  ← 7-shape enum
└── monaco.contribution.js
```

### 6.4 Potassium UNC surface (from autocompletes) — F234 §5

**Modules** (`modules.js`):

| Module | Loader | Source file |
|---|---|---|
| `bit32` | tokenizer only | — |
| `coroutine` | tokenizer only | — |
| `debug` | `libraries/debug` | (file not shipped under libraries/, only in `lua.js` globals) |
| `math` | `libraries/math` | (same) |
| `os` | `libraries/os` | (same) |
| `string` | tokenizer only | — |
| `table` | `libraries/table` + `modules-table` | shipped |
| **`oth`** | `libraries/oth` | shipped |
| **`raknet`** | `libraries/raknet` | shipped |
| **`crypt`** | `libraries/crypt` | shipped |
| **`Regex`** | `libraries/regex` | shipped |

**Globals** (`globals.js`):

`game`, `Enum`, `shared`, `script`, `_G`, `_VERSION`, `workspace`, `plugin`, `task`, **`Drawing`** (+ `libraries/Drawing`).

**`lua.js` monarch-tokenized globals** (highlighted as `global`):

- Basic: `print`, `error`, `warn`, `require`, `game`, `assert`
- Raws: `rawset`, `rawget`, `rawequal`
- Debug (12 fns, both bare + namespaced): `getconstant`, `getconstants`, `getinfo`, `getproto`, `getprotos`, `getstack`, `getupvalue`, `getupvalues`, `setconstant`, `setstack`, `setupvalue`, `isvalidlevel`
- Table extras: `pack`, `move`, `insert`, `getn`, `foreachi`, `maxn`, `foreach`, `concat`, `unpack`, `find`, `create`, `sort`, `remove`
- Bit32: 12 fns — `band`, `extract`, `bor`, `bnot`, `arshift`, `rshift`, `rrotate`, `replace`, `lshift`, `lrotate`, `btest`, `bxor`
- Math: 37 fns (standard + `clamp`, `noise`, `sign`, `atan2`, `log10`)
- String: 14 fns (standard + `split`)

### 6.5 Potassium-specific library bodies — F234 §5d

| Library | Functions documented | sUNC classification |
|---|---|---|
| **`crypt`** | `base64decode`, `base64encode`, `decrypt`, `encrypt`, `generatebytes`, `generatekey` (6+ shown) | sUNC `crypt.*` family — AES CBC/CFB/CTR/OFB/ECB/GCM. **Matches F155 CryptoPP full AES stack.** |
| **`Drawing`** | `Drawing.new(type)` + `Drawing.Fonts.{UI=0, System=1, Plex=2, Monospace=3}` enum | sUNC Drawing lib — **confirms F203's 7 `ImmediateDrawingAPI` + F206 hypothesis.** |
| **`oth`** | `hook(target, fn)`, `unhook(target)`, `get_original_thread()`, `get_root_callback()`, `is_hook_thread()` | **"Off-Thread" hooking** — anti-detection hookfunction via isolated hook threads. Beyond sUNC; Potassium-proprietary. |
| **`raknet`** | `add_send_hook(cb)`, `remove_send_hook(cb)`, `send(packet, priority, reliability, orderingChannel)` + `RakNetPacket` struct | **RakNet packet-layer manipulation.** Beyond sUNC; packet tamper/sniff. |
| **`regex`** | `Regex.new(pattern)`, `Regex.Escape(contents)`, `regex:Match(input)`, `regex:Replace(match, template)` | Uses `std::regex` (F190 RTTI confirmed 12 std-regex entries). |
| **`table`** | `insert`, `clear` (Potassium extra), `move`, `pack`, `remove`, `sort` + more | Standard Luau `table` extensions. |

### 6.6 7-shape Drawing enum (from `params/DrawingTypes.js`)

- `Line` — `Thickness: number`, `From: Vector2`, `To: Vector2`
- `Text` — `Text: string`, `Size: number`, `Center: boolean`, `OutlineColor: Color3`, `Position: Vector2`, `TextBounds: readonly Vector2`, `Font: Drawing.Fonts`
- `Image` — `Data: buffer`, `Size: Vector2`, `Position: Vector2`, `Rounding: number`
- `Circle`, `Square`, `Quad`, `Triangle` — (not fully dumped but present)
- All inherit base properties: `Visible`, `ZIndex`, `Transparency`, `Color`, `Remove`

**This is the immediate-mode Drawing API.** Matches F203's 7 `ImmediateDrawingAPI` shape classes (BaseType + 7 shapes). The 10 `DrawingAPI` classes from F203 (retained pipeline) are not referenced in the editor — they're an internal implementation detail, user-facing API is immediate-mode only.

### 6.7 Monaco themes (F234 §6)

Three custom themes defined on top of base `vs` / `vs-dark`:

- `net-theme-light` (base `vs`) — orange keyword `#ff6a00`, yellow number `#ffc600`, orange string `#ff8c3a`
- `net-theme-dark` (base `vs-dark`) — same palette, bold keywords
- **`PDark`** — full Tokyo-Night-inspired theme with 40+ token rules; editor background `#171717`, operator `#89DDFF`, keyword `#BB9AF7`, function `#7AA2F7`, string `#9ECE6A`

The `PDark` theme matches the look in Potassium.exe screenshots.

### 6.8 Tauri bridge API (from `index.html`) — F234 §7

JS globals wired from WebView2 to Potassium.exe Tauri host (host sets them via `window.*`):

- **Content**: `GetText`, `SetText`, `SetScroll`, `Refresh`
- **Theme/display**: `SetTheme`, `ShowErr`
- **Toggles**: `SwitchMinimap`, `SwitchReadonly`, `SwitchRenderWhitespace`, `SwitchLinks`, `SwitchLineHeight`, `SwitchFontSize`, `SwitchFolding`, `SwitchAutoIndent`, `SwitchFontFamily`, `SwitchFontLigatures`
- **Intellisense**: `AddIntellisense` (dynamic autocomplete injection from host-side)

Monaco actions NOT exposed as Tauri commands — the editor runs inside the webview (wry-0.55.1) and dispatches its own actions via webview IPC rather than Tauri `#[command]`. The webview exposes Monaco's `getValue()` / `setValue()` directly to the Tauri command handlers (`scripts_read`/`scripts_write`).

### 6.9 New findings (F234 §9) — primitives Potassium exposes that weren't on earlier maps

**`oth` library — Off-Thread hooking primitive.** Not sUNC; Potassium-proprietary. Hooks C functions by running the hook body on an isolated thread, avoiding standard `hookfunction`'s detectable `__namecall` footprint. Signature:

```lua
oth.hook(target: function, hook: function): ()  -- returns the original
oth.get_original_thread(): thread              -- the thread that triggered the hook
oth.get_root_callback(): function              -- call original in hook thread context
oth.is_hook_thread(): boolean
oth.unhook(target: function): ()
```

Native implementation in Potassium.dll; needs F235-style RE walk.

**`raknet` library — RakNet packet manipulation.**

```lua
raknet.add_send_hook(cb(packet) -> nil)
raknet.remove_send_hook(cb)
raknet.send(packet: buffer|table|string, priority: int, reliability: int, orderingChannel: int)
```

`RakNetPacket` struct fields: `PacketId`, `Size`, `Priority`, `AsBuffer`, `AsArray`, `AsString`, `Reliability`, `OrderingChannel`. Hooks at RakNet send layer (below Roblox network ABI). Needs F236 RE walk on `RakPeer::Send` interception.

**`crypt.encrypt` example uses `gethwid()`.** Confirms F47 HWID-collection UNC exists. Not tokenized in `lua.js` global list, but documented in example code, so the runtime exposes `gethwid()` as a global.

**`table.clear` (Potassium extra).** Standard Luau has `table.clear` since 0.550; Potassium exposes it.

## 7. Hotkey system — muda-0.19.2 menu accelerators, NOT Windows global hotkeys (F288 §(b))

Byte-cited @ `0x016cce98`:

```
Ctrl+Shift+Alt+Windows+SpaceTabDownLeftRightUpPgDnPgUpDelInsEsc
```

And @ `0x016ccd40` (function-key table):

```
COMMANDORCONTROL NUM0..NUM9 NUMPADEQUAL NUMEQUAL NUMMULTIPLY NUMSUBTRACT ESCAPE
F10 F11 F12 VOLUMEDOWN AUDIOVOLUMEUP VOLUMEUP VOLUMEMUTE F13..F24
```

Origin: `[crates]\index.crates.io-1949cf8c6b5b557f\muda-0.19.2\src\accelerator.rs`.

**Verdict**:
- Potassium does **NOT** use `RegisterHotKey` (Windows global hotkey API) — no `tauri-plugin-global-shortcut` present in binary (probed; absent).
- Hotkeys live inside the app window's **menu-bar accelerators** (muda crate via Tauri menu plugin).
- There is NO F9 "execute" hotkey at OS level. The `F9/F7/F5` plain-ASCII hits counted earlier (143/119/123) are false positives from the general `.rodata` string pool (regex and format strings).
- Execute happens via UI button (`Execute` label plain-ASCII @ `0x0148fe39`, 21 hits) or in-DOM keydown listener inside the webview (Monaco editor's `Run` hotkey `Ctrl+Return` by convention — not visible at rest).

## 8. UI labels (operator-visible, byte-cited counts) — F288 §(c)

- `Execute` 21 hits, first `0x0148fe39`
- `Run` 108 plain + 5 UTF-16, first `0x00fe8b08`, UTF-16 cluster `0x016dd21a..0x016dd388`
- `Save` 101, `Load` 209, `Open` 103, `New` 50, `Clear` 63
- `Attach` 46, `Inject` 2, `Detach` 4, `Kill` 1
- `Settings` 238, `Options` 64, `Preferences` 4
- `Scripts` 8, `Account` 10, `License` 22, `Login` 7, `Logout` 1
- `About` 10, `Update` 159, `Console` 18, `Editor` 126, `Explorer` 15, `Workspace` 12
- `Monaco` (via `luau` 30 + `lua` 105) + Monaco model system — Monaco editor confirmed as the script editor

Standard macOS menu strings @ `0x016cc1c0` via muda-predefined: `&Copy`, `Cu&t`, `&Paste`, `Select &All`, `Undo`, `Redo`, `&Minimize`, `Ma&ximize`, `Toggle Full Screen`, `&Hide`, `Hide Others`, `Show All`, `Close`, `&Exit`, `&About`, `Services`, `Bring All to Front`.

## 9. License gate (F288 §(h))

Byte-cited from `0x0148a5b0`:
```
BearerA valid Potassium MCP bearer token is required.src\mcp.rs
```

License gate applied to the **MCP** HTTP endpoint (`http://127.0.0.1:8224/mcp` per F272/F175). Internal Tauri `#[command]`s rely on Tauri's own permissions capability system (`capabilities/`) rather than license-token check. The `Bearer` check is for external MCP clients (Claude Code, Cursor etc.) talking in.

The license JWT sits at `bin/user.bin` (F235). `login` writes it; `logout` deletes it; `session_status` reads it (reports `authed`/`expired`/`missing`).

Auth strings:
- `https://api.potassium.pro/login` @ `0x148AA68`
- Error text at `0x148AA68+`: "Incorrect username or password."
- Asset paths for login UI: `/assets/login-winter-BFGsRurw.svg`, `/assets/login-bg-BHqJBpQS.jpg`, `/assets/login-halloween-DKJwyBeq.png` — seasonal theming.

## 10. Execute entry point (F288 §(i))

- UI button labeled `Execute` or `Run` in the main Scripts tab.
- Invokes Tauri command `run_script` (@ cluster A row 4, VA `0x148A626`).
- No OS-level hotkey. In-DOM keybind inside Monaco (webview) fires `window.__TAURI_INTERNALS__.invoke("run_script", {...})`.
- Monaco's default `Ctrl+Enter` likely bound; not byte-cited (lives in JS inside wry webview, not Rust `.rodata`).

## 11. Autoexec — complete picture (F288 §(j))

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

Lifecycle: dir enumeration + evaluate every `.lua`/`.luau` under `autoexec/` on inject-complete.

## 12. Update flow — .bat auto-updater (F288 §(k))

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

Backend endpoint (F175 §5): `https://files.potassium.pro/version` — serves a JSON doc mapping current Roblox build → whatever Potassium needs pinned (offsets, launcher metadata, Hyperion deploy-state). Strongly implies off-host update feed; Potassium.dll's hard-coded cert `Google Trust Services WE1` (per F138) is pinned for TLS to this endpoint.

## 13. Roblox integration — version pinning + brand touching (F175 §5)

```
https://files.potassium.pro/version
versionRoblox
"the version response has no 'versionRoblox'"
"this deployment is not a WindowsPlayer build.zip"
<BaseUrl>http://www.roblox.com</BaseUrl>
"No Roblox client found. Start the game, then attach."
"Closing Roblox"
"The window could not do that.ROBLOX_singleton"   src\singleton.rs
```

- `ROBLOX_singleton` — mutex name Potassium owns to prevent multi-launch of its own shell (`src\singleton.rs` = standard Tauri singleton pattern).
- NO raw mention of `Byfron` or `Hyperion` in launcher.exe in plain text — matches F50 (both hidden across all four encodings).

## 14. IDE integration ids (F288 §(l))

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

## 15. Defender-awareness (F288 §(m))

Byte-cited @ `0x0156b6d1`:

```
Windows Defender flagged <file> and removed it.
Add Potassium's folder to Defender's exclusions, then try again.
```

Confirms F284+F292 context: Potassium is aware its own files trip Defender (the `Trojan:Win64/Zusy.CH!MTB` flag from prior session F232 was likely the EXE itself or the dropped DLL). UI surfaces this as an actionable error.

## 16. Routes / navigations (F288 §(f))

- `tauri://localhost` — Tauri main frame URL @ `0x0148a1a0`, 20 total `tauri://` hits
- `http://127.0.0.1/mcp` — MCP endpoint @ `0x015f671a`
- `http://localhost` / `http://127.0.0.1` mixed binds (dev + release)
- No `ws://` or `wss://` hits — ixws WebSocket URL is NOT baked here; constructed dynamically from `127.0.0.1:` + runtime port

## 17. Dependency crates (byte-cited `.rodata` paths)

| Plugin | Version | Path proof |
|---|---|---|
| tauri | 2.11.2 | `tauri-2.11.2` @ `0x014882fe` and 50+ more |
| wry | 0.55.1 | `wry-0.55.1\src\webview2\mod.rs` |
| webview2-com | 0.38.2 | `webview2-com-0.38.2\src\callback.rs` |
| tauri_runtime_wry | — | `Tauri_runtime_wry` |
| tauri_plugin_opener | 2.5.4 | `0x015f6b2b` + `0x015f6bb6` |
| tauri-plugin-single-instance | ? | `ROBLOX_singletonEvent` @ `0x01486c17` |
| muda | 0.19.2 | `muda-0.19.2` @ `0x016cc518`, `0x016cc5f8`, `0x016cc6bc` |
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
| hyper-util | 0.1.20 | `0x14899xx` |
| rustls | 0.23.41 | `peer closed connection without sending TLS close_notify` string |
| rustls-pki-types / webpki | — | `rustls/manual/_03_howto/index.html#unexpected-eof` string |
| ring | 0.17.14 | F175 §6 |

Dynamically linked at load time (F175 §6):
- `WebView2Loader.dll` (beside .exe)
- `msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll` (MSVC STL + CRT, dynamic — contrast with Potassium.dll which is `/NODEFAULTLIB`)

## 18. Delta vs CorvusExec `corvus_external/` (F175 §7)

| Property | Potassium launcher | CorvusExec external |
|---|---|---|
| Framework | Tauri 2.11.2 + wry 0.55.1 | (owner-confirmed) Tauri (version?) |
| WebView | WebView2 | WebView2 |
| UI payload | Monaco + custom tabs | Tauri test fixture |
| Backend lang | Rust | Rust (Tauri default) |
| Injector | child-process `src\injector.rs` → handle path, DuplicateHandle+NtCreateNamedPipeFile | loader.exe (notoken, TP_DIRECT + SEC_IMAGE pool disguise) |
| Comms to in-process .dll | WebSocket (winhttp in Potassium.dll) | host_bridge test suite (direct pipe per Nov-29 Phase-2 prove) |
| MCP server | **rmcp 2.2.0 bearer-auth** | **ABSENT** |
| Chat/LLM allowance UI | present | absent |
| Backend endpoint | `files.potassium.pro/version` | our own |
| Monaco editor | **embedded under bin\monaco\** | absent |
| Multi-tab persistence | tabs.json + settings.json | absent |

Potassium's launcher is a FULL commercial scripting IDE — Monaco editor, tabbed workspace, persistent user state, MCP integration (so you can wire ChatGPT/Claude/Cursor to drive scripts), script library management. CorvusExec's `corvus_external/` is Tauri-shaped but Phase-2-only (hello world button).

## 19. F172 closure — the inner Potassium.exe doesn't exist (F175 §9)

- F172 ("find loader.exe binary") — **no standalone loader.exe in the install dir**. Potassium.exe IS the Tauri shell that spawns a dynamically-written **Injector** helper. The IAT resolver / manual-map logic that F173 was supposed to walk is INSIDE that injector, not in Potassium.exe launcher. F173 may need refire against the Injector binary once it's located (likely dropped to %TEMP% at runtime based on the "Turn off your antivirus" string = AV-triggering drop).
- The "loader.exe" referenced in Plan §3 (kept-infra under `loader/` in CorvusExec) corresponds to CorvusExec's own injector, NOT a Potassium-shipped binary we can mirror.

## 20. Phase-C relevance (F175 §8, F230 §implication, F234 §10, F288 §Phase-C UX)

### 20.1 For CorvusExec runtime.dll posture (NOT the UI)

- **UI stack** of launcher = orthogonal to runtime.dll invisibility. Doesn't drive posture.
- **Injector mechanism** is interesting: `CreateProcessW` + `Toolhelp32` + `DuplicateHandle` + `NtCreateNamedPipeFile` + **no WPM/VAE/CRT** = Potassium uses an out-of-process helper binary that does the actual cross-process work. Owner's `loader.exe` already uses notoken/TP_DIRECT — same philosophy.
- **WebSocket backchannel** (launcher Rust server ↔ in-process Potassium.dll inside Roblox) = the model CorvusExec can follow for its own in-process comms. Potassium.dll imports winhttp (prior F*). Our runtime.dll will need the same. This explains why Potassium.dll's imphash (per F01-F138) includes network APIs even though "minimal runtime" — the comms channel pulls in that surface.
- **Potassium bundles Monaco** (Microsoft code editor from VSCode) — for script editing. Commercial-grade UX that CorvusExec's Phase-F should eventually match for parity.

### 20.2 For `corvus_external/` UX (match Potassium's muscle memory)

1. **Monaco editor** as script surface (already planned in Phase-2 Tauri UI). Monaco is MIT-licensed Microsoft code with no Potassium modifications — can be copied byte-for-byte. The Potassium **autocomplete JSON** is the IP, not the Monaco core; our editor needs our own autocomplete set written against the UNC functions we actually implement.
2. **Script Hub button bar**: `Execute` (primary), `Save`, `Clear`, `Attach`.
3. **Sidebar**: Scripts tree with per-folder context menu (right-click → `Reveal`, `Rename`, `Delete`, `New File`, `New Folder`) — 9 fs-ops are table-stakes.
4. **Autoexec dir**: `%LOCALAPPDATA%\CorvusExec\scripts\autoexec\` — same shape, same lifecycle.
5. **Multi-instance toggle** in Settings.
6. **No OS-level hotkey**; bind `Ctrl+Enter` inside Monaco only.
7. **Optional**: `chat_send` AI assistant pane (nice-to-have, post-MVP).
8. **MoonScript**: skip unless requested (compile_moonscript is Potassium's +1, not sUNC-mandatory).
9. **MCP server**: optional post-MVP, matches Potassium's post-license-check gate.

### 20.3 For Phase F (UNC coverage)

Phase F must expose at least: `crypt.*` (6 fns), `Drawing.new` + Fonts enum + 7-shape ImmediateDrawingAPI, `oth.hook`/`unhook` (new primitive), `raknet.add_send_hook`/`send` (new primitive), `Regex.new`/`Escape`, `table.clear`, `gethwid()`.

### 20.4 Potassium command-vocabulary target

Potassium's "Tauri command vocabulary" is 36 commands:
- 2 script-exec + 9 script-storage + 4 injection = **15 commands** cover the core executor UX
- 4 MCP tools + 2 MCP mgmt + 3 IDE-integration = **9 commands** for the AI-IDE bridge (optional in Phase-C — skip until Phase-F)
- 4 auth + 3 updates + 2 WS + 3 UI/window = **12 operational** (replace with CorvusExec's own license/update endpoints)

No `attach_roblox` / `detach_roblox` / `is_attached` / `get_rbx_pid` / `inject_to_roblox` / `auto_attach` / `start_auto_attach` / `stop_auto_attach` — attach/detach are singletons that handle PID discovery internally via `CreateToolhelp32Snapshot` + `Process32FirstW`. Our `corvus_external/` should match: single `attach` / `detach` that enumerates `RobloxPlayerBeta.exe` processes itself.

No `clipboard_*`, no `copy_to_clipboard` — clipboard-bridge for sUNC lives in `Potassium.dll`, not in the Tauri UI command surface.

No `autoexec_*` Tauri commands — autoexec dir is file-system watched. Potassium just monitors `scripts/autoexec/*.lua` on disk; the DLL picks it up at attach time.

No `settings_get` / `settings_set` Tauri commands — settings read directly from `settings.json` via `fetch_data_store` plugin command.

No `is_admin` / `elevate` Tauri commands — admin elevation lives in the UAC manifest (F201 raw `0x1B21873` requireAdministrator), not a runtime Tauri surface.

## 21. Not done / open

### 21.1 Pending (F175 §10, F230 §open, F288 scripts)

- **Injector helper binary not yet located on disk** — likely runtime-dropped or embedded-as-rsrc (0x1402b1000 .rsrc is only 512 B, too small for the injector itself — dynamic drop).
- **MCP command catalog** (23 Tauri commands + N MCP tools) not yet mapped to specific Roblox primitives (which `tool_use` entries exist, which trigger `run_script`).
- **Potassium backend protocol** for `files.potassium.pro/version` not yet decoded (JSON shape unknown).
- **Decompiler.exe** (2.7 MB, in `bin\`) not walked — it's a Luau bytecode decompiler.
- Each command handler's actual VA + arg struct — needs REA (Rust demangling + `#[tauri::command]` wrapper identification). Blocked by REA timeout on 28.5MB binary; recommend chunked walk with `search_strings` + `resolve_containing_procedure` per command string VA in a follow-up fork.
- `tauri::Builder::default().invoke_handler(generate_handler![...])` call-site: should sit in `main` / `tauri::setup`, which is reachable via `___GLOBAL__sub_I_*` or Rust's `main` symbol. Needs a dedicated disasm fork once REA can open the binary (try `rea_ingestion_mode: fast`).

### 21.2 F234 non-findings

- No `@potassium` / `potassium-` prefixed symbols in Monaco core.
- No TypeScript or other language support.
- No sourcemaps shipped.
- No VSCode extension host.
- No worker-pool (single `workerMain.js`).

## 22. Byte provenance

All claims above cited to:

- `inspect_pe_imports` JSON: `tool-results/mcp-rea-inspect_pe_imports-1795989048529-bhvmf2.txt` (517 fns, 28 DLLs, imphash `f74d89b5b630e867387f7f9e4c5b1454`)
- String sweep output: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\tasks\blhqjre1x.output` (118,770 ASCII strings extracted from launcher bytes)
- Install layout: `ls /c/Users/dasti/Downloads/OpXOyuApWKTlFzrV (1)/` + `bin/` listings + Glob of `**/*`
- F288 scripts: `scratchpad/f288_grep.py`, `scratchpad/f288_v2.py` through `v6.py`
- SHA256 of launcher: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (sha256sum)
- F87 WebView2 negative: `search_strings` + `search_bytes` with evidence IDs `ev_fbd93505…`, `ev_b3f70998…`, `ev_b3d9c550…`, `ev_e8deb887…`, `ev_0a7e94de…`, `ev_209dad34…`, `ev_9a17ae34…`

## 23. Source F-file map

| F-file | Scope | Section in this doc |
|---|---|---|
| F87 | WebView2 absence in Potassium.dll | §0 headline + cross-ref to in-process-overlay.md |
| F175 | Launcher UI subsystem + comms-with-shell | §1 install layout, §2 PE imports, §3 UI stack, §5 comms, §13 Roblox integration |
| F230 | 28 Tauri commands initial sweep | §1 install correction, §4 Tauri commands, §5.3 MCP tool surface |
| F234 | Monaco editor bundle | §6 Monaco full subsection |
| F288 | 36-command refinement + hotkey + autoexec + update + IDE ids + Defender | §4.2-4.5 cluster B + classification, §7 hotkeys, §8 UI labels, §9 license gate, §10 execute, §11 autoexec, §12 update flow, §14 IDE ids, §15 Defender |

All 5 F-files covered. INDEX.md archived under `_sources/`.
