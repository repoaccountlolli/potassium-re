---
date: 2026-11-29
kind: binary-forensic
scope: F175 — Potassium.exe launcher UI subsystem + comms-with-shell
binary: C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe
size_bytes: 28502528
sha256: f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1
dmca: 17 USC § 1201(f) interop on owner-licensed binary
---

# F175 — Potassium.exe launcher UI + comms

## Headline

**Potassium.exe launcher is a Tauri 2.11.2 + wry 0.55.1 (WebView2 backend) Rust desktop app.** NOT headless, NOT pipe-only, NOT a C++ shell. Owns its UI window. Runs `index.html` from an embedded WebView2 instance. Hosts a bearer-token-authenticated **MCP (Model Context Protocol) streamable HTTP server** for external automation + WebSocket channels. Spawns Roblox + injects `Potassium.dll` via its own Rust `injector` module — no CreateRemoteThread, no WriteProcessMemory, no VirtualAllocEx anywhere in the IAT.

## 1. Binary identity

Opened this session, path copied to scratchpad `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\Potassium_launcher.exe`. Confirmed SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1`, 28,502,528 B, PE32+ x86_64.

Install layout (verified via Glob + ls):
```
C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\
├── Potassium.exe              (28.5 MB — THIS, the Tauri launcher)
├── WebView2Loader.dll         (159 KB — sits beside .exe, LoadLibrary'd at runtime)
├── msvcp140.dll               (558 KB — MSVC STL, dynamic CRT)
├── vcruntime140.dll           (124 KB)
├── vcruntime140_1.dll         ( 50 KB)
├── bin\
│   ├── Potassium.dll          (10.5 MB — the INTERNAL runtime per F01-F138)
│   ├── Decompiler.exe         (2.7 MB — bytecode decompiler tool)
│   ├── monaco\                (Microsoft Monaco code editor assets)
│   ├── themes\                (UI themes)
│   ├── data.json / settings.json / tabs.json / user.bin  (user state)
├── autoexec.lnk / scripts.lnk / workspace.lnk
└── Potassium.exe.WebView2\    (WebView2 user data dir — user profile, cache)
```

## 2. PE imports (28 DLLs, 517 fns, imphash `f74d89b5b630e867387f7f9e4c5b1454`)

Source: `inspect_pe_imports` evidence (full JSON at `tool-results/mcp-rea-inspect_pe_imports-1795989048529-bhvmf2.txt` this session).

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

Key present / absent:
| API | Present? | Note |
|---|---|---|
| `WebView2Loader.dll` | **absent from IAT** | LoadLibrary'd at runtime from alongside .exe |
| `WinHTTP` / `WinInet` | **absent** | HTTP via rustls/hyper statically linked (visible in strings) |
| `CreateProcessW` | **yes** | Spawns child processes (Roblox, Decompiler?) |
| `OpenProcess` | **yes** | Gets handle to Roblox |
| `CreateToolhelp32Snapshot` + `Process32FirstW` | **yes** | Finds RobloxPlayerBeta PID |
| `DuplicateHandle` | **yes** | Handle-hijack primitive candidate |
| `NtCreateNamedPipeFile` | **yes** (ntdll direct) | IPC primitive |
| `WriteProcessMemory` / `VirtualAllocEx` / `CreateRemoteThread` / `NtCreateThreadEx` | **ALL ABSENT** | Injection does NOT use classic cross-process write path |
| `NtMapViewOfSection` / `MapViewOfFile` | absent from IAT | (consistent with F69 on Potassium.dll — section-mapping not direct here) |
| `SetWindowsHookEx` | absent | not DLL-via-hook injection |
| `CoCreateInstance` / `CoInitializeEx` | yes | COM, needed by WebView2 |

Windows GUI stack (`user32` 121 fns + `RegisterClassExW` + `CreateWindowExW`) = real Win32 window hosting WebView2 widget.

## 3. UI stack — byte-cited strings

From strings sweep of launcher .exe (118,770 ASCII strings ≥ 6 chars, this session):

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
- Dev URL baked in: `http://localhost:1420/` (standard Tauri dev-server port) — the shipped release still carries this string in the binary; actual prod entry is `index.html` (asset served from embedded Tauri `assetsResolver`, path `mainindex.html`)
- WebView2Loader.dll resolution: Potassium uses the loader DLL sitting beside the .exe, then falls back to installed Microsoft Edge WebView2 runtime (`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` env)

NO ImGui, NO Qt, NO Dear-ImGui-renders-in-DX11-overlay, NO custom D3D shell — **Potassium's UI is HTML+JS inside a browser widget**. The 64KB XOR-C4 payload at Potassium.dll `0x180470000` (per F65) is the in-process ImGui overlay used INSIDE Roblox, orthogonal to this launcher UI.

## 4. Comms channels — Tauri IPC + WebSocket + MCP + injector

Byte-cited strings (this session):

### 4.a Tauri command surface (invoked from WebView2 JS → Rust)

```
logout session_status ws_clients run_script mcp_status mcp_reply
integrations_status integration_connect integration_disconnect
set_config set_multi_instance ws_listening detach
scripts_list scripts_read scripts_write scripts_create_file
scripts_create_folder scripts_delete scripts_reveal scripts_rename scripts_move
client-named client-authed console-clear clients-changed console
```

That's 23 Tauri command names + 5 event names for WebView2 → Rust-backend IPC. These are the primary **UI ↔ backend** channel. No named pipes used here — Tauri's own `window.__TAURI__.invoke` bridge = JSON-RPC over `postMessage`.

### 4.b WebSocket server (Rust → in-process Potassium.dll in Roblox)

Strings:
- `ws_clients`, `ws_listening` — WS server management commands
- `client-named`, `client-authed`, `clients-changed`

Potassium.dll imports `winhttp.dll` (per F138 — not shown here but byte-cited elsewhere) — it opens a WebSocket client FROM INSIDE Roblox back to the launcher's WebSocket server. This is the **script-run channel**: user pastes Luau in the Monaco editor (WebView2), clicks Execute, Tauri command `run_script` fires over Tauri-IPC to the Rust backend, backend broadcasts over WebSocket to the attached Potassium.dll inside Roblox, Potassium.dll runs the script via the cb-install chain.

### 4.c MCP (Model Context Protocol) streamable HTTP server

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

Potassium launcher embeds **rmcp 2.2.0** (Rust MCP server) as a streamable-HTTP endpoint. Bearer-token-authenticated. This is a **Claude/Cursor/VSCode MCP integration surface**: the launcher exposes Roblox-execution capabilities to an external AI client. The ChatMessage/allowance/model strings suggest Potassium ALSO consumes an LLM backend (its own hosted model or a user-supplied key) for in-UI assistant features.

### 4.d Injector (child process → Roblox)

```
src\injector.rs
"No Roblox client found. Start the game, then attach."
"Injector not found. Turn off your antivirus and restart Potassium."
"Injection failed (exit code "
```

The injector is a **separate executable** — "Injector not found" (file-not-present error, not API-not-found) + "exit code" (child process exit) = injection happens via `CreateProcessW` launching a helper binary. NOT embedded in Potassium.exe body. Not in the install dir glob either — the "Injector" must be downloaded/dropped at runtime, or embedded as a resource and written to disk before launch (classic drop-and-exec pattern; the AV guidance suggests the injector trips Defender heuristics).

Rust ownership: `src\injector.rs` present in launcher but just the orchestrator (find Roblox, spawn injector, capture exit code). Actual IAT lacks WPM/VAE/CRT → confirmed the HEAVY lift is in the child.

Candidate injector mechanism (consistent with CorvusExec's own loader/notoken handle-hijack path): spawn Roblox suspended, DuplicateHandle a signed-shim handle, TP_DIRECT work-item queued into Roblox's worker pool, section-mapped Potassium.dll gets executed via existing handle pathway. Or simpler: spawn Roblox, enumerate via Toolhelp, ping the injector-child binary with Roblox's PID and let it do its thing.

### 4.e Other comms-like primitives

- `NtCreateNamedPipeFile` (ntdll direct) → named-pipe IPC exists but no specific `\\.\pipe\XXX` string found in launcher — likely used for Tauri's internal stdio-to-webview capture
- `ws2_32.dll` 21 fns → Winsock for the WebSocket + MCP HTTP servers
- `bcryptprimitives.dll!ProcessPrng` → Windows RNG for token/nonce generation

## 5. Roblox integration — version pinning + brand touching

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

- Backend endpoint: `files.potassium.pro/version` — serves a JSON doc mapping current Roblox build → whatever Potassium needs pinned (offsets, launcher metadata, Hyperion deploy-state). Strongly implies off-host update feed; Potassium.dll's hard-coded cert `Google Trust Services WE1` (per F138) is pinned for TLS to this endpoint.
- `ROBLOX_singleton` — mutex name Potassium owns to prevent multi-launch of its own shell (Rust `src\singleton.rs` = standard Tauri singleton pattern).
- NO raw mention of `Byfron` or `Hyperion` in launcher.exe in plain text — matches F50 (both hidden across all four encodings).

## 6. Dependencies summary

Statically linked into Potassium.exe (via Rust/cargo):
- `tauri 2.11.2`
- `tauri_runtime_wry`
- `tauri_plugin_opener`
- `wry 0.55.1` (webview abstraction)
- `webview2-com 0.38.2`
- `tokio 1.52.3` (async runtime — `tokio-1.52.3\src\io\read_buf.rs`, `src\runtime\blocking\task.rs` strings present)
- `rmcp 2.2.0` (MCP server)
- `rustls` (TLS — `peer closed connection without sending TLS close_notify` string)
- `rustls-pki-types`, `webpki` (cert validation — `rustls/manual/_03_howto/index.html#unexpected-eof` string present)

Dynamically linked at load time:
- `WebView2Loader.dll` (beside .exe)
- `msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll` (MSVC STL + CRT, dynamic — contrast with Potassium.dll which is /NODEFAULTLIB)

## 7. Delta vs CorvusExec `corvus_external/`

CorvusExec already runs a Tauri UI (per MEMORY #-1 HYBRID architecture + Phase-2 metric). Delta:

| Property | Potassium launcher | CorvusExec external |
|---|---|---|
| Framework | Tauri 2.11.2 + wry 0.55.1 | (owner-confirmed) Tauri (version?) |
| WebView | WebView2 | WebView2 |
| UI payload | Monaco + custom tabs | Tauri test fixture |
| Backend lang | Rust | Rust (Tauri default) |
| Injector | child-process `src\injector.rs` → handle path, DuplicateHandle+NtCreateNamedPipeFile | loader.exe (notoken, TP_DIRECT + SEC_IMAGE pool disguise) |
| Comms to in-process .dll | WebSocket (wintaht in Potassium.dll) | host_bridge test suite (direct pipe per Nov-29 Phase-2 prove) |
| MCP server | **rmcp 2.2.0 bearer-auth** | **ABSENT** |
| Chat/LLM allowance UI | present | absent |
| Backend endpoint | `files.potassium.pro/version` | our own |
| Monaco editor | **embedded under bin\monaco\** | absent |
| Multi-tab persistence | tabs.json + settings.json | absent |

Potassium's launcher is a FULL commercial scripting IDE — Monaco editor, tabbed workspace, persistent user state, MCP integration (so you can wire ChatGPT/Claude/Cursor to drive scripts), script library management. CorvusExec's `corvus_external/` is Tauri-shaped but Phase-2-only (hello world button).

## 8. Phase-C relevance

Dla CorvusExec Phase-C runtime posture (NOT the UI):
- **UI stack** of launcher = orthogonal to runtime.dll invisibility. Doesn't drive posture.
- **Injector mechanism** is interesting: `CreateProcessW` + `Toolhelp32` + `DuplicateHandle` + `NtCreateNamedPipeFile` + **no WPM/VAE/CRT** = Potassium uses an out-of-process helper binary that does the actual cross-process work. Owner's `loader.exe` already uses notoken/TP_DIRECT — same philosophy.
- **WebSocket backchannel** (launcher Rust server ↔ in-process Potassium.dll inside Roblox) = the model CorvusExec can follow for its own in-process comms. Potassium.dll imports winhttp (prior F*). Our runtime.dll will need the same. This explains why Potassium.dll's imphash (per F01-F138) includes network APIs even though "minimal runtime" — the comms channel pulls in that surface.
- **Potassium bundles Monaco** (Microsoft code editor from VSCode) — for script editing. Commercial-grade UX that CorvusExec's Phase-F should eventually match for parity.

## 9. What this closes

- F172 ("find loader.exe binary") — **no standalone loader.exe in the install dir**. Potassium.exe is the Tauri shell that spawns a dynamically-written **Injector** helper. The IAT resolver / manual-map logic that F173 was supposed to walk is INSIDE that injector, not in Potassium.exe launcher. F173 may need refire against the Injector binary once it's located (likely dropped to %TEMP% at runtime based on the "Turn off your antivirus" string = AV-triggering drop).
- The "loader.exe" referenced in Plan §3 (kept-infra under `loader/` in CorvusExec) corresponds to CorvusExec's own injector, NOT a Potassium-shipped binary we can mirror.

## 10. Not done / open

- Injector helper binary not yet located on disk — likely runtime-dropped or embedded-as-rsrc (0x1402b1000 .rsrc is only 512 B, too small for the injector itself — so it's a dynamic drop).
- MCP command catalog (23 Tauri commands + N MCP tools) not yet mapped to specific Roblox primitives (which `tool_use` entries exist, which trigger `run_script`).
- Potassium backend protocol for `files.potassium.pro/version` not yet decoded (JSON shape unknown).
- Decompiler.exe (2.7 MB, in `bin\`) not walked — it's a Luau bytecode decompiler, likely owner's `Decompiler Tool` shipped alongside.

## 11. Byte provenance

All claims above cited to:
- `inspect_pe_imports` JSON: `C:\Users\dasti\.claude\projects\C--Users-dasti-Desktop-CorvusExec--claude-worktrees-multilayer-bypass-4bc5e0\b51beb3a-1a4c-47e8-bb02-b599fd089418\tool-results\mcp-rea-inspect_pe_imports-1795989048529-bhvmf2.txt`
- String sweep output: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\tasks\blhqjre1x.output` (118,770 ASCII strings extracted from launcher bytes, this session)
- Install layout: `ls /c/Users/dasti/Downloads/OpXOyuApWKTlFzrV (1)/` + `bin/` listings + Glob of `**/*` (this session)
- Imphash: `f74d89b5b630e867387f7f9e4c5b1454` (from inspect_pe_imports result)
- SHA256 of launcher: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (sha256sum, this session)
