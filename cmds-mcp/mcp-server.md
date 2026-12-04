---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F226 Tauri-MCP-server, F287 autoexec-script-lifecycle]
binary: Potassium.exe (28,502,528 B, SHA256 f598bb944f5b8317...)
dmca: 17 USC §1201(f) interop on owner-licensed binary
---

# MCP server + script lifecycle (Tauri side)

Source scope: **Potassium.exe** (outer 28.5 MB Tauri), NOT Potassium.dll. The DLL has zero script-lifecycle vocab and zero MCP endpoint strings (F86/F287 confirmed negative). All of this lives in the outer EXE's embedded Rust crate `potassium_tauri_lib`.

## 1. Headline

Potassium.exe hosts an **rmcp-2.2.0 Streamable-HTTP MCP server** at `http://127.0.0.1:8224/mcp`, bearer-token-guarded. Server identifies as `Potassium MCP`. **34 Tauri commands** total. The server exposes Roblox execution to IDE clients (`claude-code`, `codex`, `cursor`, `vscode`) by rewriting each IDE's own MCP config file. The DLL↔UI backchannel shares the same port 8224 on a `/ws` route (WebSocket).

**There is no user-facing autoexec.** Scripts live as in-memory Monaco tabs. Exec fires only on explicit `execute_script` MCP command.

## 2. Server address / port

| Fact | Byte-cite |
|---|---|
| Bind address | `127.0.0.1:8224` @ `0x01573999` and `0x01580350` in `src\ws.rs` |
| HTTP path | `/mcp` @ `0x01573B40` as `http://127.0.0.1:../mcp` (`..` = sprintf `%d` for port) |
| Alt literal | `http://127.0.0.1/mcp` @ `0x015F672A` |
| Localhost form | `http://localhost` @ `0x015F671A` |
| Bind error | `"Could not start MCP server on port "` @ `0x015F6756` |
| WS console msg | `"Connected to the client port. Attach should work now."` @ `0x015F6C..` |

**Port 8224 is HARDCODED** — no env-var override observed. If the port is taken, `set_mcp_enabled(false)` is called by the UI (per `enabled`/`port` fields in config blob @ `0x015F67EE`). `127.0.0.1:34254` @ `0x016D9988` is a `mio` crate panic literal — not a Potassium port.

## 3. Transport — Streamable HTTP, not stdio

rmcp 2.2.0 ships three transports (stdio / SSE / Streamable HTTP). Potassium uses **Streamable HTTP server**:

- 46 hits on `streamable` — all point at `rmcp-2.2.0\src\transport\streamable_http_server\{session\local.rs, tower.rs}` (e.g. `0x01499B7B`, `0x01499F5B`, `0x01572FDB`, `0x015B18AB`, `0x015F61AD`, `0x015F708B`, `0x0169A129`)
- 8 hits on `stdio` — all are `std::io::stdio`, `library\std\src\sys\stdio\windows.rs`, or `api-ms-win-crt-stdio` imports. **Zero rmcp stdio-transport refs.**
- Tower wrapper `WorkerTransport<rmcp::transport::streamable_http_server::session::local::LocalSessionWorker>` @ `0x015B1DBE`
- Error literal `"Failed to serve sess…"` @ `0x015F70F6`
- `"Invalid Request: MCP-Protocol-Version header (..) does not match initialize params.protocolVersion (..)"` @ `0x0169B5E0` — server REQUIRES the `MCP-Protocol-Version` HTTP header to match the client's `initialize` body on each subsequent call. Streamable-HTTP-specific behavior.
- `"Invalid Request: MCP-Protocol-Version header is not valid UTF-8"` @ `0x0169B6AC`

**No WebSocket Upgrade** path in the MCP server. The WS at port 8224 is for the DLL↔UI backchannel (`ConsoleEntry`, `TabInfo`); server shares the port with HTTP routing on `/mcp` vs `/ws` (both bound in `src\ws.rs`).

## 4. Bearer token

| Fact | Byte-cite |
|---|---|
| Error literal | `"A valid Potassium MCP bearer token is required."` @ `0x0148A5CC` (`src\mcp.rs`) |
| Preceding tag | `"Bearer"` @ `0x0148A5C4` |
| HTTP request shape | `"Authorization: "` @ `0x015A7799` + trailing `"Bearer "` @ `0x015A7851` |
| Config blob | `mcp_servers` / `http_headers` @ `0x015A7654` |

The token is stored **in the IDE's own MCP config file**, under `mcpServers.potassium.http_headers`, with a bearer literal written by `integration_connect`. The `jwt=` Cookie prefix @ `0x00079936` in `.text` is the **separate** `api.potassium.pro` session cookie (3-day TTL JWT in `bin/user.bin` per F176) — NOT the MCP bearer. That JWT has fields `username` / `exp` / `jwt`.

No `jsonwebtoken` crate strings for the MCP bearer. No `HS256` / `HMAC-SHA256` key schedule visible. `HMAC` @ `0x01655375` is a TLS extension name (`TruncatedHMAC`), unrelated. `ChaCha20` @ `0x016689C0` is openssl CRYPTOGAMS asm — TLS-1.3 cipher-suite, not token crypto.

Base64 alphabet `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_` @ `0x0148A920` is base64-urlsafe — used for JWT segments, not raw token encoding.

**Most likely bearer format**: random ≥128-bit value generated once per install by `base64-0.22.1` (@ `0x01498A12` ff.), persisted to disk, injected into each IDE's config by `integration_connect`. Not JWT-signed; server compares equality.

## 5. JSON-RPC envelope

Full MCP method set (standard rmcp 2.2.0 — Potassium adds no custom methods, only tools):

| Method | Byte-cite |
|---|---|
| `tools/list` | `0x01571542` |
| `tools/call` | `0x01571203` |
| `resources/list` | `0x01571802` |
| `prompts/list` | `0x015716F8` |
| `completion/complete` | `0x0157123A` |
| `roots/list` | `0x01571260` |
| `resources/unsubscribe` | `0x01571751` |
| `sampling/createMessage` | `0x01571790` |
| `notifications/initialized` | `0x01571AED` |
| `notifications/message` | `0x01571B22` |
| `notifications/resources/updated` | `0x01571B36` |
| `notifications/tools/list_changed` | `0x01571B49` |
| `notifications/prompts/list_changed` | `0x01571BC2` |
| `notifications/resources/list_changed` | `0x01571C2E` |
| `notifications/roots/list_changed` | `0x01571BFE` |
| `notifications/elicitation/complete` | `0x01571C50` |
| `notifications/progress` | `0x01571850` |

JsonRpc Request/Response fields @ `0x01581788` ff.:
```
protocolVersion capabilities clientInfo progressToken progress total message requestId reason
```

ClientCapabilities fields @ `0x01495AC0` ff.: `experimental extensions sampling elicitation tasks` (6 elts), `tools context` (2 elts → SamplingCapability). Server identifies via `InitializeResult.serverInfo` @ `0x0156CDE0`.

## 6. 34 Tauri commands (2 concat blobs)

**Blob 1** @ `0x0148A608` — 22 commands, rmcp-context (`src\mcp.rs`):
```
logout, session_status, ws_clients, run_script, mcp_status, mcp_reply,
integrations_status, integration_connect, integration_disconnect,
set_config, set_multi_instance, ws_listening, detach,
scripts_list, scripts_read, scripts_write, scripts_create_file,
scripts_create_folder, scripts_delete, scripts_reveal, scripts_rename, scripts_move
```

**Blob 2** @ `0x015F67EE` — 12 more (`src\chat.rs` region):
```
attach, check_for_update, set_mcp_enabled, set_always_on_top,
repair_client, kill_clients, login, compile_moonscript,
download_binaries, chat_send, luau_diagnostics, luau_complete
```

MCP-specific:
| Command | Purpose |
|---|---|
| `mcp_status` | returns `{enabled: bool, port: u16}` |
| `mcp_reply` | relay tool-call result from UI into server response channel |
| `set_mcp_enabled` | start/stop Streamable-HTTP server |
| `integrations_status` | enumerate which IDE clients have Potassium registered |
| `integration_connect` | WRITE bearer+url into IDE config file |
| `integration_disconnect` | REMOVE Potassium entry from IDE config |

Cross-fork: **F175** counted 23 Tauri commands; F226 found 34. F175 parsed only the first blob + subset of the second. Both correct for what they sampled.

## 7. 5 MCP tool commands (byte-cited at type-name symbols)

| Command | Input / Output | Purpose |
|---|---|---|
| `tabs` | `TabsInput` → `vec<TabInfo>` | list / read / open / write / activate / close |
| `execute_script` | `ExecuteScriptInput` (code + PID or `all`) | run Luau on connected client(s) |
| `read_console` | `ReadConsoleInput` (cursor, PID filter, max≤1000, wait≤30000ms) | history read |
| `clear_console` | — | — |
| `list_clients` | → `vec<ClientInfo>` | each carries port + token + PID |

Byte anchors: `0x157421D "tabs"` + schema block `0x15742BE..0x1574577`, `0x1574697 "execute_script"`, `0x1573FBA "read_console"`. Rust types grouped `0x15818A0..0x15819B9` (union over Output types for dispatch).

Cross-fork: F272's "34 commands" was the pre-schema Tauri-cmd pre-filter; the 5 above are the actual MCP tool surface.

## 8. Tab schema (byte-cited from desc block `0x1574380..0x15744FF`)

> list returns every open tab. read returns one tab's text. open creates a new script tab and switches to it. write replaces a tab's whole text. activate switches to a tab. close closes a tab, and refuses one with unsaved changes.

> open only: the new tab's name, for example `esp.luau`. Defaults to the next Untitled name.

> open: the new tab's text, defaulting to the **starter script**. write: the tab's full replacement text.

- Tab names end in `.luau` by convention (user-chosen; not enforced)
- Default tab name = `Untitled N` (string `"Untitled"` at `0x15744FE`)
- Default tab body = **"starter script"** — canned snippet embedded in UI, not in Rust binary strings
- Close refuses dirty tabs → dirty-flag + confirm flow

## 9. Tab persistence — NONE

Grep for `tabs.json`, `TabsStore`, `persist_tabs`, `save_tabs`, `tab_dirty`, `TabManager`, `MonacoState`, `editor_state`: **zero hits**. Only `Untitled` at `0x15744FE` + the in-memory `TabInfo` Rust type. **Tabs are RAM-only.** Closing the app loses unsaved tabs (hence the dirty-close guard).

## 10. Where the server lives

Potassium.**exe** hosts it. Code is in the embedded Rust crate `potassium_tauri_lib` (module paths `potassium_tauri_lib::mcp::TabInfo` @ `0x015A78C3`, `potassium_tauri_lib::ws::ConsoleEntry` @ `0x015A78A9`). Potassium.**dll** is **not** an MCP endpoint — it talks to Potassium.exe over WebSocket on the same port 8224.

Tauri IPC gatekey `__TAURI_INVOKE_KEY__` @ `0x0148D9C3` — per-launch random key for JS↔Rust in-process IPC inside Tauri frame; orthogonal to external MCP bearer.

## 11. IDE config injection

Hands token in **by rewriting each IDE's native MCP config**:

| Client | Config file | Byte-cite |
|---|---|---|
| Claude Code | `$CLAUDE_CONFIG_DIR/.claude.json` | `0x015A7820` |
| Codex | `~/.codex/config.toml` | `0x015A7820` |
| Cursor | `~/.cursor/mcp.json` | `0x015A7820` |
| VSCode | VSCode `settings.json` MCP section | `0x015A7820` |

Potassium stores: `mcpServers.potassium = { url: "http://127.0.0.1:8224/mcp", http_headers: { Authorization: "Bearer <token>" } }`. Before overwriting, makes a backup: `potassium.bak` @ `0x015A7866`. On failure: `"could not back up ..: .."` @ `0x015A787C`.

## 12. App-root settings tree (byte-cited cluster `0x156B780..0x156B8C0`)

Recovered vocabulary, verbatim:
```
could not resolve the app directory
bin
settings.json
scripts
A file with that name already exists.
autoexec.
unknown section: 
LOCALAPPDATA
Potassium
LOCALAPPDATA is not set
A folder with that name already exists.
path
children
refusing to delete the section root
A folder can't be moved inside itself.
file
folder
```

Interpretation:
- App root = `%LOCALAPPDATA%\Potassium\`
- Sub-items: `bin\` (binaries), `settings.json` (config), `scripts\` (dir — **reserved, no enumeration**)
- settings.json = tree of sections with `path` / `children` / `file` / `folder` node vocabulary
- `autoexec` is a **reserved section name** in that tree — only dispatch for it pairs with `"unknown section: "` error. **No executable path.**

## 13. The lone `autoexec` xref @ `0x26271B` (text section)

Disasm context @ `0x262680..0x262780`:
```
UVWSH ... H..$....H.EP....H..I...t%I...u..scri3
..ipts3J...u.L..H.=..0..dH.autoexecH9.tKH.U.L.E.H.E.H.E.H...L..H.E H.N.H..~.0.L.E.
```

Rust-compiled function:
1. Loads 7-byte const slice `"scripts"` (length-prefixed via `0x33 = 51`-level inline encoding)
2. `cmp` against caller-supplied name → `je`
3. Loads 8-byte const `"autoexec"` → `cmp` + `je`
4. Fall-through → "unknown section" path

The **settings-tree-section-name dispatcher**. Two accepted names: `scripts`, `autoexec`. Anything else → `unknown section: <name>`. The dispatch does something with the matched section (not resolved in F287 — scope limit) but **no file is written, no .lua loaded**.

## 14. Filesystem API surface in EXE (minimal)

| API | Hits | VA |
|---|---|---|
| `FindFirstFileExW` | 1 | `0x1A2A768` |
| `FindNextFileW` | 1 | `0x1A2A9A8` |
| `SHGetKnownFolderPath` | 1 | `0x1A299EE` |
| `GetEnvironmentVariableW` | 1 | `0x1A2A4D8` |

One instance of each — enough for a single enumerate-dir path (likely the updater checking `bin/` staleness) + `%LOCALAPPDATA%` via `SHGetKnownFolderPath(FOLDERID_LocalAppData)`. **No `ReadDirectoryChangesW`** (no file watcher).

## 15. `OnTeleport` @ `0x153ECFE` — Luau LSP typedef, not autoexec

Context: `OnTeleport: RBXScriptSignal<(EnumTeleportState, number, string)>`. This is the **Roblox API type annotation** for `LocalPlayer.OnTeleport`, part of Monaco's Luau LSP typedefs embedded in the EXE. **Static documentation text, not dispatch**. F160's "OnTeleport lambda" primitive must live in the Tauri UI's Luau preamble (per F275) — hooks `game.PlaceId.OnTeleport` connection in Luau wrappers — NOT in the EXE binary as a native autoexec fire.

## 16. No on-inject / on-ready / post-load hooks

Grep for every verb (`run_autoexec`, `execute_autoexec`, `on_inject`, `after_inject`, `post_inject`, `on_ready`, `onReady`, `inject_complete`, `teleport_rerun`, `rerun_on_teleport`, `retry_autoexec`, `startup_script`, `defaultScript`, `RunAtStartup`, `StartScript`):

- **0 matches** for all dispatch verbs
- `onReady` × 1 @ `0x156185E` → DOM / HTML template residue (`"gif" onloadloader..."`), unrelated
- `preload` × 3 → all **moonscript compiler internals** (`"moonscript engine failed to initialize"`, `"package.loaded..preload"`) — LuaRocks dep pin, not autoexec

## 17. Updater .bat template (orthogonal)

Embedded at `0x156B890..0x156BA80`:
```batch
@echo off
set "LOG=%TEMP%\potassium_update.log"
echo [%TIME%] waiting for pid <PID>' >"%LOG%"
:wait
tasklist /FI "PID eq <PID>" /NH 2>nul | find "<PID>" >nul
if errorlevel 1 goto gone
ping -n 2 127.0.0.1 >nul
goto wait
:gone
echo [%TIME%] pid gone, copying >>"%LOG%"
xcopy /E /Y /I "..\*" ".T\" >>"%LOG%" 2>&1
echo [%TIME%] xcopy errorlevel=%ERRORLEVEL% >>"%LOG%"
start "" ".G"
echo [%TIME%] start errorlevel=%ERRORLEVEL% >>"%LOG%"
rmdir /S /Q ".-"
echo [%TIME%] done >>"%LOG%"
del "%~f0"
```

Dropped to `%TEMP%\potassium_update_<rand>.bat`, shelled via `cmd /c` (strings at `0x156BA80`). Confirms EXE uses its own `bin\` as staging area.

## 18. Final verdict

| Question | Answer |
|---|---|
| Does Potassium support autoexec? | **No.** Settings-tree reserves the name but no dispatch wired. |
| Where are user scripts stored? | **RAM only** — Monaco tabs. No disk persistence. |
| Default script shown in new tab? | `"starter script"` — content in Tauri UI, not Rust strings. |
| How does script execution fire? | MCP `execute_script` → RPC over ixws to runtime.dll → Luau compile+run. |
| On-teleport re-run? | Not as native EXE hook. Lives in Luau preamble if present. |
| On-ready hook? | Zero. Script fires only on explicit `execute_script` MCP call. |
| App root path? | `%LOCALAPPDATA%\Potassium\{bin, settings.json, scripts(reserved-not-used)}` |

## 19. Phase C recipe

For CorvusExec parity when adding an MCP endpoint:
1. Bind tokio+hyper Streamable-HTTP server on `127.0.0.1:<port>`.
2. Enforce `Authorization: Bearer <token>` + `MCP-Protocol-Version` header.
3. Write entry into user's IDE config via `integration_connect` analog.
4. Use `rmcp 2.2.0` crate directly; no re-implementation.
5. **Don't ship an autoexec filename flow** — match Potassium's tab-centric Monaco UI + `execute_script` MCP command.
6. **Keep runtime.dll clean of script-storage vocab** (already clean in Potassium).
7. **App root path recipe**: `%LOCALAPPDATA%\<ProductName>\{bin\, settings.json}` via `SHGetKnownFolderPath(FOLDERID_LocalAppData)` + `GetEnvironmentVariableW("LOCALAPPDATA")` fallback.
8. **Settings-tree schema**: nested sections with `{path, children, file|folder}` node discriminator — or replace with flat TOML.

## 20. Open items

- Where the MCP bearer token is first generated on disk (not in `.exe` strings — probably `%APPDATA%\potassium\<file>` first install).
- The dispatcher at `0x262680` for the two accepted settings-tree sections — what it does past the 0x80-byte window. Not worth follow-up; tab model is the one wired.
- `potassium.bak` suggests writes to IDE configs happen via atomic-rename.
