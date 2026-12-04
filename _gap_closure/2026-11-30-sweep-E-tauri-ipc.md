# Sweep E: Tauri IPC catalog, outer Potassium.exe

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (matches task), 28,502,528 bytes, PE32+ x86_64, ImageBase `0x140000000`.

Method: REA was unstable this session. `search_strings` and `procedure_info` each hung for the full 1800 s idle timeout. `find_xrefs_to_name` returned a subject that is `Potassium.dll` (sha `e3a33383...`, path under `CorvusExec\...\bin\`), not this exe, so REA results were not used. All evidence below comes from direct byte reads with Python (`-I`) over the exe file:
- PE headers and sections.
- ASCII string scan (`[\x20-\x7e]{4,}`) over the whole file.
- RIP-relative `LEA` scan over `.text` (`48|4c 8d 05 disp32`).
- `.pdata` RUNTIME_FUNCTION table for function bounds.

Address conversions used:
- `.text`: file `0x400` = RVA `0x1000`.
- `.rdata`: file `0xe9f800` = RVA `0xea1000`, so RVA = file + `0x1800`.
- VA = `0x140000000` + RVA.
- File offsets are written `file 0x...`; RVA/VA are given explicitly.

## 1. Section layout (byte-cited)

| section | RVA | VSize | raw ptr | raw size |
|---|---|---|---|---|
| .text | 0x1000 | 0xe9f2c7 | 0x400 | 0xe9f400 |
| .rdata | 0xea1000 | 0xb8c2c0 | 0xe9f800 | 0xb8c400 |
| .data | 0x1a2e000 | 0xb470 | 0x1a2bc00 | 0x8c00 |
| .pdata | 0x1a3a000 | 0xd1574 | 0x1a34800 | 0xd1600 |
| .rsrc | 0x1b0c000 | 0x1bae0 | 0x1b05e00 | 0x1bc00 |
| .reloc | 0x1b28000 | 0xcfe4 | 0x1b21a00 | 0xd000 |

Source: PE header read at file `0x128` ("PE\0\0"), nsec = 6, magic `0x20b`.

## 2. Tauri stack identification (strings)

- Crate path: `[crates]\index.crates.io-1949cf8c6b5b557f\tauri-2.11.2\src\ipc\mod.rs` at file `0xea1954`.
- Crate name `potassium_tauri_lib` (app lib): `potassium_tauri_lib::mcp::TabInfo` at file `0xea1daf`, plus `mcp::TabsInput`, `mcp::TabsOutput`, `mcp::ListClientsOutput`, `mcp::ReadConsoleInput/Output`, `mcp::ClearConsoleOutput`, `mcp::ExecuteScriptInput/Output` (file `0x1573cc7`..`0x15741a8`), `ws::AppState`, `ws::ConsoleEntry`, `luau::Analyzer`, `moonscript::Engine`.
- Webview frontend asset: `/assets/webview-BXC5HnUp.js` at file `0xef4fe8`.
- Tauri internal JS: `window.__TAURI_INTERNALS__.invoke(` at file `0x14883b0` and `0x14884f0`; `__TAURI_INVOKE_KEY__ expected` at file `0x148d9ae`; header names `Tauri-Invoke-Key`, `Tauri-Callback`, `Tauri-Error`, `Tauri-Channel-Id` at file `0x148c918` and `0x1488390`.
- Custom protocol / origin: `tauri://localhost` at file `0x148a1a0` (RVA `0x148b9a0`), `://tauri.localhost` at file `0x148d743`, `customProtocolIpcBlocked` at file `0x148ae60`.

Tauri version confirmed by the crate path only. `2.11.2` also appears in a metadata string at file `0x148c6e0`.

## 3. Tauri plugin list (bundled)

Only one plugin appears as a crate-name string: **tauri-plugin-opener**, string `tauri_plugin_opener::Opener<...>` at file `0x148d455` (RVA `0x148ec55`).

Other `plugin:<name>|<cmd>` prefixes are present. These are Tauri core plugin command names compiled into the binary, not third-party crates. Groups seen (file offsets in `0x15f5xxx`..`0x15f5c37` and `0x1489630`..`0x1489990`):

| plugin | commands seen (byte-cited string) |
|---|---|
| app | `bundle_type`, `register_listener`, `supports_multiple_windows`, `version` (file `0x15f52bc`..`0x15f5359`) |
| event | `emit_to`, `unlisten` (file `0x15f537c`, `0x15f53a3`) |
| image | `from_path`, `rgba` (file `0x15f53cf`, `0x15f53f5`) |
| menu | `append`, `insert`, `is_enabled`, `popup`, `remove`, `set_accelerator`, `set_as_help_menu_for_nsapp`, `set_as_windows_menu_for_nsapp`, `set_enabled`, `set_text` (file `0x15f5417`..`0x15f55c2`) |
| opener | `open_url` (file `0x148adcd`, `0x15f55e6`) |
| path | `basename`, `extname`, `join`, `resolve` (file `0x15f561c`..`0x15f5692`) |
| resources | `close` (file `0x15f56c2`) |
| tray | `remove_by_id`, `set_icon_as_template`, `set_menu`, `set_temp_dir_path`, `set_tooltip` (file `0x15f56ed`..`0x15f57cb`) |
| webview | `get_all_webviews`, `set_webview_zoom`, `webview_size`, `set_webview_*` family (file `0x15f57f9`..`0x15f587d`; `0x1489990` cluster) |
| window | ~40 names: `available_monitors`, `current_monitor`, `get_all_windows`, `inner_size`, `is_always_on_top`, `is_decorated`, `is_focused`, `is_maximizable`, `is_minimizable`, `is_resizable`, `maximize`, `monitor_from_point`, `outer_size`, `scale_factor`, `set_always_on_top`, `set_size`, `theme`, `toggle_maximize`, `internal_toggle_maximize` (file `0x15f58b3`..`0x15f5c37`, `0x1491ebd`) |

Full cluster of window/webview API names: file `0x1489630`..`0x1489a40`. These are Tauri core window/webview built-ins, not app commands.

## 4. Window / app event names (emit / listen)

- `tauri://resize`, `tauri://move`, `tauri://close`, `tauri://destroyed`, `tauri://blur`, `tauri://focus`, `tauri://drag`, `tauri://theme` (file `0x1491f76`..`0x149202b`; RVA +0x1800).
- `tauri://webview` at file `0x157bd28`, `tauri://window` at file `0x15ad868`.
- `__TAURI_CHANNEL__` at file `0x1488367`; `__TAURI_EVENT_PLUGIN_INTERNALS__` at file `0x1488960`.
- Rust symbols: `plugin:event|emit_to` at file `0x15f537c`, `emit_to target listen handler unlisten` at file `0x15f75d0`.

No app-level event names (for example `script:output`, `console:entry`) were found by the string scan. `ws::ConsoleEntry` exists as a type, but its event-name string was not located.

## 5. Command catalog

### 5a. App-level Tauri `invoke` commands

**Correction (coordinator pass, pefile, 2026-11-30):** the earlier statement "no app-level invoke names found" was wrong. The pefile pass found app-level command-name blobs in `.rdata` (RVA-addressed, NUL-free, boundaries inferred from known tokens):

- **Blob A, RVA `0x148ac40`..`0x148ae00`** (next to `__TAURI_INVOKE_KEY__`, RVA `0x148f1ae`): `compile_moonscript`, `check_for_update`, `luau_diagnostics`, `download_binaries`, `set_always_on_top`, `integration_disconnect`, `integrations_status`, `integration_connect`, `reveal_item_in_dir` (opener plugin), plus the Tauri window/webview core-API cluster (`multiple_windows`, `set_dock_visibility`, `remove_data_store`, ...).
- **Blob B, RVA `0x15f8000`..`0x15f8200`** (`src\chat.rs` region): `set_always_on_top`, `window`, `onrepair_client`, `pid`, `installDir`, `kill_client`, `pid`, `login`, `username`, `password`, `compile_moonscript`, `engine`, `source`, `download_binaries`, `chat_sendmessage`, `luau_diagnostics`, `analyzer`, `luau_complete`, `line`, `column`, `Potassium`, URL `https://chat.potassium.pro/chat`, `chat-delta`.
- **Capability/permission strings, RVA `0x15f54c0`..`0x15f6a80`:** `core:path:default core:event:default core:window:default core:webview:default core:app:default core:image:default core:resources:default core:menu:default core:tray:default`, `allow-tauri-version allow-identifier allow-bundle-type allow-register-listener allow-remove-listener allow-supports-multiple-windows allow-default-window`, `allow-default-urls`, `reveal_item_in_dir`, `deny-reveal-item-in-dir`.

Which of these are `#[tauri::command]` invoke handlers versus WS/MCP action names was **not resolved** (no LEA-site mapping done for blobs A and B). Arg-name ownership in Blob B is ambiguous, because the strings are concatenated. Task-list guesses `run`, `stop`, `inject`, `read_file`, `write_file`, `list_scripts`, `save_script`, `settings_get`, `license_check`, `hwid_get`, `attach`, `decompile`, `update_check` were **not** found as strings.

### 5b. WebSocket / MCP action router (app-level control plane)

A single contiguous name blob at **file `0x148a608`** (RVA `0x148be08`, VA `0x14148be08`), NUL-free, concatenated:

`logout session_status ws_clients run_script mcp_status mcp_reply integrations_status integration_connect integration_disconnect set_config set_multi_instance ws_listening detach scripts_list scripts_read scripts_write scripts_create_file scripts_create_folder scripts_delete scripts_reveal scripts_rename scripts_move main`

Each name is referenced by a RIP-relative `LEA` in `.text` (no 8-byte or 4-byte table pointers exist for them). Match-arm style dispatch. Each `LEA` site was mapped to its enclosing function with `.pdata` bounds.

| command_name | blob file off | RVA | LEA site VA | enclosing fn VA (size) | arg names (JSON keys adjacent in router, per-arm NOT verified) | Tauri plugin? | notes |
|---|---|---|---|---|---|---|---|
| logout | 0x148a608 | 0x148be08 | 0x14006ed42 | 0x1406d3e0 (17649) | jwt, username, user.bin | no | router arm, WS/MCP |
| session_status | 0x148a60e | 0x148be0e | 0x14006f022 | 0x1406d3e0 | jwt, exp, value | no | router arm |
| ws_clients | 0x148a61c | 0x148be1c | 0x14006f1a1 | 0x1406d3e0 | clients (ws::ConsoleEntry/ClientInfo family) | no | router arm |
| run_script | 0x148a626 | 0x148be26 | 0x14006f797 | 0x1406d3e0 | source, contents, id, pid | no | router arm; ExecuteScriptInput/Output type family |
| mcp_status | 0x148a630 | 0x148be30 | 0x140075f5c | 0x14075ee0 (679) | - | no | own function; "Potassium MCP bearer token is required." string nearby (file `0x148a5c0`, src\mcp.rs) |
| mcp_reply | 0x148a63a | 0x148be3a | 0x14006e816 | 0x1406d3e0 | id, value, error | no | router arm |
| integrations_status | 0x148a643 | 0x148be43 | 0x14006e693 | 0x1406d3e0 | - | no | router arm |
| integration_connect | 0x148a656 | 0x148be56 | 0x1400753d2 | 0x14075350 (1101) | - | no | own function |
| integration_disconnect | 0x148a669 | 0x148be69 | 0x14006e149 | 0x1406d3e0 | - | no | router arm |
| set_config | 0x148a67f | 0x148be7f | 0x140075a32 | 0x140759b0 (957) | - | no | own function |
| set_multi_instance | 0x148a689 | 0x148be89 | 0x14006ec10 | 0x1406d3e0 | enabled | no | router arm |
| ws_listening | 0x148a69b | 0x148be9b | 0x14006eb21 | 0x1406d3e0 | - | no | router arm |
| detach | 0x148a6a7 | 0x148bea7 | 0x14006db19 | 0x1406d3e0 | - | no | router arm |
| scripts_list | 0x148a6ad | 0x148bead | 0x14006fed2 | 0x1406d3e0 | path | no | router arm |
| scripts_read | 0x148a6b9 | 0x148beb9 | 0x1400705c5 | 0x1406d3e0 | path, content | no | router arm |
| scripts_write | 0x148a6c5 | 0x148bec5 | 0x14006ddd6 | 0x1406d3e0 | path, content | no | router arm |
| scripts_create_file | 0x148a6d2 | 0x148bed2 | 0x140076cc0 | 0x14076c40 (1467) | path | no | own function |
| scripts_create_folder | 0x148a6e5 | 0x148bee5 | 0x140074252 | 0x140741d0 (1229) | path | no | own function |
| scripts_delete | 0x148a6fa | 0x148befa | 0x140077642 | 0x140775c0 (1229) | path | no | own function |
| scripts_reveal | 0x148a708 | 0x148bf08 | 0x140074a80 | 0x14074a00 (1467) | path | no | own function |
| scripts_rename | 0x148a716 | 0x148bf16 | 0x140076340 | 0x140762c0 (1467) | path, to | no | own function |
| scripts_move | 0x148a724 | 0x148bf24 | 0x140073670 | 0x140735f0 (1778) | from, to | no | own function |
| main | 0x148a730 | 0x148bf30 | 0x14007f9e9 | 0x1407f5d0 (2785) | - | no | likely a CLI/entry-related string, not an IPC name; unverified |

Router function `0x1406d3e0` (size 17649, `.pdata` begin `0x6d3e0` end `0x718d1`) holds 13 arms: logout, session_status, ws_clients, run_script, mcp_reply, integrations_status, integration_disconnect, set_multi_instance, ws_listening, detach, scripts_list, scripts_read, scripts_write. The other 10 names sit in their own functions of 0.5-2.8 KB.

Arg names: the JSON key cluster at file `0x148c088`..`0x148c0e9` (RVA `0x148d888`..) reads `from to section path client enabled app content manager id ok value error snapshot pid source contents exp jwt username user.bin`, plus `state` and `fromSection`/`toSection`. Those are the keys the router reads and writes. Which key belongs to which arm was not per-arm verified.

### 5c. Other IPC-adjacent string tables (not commands)

- `Error deserializing 'plugins.` / `#' within your Tauri configuration:` at file `0x148e2a9`, `0x148e2c7`.
- `Tauri error header value must be a numeric string`, `Tauri callback header value must be a numeric string` at file `0x148c9e6`.
- `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER` at file `0x148c300`.
- `could not reach the webview to disable its browser shortcuts` at file `0xea1a58`.
- `The window could not do that.` at file `0x1486c17`.

## 6. Tauri invoke glue vs WS/MCP path

Verdict on the IPC backbone:

1. The webview runs `window.__TAURI_INTERNALS__.invoke(...)`. The `Tauri-Invoke-Key` header check exists (file `0x148c918`), so the Tauri IPC transport is present. Frontend script is `/assets/webview-BXC5HnUp.js` (file `0xef4fe8`).
2. Tauri core plugin commands (`plugin:window|*`, `plugin:webview|*`, `plugin:menu|*`, `plugin:tray|*`, `plugin:path|*`, `plugin:opener|open_url`, `plugin:app|*`, `plugin:event|*`) are the built-in invoke surface. They are not app logic.
3. The app-level control plane observed here is **not** Tauri `invoke`. It is a WS/MCP action router (`0x1406d3e0`) that switches on a JSON `action` string and reads JSON keys (`jwt`, `section`, `pid`, `source`, `contents`, `snapshot`, ...). Command names in 5b are the action names, and `run_script` / `scripts_*` / `integration_*` / `mcp_*` / `ws_*` are the surface a client drives.
4. Runtime chain at process level, as far as the bytes go: frontend `invoke` -> Tauri core (IPC key check) -> app Rust state (`AppState`, `Analyzer`, `Engine`) -> WS/MCP router for script exec and console. How `run_script` reaches the injected `runtime.dll` was not traced here.

Not verified: the mapping from `invoke` to these router arms, and whether the frontend actually calls `run_script` through the Tauri bridge or through a WS connection.

## 7. Limitations

- REA `search_strings` and `procedure_info` timed out (1800 s). `find_xrefs_to_name` bound to `Potassium.dll`, not this exe. REA results are not in this report. `close_binary` was not run because the REA session was unresponsive.
- Command handler VAs in 5b are the LEA sites and enclosing functions, not the handler bodies. Per-arm arg decoding and body analysis were not done.
- A scan of `.text` for `LEA` only covers `48|4c 8d 05 disp32` (RIP-relative). Other addressing forms could hide references.
- Plugin list covers only `plugin:<name>|` prefixes. Third-party plugin crate names other than `tauri_plugin_opener` were not present as strings.
- Scratch outputs used for this sweep: `_gap_closure\scratch_tauri_ascii.txt`, `scratch_clusters.txt`, `scratch_cmd_ptrs.txt`, `scratch_cmd_lea.txt`, `scratch_plugins.txt` (same folder). Delete once this note is accepted.

## 8. Addendum: pefile marker grep (coordinator request)

- Method: `pefile.PE(..., fast_load=True)`, `.rdata` `get_data()`, RVA = section VA + offset. No REA calls after the stop message.
- Marker hits: `invoke:` 0; `#[tauri::command]` 0; `ipc://` 0; `event:` 3 (inside tauri core JS and `CreateReviewableContentAsync` Luau text, not IPC); `tauri-plugin-` 4, all in `tauri-plugin-opener-2.5.4` source paths (`src\lib.rs`, `commands.rs`, `reveal_item_in_dir.rs`, `windows_shell_path.rs`) at RVA `0x15f832b`, `0x15f83b6`, `0x1692e7a`, `0x169311e`; `tauri://` 20 hits (RVA `0x148b9a0`..`0x14937a7`); `__TAURI_INVOKE_KEY__` 6 hits (RVA `0x148f1ae`, `0x1576361`, `0x16baa22`, `0x16bc735`, `0x16bcad7`).
- Snake-case nul-terminated identifiers in `.rdata`: 201 (raw list in `_gap_closure\_tmp_sweepE_markers.txt`; delete when accepted).
- Plugin crate version: `tauri-plugin-opener-2.5.4` (path string RVA `0x15f832b`). Supersedes the Tauri-core-only reading in section 3 for the opener plugin.
- Tauri core plugin permission IDs `core:app:default`..`core:tray:default` and `allow-*` strings are present at RVA `0x15f54c0`..`0x15f6a80`. That is a Tauri capability/permissions set, consistent with `invoke` gating.
- App command-name blobs A and B: see the Correction in section 5a. Handler LEA mapping for A and B is still open.
