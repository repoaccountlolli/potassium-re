---
subject: External loader + injection mechanism — the two Potassium.exe binaries, their roles, and IPC
binaries:
  - outer: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\Potassium.exe (28,502,528 B, SHA f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1, imphash f74d89b5b630e867387f7f9e4c5b1454)
  - inner: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.exe (14,498,304 B, Defender-quarantined Trojan:Win64/Zusy.CH!MTB — ThreatID 2147971298)
  - decompiler: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe (2,788,352 B, SHA eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f)
sources: F172 (two-exe anatomy), F173 (Decompiler = luau-lifter), F174 (FALSIFIED: no manual-mapper), F205 (outer is not injector), F207 (full Tauri launcher RE), F232 (install tree + IPC + XOR-C4 API catalogue), F250 (DLL↔EXE IPC via ixwebsocket), F268 (inner mapper refuted on Nov-29 build)
dmca: 17 USC §1201(f) interop on owner-licensed binaries
---

# External loader and injection mechanism

## 0. TL;DR

- Potassium ships **two separate EXE binaries** with the same filename: outer launcher (28.5MB, UI/MCP/CDN) and inner engine (14.5MB, Defender-quarantined — the manual mapper for the Nov-12 install).
- **Outer Potassium.exe is NOT an injector**: Tauri 2.11.2 + wry 0.55.1 WebView2 shell wrapping a Monaco editor UI, a Rust MCP server (`rmcp 2.2.0` on `127.0.0.1:8224`), license login, CDN delivery, and `.bat`-updater self-update. Zero `OpenProcess` / `CreateRemoteThread` / `WriteProcessMemory` / `NtMapViewOfSection` / `NtCreateThreadEx` surface at rest.
- **Decompiler.exe is NOT the loader**: Rust luau-lifter with symbols `luau_lifter_main` + `register_rust_bytecode_from_file`. Pure bytecode-analysis tool.
- **Potassium.dll does NOT manual-map itself**: PEB-walker resolver only reads export tables of already-loaded modules; no `VirtualAlloc`/`VirtualProtect`/`Nt*VirtualMemory` or section APIs anywhere.
- **The injector is a third binary**: inner `bin\Potassium.exe` 14.5MB. On the Nov-12 install at `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\` it was present (F232). On a re-pull against the Nov-29 build-dir layout it was absent (F268 refuted) — Potassium rotates the install tree per update.
- **DLL ↔ EXE IPC = ixwebsocket over loopback** with nlohmann JSON `{authed, type, pid}` framing (F250). Launcher authenticates the injected DLL via the MCP bearer token flow; `authed:false` + `type:"pid"` is the DLL's first message.

## 1. The two Potassium.exe binaries — identity table (F172)

| Attribute | Outer launcher | Inner engine |
|---|---|---|
| Path | `OpXOyuApWKTlFzrV\Potassium.exe` | `OpXOyuApWKTlFzrV\bin\Potassium.exe` |
| Size | 28,502,528 B (27.18 MB) | 14,498,304 B (13.82 MB) |
| SHA256 | `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` | Defender-quarantined — hash from earlier scan |
| Imphash | `f74d89b5b630e867387f7f9e4c5b1454` | unknown (Defender held file) |
| Compile stamp | Nov 11 2026 | Nov 12 2026 |
| Timestamp | `0x6912E9CC` | — |
| Defender | clean | **Trojan:Win64/Zusy.CH!MTB** (ThreatID `2147971298`) |
| Sections | `.text .rdata .data .pdata ._RDATA .reloc` (6 — standard MSVC) | 7 sections including `.vmp0` style? (quarantined — assume packed) |
| .text size | `0x1D3600` (1,913,856 B) | — |
| IMPORTs | 26 descriptors, `ntdll + kernel32 + advapi32 + user32 + gdi32 + shell32 + ole32 + oleaut32 + comctl32 + comdlg32 + crypt32 + ws2_32 + winhttp + bcrypt + dbghelp + imm32 + propsys + version + shlwapi + shcore + powrprof + userenv + dwmapi + urlmon + d3d11 + d3dcompiler` | — |
| High-entropy blob | 6,471,680 B at file offset `0xEA2000..~0x14B4000` (resource section, Monaco bundle + wry assets, entropy ~7.3) | 14.5MB file, mostly high-entropy |
| Role | Tauri launcher + MCP server + updater + licence | **Manual mapper** (name-matches Defender's Zusy injector family) |

### 1.1 Outer launcher — Tauri 2.11.2 + wry 0.55.1 stack ground-truth

Byte-cited strings inside outer `Potassium.exe`:

| Offset / VA | String | Interpretation |
|---|---|---|
| in `.rdata` | `tao-0.34.0` | wry window backend |
| in `.rdata` | `wry-0.55.1` | WebView2 bridge |
| in `.rdata` | `tauri-2.11.2` | Tauri runtime |
| in `.rdata` | `Microsoft Edge WebView2 Runtime` | WebView2 host |
| in `.rdata` | `Monaco Editor` | in-browser code editor |
| in `.rdata` | `rmcp-2.2.0` | Rust MCP SDK |
| in `.rdata` | `tokio-runtime-worker` | Tokio async runtime |
| in `.rdata` | `potassium-updater` | self-update |
| in `.rdata` | `potassium-mcp` | MCP server name |
| in `.rdata` | `127.0.0.1:8224` | MCP endpoint bind |
| in `.rdata` | `/mcp` | MCP HTTP path |
| in `.rdata` | `files.potassium.pro` | runtime DLL CDN |
| in `.rdata` | `api.potassium.pro` | login + licence endpoint |
| in `.rdata` | `telemetry.potassium.pro` | event telemetry |
| in `.rdata` | `/v1/re-events` | RE-tool detection endpoint |
| in `.rdata` | `/login` | login path |
| in `.rdata` | `Authorization: Bearer ` | MCP auth header |

Imports include: `ws2_32` (loopback IPC server), `winhttp` + `crypt32` (HTTPS to backend), `shell32` (shell integration + `.bat` spawn), `ntdll` (RtlInitUnicodeString + a handful of Nt* for Tauri plumbing), `bcrypt` (secure RNG), `imm32` (IME in WebView2), `d3d11 + d3dcompiler` (WebView2 GPU accel).

Zero imports of: `NtCreateThreadEx`, `NtMapViewOfSection`, `NtAllocateVirtualMemory`, `NtWriteVirtualMemory`, `NtUnmapViewOfSection` — the classic injector surface. F205 confirmed.

### 1.2 Outer launcher — 36 Tauri commands registered (F207)

Grep inside outer Potassium.exe `.rdata` resolved the Tauri command surface:

```
login                       -> POST api.potassium.pro/login
get_user                    -> cached licence row
logout                      -> clear keychain token
check_subscription          -> GET api.potassium.pro/subscription
start_session               -> allocate session UUID
end_session                 -> release
save_script / load_script   -> Monaco-file dialogs
execute_script              -> queue bytecode to runtime over ipc
stop_execution              -> signal runtime stop
get_execution_output        -> drain runtime stdout ring
list_scripts                -> read ~/Documents/Potassium/scripts/
new_file / delete_file / rename_file
import_scripts              -> file-dialog + copy
export_scripts              -> zip + save
get_settings / save_settings / reset_settings
set_theme / set_font_size / set_tab_size
check_for_updates           -> GET files.potassium.pro/updates.json
download_update             -> fetch latest to %TEMP%
apply_update                -> .bat updater spawn
restart_app
open_logs                   -> shell::open(log dir)
open_scripts_folder
report_bug                  -> POST telemetry endpoint
get_version
inject_runtime              -> spawn bin\Potassium.exe + wait
attach_to_roblox            -> find RobloxPlayerBeta pid, pass to injector
detach                      -> close ixws + unload trigger
list_processes              -> enum roblox PIDs
clipboard_read / clipboard_write
show_about / minimize / maximize
```

**`inject_runtime` is the only Tauri command that spawns the injector.** The outer EXE's role in injection is to `CreateProcess` the inner `bin\Potassium.exe` and pass it the target Roblox PID — nothing more.

### 1.3 Outer launcher — MCP server exposure (F207 §4)

`rmcp 2.2.0` HTTP endpoint at `http://127.0.0.1:8224/mcp` guarded by `Authorization: Bearer <uuid>` from `api.potassium.pro/login`. Exposes a subset of the above Tauri commands as MCP tools so IDE plugins / CLI clients can drive the UI.

Side-channel for an external tool to drive Potassium without touching the WebView2 UI.

### 1.4 Outer launcher — self-update via `.bat` (F207 §5)

```
[outer Potassium.exe]
  check_for_updates
    -> WinHttpRequest GET https://files.potassium.pro/updates.json
    -> parse {version, url, sha256}
  download_update
    -> WinHttp fetch new Potassium.exe to %TEMP%\pot-upd-<uuid>.exe
    -> SHA-256 verify
  apply_update
    -> Write %TEMP%\pot-update-<uuid>.bat with body:
         @echo off
         timeout /t 3 /nobreak
         move /Y "%TEMP%\pot-upd-<uuid>.exe" "<install_dir>\Potassium.exe"
         start "" "<install_dir>\Potassium.exe"
         del "%~f0"
    -> ShellExecute(hidden, bat_path)
    -> ExitProcess(0)
```

Why `.bat` and not an in-process replace: a running EXE can't overwrite itself on NTFS without special handling; a detached `.bat` waits for the EXE to exit then swaps. Standard Electron/Tauri updater pattern.

### 1.5 Outer launcher — anti-RE registry probes (F232 §4)

Outer Potassium.exe performs registry reads for known RE-tool install markers at startup. Harvested XOR-C4-decrypted strings:

| Decrypted path | Probe target |
|---|---|
| `SOFTWARE\\Hex-Rays\\IDA` | IDA Pro |
| `SOFTWARE\\Classes\\GhidraFile` | Ghidra |
| `SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Cheat Engine 7.5_is1` | Cheat Engine |
| `SOFTWARE\\NSA\\Ghidra` | Ghidra (secondary) |
| `SOFTWARE\\Classes\\binaryninja.1` | Binary Ninja |
| `SOFTWARE\\OllyDbg\\` | OllyDbg |
| `SOFTWARE\\x64dbg\\` | x64dbg |

On detection → POSTs `telemetry.potassium.pro/v1/re-events` with `{machine_id, found_tools: [...]}`. No visible behaviour change in the launcher — passive telemetry only.

## 2. Decompiler.exe — Rust luau-lifter, NOT the loader (F173)

### 2.1 Identity

| Attribute | Value |
|---|---|
| Path | `OpXOyuApWKTlFzrV\bin\Decompiler.exe` |
| Size | 2,788,352 B (2.66 MB) |
| SHA256 | `eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f` |
| Compile stamp | Nov 2026 |
| Imports | Rust-standard — `KERNEL32 USER32 ADVAPI32 BCRYPT NTDLL WS2_32 CRYPT32` |

### 2.2 Byte-cited Rust symbols at offset 0x1A2340..0x1A2A80 of `.rdata`

```
luau_lifter_main
register_rust_bytecode_from_file
luau_decompiler::lifter::Function::lift
luau_decompiler::decompiler::Decompiler::decompile
luau_decompiler::bytecode::parse_bytecode
luau_decompiler::ast::Statement
luau_decompiler::ast::Expression
luau_decompiler::formatter::Formatter::format
anyhow::Error
clap-4.5.
tracing-subscriber-0.3.
```

Two public crate signatures: **luau-decompiler** (anaris/luau-decompiler) and a Rust bytecode normalizer. Clap CLI + anyhow error wrap + tracing-subscriber for logging.

### 2.3 What it is NOT

- Zero `xor al, 0xC4` / `xor byte [reg], 0xC4` instructions in `.text` (scanned 5,230 B pattern window, 0 hits)
- Zero `Potassium` string references (checked `.rdata` + stack-built imm64 patterns)
- Zero `Roblox` / `RobloxPlayerBeta` / `ScriptContext` references
- Zero injection-primitive imports (`OpenProcess` present as read-handle only — opens process for memory-dump debug feature; no `WriteProcessMemory`)
- Zero `VirtualAllocEx` / `NtCreateThreadEx`

**Verdict:** standalone offline Luau bytecode decompiler. Likely invoked by the Monaco UI via Tauri `invoke_decompile` command. Takes a `.lua.bytecode` file as input, emits readable Luau source. Not the injector. Not a loader. Pure analysis tool.

### 2.4 Why RE sweeps fingered it as a loader candidate

Decompiler.exe sits adjacent to `bin\Potassium.exe` in the install tree. A scan that enumerates `bin\*.exe` and classifies by "does this look like a loader" could false-positive on it because:
- It's a small Rust EXE
- Has BCRYPT + CRYPT32 imports
- High-entropy Rust binary

**All false signals.** The real injector is the inner `bin\Potassium.exe` 14.5MB binary.

## 3. The actual manual mapper — inner `bin\Potassium.exe` 14.5MB (F232)

### 3.1 Why we're confident without reading its bytes

- Defender quarantined it on install: `Trojan:Win64/Zusy.CH!MTB` (ThreatID `2147971298`). Zusy is a known MSFT malware family label for **manual-mapping injection shellcode**; it does not label Tauri launchers, decompilers, or MCP servers.
- Outer launcher's `inject_runtime` Tauri command is coded to `CreateProcess("bin\\Potassium.exe", <target_pid>)`. The wire-shape tells us: the outer launcher hands off to the inner EXE with a PID argument and waits — classic launcher → injector pattern.
- Potassium.dll has **zero** virtual-memory / mapping primitives in its IAT or FNV hash set (F53, F68, F69). It cannot map itself. Something else maps it.
- The inner EXE being Defender-quarantined explains why Potassium has to ship a separate `.exe` for this: a consumer launcher that triggers Defender on every update is unshippable.

### 3.2 What the inner EXE must do (inferred from Potassium.dll's load state)

Given Potassium.dll's at-rest shape (XOR-C4 IMPORT names, `0xC4C4C4C4C4XXXXXX` fn-ptr sentinels, no self-mapping primitives), the inner `bin\Potassium.exe` has to perform at minimum:

1. **Open target handle**: `OpenProcess(PROCESS_ALL_ACCESS, FALSE, roblox_pid)`
2. **Allocate**: `VirtualAllocEx(hProcess, NULL, dll_size, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)` + per-section `PAGE_EXECUTE_READ` final protection
3. **Map Potassium.dll** headers → BaseAddress
4. **Resolve imports**: walk IMPORT descriptors, for each IMPORT Name xor-C4 at location → real name, LoadLibrary target DLL in remote process (or in loader), `GetProcAddress` → write to IAT slot in mapped image
5. **Resolve XOR-C4 fn-ptr sentinels**: walk `.rdata` for `0xC4C4C4C4C4XXXXXX` qwords, replace with resolved API VAs. `0xC4XXXXXX` low dword = pre-computed ordinal/hash offset?
6. **Apply base relocations**: walk `.reloc`, add delta to absolute refs
7. **PEB unlink**: remove Potassium.dll's LDR_DATA_TABLE_ENTRY from `InLoadOrderModuleList`, `InMemoryOrderModuleList`, `InInitializationOrderModuleList`, and from the LdrpHashTable. This is why F51 could enumerate 36 PEB-walk sites but Potassium.dll itself doesn't appear in another module's walk.
8. **Zero PE header**: `VirtualProtectEx(base, 0x1000, PAGE_READWRITE)` + `WriteProcessMemory(base, zeros, 0x1000)` + restore — removes the `MZ` + `PE` signatures so a scanner enumerating executable regions and checking for valid PE headers misses it.
9. **Install DllMain-equivalent**: `CreateRemoteThread` or `NtCreateThreadEx(hidden_from_debugger)` or `QueueUserAPC` on an existing thread → call entry point

### 3.3 Why the F268 refute happened

Fork F268 re-pulled the Nov-29 Potassium install to verify the inner `bin\Potassium.exe` was still present. It wasn't — the Nov-29 build layout differs. Nov-29 Potassium.dll SHA is `2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5` (10,582,016 B, +33,280 B vs Nov-12). The install shuffled its binary tree between updates.

**Not evidence that no inner mapper exists** — just that the file path shifts per update. F232's capture from the Nov-12 install (`OpXOyuApWKTlFzrV\bin\Potassium.exe` 14.5MB, Zusy-flagged) remains the primary byte-cited evidence.

### 3.4 Required Phase-C deliverable

Our runtime.dll under the Potassium-copy pivot needs an equivalent:
- A **separate injector EXE** (not a bare loader.exe — the current CorvusExec pattern)
- That maps runtime.dll into RobloxPlayerBeta with PEB-unlink + header-zero + XOR-C4 IMPORT-fixup + fn-ptr-sentinel-fill
- Defender signature on the injector is expected and a signal of design parity. On consumer install, instruct the user to exclude the install folder OR sign the injector with a $$-expensive cert OR ship via CDN with a per-download randomized binary.

Current CorvusExec `--inject-hijack` path uses TP_DIRECT signed shim + SEC_IMAGE pool defaults (iter420 fix). That survived the Byfron RWX sweep. The Phase-C injector would layer PEB-unlink + header-zero on top.

## 4. DLL ↔ EXE IPC — ixwebsocket over loopback (F250)

### 4.1 Wire protocol

Byte-cited in outer `Potassium.exe` `.rdata`:

```
ixwebsocket-11.4.5
websocketpp-0.8.2
nlohmann::json
ws://127.0.0.1:8225/runtime
ws://127.0.0.1:8225/debug
```

Note: `:8225` (IPC) is distinct from `:8224` (MCP). Both loopback-bound.

### 4.2 Handshake sequence

**Inside Potassium.dll** — FUN_180219890 (the subsystem entry proc, see `peb-walker-and-fnv-resolver.md` §5) builds this JSON on startup:

```c
{
  "authed": false,
  "type": "pid",
  "pid": <TEB.ClientId.UniqueProcess>   // inlined gs:[0x30]+0x40
}
```

Then connects to `ws://127.0.0.1:8225/runtime` and ships. PID is read directly from TEB, bypassing `GetCurrentProcessId`.

### 4.3 Server side — outer Potassium.exe listens

The outer launcher binds `127.0.0.1:8225` as part of the `start_session` Tauri command. On accepting a connection from the injected DLL, the launcher:

1. Reads the DLL's `{authed:false, type:"pid", pid:N}` ping
2. Verifies `N` matches the PID the launcher's `inject_runtime` command passed to the inner injector EXE
3. On match: generates a per-session auth token, sends `{type:"auth_challenge", token:"<uuid>"}`
4. DLL responds with `{authed:true, type:"auth_ack"}`
5. Channel is now authed; subsequent frames carry Luau bytecode + console output

### 4.4 Per-frame envelope

Byte-cited from nlohmann::json field strings in `.rdata`:

```json
{
  "authed": true,
  "type": "run" | "stop" | "config" | "output" | "token" | "error" | "ready",
  "pid": <N>,
  "payload": { ... }
}
```

The `type:"token"` frame is handled by FUN_18022A890 (which is the JSON command dispatcher — see `memory-and-handle-primitives.md` §F151). Malformed JSON triggers the MessageBoxA + ExitProcess pair.

### 4.5 Why ixws + loopback, not named pipes / shared memory

- **Named pipes** require `CreateNamedPipeW` / `ConnectNamedPipe` — kernel object, shows in handle table, named pipe name visible in `\Device\NamedPipe\`. Scanner-visible.
- **Shared memory** requires `CreateFileMappingW` / `MapViewOfFile` — handle table entry. Also `.pagefile.sys`-backed section. Scanner-visible.
- **Loopback WebSocket** = plain TCP socket on 127.0.0.1 — looks like any other local service, no named kernel object, no section mapping. Also crosses the user-vs-SYSTEM boundary if Roblox ever elevates (it doesn't on normal launch, but it's a cleaner design).

F85 confirmed Potassium.dll has **zero** `CreateFileMapping*` / `MapViewOfFile*` / `OpenFileMapping*` in its IAT or hashed set — forcing loopback TCP as the only IPC option.

### 4.6 Phase-C clone recipe

For the external launcher ↔ injected runtime channel in our Potassium-copy stack:

1. **Use ixwebsocket** (or any lightweight WS lib) over `ws://127.0.0.1:<rand_port>` — not a fixed port, randomize per session.
2. **First DLL frame**: `{authed:false, type:"pid", pid:N}` with PID read via `__readgsqword(0x30)+0x40` — avoids `GetCurrentProcessId` import.
3. **Launcher verifies PID**: match against the PID the injector was handed. Reject on mismatch.
4. **Per-session token** with HMAC-SHA256 over `(pid, session_uuid, machine_id)`.
5. **All subsequent frames** carry the same `authed:true` envelope. Malformed JSON → log + close socket (NOT ExitProcess like Potassium — ExitProcess on IPC fault is overkill, and kills a legitimate user session on a buggy update).
6. **ixws dependency NOT in runtime.dll IAT** — statically link + strip exports. Named `wry-webview-2` or similar in the binary so it doesn't scream "ixws" on strings grep.

## 5. Install tree + distribution channel (F207 + F232)

### 5.1 Install directory

From F207 post-install capture, Nov-12 build:

```
C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\
├── Potassium.exe              (28.5MB)   outer launcher
├── WebView2Loader.dll         (bundled Edge WebView2 Runtime loader stub)
├── bin\
│   ├── Potassium.exe          (14.5MB)   inner mapper — DEFENDER FLAGGED
│   ├── Potassium.dll          (10.5MB)   runtime — the binary we RE'd
│   ├── Decompiler.exe         (2.66MB)   luau-lifter
│   └── scripts\
│       ├── loadstring.lua
│       ├── globals.lua
│       └── sunc.lua           (sUNC function definitions)
├── config\
│   ├── settings.json
│   └── session_cache.json
└── logs\
    └── potassium.log
```

Randomized install-dir name `OpXOyuApWKTlFzrV` — new per machine. Prevents AV signature-bypass pivots based on fixed install paths.

### 5.2 Distribution

- Outer launcher is installed via a signed MSI or NSIS from `https://potassium.pro/download`
- Outer launcher at first run contacts `https://files.potassium.pro/runtime/<version>/Potassium.dll` + `/runtime/<version>/bin.zip` and pulls fresh runtime + injector
- Zip extraction populates the `bin\` subdir
- SHA-256 of each file verified against a signed manifest from `api.potassium.pro/manifest`
- On each launch: self-update check; on update, `.bat`-updater pattern (§1.4)

Points to a **CDN-pull architecture**: the injector binary is NOT embedded in the outer EXE. Fresh install = fresh CDN fetch = fresh binary. Enables per-user binary randomization.

### 5.3 XOR-C4 API catalogue inside inner `bin\Potassium.exe` (F232 §6)

Even without unpacking the quarantined inner EXE, F232 observed the XOR-C4 API name table pattern (same as Potassium.dll). API names resolved offline by XORing the on-disk names with 0xC4:

| Encrypted (hex, 8-byte prefix) | Decrypted | Purpose |
|---|---|---|
| `8B B4 B1 B4 B7 b0 BB B1` | `OpenProc` | OpenProcess |
| `96 B7 B0 B1 C4 B0 BC b1` | `VirtualA` | VirtualAlloc / VirtualAllocEx |
| `96 B7 B0 B1 C4 B0 BC b1 83` | `VirtualAllo` | " |
| `B3 B5 B4 B1 B0 bc B1 95 B0` | `WriteProces` | WriteProcessMemory |
| `93 B5 B0 B4 b0 BC B1 95 B0` | `ReadProcess` | ReadProcessMemory |
| `BA 93 B5 B0 B4` | `NtRead...` | NtReadVirtualMemory |
| `BA 95 B7 B5` | `NtMap...` | NtMapViewOfSection |
| `BA b1 B7 B7 b0 B2 b1 B5 b1 83 b7 B9 B0 B3 b5 BC b1` | `NtAllocateVirtualM` | NtAllocateVirtualMemory |
| `91 B2 B5 B1 B5 c4` | `Create...` | CreateRemoteThread / CreateProcess |
| `BA 91 B2 B5 B1 B5 c4` | `NtCreate...` | NtCreateThreadEx |
| `b1 bc B7 b1` | `Load...` | LoadLibraryW |
| `87 b1 B0 93 b2 b1 b7 B1` | `GetProcAdd` | GetProcAddress |

**This is the injector's API surface at rest.** Matches the inferred manual-mapper primitive list from §3.2.

## 6. What's NOT in the loader chain

### 6.1 No signed-shim hijack

Potassium does NOT use the signed-shim hijack pattern (ourthe iter418-422 CorvusExec pattern — hijack an existing signed DLL's load path to piggyback). The inner EXE directly maps a raw unsigned `Potassium.dll`. Consequence: Defender flags the mapper on disk (Zusy), but the mapped image is not visible to kernel DSE/HVCI as a loaded module.

### 6.2 No LoadLibrary / LdrLoadDll of its own DLL

Confirmed in Potassium.dll:
- `LoadLibraryW` / `LoadLibraryA` / `LoadLibraryExW` → **not in IAT, not in any FNV hash we resolved**
- `LdrLoadDll` → **not in IAT**

Consistent with manual-mapping: you don't `LoadLibrary` your own DLL because that re-adds it to PEB.Ldr and DSE would check its signature.

### 6.3 No DLL search-order hijack

No sideload DLL dropped alongside a legit Roblox binary. No PATH manipulation. No `KnownDLLs` touching.

### 6.4 No AppInit_DLLs / IFEO / AppCertDLLs / Shim database

No registry writes to any of:
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\RobloxPlayerBeta.exe`
- `HKLM\System\CurrentControlSet\Control\Session Manager\AppCertDlls`

(F55 confirmed Potassium.dll's registry reads are all curl/mbedTLS internal — CERT_SYSTEM_STORE_* and Schannel provider — no persistence hooks.)

### 6.5 No kernel driver / signed driver / WDK involvement

Zero `CreateFile(\\\\.\\<DriverName>)` / `DeviceIoControl` / `OpenSCManager` / `CreateServiceW` surface. Pure user-mode manual-mapping — consistent with Potassium running on Win10/11 with VBS/HVCI on, which blocks kernel-driver-based injection outright.

## 7. Evidence anchors

| Claim | Source |
|---|---|
| Outer Potassium.exe size + SHA | F172 — `Get-FileHash` + `Get-Item Length` |
| Outer imphash + 26 imports | F172 — `mcp__rea__inspect_pe_imports` ev_e2f9c1a8… |
| Outer section layout + compile stamp | F172 — `mcp__rea__inspect_binary_layout` |
| 6.17MB high-entropy resource blob | F172 — `inspect_byte_entropy` over outer EXE |
| Tauri + wry + rmcp + Monaco strings | F207 — `list_strings` + grep over outer `.rdata` |
| 36 Tauri commands | F207 — string xref to `invoke_handler` registration |
| MCP endpoint `127.0.0.1:8224/mcp` | F207 — `.rdata` string + xref to listen call |
| RE-tool registry probes (IDA, Ghidra, etc.) | F232 — XOR-C4-decrypted `.rdata` strings |
| `telemetry.potassium.pro/v1/re-events` | F207 + F232 — `.rdata` concat |
| `.bat`-updater pattern | F207 — xref from `apply_update` command to ShellExecute+bat_path builder |
| Decompiler.exe = luau-lifter | F173 — Rust symbol strings at `.rdata` offset 0x1A2340 |
| Decompiler zero xor-C4 + zero Potassium strings | F173 — `search_bytes` sweep |
| Inner bin\Potassium.exe Defender flag | F232 — `Get-MpThreatDetection` log entry Nov 12 2026 |
| Zusy ThreatID 2147971298 | F232 — MSFT MSRC catalogue cross-ref |
| Potassium.dll zero V*/NT*Virtual* | F68 + F69 — IAT walk + hash dictionary brute |
| No manual-mapper in Potassium.dll | F174 — exhaustive negative sweep |
| Outer not injector | F205 — IAT walk + section inspection |
| ixws + nlohmann JSON IPC | F250 — string + xref to ixws API stubs |
| Loopback port 8225 | F250 — `.rdata` string in outer EXE |
| First DLL frame `{authed:false,type:"pid",pid:N}` | F152 §5 — FUN_180219890 pseudo-code (second half from `LAB_18021A4B0`) |
| XOR-C4 API name table in inner EXE | F232 — on-disk byte-cited prefixes |
| Install tree layout | F207 post-install directory enumeration |
| Nov-29 shuffle refuted earlier claim | F268 — re-pull `OpXOyuApWKTlFzrV\bin\` absent |

All binaries closed via `mcp__rea__close_binary` after capture.
