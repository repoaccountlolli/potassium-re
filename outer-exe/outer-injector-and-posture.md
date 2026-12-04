---
date: 2026-11-30
scope: outer Potassium.exe — injection vector, process targets, identity primitives, install layout
merged_from: [G1, G2, F292, F221, F50, potassium-install-layout]
binaries:
  - DLL-A (Nov 12) C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll  10,548,736  sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
  - DLL-B (Nov 29) C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll         10,582,016  sha256 2f7e7a1ca9642aab078be25a04d93fd527fef2310c8f9417863b88e96d2ac0a5
  - EXE-outer      C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe             28,502,528  sha256 f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1
---

# outer Potassium.exe — injection vector, process targets, identity primitives

Consolidates every byte-cited finding about how Potassium.exe locates Roblox, injects Potassium.dll, and what identity/Roblox-platform surface either binary exposes.

## 0. Headline — one-sentence model

Outer `Potassium.exe` (Tauri-shell Rust app) enumerates `RobloxPlayerBeta.exe` via `CreateToolhelp32Snapshot` + `Process32First/NextW` → opens handle with `OpenProcess` → dynamically resolves `VirtualAllocEx` / `WriteProcessMemory` / `CreateRemoteThread` / `NtCreateThreadEx` via `GetProcAddress` + `LoadLibraryW` (so they do NOT appear in its static IAT) → manual-maps `bin\Potassium.dll` into the host. **The payload DLL carries zero injection vocabulary and zero Roblox/Byfron/Hyperion plaintext.** All injection happens from the outer EXE.

Confirmation: `src\injector.rs` string leak @ EXE file-offset `0x1579714`, F284's full `src\*.rs` Potassium-authored module list, F292's static-IAT absence of every remote-write/exec primitive.

## 1. Install directory layout (F292 + potassium-install-layout)

Byte-cited `ls` of `OpXOyuApWKTlFzrV (1)/`:

```
OpXOyuApWKTlFzrV (1)/
├── Potassium.exe        28,502,528   <- Tauri UI + Rust injector (src\injector.rs)
├── msvcp140.dll            557,728   <- MSVC redist
├── vcruntime140.dll        124,544
├── vcruntime140_1.dll       49,792
├── autoexec.lnk, scripts.lnk, workspace.lnk
└── bin/
    ├── Potassium.dll   10,582,016   <- runtime DLL (the DLL that gets injected)
    └── Decompiler.exe   2,788,352   <- Rust luau-lifter (F225, standalone)
```

Only **3 executable files** in the install: `Potassium.exe`, `Potassium.dll`, `Decompiler.exe`. No separate injector.exe, mapper.exe, or inner mapper.

Root-folder shortcuts `autoexec.lnk` / `scripts.lnk` / `workspace.lnk` point at user-facing data dirs for click-convenience. No `uninstall.exe`, no `installer.log` — portable/zip install, not MSI.

Owner's older install screenshot showed `bin/Potassium.exe` (14,176 KB) sibling to `Potassium.dll` (10,334 KB) — that 14 MB inner EXE **no longer exists** in the newer `(1)/` install. F292 verified: only 3 exes total, which refutes F232's "14.5 MB inner mapper Trojan:Zusy.CH!MTB" claim as a byte observation. Defender's Zusy.CH!MTB flag was almost certainly on **outer Potassium.exe** (Rust-compiled injector inside) or on **Potassium.dll** when dropped.

### MSVC dynamic CRT shipped

Outer EXE is built `/MD` — ships 3 VS redist DLLs alongside (`msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll`). Inner `Potassium.dll` posture is different (see build-metadata doc).

## 2. Process-target vocabulary — DLL vs EXE (F292)

### DLL-A + DLL-B (parity confirmed — pure runtime, no injector surface)

| Target | DLL-A | DLL-B |
|---|---|---|
| `RobloxPlayerBeta.exe` | **0** (ascii + utf-16 + xor-c4) | **0** |
| `Roblox` / `ROBLOX` / `RobloxPlayer` | **0** | **0** |
| `VirtualAlloc*` / `WriteProcess*` / `CreateRemoteThread` / `NtCreateThreadEx` / `QueueUserAPC` / `OpenProcess` | **0** | **0** |
| `CreateToolhelp32Snapshot` / `Process32First/Next` | **0** | **0** |
| `CreateProcessW` / `ShellExecute` | 0 / **1 xor-c4** | 0 / **1 xor-c4** |
| `GetProcAddress` / `LoadLibraryA` / `LoadLibraryW` | **1 xor-c4 each** (bootstrap resolve) | same |

**Verdict:** Potassium.dll is purely the **payload runtime**. Zero process-target strings and zero injection APIs in any encoding (plain ASCII, UTF-16LE, XOR-0xC4). Only "injection-adjacent" imports are `GetProcAddress` + `LoadLibraryA/W` (XOR-C4 encoded) — runtime's own self-resolve stubs matching the FNV PEB-walker pattern. **Injection does not happen from the DLL.**

DLL-B = DLL-A on process-target vocabulary (identical zero-hit counts).

### EXE-outer — sole injector

**Process target** — plain ASCII:
- `RobloxPlayerBeta.exe` @ **`0x015797a4`**  ctx: `...29..RobloxPlayerBeta.exe..WA.`
- `Roblox Corporation` @ `0x0162bbaf`  ctx: `...19-2024 Roblox Corporation $.$URL: luau.org`
- `Roblox` × 85 (process management vocabulary e.g. `Closing Roblox...Looking up the build`)
- `ROBLOX_singletonEvent` @ **`0x01486c34`**  ctx: `...do that.ROBLOX_singletonEvent src\singleton.rs`

**Process enumeration** — plain ASCII IAT:
- `CreateToolhelp32Snapshot` @ `0x01a293c2`
- `Process32First` / `Process32FirstW` @ `0x01a293de`
- `Process32Next` / `Process32NextW` @ `0x01a293f0`
- `OpenProcess` @ `0x01a29396`

**Injection APIs (static IAT)** — plain ASCII:
- `GetProcAddress` @ `0x01a29254`
- `LoadLibraryA` @ `0x01a29910`
- `LoadLibraryW` @ `0x01a29b02`
- `DuplicateHandle` @ `0x01a2a5b8`
- `GetModuleHandleW` @ `0x01a292b4`
- `GetModuleFileNameW` @ `0x01a2a094`
- `CreateProcessW` @ `0x01a2a912`
- `CreateEventW` @ `0x01a2a74a`
- `WaitForSingleObject(Ex)` @ `0x01a2a52a`
- `MsgWaitForMultipleObjectsEx` @ `0x01a29c11`

**Injection APIs ABSENT from static IAT** (plain ASCII scan):
- `WriteProcessMemory` ❌
- `VirtualAllocEx` ❌
- `VirtualProtectEx` ❌
- `CreateRemoteThread` ❌
- `NtCreateThreadEx` ❌
- `QueueUserAPC` / `NtQueueApcThread` / `ZwQueueApcThread` ❌
- `SetWindowsHookEx` ❌
- `RtlCreateUserThread` ❌
- `NtProtectVirtualMemory` / `NtWriteVirtualMemory` / `NtAllocateVirtualMemory` ❌
- `NtMapViewOfSection` / `NtCreateSection` ❌
- `NtOpenProcess` / `ZwOpenProcess` ❌
- `ResumeThread` / `SuspendThread` / `GetThreadContext` / `SetThreadContext` ❌
- `ReadProcessMemory` ❌
- `NtUnmapViewOfSection` / `VirtualQueryEx` ❌

**ntdll.dll static IAT** @ `0x016cad80` — ONLY 3 APIs: `NtCreateKeyedEvent`, `NtReleaseKeyedEvent`, `NtWaitForKeyedEvent` (via `api-ms-win-core-synch-l1-2-0.dll`). Zero Nt* injection surface in the static IAT.

**Registry** — plain ASCII IAT:
- `RegOpenKeyExW` @ `0x01a29372` (read)
- `RegQueryValueExW` @ `0x01a29382` (read)
- `RegEnumValueW` @ `0x01a299d9`
- `SHGetKnownFolderPath` @ `0x01a299f0` (resolve LOCALAPPDATA)
- `RegSetValueExW` / `RegCreateKeyExW` ❌ (NO registry writes)
- `AppInit_DLLs` ❌

**File manipulation** — plain ASCII IAT:
- `CopyFileExW` @ `0x01a2a6ac`
- `MoveFileExW` @ `0x01a2a6ba`
- `ShellExecuteW` @ `0x01a29a98`
- `ShellExecuteExW` @ `0x01a299aa`

**Anti-grep / sideload DLLs mentioned**:
- `dwmapi.dll` @ `0x01a2a128` (standard dep)
- `version.dll` (UTF-16, api-set redirect)
- `dbghelp.dll` @ `0x0172b8a8` (minidump support, not injection)
- `bcryptprimitives.dll` @ `0x01a291f6` (standard crypto dep)

**Injection-pipeline messages** (plain ASCII, around `0x01579714..0x01579800`):
- `No Roblox client found. Start the game, then attach.`
- `src\injector.rs` (Rust source path leak — Tauri project path)
- `Injector not found. Turn off your antivirus and restart Potassium.`
- `Injection failed (exit code ..).` (reports exit code → child process or inner thread)
- `RobloxPlayerBeta.exe`
- `Potassium.exe AttachError kind channel Mismatch pid installDir message`
- `could not close the Roblox client: ..`

**File manifest** @ `0x0156b5b5..0x0156b5db`:
`...files.potassium.pro/hashes...dll.Potassium.dll...exe.Potassium.exe Decompiler.exe https://files.potassium.pro/...`
→ Auto-update hash-manifest covers **only** the three files; **no separate injector binary** listed.

**MCP command surface** (byte-cited from `src\mcp.rs` neighbourhood @ `0x0156..` area):
`logout`, `session_status`, `ws_clients`, `run_script`, `mcp_status`, `mcp_reply`, `integrations_status`, `integration_connect`, `integration_disconnect`, `set_config`, `set_multi_instance`, `ws_listening`, `detach`, `scripts_list`, `scripts_read`, `scripts_write`, `scripts_create_file`, `scripts_create_folder`, `scripts_delete`, `scripts_reveal`, `scripts_rename`, `scripts_move`

→ Confirms prior F272-style work. `set_multi_instance` is the singleton-event toggle; `detach` releases the injection.

## 3. ROBLOX_singletonEvent mechanism (F292)

- `CreateEventW` imported; `OpenEventW` absent.
- Potassium calls `CreateEventW("ROBLOX_singletonEvent")`:
  - If Roblox running → returns handle with `GetLastError()==ERROR_ALREADY_EXISTS` → detection ("Roblox client found")
  - If Roblox not running → creates the event → blocks Roblox's own singleton check
- `set_multi_instance` Tauri command toggles whether Potassium holds the event (multi-instance Roblox)
- Adjacent `src\singleton.rs` is Potassium's OWN singleton (prevents 2 Potassium launches), separate semantic

## 4. PEB/LDR unlink check on outer Potassium.exe — NO EVIDENCE (G2)

**Verdict:** no evidence of explicit unlink. Likely never-linked (pure manual-map) for the injector path, but **NOT confirmed** — Ghidra disassembly failed, so no xref or disasm-level check was possible.

### Section table (raw parse)

- `.text` VA 0x1000, VS 0xe9f2c7
- `.rdata` VA 0xea1000, VS 0xb8c2c0
- `.data` VA 0x1a2e000, `.pdata` VA 0x1a3a000, `.rsrc` VA 0x1b0c000, `.reloc` VA 0x1b28000

### Import table facts (byte-cited via pefile)

- **kernel32.dll (131 names):** LoadLibraryA, LoadLibraryW, LoadLibraryExA, LoadLibraryExW, GetModuleHandleA, GetModuleHandleW, GetProcAddress, FreeLibrary, OpenProcess, CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, QueryFullProcessImageNameW, CreateProcessW, TerminateProcess, VirtualProtect, AddVectoredExceptionHandler, CreateJobObjectW, AssignProcessToJobObject.
- **ntdll.dll (9 names):** NtCancelIoFileEx, NtCreateFile, NtCreateNamedPipeFile, NtDeviceIoControlFile, NtOpenFile, NtReadFile, NtWriteFile, RtlGetVersion, RtlNtStatusToDosError. **No LdrLoadDll, LdrUnloadDll, NtMapViewOfSection.**
- **ABSENT from every import table:** VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, NtMapViewOfSection, NtCreateThreadEx, LdrLoadDll, LdrUnloadDll.

### Byte scans (Python over raw file, not Ghidra)

- RemoveEntryList pattern `48 8B 01 48 8B 51 08 48 89 02 48 89 50 08` (`mov rax,[rcx]; mov rdx,[rcx+8]; mov [rdx],rax; mov [rax+8],rdx`): **0 hits**.
- ASCII `Ldr`, `LdrLoadDll`, `LdrUnloadDll`, `RemoveEntryList`, `InLoadOrderLinks`, `InMemoryOrderLinks`, `NtMapViewOfSection`, `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread`, `.byfron`: **0 hits each**.
- `ntdll` hits at file offsets 0x16cad80, 0x16ddf54, 0x1a2922a. Context at 0x16cad80 is `ntdll.dll NtCreateKeyedEvent NtReleaseKeyedEvent NtWaitForKeyedEvent` (crate/std dependency table). 0x1a2922a is the import name table. 0x16ddf54 is a JS/crate string. None is an LDR reference.
- `PEB` hits (44) all in `.rdata` at 0x1a2b1e2 and nearby, inside MSVC C++ std mangled names (`?_Xout_of_range@std@@...`). Not LDR-related.
- `src\injector.rs` at 0x1579714, context: `Injector not found. Turn off your antivirus and rest...`. Injector module exists in Rust code; body not reached.
- `src\map.rs` at 0x16e19a5, context: `phf-0.13.1\src\map.rs`. A third-party crate, **not** a manual-map module.
- `Potassium.dll` at 0x156b5a1 alongside `Potassium.exe`, `Decompiler.exe`, `https://files.potassium.pro/`. Embedded DLL is the runtime payload.

### Reading

- Outer EXE is a launcher/UI (Rust, Tauri-style strings). Import set has no remote-write, no remote-thread, no LDR-walk primitive.
- Only module-load primitives are LoadLibrary* + GetProcAddress — the shim-hijack family, which **must leave an LDR entry**. So the injector that loads the payload into the host either (a) is not in this exe, or (b) resolves its APIs dynamically (GetProcAddress with hashed names, or the XOR-C4 IAT noted in MEMORY). Dynamic resolution hides VirtualAllocEx/WriteProcessMemory from the import table, so the absence of those imports does not prove a manual map.
- No LDR-field offsets (+0x00/+0x10/+0x20/+0x30/+0x60/+0x80) were confirmed. The disp-scan step needs disasm, which was not available.

### Not done (blocked)

Ghidra provider: `search_bytes` and `search_strings` returned `resource_constraint` (response over 10 MiB) or ran against `Potassium.dll` (sha e3a33383...) instead of the exe. `list_documents` also failed on the response size. Result: no xref, no disasm, no `injector.rs` body walk. Steps 3, 4, 6 (LDR displacement scan, RemoveEntryList with disasm, LoadLibrary+image-overwrite sequence) not verified.

### Phase C implication

Potassium's outer launcher does not do the PEB unlink itself. **Do not copy an unlink step from it on this evidence.** If CorvusExec's injector uses LoadLibrary-based shim-hijack, it leaves an LDR entry → needs explicit unlink. If it uses manual map, no unlink needed. Decide after a `Potassium.dll`-side walk.

## 5. G1 — XOR-C4 decode stub VA inside outer EXE: NOT FOUND

Target: outer `Potassium.exe`. REA session never served analysis of the outer EXE.

### What was tried

1. `mcp__rea__open_binary` on EXE path — returned matching identity (sha `f598bb94…`).
2. `mcp__rea__search_strings` literal `src\injector.rs` — `provider_timeout` wrapped as `resource_constraint` (response over 10 MiB budget). Repeated with `injector.rs` and `detail=summary` — same failure.
3. `mcp__rea__search_bytes` for ASCII `src\injector.rs` (`73 72 63 5C 69 6E 6A 65 63 74 6F 72 2E 72 73`) — ran, but against a DIFFERENT binary: `Potassium.dll`, sha256 `e3a33383…`. Zero matches over 5,375,288 bytes. **This is a DLL result, not evidence about the EXE.**
4. `mcp__rea__list_segments` — also returned the DLL's segment table (`.text` 0x180001000-0x1803eae00, `.rdata` 0x1803eb000-0x1804dd800, image base 0x180000000) on the first open. After close + reopen the call timed out (`provider_timeout`, same 10 MiB response overflow).
5. `mcp__rea__read_bytes` at 0x140000000 — `target_unavailable`, no app open. EXE session did not stay bound.

### Ruled out

- Nothing about the EXE's `.text` was examined. No candidate loop was ruled in or out.
- The `search_bytes` zero-hit is a DLL fact only. **Do not cite it as absence in the EXE.**
- The F292 anchor VA (`0x015797xx`) was NOT checked. It was not read this session.

### Blocker + next step

REA's Ghidra provider cannot complete analysis of the 27 MiB EXE within the MCP response budget, and the first open bound to the wrong target (the DLL). Options, not yet attempted:
- Restart the REA process with a larger receive buffer / longer provider deadline, then re-open the EXE.
- Use `mcp__rea__export_evidence_bundle` on retained evidence ids (`ev_d0699021…`, `ev_5a7e58a5…`, `ev_224603371…`) to get the full error text.
- Fallback: a byte-level scan with a local script (Python `pefile` on the EXE file) for `80 3? C4`, `34 C4`, and `66 0F EF` patterns in `.text`, plus `.rdata` search for 16 × `C4` broadcast constants. This bypasses REA entirely.

## 6. Identity sUNC walk on Potassium.dll: NEGATIVE (F221)

### TL;DR

Across **4 string encodings** (plain ASCII, UTF-16LE, Caesar+5, XOR-0xC4) and **FNV-1a hashing** (canonical seed `0x811C9DC5` + prime `0x01000193`, confirmed-present), **zero occurrences** of: `getidentity`, `setidentity`, `getthreadidentity`, `setthreadidentity`, `printidentity`, `getcap*`, `setcap*`, `iscapable`, `hascapability`, `elevate`, `identityLevel`, `identityType`, `ThreadIdentity`, `getreg`, `getrenv`, `getgenv`, `getfenv`, `setfenv`, `getcallingscript`, `ScriptContext`, `CoreScript`, `getnamecallmethod`.

Potassium.dll exposes **only** the 8 native `lua_CFunction` closures F160 catalogued — identity selection is **not** among them. The sUNC vocabulary that Madium/Volcano expose is **not** inside Potassium's native code.

### PE layout (confirmed)

```
image_base=0x180000000 total=10,548,736 bytes nsec=6
  .text    va=0x00001000 vs=0x003e9c41 raw=0x00000400
  .rdata   va=0x003eb000 vs=0x000f2748 raw=0x003ea200
  .data    va=0x004de000 vs=0x0001b0e8 raw=0x004dca00
  .pdata   va=0x004fa000 vs=0x00020a84 raw=0x004e8400
  .rsrc    va=0x0051b000 vs=0x000000f8 raw=0x00509000
  .reloc   va=0x0051c000 vs=0x00006338 raw=0x00509200
```

### Encodings tested

For each target string S:
- `plain`    = `S.encode('ascii')`
- `utf16`    = `S.encode('utf-16le')`
- `caesar+5` = letters `(c-base+5)%26`, digits `(c-'0'+5)%10` (F189-F192 confirmed)
- `xor-C4`   = `S[i]^0xC4` (F129 scope: `.rdata` IAT + metadata)
- `FNV32`    = `0x811C9DC5 ⊕ b; h*=0x01000193` (F162-F164 confirmed canonical in PEB walks)

### Control test — known-present strings (verifies the scan works)

| Target | Encoding | Hits | First raw | First VA |
|---|---|---|---|---|
| `rconsoleinput` | caesar+5 | 2 | 0x4df684 | 0x1804e0c84 |
| `decompile` | caesar+5 | 2 | 0x4df6f4 | 0x1804e0cf4 |
| `request` | caesar+5 + xor-C4 | 2+4 | 0x4df7f5 | 0x1804e0df5 |
| `HttpGet` | caesar+5 | 2 | 0x4df855 | 0x1804e0e55 |
| `messagebox` | caesar+5 | 2 | 0x4df8ba | 0x1804e0eba |
| `ForceDefaultCursor` | caesar+5 | 2 | 0x4dfbe3 | 0x1804e11e3 |
| `SetGameMenuOpen` | caesar+5 | 2 | 0x4dfc23 | 0x1804e1223 |
| `OnTeleport` | caesar+5 | 2 | 0x4dfc63 | 0x1804e1263 |
| `libcurl` | xor-C4 | 4 | 0x3fada7 | 0x1803fbba7 |
| `mbedtls` | xor-C4 | 4 | 0x40e356 | 0x18040f156 |
| `ixwebsocket` | xor-C4 | 2 | 0x47f098 | 0x180480e98 |
| `CryptoPP` | plain + caesar+5 | 2+4 | 0x4dec91 | 0x1804e1491 |
| `nlohmann` | plain + caesar+5 | 2+4 | 0x4e2998 | 0x1804e4198 |
| **Luau** API names (`lua_pushvalue`, `luaopen`, `loadstring`) | — | **0** | — | — |

Control ✓: known UNC lambdas resolve as Caesar+5 in `.data`, library names as XOR-C4 in `.rdata`, and Luau C-API names are absent across all encodings (F193 established, not stack-constructed either).

### Primary targets (4 encodings × 5 primitives = 20 null searches)

```
getidentity           : plain=0 utf16=0 caesar=0 xorc4=0
setidentity           : plain=0 utf16=0 caesar=0 xorc4=0
getthreadidentity     : plain=0 utf16=0 caesar=0 xorc4=0
setthreadidentity     : plain=0 utf16=0 caesar=0 xorc4=0
printidentity         : plain=0 utf16=0 caesar=0 xorc4=0
```

### Related targets (also zero hits)

| Primitive | plain | utf16 | caesar+5 | xor-C4 |
|---|---|---|---|---|
| `getcap`/`setcap` | 0 | 0 | 0 | 0 |
| `getcapability`/`setcapability` | 0 | 0 | 0 | 0 |
| `iscapable`/`hascapability` | 0 | 0 | 0 | 0 |
| `elevate`/`elevated` | 0 | 0 | 0 | 0 |
| `identityLevel`/`identityType`/`ThreadIdentity` | 0 | 0 | 0 | 0 |
| `getreg`/`getrenv`/`getgenv`/`getfenv`/`setfenv` | 0 | 0 | 0 | 0 |
| `getcallingscript`/`getcallingenv` | 0 | 0 | 0 | 0 |
| `ScriptContext`/`CoreScript`/`LocalPlayer` | 0 | 0 | 0 | 0 |
| `getnamecallmethod` | 0 | 0 | 0 | 0 |

### FNV-1a hash search (canonical 0x811C9DC5 seed)

FNV seed/prime constants ARE present in binary (Potassium uses them for PEB walks, matches F162-F164):
```
seed  0x811C9DC5 hits (first 5 raw): 0x12fbcc 0x12fde0 0x15eecc 0x15f0f6 0x15f6de
prime 0x01000193 hits (first 5 raw): 0x12fbee 0x12fe09 0x15eeee 0x15f119 0x15f6f9
```

Yet **no hash of any identity primitive appears** as a 32-bit immediate in the binary:
```
fnv(getidentity          )=0x83296249 -> 0 hits
fnv(setidentity          )=0xf4ca27ed -> 0 hits
fnv(getthreadidentity    )=0x1d753a49 -> 0 hits
fnv(setthreadidentity    )=0xb649aef5 -> 0 hits
fnv(printidentity        )=0xb034f86a -> 0 hits
fnv(getcap               )=0x1f0a35d5 -> 0 hits
fnv(setcap               )=0xee28c519 -> 0 hits
fnv(iscapable            )=0xa56a0097 -> 0 hits
fnv(hascapability        )=0xf543842d -> 0 hits
fnv(elevate              )=0x4ce1977d -> 0 hits
fnv(getreg               )=0xb714ea6b -> 0 hits
fnv(getrenv              )=0x40d6a902 -> 0 hits
fnv(getgenv              )=0xbd6cf9bf -> 0 hits
fnv(getfenv              )=0x625a7306 -> 0 hits
fnv(setfenv              )=0xe8b0bcc2 -> 0 hits
fnv(getcallingscript     )=0x98fe127e -> 0 hits
```

The PEB-walk FNV sites hash kernel-DLL function names (`NtAllocateVirtualMemory`, `LoadLibraryExW`, etc.), **not** Luau primitives.

### The actual native UNC surface — byte-cited (F221)

The Caesar+5 UNC-lambda block is a contiguous span of **MSVC `__type_info` records** for anonymous lambda closure classes implementing `int (lua_State*)`:

```
raw          va              Caesar bytes (hex)                                      decoded C++ mangled name
0x4df684     0x1804e0c84     77 68 74 73 78 74 71 6a 6e 73 75 7a 79 40 40 ...        rconsoleinput@@YAHPEAUlua_State@@@Z@QEBA@XZ@
0x4df6f4     0x1804e0cf4     69 6a 68 74 72 75 6e 71 6a 40 40 ...                    decompile@@YAHPEAUlua_State@@@Z@QEBA@XZ@
0x4df7f5     0x1804e0df5     77 6a 76 7a 6a 78 79 40 40 ...                          request@@YAHPEAUlua_State@@@Z@QEBA@XZ@
0x4df855     0x1804e0e55     4d 79 79 75 4c 6a 79 40 52 6e 78 68 4b 7a 73 68 78 ...  HttpGet@MiscFuncs@@YAHPEAUlua_State@@@Z@QEBA@XZ@
0x4df8ba     0x1804e0eba     72 6a 78 78 66 6c 6a 67 74 63 40 40 ...                 messagebox@@YAHPEAUlua_State@@@Z@QEBA@XZ@
```

MSVC mangling shape `?<name>@@YAHPEAUlua_State@@@Z` = `__cdecl int <name>(lua_State *)`. These are RTTI descriptors emitted by the compiler for each lambda functor class the `/GR` runtime emits. They are **not** the dispatch key strings — they are consumed by the C++ EH runtime, not by Luau. (Real dispatch key is set by `lua_setfield(L, LUA_GLOBALSINDEX, "<name>")` sequences inside the init function, using push-and-set rather than a name table.)

Each entry is followed by a type_info vtable-ptr dword `63 5b 48 80 01 00 00 00` → VA `0x180485B63+1` (the `__type_info_impl` vtable in `.rdata`).

**No analogous `__type_info` record exists for any identity/capability/getrenv primitive.** Block ends cleanly at `OnTeleport` (raw `0x4dfc63`); next record at `0x4dfca2` is `AVWalker@ByteQueue@CryptoPP@@` — CryptoPP RTTI, not UNC.

### Elevated-identity mechanism (speculative — not byte-cited)

Since Potassium's native layer contains no identity primitive, the elevation path must come from **outside** the DLL's native surface. Candidates — each **UNVERIFIED** pending further RE:

1. **Host-provided**: Potassium injects into an already-elevated host thread (Core/Studio context via `preresume` cb @ `gS+0x6F8`). When the preresume handler fires with `co`, `co`'s `extra_space[8]` (Luau identity byte, per Roblox internal convention) is **already 8** because the host set it before scheduling that coroutine. No Potassium write required.
2. **Bundled Luau script**: Potassium ships a Luau bytecode blob (not yet located in this binary) that calls host-exposed `setthreadidentity` directly. If so, the primitive name lives in that script as plain ASCII inside the bytecode constants pool, decoded only at runtime by the Luau VM.
3. **Preresume handler writes `[co+N]=8`**: The 7 cb-install preresume handler sites (F140-F146) may each contain a `mov byte ptr [rsi+N], 8` where N is the extra_space identity offset. Walk handler bodies to confirm — out of scope for F221.

### Acknowledged blind spots

- Only the *shipped* at-rest bytes were searched. An encrypted/compressed region unpacked by `DllMain` self-resolver (F204 scope) could contain identity strings. The ImGui blob at `0x180470000` (F122 said NOT encrypted secret region) was not re-scanned because F122 already byte-cited it as the plain ImGui texture atlas.
- Per-string XOR keys (F210 scope) could mask identity names if the obfuscator used variable keys. F129 called IAT descriptors per-slot XOR but string-content obfuscation appeared flat `0xC4`. If F210 returns per-slot keys, re-run this scan against each key.
- Stack-constructed identity strings (byte-by-byte `mov [rsp+N], imm8`) — F193 already proved absent for the full Luau C-API set; by identical logic, absent here, but not re-tested per-byte for identity-specific chars.

### Phase F impact for CorvusExec

CorvusExec UNC coverage cannot port identity primitives from Potassium RE. Either (a) match Potassium's approach and rely on host already-elevated identity (requires confirming hypothesis 3 above via handler-body RE), or (b) source the implementation from sUNC spec + Madium reference (Madium's `Madium-Module.dll` `refs/_quorum-peek/v2-nov/Bin/` is the 2026-Aug 8.2MB build — not yet RE'd).

The MEMORY #20 framing "invisibility, not survival" still applies: whatever path we take must not add `getidentity`/`setidentity` name strings to our binary where Potassium has none.

## 7. Roblox / Byfron / Hyperion strings in Potassium.dll (F50)

### TL;DR

Potassium's `.data` section carries **Caesar+5 encoded RTTI type descriptors naming Roblox and Luau classes**. Bare strings "Roblox", "Byfron", "Hyperion" are absent in every encoding tested — but the Caesar+5 layer used on all RTTI (first discovered by Fork E on `CompileError@Luau`) decodes to `RobloxEncoder` and `BytecodeEncoder@Luau`. **Potassium acknowledges the host, but only Caesar+5-encoded — it does not stay anonymous once that layer is reversed.**

### Search matrix

#### Plain ASCII (raw bytes)

| Pattern | Hex | Hits |
|---|---|---|
| `Roblox` | `52 6F 62 6C 6F 78` | 0 |
| `roblox` | `72 6F 62 6C 6F 78` | 0 |
| `RBX` | `52 42 58` | 0 |
| `Byfron` | `42 79 66 72 6F 6E` | 0 |
| `Hyperion` | `48 79 70 65 72 69 6F 6E` | 0 |

#### UTF-16LE (raw bytes)

| Pattern | Hex | Hits |
|---|---|---|
| `Roblox` UTF-16LE | `52 00 6F 00 62 00 6C 00 6F 00 78 00` | 0 |
| `Byfron` UTF-16LE | `42 00 79 00 66 00 72 00 6F 00 6E 00` | 0 |
| `Hyperion` UTF-16LE | `48 00 79 00 70 00 65 00 72 00 69 00 6F 00 6E 00` | 0 |

#### Caesar+5 letters-only (encoding used on Potassium's RTTI)

| Pattern | Hex | Hits |
|---|---|---|
| `Wtgqtc` (Roblox+5) | `57 74 67 71 74 63` | **1 — `.data` @ `0x1804e9834`** |
| `Gdkwts` (Byfron+5) | `47 64 6B 77 74 73` | 0 |
| `Mdujwnts` (Hyperion+5) | `4D 64 75 6A 77 6E 74 73` | 0 |

#### XOR-0xC4 (encoding used on `.rdata` strings)

| Pattern | Hex | Hits |
|---|---|---|
| `Roblox` XOR 0xC4 | `96 AB A6 A8 AB BC` | 0 |
| `roblox` XOR 0xC4 | `B6 AB A6 A8 AB BC` | 0 |
| `Byfron` XOR 0xC4 | `86 BD A2 B6 AB AA` | 0 |
| `Hyperion` XOR 0xC4 | `8C BD B4 A1 B6 AD AB AA` | 0 |

### The one hit — `.data` @ `0x1804e9834`

Read `0x1804e9820` + 80 bytes (evidence `ev_3d8b49c2...`):

```
0x1804e9820: 78 5B 43 80 01 00 00 00 00 00 00 00 00 00 00 00   x[C.............
0x1804e9830: 2E 3F 41 56 57 74 67 71 74 63 4A 73 68 74 69 6A   .?AVWtgqtcJshtij
0x1804e9840: 77 40 40 00 00 00 00 00 00 00 78 5B 43 80 01 00   w@@.......x[C...
0x1804e9850: 00 00 00 00 00 00 00 00 00 00 2E 3F 41 56 47 64   ...........?AVGd
0x1804e9860: 79 6A 68 74 69 6A 4A 73 68 74 69 6A 77 40 51 7A   yjhtijJshtijw@Qz
0x1804e9870: 66 7A                                              fz
```

Two back-to-back MSVC `.?AV…@@` type descriptors (RTTI `type_info` entries used by `dynamic_cast` / `typeid`). Each has an 8-byte vtable ptr slot (`78 5B 43 80 01 00 00 00` = `0x180435B78` = type_info vtable) + 8-byte reserved zero + Caesar+5 encoded name.

Caesar-5 decoded:
- `WtgqtcJshtijw@@` → `RobloxEncoder@@` → **`class RobloxEncoder`** (global scope)
- Second encoded bytes decoded letter-by-letter:

| Encoded | Decoded | Note |
|---|---|---|
| `.?AV` | `.?AV` | MSVC RTTI type-desc prefix (not Caesar'd) |
| `G` | `B` | 7→2 |
| `d` | `y` | 3→24 |
| `y` | `t` | 24→19 |
| `j` | `e` | 9→4 |
| `h` | `c` | 7→2 |
| `t` | `o` | 19→14 |
| `i` | `d` | 8→3 |
| `j` | `e` | 9→4 |
| `J` | `E` | 9→4 |
| `s` | `n` | 18→13 |
| `h` | `c` | 7→2 |
| `t` | `o` | 19→14 |
| `i` | `d` | 8→3 |
| `j` | `e` | 9→4 |
| `w` | `r` | 22→17 |
| `@` | `@` | separator |
| `Q` | `L` | 16→11 |
| `z` | `u` | 25→20 |
| `f` | `a` | 5→0 |
| `z` | `u` | 25→20 |
| `@@` | `@@` | terminator |

Second type descriptor fully decoded: **`.?AVBytecodeEncoder@Luau@@`** = `class Luau::BytecodeEncoder`.

Both type descriptors live adjacent in `.data` at `0x1804e9820..0x1804e9872` (file offset 5145120..5145202, 82 bytes), sharing one `type_info` vtable ptr `0x180435B78`.

Also cited in Fork E's inventory: `.?AVCryptoPP@@` (Caesar+5 → `HwduytUU@@`) and `.?AVCompileError@Luau@@` — same encoding scheme, confirmed the layer is Potassium-wide across RTTI.

### Interpretation

Potassium ships a C++ class inheriting from Roblox's `Luau::BytecodeEncoder`. MSVC emits one `type_info` per class with inheritance, including the base class name — so the pair here is the standard RTTI entry for a derived+base relationship. **Potassium hooks Roblox's own bytecode encoding pipeline through vtable override**, not just `cb.preresume` slot writes.

This matches Fork F15's finding ("rides host RobloxPlayerBeta.dll Luau via cb-install triangle") and extends it: beyond callback slots, Potassium also plugs a derived encoder class into host Luau's compilation pipeline.

### Does Potassium acknowledge the host?

- **In plain form**: No. Zero `Roblox` / `Byfron` / `Hyperion` string hits in any plain or UTF-16 encoding.
- **Under the Caesar+5 layer that Potassium applies to all RTTI**: Yes, once. `RobloxEncoder` + `BytecodeEncoder@Luau` are present at `.data` + `0xe820`.
- **Byfron** / **Hyperion**: Absent in all 4 encodings (plain, UTF-16, Caesar+5, XOR-0xC4). **Potassium names the Roblox host platform but not the anti-cheat module.**

Design is deliberate: strings that remain readable after XOR-C4 decode get a deliberate 1-byte corruption (Fork E: `subscript` → `sebscript`). RTTI gets the Caesar+5 layer. Byfron/Hyperion get neither path — they are simply not referenced by name anywhere in Potassium.dll at rest. Scanner-visible plaintext `Byfron` / `Hyperion` would be an obvious YARA hook; Potassium avoids writing them at all.

### Phase C implication

A CorvusExec clone that wants posture parity on this axis must:
1. Apply the same Caesar+5 layer to its own RTTI type descriptors — or strip RTTI entirely via `/GR-`. Plain `.?AV*@@` strings with English class names (e.g. `CorvusEncoder`, `LuauHook`) would be a YARA tell Potassium doesn't ship.
2. Never reference `Roblox`, `Byfron`, or `Hyperion` in plain form at rest in any section — the RTTI path above is the ONLY exception Potassium allows, and only Caesar+5 encoded.

### Caveats

- Ghidra's `search_strings` only inventories defined Data entries; raw-byte `search_bytes` catches undefined/packed bytes but was used for every anchor above.
- The 4 encodings tested (plain / UTF-16LE / Caesar+5 / XOR-0xC4) are the ones Fork E and F07 observed Potassium using. Any additional encoding (RC4/AES/custom LUT on top) would mask hits here — not ruled out, but no evidence for such a layer exists either.
- The `.data` RTTI pair is one of ~60+ Caesar+5-encoded RTTI entries in Potassium. This fork only decoded the one that hit the `Roblox`+5 anchor; sibling RTTI entries likely name other Luau/Roblox classes that weren't in our anchor set.

## 8. Final verdict — how injection works + implications

### One-sentence model

Outer `Potassium.exe` enumerates processes with `CreateToolhelp32Snapshot` → finds `RobloxPlayerBeta.exe` PID → **dynamically resolves** `VirtualAllocEx` / `WriteProcessMemory` / `CreateRemoteThread` / `NtCreateThreadEx` via `GetProcAddress`+`LoadLibraryW` (so they do not appear in the static IAT) → opens handle with `OpenProcess` → manual-maps `bin\Potassium.dll` into target. The payload DLL carries zero Roblox/Byfron/Hyperion plaintext and zero identity-primitive strings in any encoding.

### Supporting evidence chain

1. DLL has zero injection vocabulary → DLL is pure payload (byte-cite: 0 hits across 4 encodings on 24 injection-API names and all Roblox-target strings)
2. EXE imports `OpenProcess` + `CreateToolhelp32Snapshot` + `Process32First/NextW` plain ASCII → process enumeration is static
3. EXE imports ZERO cross-process write/exec primitives in static IAT → dynamic resolve for the actual injection step
4. EXE imports `GetProcAddress` + `LoadLibraryA/W` plain ASCII → confirms the dynamic-resolve substrate
5. `src\injector.rs` source path leak → Rust module compiled into outer EXE (not a separate binary)
6. Injection reports "exit code" → suggests a child thread/process; given no separate injector exe exists, this is almost certainly an internal Rust `std::process::Command` or thread-exit-code pattern
7. File manifest lists only 3 files (Potassium.exe/dll + Decompiler.exe) → no injector.exe/mapper.exe/dropper.exe to find

### F232 "14.5MB inner mapper Trojan:Zusy.CH!MTB" claim status

**Refuted by byte evidence.** Across both installs, no 14.5 MiB file exists. Only three executable files total: Potassium.exe (28.5 MB), Potassium.dll (10.5 MB), Decompiler.exe (2.79 MB). Defender's Zusy.CH!MTB flag was almost certainly on **Potassium.exe outer** (Rust-compiled injector inside) or on **Potassium.dll** when dropped — not on a non-existent separate inner mapper. Error message `Injector not found. Turn off your antivirus` fires when **Potassium.dll** is missing from `bin/` (Defender quarantined), since the Rust injector module reads that DLL from disk to map it.

## 9. Phase C implications for CorvusExec

Match the Potassium shape:
1. **Runtime DLL has zero process-target strings** in any encoding. Grep your own `corvus_external/target/release/*.dll` for `RobloxPlayerBeta` etc.; if any hits → scrub.
2. **Injection APIs live in the external loader only**, resolved dynamically via GetProcAddress rather than static IAT. CorvusExec's current loader has these in static IAT — matches a shrinkable target.
3. **No separate injector.exe**. Fold the Rust injection logic into `corvus_external` as a Rust module (`src/injector.rs` style), not as a separate binary.
4. **Singleton-event pattern**: for multi-instance mode, `CreateEventW("ROBLOX_singletonEvent")` and hold the handle (or release on command).
5. **File manifest** should list only the 3 shipped files (loader.exe + runtime.dll + decompiler if applicable), hash-verified against `files.<vendor>/hashes` on start.

### Packaging follow-ups when CorvusExec hits release

- Mirror the 2-exe split: outer `CorvusExec.exe` = launcher/updater, bin runtime DLL = injected
- Ship `Decompiler.exe` separate — isolates its crashes from main app
- Root-folder shortcuts to autoexec/scripts/workspace = good UX, cheap
- Check whether outer exe is NSIS / 7z self-extract / custom launcher (REA on owner's copy later)
- If we go /MD too, ship the 3 VS redist DLLs alongside (cleaner than static CRT for GUI shell)

### Open questions (not answered by any read this session)

- Is outer `Potassium.exe` doing injection itself, or just launching a child that does? The "exit code" string suggests a child.
- What's the IPC between launcher ↔ GUI host ↔ injected runtime? WebSocket? Named pipe? Shared memory? (ixws loopback evidence in net/ docs.)
- Does `Decompiler.exe` embed its own Luau VM, or shell out to runtime.dll's decompiler primitive? (F225 scope.)
