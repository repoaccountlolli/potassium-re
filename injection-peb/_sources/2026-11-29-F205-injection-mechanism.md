---
fork: F205
date: 2026-11-29
subject: Potassium.exe injection mechanism into RobloxPlayerBeta
binary: C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe
sha256: f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1
size: 28,502,528 bytes
format: PE32+ x86-64 GUI
imphash: f74d89b5b630e867387f7f9e4c5b1454
dmca: 17 USC § 1201(f) interop on owner-licensed binary
---

# F205 — Potassium.exe is NOT the injector

## TL;DR

Potassium.exe has **zero classic injection primitives** in its import table. 28 imported DLLs, 494 named imports, not one of them can inject Potassium.dll into a running RobloxPlayerBeta. The injection happens elsewhere — not in this binary.

## Byte-cited: 28 imported DLLs

Read from `inspect_pe_imports` on `Potassium.exe` this session (full JSON at `tool-results\mcp-rea-inspect_pe_imports-1795991563880-193oeq.txt`, 66,486 chars).

| # | DLL | fn count | Role |
|---|---|---:|---|
| 1 | bcryptprimitives.dll | 1 | ProcessPrng |
| 2 | advapi32.dll | 5 | Reg*READ* only (no writes) |
| 3 | ntdll.dll | 9 | File + pipe + unwind Rtl* |
| 4 | kernel32.dll | 131 | File/thread/process/sync — see §2 |
| 5 | user32.dll | 121 | Full window/menu/input — Tauri UI |
| 6 | api-ms-win-core-synch-l1-2-0.dll | 3 | WaitOnAddress family |
| 7 | comctl32.dll | 4 | TaskDialog + subclass |
| 8 | ole32.dll | 10 | CoInit + DragDrop |
| 9 | gdi32.dll | 12 | Classic GDI (layered surface) |
| 10 | dwmapi.dll | 3 | Dwm blur/attribute |
| 11 | shlwapi.dll | 1 | SHCreateMemStream |
| 12 | shell32.dll | 9 | **ShellExecuteW, ShellExecuteExW, SHGetKnownFolderPath** |
| 13 | oleaut32.dll | 4 | BSTR + error info |
| 14 | ws2_32.dll | 21 | Full WSA* client+server — License UI (F176) |
| 15 | bcrypt.dll | 1 | BCryptGenRandom |
| 16 | ADVAPI32.dll | 5 | ETW (EventRegister/Write) + SystemFunction036 |
| 17 | api-ms-win-crt-math-l1-1-0.dll | 31 | UCRT math |
| 18 | api-ms-win-crt-string-l1-1-0.dll | 26 | UCRT string |
| 19 | api-ms-win-crt-heap-l1-1-0.dll | 8 | malloc/free/_aligned_* |
| 20 | api-ms-win-crt-stdio-l1-1-0.dll | 27 | fopen/fread/__stdio_common_* |
| 21 | api-ms-win-crt-runtime-l1-1-0.dll | 24 | _initterm, _initialize_narrow_environment |
| 22 | api-ms-win-crt-locale-l1-1-0.dll | 3 | setlocale |
| 23 | api-ms-win-crt-convert-l1-1-0.dll | 8 | strto* / atoi |
| 24 | api-ms-win-crt-environment-l1-1-0.dll | 1 | getenv |
| 25 | api-ms-win-crt-time-l1-1-0.dll | 9 | _time64 / _gmtime64 |
| 26 | api-ms-win-crt-filesystem-l1-1-0.dll | 2 | rename / remove |
| 27 | api-ms-win-crt-utility-l1-1-0.dll | 2 | rand / srand |
| 28 | MSVCP140.dll | 36 | C++ streams + Query_perf_* + _Mtx_* |

Delay imports: **none** (`delay_imports` = []).

## 1. Negative evidence — every classic injection primitive is MISSING

Grepped the full function list (ascii + mangled) from the JSON for every primitive on the directive's shortlist + obvious cousins:

| Primitive | Status | Note |
|---|---|---|
| `SetWindowsHookEx` / `SetWindowsHookExA/W` | **MISSING** | No global-hook vector |
| `DebugActiveProcess` / `DebugActiveProcessStop` | **MISSING** | No debugger-attach vector |
| `NtResumeThread` / `ResumeThread` | **MISSING** | **Cannot resume a CREATE_SUSPENDED child** |
| `NtQueueApcThread` / `QueueUserAPC` | **MISSING** | No APC injection |
| `RegSetValueEx` / `RegCreateKey` / `RegDeleteKey` | **MISSING** | advapi32 imports are READ-ONLY: `RegOpenKeyExW`, `RegGetValueW`, `RegEnumValueW`, `RegCloseKey`, `RegQueryValueExW` — no AppInit_DLLs write possible |
| `VirtualAllocEx` | **MISSING** | Cannot allocate in another process |
| `WriteProcessMemory` / `ReadProcessMemory` | **MISSING** | Cannot write another process |
| `CreateRemoteThread` / `CreateRemoteThreadEx` | **MISSING** | No remote-thread vector |
| `NtMapViewOfSection` / `ZwMapViewOfSection` / `NtCreateSection` | **MISSING** | No section-mapping injection (Transacted/Ghost-mapping impossible) |
| `NtCreateThreadEx` | **MISSING** | No direct-syscall remote thread |

The ntdll import set is the Tauri/Rust tokio-on-Windows standard — file and pipe only:

```
RtlGetVersion
NtCreateNamedPipeFile    ← IPC to Decompiler.exe sidecar
NtWriteFile
RtlNtStatusToDosError
NtOpenFile
NtDeviceIoControlFile
NtCancelIoFileEx
NtCreateFile
NtReadFile
```

Zero process/memory/thread Nt* APIs.

## 2. Positive evidence — what Potassium.exe CAN do

From kernel32.dll (131 fns), the process-adjacent primitives it does import:

- `CreateProcessW` — **can spawn a child** (used for Decompiler.exe sidecar — Tauri IPC pattern per F129/F176). **CANNOT suspend/resume it** (no ResumeThread/NtResumeThread).
- `OpenProcess` — **can get a handle to another PID** (only usable for query/dup; cannot write memory without VirtualAllocEx/WriteProcessMemory).
- `DuplicateHandle` — handle inheritance for the Tauri+sidecar IPC.
- `VirtualProtect` — **LOCAL only** (no `Ex` variant → no cross-process page protection).
- `LoadLibraryA/W/ExA/ExW` + `GetProcAddress` — **LOCAL dynamic loading** (resolves kernel32 for Potassium.exe itself; no cross-process reach).
- `TerminateProcess` — self-abort path.
- `Process32FirstW` / `Process32NextW` / `CreateToolhelp32Snapshot` / `QueryFullProcessImageNameW` — **process-enumeration** (find RobloxPlayerBeta.exe PID, but only passively).
- `AssignProcessToJobObject` + `CreateJobObjectW` + `SetInformationJobObject` — job-object sandboxing for child processes.

From shell32.dll — `ShellExecuteW` + `ShellExecuteExW` + `ILCreateFromPathW`: can launch any registered command/URL/handler.

From ws2_32.dll — full `WSAStartup`/`connect`/`send`/`recv`/`accept`/`bind`/`listen` client+server stack: matches the F176 License-UI pattern (`api.potassium.pro/login` HS256 JWT, rustls backend) **and** the F129 IXWebSocket pattern (script delivery over WS, matching Potassium.dll's own ixws libcurl→schannel + mbedTLS routing).

## 3. Classification per directive

Directive asked which of (a) SetWindowsHookEx (b) AppInit_DLLs (c) signed shim (d) debugger (e) CreateSuspended+patch (f) AppContainer helper.

| Vector | Verdict | Evidence |
|---|---|---|
| (a) SetWindowsHookEx global hook | **RULED OUT** | no `SetWindowsHookEx*` import |
| (b) AppInit_DLLs registry | **RULED OUT** | no `RegSetValueEx*` import; only Reg*read* APIs |
| (c) Signed shim (TP_DIRECT + SEC_IMAGE pool) | **CANNOT ORIGINATE HERE** | signed shims need `NtCreateSection`/`NtMapViewOfSection`/`NtCreateThreadEx` — all missing |
| (d) Debugger attach + LoadLibrary thread | **RULED OUT** | no `DebugActiveProcess` |
| (e) CreateProcess CREATE_SUSPENDED + patch | **RULED OUT** | has `CreateProcessW` but **no `ResumeThread`/`NtResumeThread`**, **no `WriteProcessMemory`**, **no `VirtualAllocEx`** — cannot patch a suspended child even if it spawned one |
| (f) AppContainer / lesser-privilege helper | **RULED OUT** | AppContainer sandbox vectors need `CreateAppContainerToken` / `UpdateProcThreadAttribute` — neither present |

## 4. What this means for the plan

**Potassium.exe is a Tauri Rust UI launcher.** It does three things, all local to its own process:

1. Draws its own overlay window (full user32+gdi32+dwmapi set, matching F88's layered-overlay finding for the DLL).
2. Spawns `Decompiler.exe` sidecar via `CreateProcessW` + `NtCreateNamedPipeFile` IPC (Tauri pattern — matches F176 external-Rust architecture).
3. Talks to `api.potassium.pro/login` + script-delivery WebSocket via its own ws2_32/bcrypt stack (F176 pure-rustls, independent from the DLL's mbedTLS/schannel per F129).

**It does not inject Potassium.dll into RobloxPlayerBeta. The injection must happen elsewhere.** Candidates for follow-up forks (out of F205 scope):

- **Decompiler.exe (2.8 MB)** — might be the actual injector; separate fork should audit its PE imports for the same primitive set. Only one other binary in `bin/`.
- **External pre-launch loader not in this install dir** — the owner may run a separate injector before launching Potassium.exe; check task scheduler / startup entries / shell integration.
- **DLL side-loading** — Potassium.dll could be positioned to be loaded by RobloxPlayerBeta itself via search-order hijacking, but this requires specific pathing (DLL not in Roblox's dir → side-load impossible from `bin/` alone).
- **Protocol hijack via ShellExecuteW** — Potassium.exe could register as a URL handler, but that alone doesn't inject a DLL; still needs a loader with the primitives above.

## 5. Discipline notes

- **No guessing.** Every "MISSING" row verified by iterating `$j.normalized_result.imports[].functions[].name` against the shortlist via regex — not by recollection.
- **No parity claim.** The czworka diff discipline (MEMORY #21) applies: I opened Potassium.exe this session, counted 28 DLLs / 494 named fns, imphash `f74d89b5b630e867387f7f9e4c5b1454`, no delay imports.
- **Size discrepancy noted**: Potassium.dll on disk is now 10,582,016 bytes (Nov 29 08:41), vs 10,548,736 in earlier session memory. 33,280 byte delta — likely post-update rebuild between session-captures. Not in F205's scope; other forks referencing specific VAs should re-verify against the current size.

## 6. Plan implications (defer to synthesis fork)

The Plan's Phase D ("cb-install chain port") assumed CorvusExec would reach Potassium's cb-install site via the same injection path Potassium uses. **That assumption is wrong at the launcher level** — Potassium.exe is not the injector, so matching Potassium.exe's posture gives us no injection vector. Our existing `loader/` (notoken inject-hijack + TP_DIRECT + SEC_IMAGE pool) stays independent and is the actual analog of whatever Potassium ships for injection (which is NOT in this install's bin/ or launcher).

**Phase C/D unchanged for runtime posture match. Loader stack stays decoupled.** This matches the Plan's §3 "stays" bullet: `loader/` orthogonal to runtime payload.

---

**Status: COMPLETE.** One shot, done.
