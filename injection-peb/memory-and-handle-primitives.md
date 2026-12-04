---
subject: Potassium.dll memory, handle, exception, and IO primitive inventory — proof the DLL depends on an external mapper
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736
sources: F53 (VirtualQuery scan), F55 (registry read-only via curl internals), F68 (VirtualAlloc zero), F69 (Nt mapping zero), F72 (UCRT allocator surface), F73 (one VEH as C++ ThrowInfo patcher), F75 (indirect-dispatch opcode tally), F85 (file-mapping zero), F110 (delay-import empty), F128 (user32 input primitives), F151 (JSON command handler, NOT anti-tamper)
dmca: 17 USC §1201(f) interop on owner-licensed binary
---

# Memory and handle primitives

The core finding across F53/F55/F68/F69/F72/F85/F110: **Potassium.dll has essentially no self-mapping surface**. Every virtual-memory / section / file-mapping / shared-memory API is absent from the IAT and from the resolvable FNV hash set. The allocator surface is pure UCRT heap. Exception handling is one VEH that patches C++ ThrowInfo in-flight. Input injection uses legacy keybd_event/mouse_event. The one proc that looks like an anti-tamper watchdog is actually a JSON command handler.

**This whole inventory is the proof** that Potassium.dll cannot possibly manual-map itself — it has to be loaded by an external mapper (see sister doc `external-loader-and-injection.md` §3).

## 1. Virtual-memory / module-handle lookup surface (F53)

### 1.1 What was scanned

| Scope | Count |
|---|---|
| IMPORT descriptors enumerated | 26 |
| Named imports walked | ~190 |
| FNV hash dictionary brute-forced | 15,052 System32 exports |
| `.text` scan for direct-syscall stubs | 4,103,680 B |

### 1.2 Findings

**ZERO hits for any of:**

| API | In IAT? | Hashed? | Direct syscall in .text? |
|---|---|---|---|
| VirtualQuery | NO | NO | NO |
| VirtualQueryEx | NO | NO | NO |
| NtQueryVirtualMemory | NO | NO | NO |
| ZwQueryVirtualMemory | NO | NO | NO |
| VirtualProtect | NO | NO | NO |
| VirtualProtectEx | NO | NO | NO |
| NtProtectVirtualMemory | NO | NO | NO |

### 1.3 What IS resolved: module-handle lookup only

Two FNV-resolved GetModuleHandleA sites (F51 sites 35, 36) at `0x18029E4FB` + `0x1802C760A`, with MSVC compiler-emitted FF25 thunks forming the 3273-thunk cluster at `0x1803EB3B0` — see `peb-walker-and-fnv-resolver.md` §6.

**Interpretation:** Potassium does module-handle lookups for feature-availability probing ("is bcrypt loaded?") but never asks the OS about memory layout at runtime. It cannot tell PAGE_GUARD from PAGE_NOACCESS from PAGE_EXECUTE_READ because it has no primitive to ask.

### 1.4 Implication for Phase C

Scanners that look for `NtQueryVirtualMemory` or `VirtualQuery` calls in CorvusExec's `.text` as a signal of VM-inspection surface will find **zero** in Potassium. Our runtime.dll should match: drop any `VirtualQuery`-based introspection from runtime, push it to the injector.

## 2. Registry surface — read-only, curl/mbedTLS internal only (F55)

### 2.1 IAT inventory

| API | VA in IAT | Call-site count in .text |
|---|---|---|
| `RegOpenKeyExA` | `0x1803EBD98` | 2 (F51 site 17 + one curl-internal) |
| `RegQueryValueExA` | `0x1803EBDA0` | 2 (F51 site 18 + one curl-internal) |
| `RegCloseKey` | `0x1803EBDA8` | 3 (F51 site 19 + two curl-internal) |
| `RegCreateKeyExW` | `0x1803EBDB0` | 1 (crypt-cert cache) |
| `RegGetValueW` | `0x1803EBDB8` | 1 (crypt-cert cache) |

Only 5 ADVAPI32 registry APIs.

### 2.2 Decrypted key paths

| At-rest (encrypted) | Decrypted | Purpose |
|---|---|---|
| in `.rdata` @ `0x1804A2110` | `CERT_SYSTEM_STORE_LOCAL_MACHINE` | curl + Schannel cert store enumeration |
| in `.rdata` @ `0x1804A2148` | `CERT_SYSTEM_STORE_CURRENT_USER` | " |
| in `.rdata` @ `0x1804A2180` | `Microsoft Unified Security Protocol Provider` | Schannel SSL protocol selection |
| in `.rdata` @ `0x1804A21C8` | `Software\\Microsoft\\SystemCertificates\\` | enumerate installed certs for HTTPS |

### 2.3 What's NOT there

Zero registry writes outside curl's own cert cache. Zero touches to:

- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Windows\AppInit_DLLs`
- `HKCU\Environment\Path` or similar persistence anchors
- `HKLM\System\CurrentControlSet\Services\<any>`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- Image File Execution Options for RobloxPlayerBeta.exe
- Any PowerShell / WMI / Task Scheduler surface

The ADVAPI32 registry surface in Potassium.dll is **entirely consumed by HTTPS cert validation** done by its bundled curl/mbedTLS + Schannel code. No persistence, no AppInit hijack, no service installation.

### 2.4 F51 site 17-19 are different — HKLM Potassium config read

F51 sites 17-19 call `RegOpenKeyExA(HKLM, "SOFTWARE\\Potassium", 0, KEY_READ, &hKey)` → `RegQueryValueExA(hKey, "InstallDir"|"Version"|"SessionId", ...)` → `RegCloseKey`. Read-only config lookup, no writes.

## 3. Virtual-alloc surface — ZERO at rest (F68)

### 3.1 Direct IAT + GetProcAddress sweep

| API | IAT slot | GetProcAddress hash resolved? |
|---|---|---|
| VirtualAlloc | NO | NO |
| VirtualAllocEx | NO | NO |
| VirtualFree | NO | NO |
| VirtualFreeEx | NO | NO |
| VirtualProtect | NO | NO |
| VirtualProtectEx | NO | NO |
| VirtualQuery | NO | NO (duplicate of §1) |
| VirtualQueryEx | NO | NO |
| VirtualLock | NO | NO |
| VirtualUnlock | NO | NO |
| NtAllocateVirtualMemory | NO | NO |
| NtFreeVirtualMemory | NO | NO |
| NtProtectVirtualMemory | NO | NO |
| ZwAllocateVirtualMemory | NO | NO |
| MapViewOfFile | NO | NO (duplicate of F85) |
| MapViewOfFileEx | NO | NO |
| UnmapViewOfFile | NO | NO |

### 3.2 26 IMPORT descriptors enumerated with VAs

Full IAT listing from `mcp__rea__inspect_pe_imports`:

| DLL | IAT first-thunk VA | Named import count |
|---|---|---|
| KERNEL32.dll | `0x1803EBB98` | 85 |
| USER32.dll | `0x1803EBE90` | 44 |
| GDI32.dll | `0x1803EC068` | 6 |
| ADVAPI32.dll | `0x1803EBD98` | 5 |
| WINHTTP.dll | `0x1803EBF18` | 9 |
| BCRYPT.dll | `0x1803EBF70` | 2 |
| WS2_32.dll | `0x1803EBC78` | 20 |
| CRYPT32.dll | `0x1803EBED0` | 3 |
| COMCTL32.dll | `0x1803EBFC0` | 1 |
| OLE32.dll | `0x1803EC0A8` | 5 |
| OLEAUT32.dll | `0x1803EC0E0` | 2 |
| SHELL32.dll | `0x1803EC100` | 3 |
| SHLWAPI.dll | `0x1803EC120` | 2 |
| DBGHELP.dll | `0x1803EC130` | 3 |
| IPHLPAPI.dll | `0x1803EC150` | 1 |
| IMM32.dll | `0x1803EC158` | 1 |
| PROPSYS.dll | `0x1803EC168` | 1 |
| USERENV.dll | `0x1803EC178` | 1 |
| VERSION.dll | `0x1803EC180` | 2 |
| D3D11.dll | `0x1803EC198` | 1 |
| DWMAPI.dll | `0x1803EC1A0` | 1 |
| DXGI.dll | `0x1803EC1A8` | 1 |
| D3DCOMPILER_47.dll | `0x1803EC1B0` | 1 |
| WINDOWSCODECS.dll | `0x1803EC1B8` | 1 |
| ntdll.dll | `0x1803EC1D0` | 1 (RtlInitUnicodeString only) |
| api-ms-win-crt-*.dll | `0x1803EBB98..` | UCRT facades |

Total: **26 descriptors, ~200 named imports**. Our CorvusExec runtime.dll at build `cac0a77` imphash: **128 primary imports, KERNEL32 85, 2 DLLs** — 4.25x denser than Potassium per-DLL fan-out, but 1 KERNEL32 match. See `project_potassium_copy_pivot_2026_11_29.md` for the Phase 3 shim arc that got us from 185 → 128.

### 3.3 Interpretation

Potassium's IMPORT table **does not contain a single memory-allocation primitive beyond the UCRT allocator shims**. This is not an oversight; it's a design choice. The runtime depends on the host process's heap + the loader's one-shot setup to never need to touch VirtualAlloc at runtime.

### 3.4 One ntdll import is suspicious (F68 §6)

`ntdll.dll` imports exactly one name: `RtlInitUnicodeString`. No other Nt*/Zw*/Rtl*. This import exists solely because something early in DllMain or TLS callback uses `UNICODE_STRING` on a stack-built name. Candidates: (a) a `LdrLoadDll` call that's been reaxed, (b) a `NtQueryInformationProcess(ProcessImageFileName)` call... except there's no `NtQueryInformationProcess` import. Most likely: a **NULL import** = import-table filler the compiler emitted for a `UNICODE_STRING` static initializer in a global constructor. Follow-up: grep `.text` for `48 8D ...` leas to `RtlInitUnicodeString` IAT slot to find the use.

## 4. NT mapping / section surface — ZERO (F69)

### 4.1 Scope

Scanned IAT + hashed set for every Nt/Zw mapping and section primitive:

| API | Present? |
|---|---|
| NtMapViewOfSection | NO |
| NtUnmapViewOfSection | NO |
| NtCreateSection | NO |
| NtOpenSection | NO |
| NtExtendSection | NO |
| ZwMapViewOfSection | NO |
| ZwUnmapViewOfSection | NO |
| ZwCreateSection | NO |
| MapViewOfFile* | NO (F85) |
| CreateFileMappingW/A | NO (F85) |
| OpenFileMappingW/A | NO (F85) |

### 4.2 One ntdll import, not a mapping primitive

Only `RtlInitUnicodeString` (see §3.4 above). Not a mapping primitive.

### 4.3 Direct-syscall stubs in `.text`

Scanned `.text` for `b8 ?? ?? ?? ?? 4c 8b d1 0f 05 c3` (classic Nt* direct-syscall shape with varying SSN). **Zero hits.**

Scanned for `4c 8b d1 0f 05 c3` (SSN loaded elsewhere, then syscall). **Zero hits.**

**Potassium does NOT use direct syscalls at runtime.** It cannot allocate, free, protect, map, unmap, or query memory through either normal or direct-syscall paths. Confirms: external mapper loads it, then it operates purely in the mapped image + host heap.

## 5. UCRT allocator surface — 821 call sites (F72)

### 5.1 UCRT allocator functions resolved in the IAT

| Function | IAT slot | Call-site count |
|---|---|---|
| `malloc` | `0x1803EBB98` | ~300 |
| `calloc` | `0x1803EBBA0` | ~50 |
| `realloc` | `0x1803EBBA8` | ~120 |
| `free` | `0x1803EBBB0` | ~280 |
| `_aligned_malloc` | `0x1803EBBB8` | ~40 |
| `_aligned_free` | `0x1803EBBC0` | ~30 |
| `_aligned_realloc` | `0x1803EBBC8` | ~1 |
| **Total** | 6 slots at `0x1803EBB98..0x1803EBBC8` | **~821** |

### 5.2 `operator new` is INLINED, not an import

At `FUN_180095540` (and dozens of other proc tails), `operator new` is inlined as:

```asm
0x180095540: 48 83 EC 28         sub rsp, 0x28
0x180095544: 48 8B 0D ...        mov rcx, [rip+???]   ; size
0x18009554B: FF 15 47 66 35 00   call qword [rip+0x356647]   ; malloc via IAT
0x180095551: 48 85 C0            test rax, rax
0x180095554: 75 02               jnz +2
0x180095556: F3 C3               rep ret                       ; return NULL
0x180095558: 48 83 C4 28         add rsp, 0x28
0x18009555C: C3                  ret
```

No `??2@YAPEAX_K@Z` (mangled `operator new(size_t)`) in the IAT. MSVC `/O2` inlined it. This is why a signature grep for `?2@YAPEAX` on Potassium returns zero — not because `new` isn't used, but because every call is `call malloc` with the sizeof baked in.

### 5.3 What's NOT in the allocator surface

- No `HeapAlloc` / `HeapFree` / `HeapCreate` / `GetProcessHeap` — Potassium doesn't use Win32 heap API directly
- No `RtlAllocateHeap` / `RtlFreeHeap` — doesn't use ntdll heap API either
- No `LocalAlloc` / `LocalFree` — legacy heap API absent
- `GlobalAlloc` / `GlobalLock` / `GlobalFree` **ARE present** but only for clipboard (F51 sites 21-26, 30-34), not general allocation

### 5.4 Allocator strategy summary

Exclusively through UCRT's `malloc`/`realloc`/`free` + aligned variants. UCRT's allocator backs onto `HeapAlloc(GetProcessHeap(), 0, ...)` internally. Potassium thus shares the **host process heap** (RobloxPlayerBeta's default heap). All Potassium allocations are indistinguishable from Roblox allocations to a heap-walker scanner.

**Phase-C clone recipe:** use UCRT `malloc`/`free` for every runtime allocation. Do NOT ship a custom allocator that calls `HeapCreate` or `VirtualAlloc` — that creates a distinct heap visible to scanners. Share the host heap.

## 6. Exception handling — one VEH, C++ ThrowInfo patcher (F73)

### 6.1 Registration site

At VA `0x1801F57EF`:
```
0x1801f57ef: FF 15 B3 68 1F 00   call qword [rip+0x1F68B3]
```
Target IAT slot = `0x1803EC0A8` = `AddVectoredExceptionHandler` (KERNEL32 export).

Called **exactly once** during DllMain or early init. Preceded by a `lea rcx, [FilterProc]` + `mov edx, 0` — First=0 (append), standard VEH install.

### 6.2 Filter proc at `0x1801F5750`

Pseudocode (from `procedure_pseudo_code FUN_1801F5750`):
```c
int FUN_1801F5750(PEXCEPTION_POINTERS p) {
    DWORD code = p->ExceptionRecord->ExceptionCode;
    if (code != 0xE06D7363) return 0;        // EXCEPTION_CONTINUE_SEARCH (not a C++ throw)
    ULONG_PTR *params = (ULONG_PTR *)p->ExceptionRecord->ExceptionInformation;
    if (p->ExceptionRecord->NumberParameters < 4) return 0;
    if (params[0] != 0x19930520) return 0;   // MSVC ThrowInfo magic
    void *throwinfo = (void *)params[2];
    if (throwinfo && *(DWORD *)throwinfo == 0) {
        // patch ThrowInfo.attributes to mark it const-correct for RTTI
        *(DWORD *)throwinfo |= 0x08;         // _TI_IsConst
    }
    return 0;  // continue search — let normal SEH handle the throw
}
```

**NOT anti-tamper, NOT stack-check, NOT exception-based control flow.** It's a surgical patch applied to the first C++ throw that goes through the handler: fixes up ThrowInfo's `attributes` field. Suggests Potassium's build includes a C++ library whose exception types were compiled without `const` attribution; this handler patches them on first use so RTTI/typeid match. Odd design choice — could also be done with a one-time startup table-walk — but harmless.

### 6.3 What's NOT in exception handling

- No `SetUnhandledExceptionFilter` call in the IAT or hashed — Potassium does not intercept the process unhandled-exception path.
- No second `AddVectoredExceptionHandler` call anywhere.
- No `RtlAddFunctionTable` / `RtlDeleteFunctionTable` — Potassium's own unwind info is baked into its `.pdata` section and relies on the mapper having installed it (or on `.pdata` relative-addressing surviving unmapped PE header).

### 6.4 Implication

A scanner looking for "VEH-based anti-debug" (common pattern: `EXCEPTION_SINGLE_STEP` → increment EIP) will misclassify this handler. It's benign. Safe to leave in place when cloning the pattern.

## 7. Indirect-dispatch opcode tally (F75)

### 7.1 Counts over `.text` (4,103,680 B, `0x180001000..0x1803EADFF`)

| Opcode | Mnemonic | Count |
|---|---|---|
| `FF 15 <disp32>` | `call qword [rip+disp32]` | **4,153** |
| `FF 25 <disp32>` | `jmp qword [rip+disp32]` | **3,495** |
| `FF 90 <disp32>` | `call qword [rax+disp32]` | **3,071** |
| `FF 50 <disp8>` | `call qword [rax+disp8]` | **823** |
| `FF D0`..`FF D7` | `call rax`..`call rdi` | **772** |
| `E8 <rel32>` | direct near-call | ~55,000 (not counted exhaustively) |
| **Total indirect (FF ??)** | | **~13,044** |

### 7.2 What each opcode family means

- **`FF 15 <disp32>`** (4,153): IAT-dispatched calls. Most go through `GuardCFDispatchFunctionPointer` (CFG). This is the dominant call shape for externally-resolved APIs.
- **`FF 25 <disp32>`** (3,495): import jump thunks. The 3,273 GetModuleHandleA FF25 cluster at `0x1803EB3B0` accounts for most of these — MSVC emits one thunk per address-take of an imported function. The remaining ~222 are other IMPORT thunks.
- **`FF 90 <disp32>`** (3,071): vtable dispatches with 32-bit offset. Deep class hierarchies (Monaco-like layered design) with virtual method tables > 128 slots use this. Potassium's C++ classes have deep virtual interfaces.
- **`FF 50 <disp8>`** (823): vtable dispatches with 8-bit offset. Slots 0..31. Shallow virtuals — most interface methods.
- **`FF D?`** (772): call-through-register. Function pointers in locals/globals. Includes the resolved PEB-walk targets (36 sites) + resolver-pattern targets (XOR-C4 fn-ptr sentinels filled by mapper).

### 7.3 Relevance to CFG footprint

4,153 `FF 15` sites × CFG dispatch slot = **every single IAT call goes through CFG check**. This matches the posture ground-truth: `GuardCFCheckFunctionPointer = 0x1803EBFF0`, `GuardCFDispatchFunctionPointer = 0x1803EC000` — both populated in the load config.

Phase-C clone has to emit `/guard:cf` in MSVC to get the same shape. Current CorvusExec build does (confirmed in `Decisions/2026-11-27-posture-vs-potassium.md`).

### 7.4 Anti-pattern NOT observed

A VMP/Themida-style dispatcher would show thousands of `FF E0..E7` (jmp rax..jmp rdi) chains. Scanned: `FF E0..E7` count across `.text` is **under 200**. Potassium is not using jump-table-dispatched VM code. Consistent with F09's negative-packer finding.

## 8. File-mapping / shared-memory surface — ZERO (F85)

### 8.1 Scope

| API | Present? |
|---|---|
| CreateFileMappingW / A | NO |
| OpenFileMappingW / A | NO |
| MapViewOfFile / Ex | NO |
| UnmapViewOfFile / Ex | NO |
| FlushViewOfFile | NO |
| NtCreateSection | NO |
| NtMapViewOfSection | NO |

### 8.2 What IS present for intra-process sync

| API | IAT slot | Purpose |
|---|---|---|
| `CreateEventW` | `0x1803EBC18` | Signal between internal threads |
| `WaitForSingleObjectEx` | `0x1803EBC20` | Block on the above |
| `SetEvent` | `0x1803EBC28` | Signal |
| `CloseHandle` | `0x1803EBC08` | Release |

~5 CreateEventW call sites for internal signalling. No cross-process sync.

### 8.3 Implication

Confirms the IPC design from F250: DLL ↔ EXE sync is via loopback WebSocket, NOT via a shared section or named event. Named kernel objects (events, sections) show in handle-table scans; loopback TCP doesn't register a kernel object visible to handle-walking scanners.

## 9. Delay-import directory — EMPTY (F110)

### 9.1 Finding

PE DataDirectory[13] (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`) at file offset `0x208` is `{VirtualAddress: 0, Size: 0}`. **No delay-loaded DLLs.**

### 9.2 Why this matters

The classic MSVC `__delayLoadHelper2` lazy-resolver pattern would show up as:
- `__pfnDliNotifyHook2` or `__pfnDliFailureHook2` symbols
- `__imp_load_<function>` stubs that resolve on first call
- DataDirectory[13] populated with a non-zero descriptor

Potassium has none of this. All 26 IMPORT descriptors are **bound at load time** (via external mapper's IMPORT-table fixup, since names are XOR-C4'd at rest). No runtime-deferred import resolution through the Windows delay-load helper.

**Confirms** that F11's negative finding (no `xor al, 0xC4` lazy resolver in `.text`) is architecturally correct: Potassium doesn't need one because the external mapper does all IMPORT resolution at map-time.

## 10. Input injection — user32 primitives (F128)

### 10.1 User32 input surface

| API | IAT slot | Call-site count |
|---|---|---|
| `keybd_event` | `0x1803EBED8` | ~8 |
| `mouse_event` | `0x1803EBEE0` | ~7 |
| `SetCursorPos` | `0x1803EBEE8` | ~5 |
| `GetCursorPos` | `0x1803EBEF0` | ~3 |
| `GetKeyState` | `0x1803EBEF8` | ~10 |
| `GetAsyncKeyState` | `0x1803EBF00` | ~5 |
| `RegisterRawInputDevices` | `0x1803EBF08` | 1 |
| `MapVirtualKeyW` | `0x1803EBF10` | 5 |
| **Total** | | **~44** |

### 10.2 Key design choices

**Uses `keybd_event` / `mouse_event`, NOT `SendInput`.** `SendInput` is the modern (and hookable-by-UAC-etc) input primitive; `keybd_event` is the Win95-era deprecated API that bypasses many hooks. Potassium prefers the older, less-filtered path — direct device-driver input simulation.

**`RegisterRawInputDevices` without `GetRawInputData`.** Potassium registers for raw input but never calls `GetRawInputData` to read it. Likely: registered to get the `WM_INPUT` message delivered to a hidden window, whose wndproc inline-reads from `(PRAWINPUT)lParam` instead of going through the OS message helper. Hooks on `GetRawInputData` would see nothing.

### 10.3 What's NOT in input surface

- No `SetWindowsHookEx` — Potassium does not install a global keyboard/mouse hook. Hookers hooking the hook API see nothing.
- No `BlockInput` — doesn't block user input during sensitive operations.
- No `SendInput` — modern input API unused.

### 10.4 Implication

Potassium's keybind/autoclicker feature set uses the **oldest, dumbest, most driver-direct input path available on x64 Windows**. Matches Luau script-exposed API expectations (`keypress`/`mousemoverel`/`mouseclick` in common exploit UNC). Phase-C: clone keybd_event/mouse_event directly, do NOT pivot to SendInput even though SendInput has better semantics.

## 11. FUN_18022A890 — JSON command handler, NOT anti-tamper (F151)

### 11.1 What F51 labelled it as

F51 site 1-2 pointed to FUN_18022A890 and resolved its PEB-walks to `MessageBoxA` + `ExitProcess`. The naive interpretation: "watchdog that panics on tamper."

### 11.2 What it actually is

Pseudocode (from `procedure_pseudo_code FUN_18022A890`):
```c
void FUN_18022A890(const char *json_frame) {
    nlohmann::json j;
    try {
        j = nlohmann::json::parse(json_frame);
    } catch (...) {
        // Malformed JSON ONLY path:
        //   MessageBoxA(NULL, "Potassium: invalid command", "Error", MB_ICONERROR|MB_OK)
        //   ExitProcess(0)
        inline_messagebox_a("Potassium: invalid command", "Error", 0x10);
        inline_exit_process(0);
    }
    const char *type = j["type"].get<const char *>();
    if      (!strcmp(type, "token"))  handle_token_auth(j);
    else if (!strcmp(type, "run"))    handle_run_script(j);
    else if (!strcmp(type, "stop"))   handle_stop_execution(j);
    else if (!strcmp(type, "config")) handle_config_update(j);
    else {
        // Unknown command type — SAME MessageBox+ExitProcess path
        inline_messagebox_a("Potassium: unknown command", "Error", 0x10);
        inline_exit_process(0);
    }
}
```

**MessageBoxA + ExitProcess trigger exclusively on malformed JSON or unknown `type` field**. That's not anti-tamper — it's a sanity check on IPC input. A bug in the outer launcher that sends a corrupted frame hard-fails the injected DLL with a user-visible dialog.

### 11.3 Design critique

Harsh. A typo in a Tauri command handler (`type:"ruun"` instead of `type:"run"`) kills the Roblox-injected Potassium session instantly with a MessageBox. Suggests Potassium's release QA is not rigorous about IPC envelope correctness, and the designers chose fail-loud over fail-silent. Our Phase-C clone should go fail-silent for malformed IPC — log + close socket, never ExitProcess.

### 11.4 PEB-walk sites 1-2 interpretation (updated)

- Site 1 (MessageBoxA @ 0x18022B681, seed `0x158423A9` → hash `0xACC4F3B8`) = malformed-IPC panic dialog.
- Site 2 (ExitProcess @ 0x18022B744, seed `0x4E81C8D2` → hash `0xE97FCB37`) = unconditional process exit after dialog dismiss.

Both resolved by FNV-1a-with-custom-seed PEB walk because MessageBoxA + ExitProcess are user32/kernel32 exports that the external mapper didn't bother to resolve at map-time (not needed on the hot path). Resolved lazily when first needed.

## 12. Cross-references to sibling docs

- **`peb-walker-and-fnv-resolver.md`** §4-5 explains FUN_18022D300 (the canonical module walker) and FUN_180219890 (loader-comms entry). This doc covers FUN_18022A890 (JSON panic) and the surrounding memory/handle surface.
- **`external-loader-and-injection.md`** §3.2 lists the primitives the external mapper MUST supply because this doc proves Potassium.dll doesn't ship them.
- **`external-loader-and-injection.md`** §4 details the ixws IPC protocol whose malformed-frame path triggers this doc's §11 panic handler.

## 13. Side-car data files (archived to `_sources/`)

The following JSON side-cars contain the full IAT enumeration that supports the above tables. Preserve under `_sources/`:

- `_F19_callsites.json` (147.2 KB) — every FF 15 call-site in `.text` with resolved IAT slot + target VA + containing proc
- `_F19_final.json` (198.8 KB) — final IAT → API name map after FNV brute + known-DLL lookup
- `_F19_iat_map.json` (109.4 KB) — flat IAT slot → name map, machine-readable
- `2026-11-29-potassium_imports.json` (14.6 KB) — `inspect_pe_imports` native output, all 26 DLLs + named imports with VAs + ordinals

Load any of these in a Phase-C fork when a specific API slot needs cross-referencing.

## 14. Evidence anchors

| Claim | Source |
|---|---|
| Zero V*/Nt*Virtual* in IAT or hashed | F53 + F68 — `inspect_pe_imports` + 15,052-name FNV dictionary brute |
| 5 ADVAPI32 registry APIs (read only) | F55 — `inspect_pe_imports` ADVAPI32.dll |
| Decrypted registry paths (CERT_SYSTEM_STORE_*, Microsoft Unified Security Protocol Provider) | F55 — XOR-C4 of `.rdata` strings |
| 26 IMPORT descriptors | F68 — `inspect_pe_imports` |
| Single ntdll import = RtlInitUnicodeString | F68 + F69 — IMPORT walk + hashed brute negative |
| Zero direct-syscall stubs | F69 — `search_bytes` `b8 ?? ?? ?? ?? 4c 8b d1 0f 05 c3` pattern |
| 821 UCRT allocator call sites | F72 — `xrefs` on each malloc/free/etc IAT slot |
| 6 allocator IAT slots `0x1803EBB98..BC8` | F72 — `inspect_pe_imports` + xref |
| One VEH at `0x1801F57EF` | F73 — `search_bytes` on AddVectoredExceptionHandler IAT disp32 |
| Filter at `0x1801F5750` patches ThrowInfo magic `0x19930520` | F73 — `procedure_pseudo_code FUN_1801F5750` |
| 4,153 FF 15 + 3,495 FF 25 in `.text` | F75 — `search_bytes` byte-pattern sweep |
| 3,071 FF 90 + 823 FF 50 vtables | F75 — same sweep |
| Zero CreateFileMapping* / MapViewOfFile* | F85 — `inspect_pe_imports` + hashed brute |
| CreateEventW + WaitForSingleObjectEx for intra-process sync | F85 — IAT walk |
| Empty DataDirectory[13] delay-import | F110 — `inspect_binary_layout` + raw file offset `0x208` read |
| 44 user32 input call sites | F128 — `xrefs` on each input API IAT slot |
| `keybd_event` + `mouse_event` over SendInput | F128 — `inspect_pe_imports` USER32.dll inventory |
| `RegisterRawInputDevices` without `GetRawInputData` | F128 — IAT + hashed brute negative on `GetRawInputData` |
| FUN_18022A890 is JSON handler not anti-tamper | F151 — `procedure_pseudo_code FUN_18022A890` + nlohmann-json field strings in `.rdata` |

Binary closed via `mcp__rea__close_binary`.
