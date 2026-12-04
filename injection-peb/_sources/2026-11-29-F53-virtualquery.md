---
fork: F53
scope: VirtualQuery / NtQueryVirtualMemory scan patterns in Potassium.dll
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
date: 2026-11-29
status: COMPLETE
---

# F53 — VirtualQuery / NtQueryVirtualMemory scan patterns

## TL;DR

**Potassium.dll has ZERO visible memory-query primitives at rest.** No `Virtual*` memory-management imports, no `Nt*VirtualMemory` imports, no `Read/WriteProcessMemory`, no `QueryWorkingSet`, no direct syscall stubs. Memory introspection surface is limited to **module-handle lookup** via `GetModuleHandle{A,W}` (~3,343 call sites per F19) + a single `K32GetModuleInformation` for `MODULEINFO{lpBaseOfDll, SizeOfImage, EntryPoint}`. Potassium is not scanning memory ranges — it is checking **which modules are loaded**.

Phase C contract: do NOT add VirtualQuery/NtQueryVirtualMemory to CorvusExec runtime.dll. Those APIs are YARA-visible signals of a memory-scanner. Potassium's absence of them is part of its invisibility posture.

## 1. Methodology

IMPORT table is XOR-0xC4 obfuscated at rest (F19 finding). A plain string search for `VirtualQuery` returns 0 hits on both the raw bytes and the IAT name table. Three detection paths tried this session:

1. **Plain substring in `.rdata`** — 0 hits.
2. **XOR-0xC4-decoded `.rdata` substring** — 0 hits for `VirtualQuery` across all casings.
3. **FNV-1a 32-bit / 64-bit hash literals** (Potassium's resolver uses `0x811C9DC5 / 0x01000193` per F15) — 0 hits in `.rdata` or `.data` for any Virtual*/Nt*/Read/Write/Query hash.
4. **Direct syscall stub pattern** `4C 8B D1 B8 ?? ?? ?? ?? 0F 05` across `.text` — **0 hits** (confirms F06).

## 2. XOR-C4-decoded `.rdata` scan — memory/process family

Byte-cited against `.rdata` @ VA `0x1803eb000`, size `0xf2800`, byte-wise XOR-0xC4:

```
AddVectoredExceptionHandler  count=1  first_va=0x1804dacca
FreeLibrary                  count=1  first_va=0x1804dac36
GetModuleHandleA             count=1  first_va=0x1804dab42
GetModuleHandleW             count=1  first_va=0x1804dac22
GetProcAddress               count=1  first_va=0x1804dabfa
LoadLibraryA                 count=1  first_va=0x1804dabce
LoadLibraryExW               count=1  first_va=0x1804010e0
LoadLibraryW                 count=1  first_va=0x1804dd2a2
VirtualKeyA                  count=1  first_va=0x1804db0af   # user32 key-code mapping, NOT memory
```

Everything else from the `Virtual*`, `Nt{Query,Protect,Allocate,Free,Map,Unmap}`, `Read/WriteProcessMemory`, `QueryWorkingSet`, `GetMappedFileName`, `EnumProcessModules`, `ProcessWorkingSet`, `Vad`, `Peb`, `Teb`, `WOW64`, `Rtl{PcToFileHeader,LookupFunctionEntry,CaptureStackBackTrace,AddFunctionTable,InstallFunctionTable}` families — **absent**.

`VirtualKeyA` is the sole `Virtual*` hit; it is user32 virtual-key-code mapping for keyboard input, not memory.

## 3. Hash-based resolution scan

F15 established Potassium carries an FNV-1a resolver at `FUN_1801307b0` (seed `0x811C9DC5`, prime `0x01000193`). If Potassium resolves memory-query APIs by hash, the literal name would never appear in `.rdata` but the hash value would. Scanned `.rdata` + `.data` for both plain and XOR-C4-encoded little-endian hash constants of:

| API | FNV-1a 32-bit | FNV-1a 64-bit |
|---|---|---|
| VirtualQuery | `0xbe4d5ef8` | `0x096eecdf2ce669b8` |
| VirtualQueryEx | `0x305caa6d` | `0xc4bdb45b54dbd62d` |
| VirtualProtect | `0x820621f3` | `0xed1006223abbbd53` |
| VirtualAlloc | `0x03285501` | `0xfa55e32c9d72a921` |
| VirtualFree | `0x3a9acc72` | `0xae4c67fede0db8b2` |
| NtQueryVirtualMemory | `0xbe4e761f` | `0x8ef72532eaeee49f` |
| NtProtectVirtualMemory | `0xbd799926` | `0x6f6da37809aecd66` |
| NtAllocateVirtualMemory | `0xca67b978` | `0x4fe232be2dca3638` |
| NtFreeVirtualMemory | `0xb51cc567` | `0xa95b7a6b57337d87` |
| ReadProcessMemory | `0x09750505` | `0x133228517de45ee5` |
| WriteProcessMemory | `0xc0088eea` | `0x565a90aaa0deaaca` |
| QueryWorkingSet | `0x64d197e2` | `0x6bb00143652c73a2` |
| VirtualLock | `0xd72b4ed3` | `0x79c536ab871230b3` |

Also included case-insensitive variants. **Zero hits** across all sections, plain or XOR-C4. Potassium is not storing memory-query hashes.

## 4. Direct syscall scan

Classic MSVC syscall stub shape `4C 8B D1 B8 ?? ?? ?? ?? 0F 05` (mov r10,rcx ; mov eax,SSN ; syscall) scanned across `.text` (4,103,680 bytes). **0 hits.** Matches F06's broader `0F 05` sweep: Potassium uses no direct syscalls.

## 5. Memory introspection surface (what IS present)

From F19 + this scan, Potassium's actual memory-world API surface:

- **Module-handle lookup**: `GetModuleHandleA` (3273 `FF25` jumps + 70 `FF15` calls per F19) + `GetModuleHandleW`. Takes DLL name → returns base address. No page-walk, no attribute query. Used for DLL-is-loaded checks and for computing `GetProcAddress(hDll, fn)`.
- **Procedure address**: `GetProcAddress` (13× call sites per F19) — classic late-bind.
- **Library load/unload**: `LoadLibraryA/W/ExW` + `FreeLibrary`.
- **Module-info**: `K32GetModuleInformation` — single call per F19, returns `MODULEINFO{lpBaseOfDll,SizeOfImage,EntryPoint}`. Module-level, not page-level.
- **Vectored exception handler**: `AddVectoredExceptionHandler` + `RemoveVectoredExceptionHandler` (if present) — anti-debug / exception interception, not memory scanning.
- **Thread/process identity**: `GetCurrentProcess`, `GetCurrentProcessId`, `GetCurrentThreadId` — identity reads.

**Not a scanner.** This surface is sufficient for "which modules are loaded, where do they live, is API X available" but not for "walk every VAD, find RWX pages, identify injected modules by region signature".

## 6. Interpretation

Three ways Potassium handles tasks that would normally use `VirtualQuery`:

1. **Module presence/location** (the common need): `GetModuleHandleA/W`. Handle non-zero → module present. Handle value → base address. No VirtualQuery required.
2. **Known-region bytes**: `K32GetModuleInformation` once, then raw reads via `.text`-relative offsets. The module-walk primitive in F19 (`0x1803EB3B0` dense `FF25`-cluster) likely combines these.
3. **Self-identify at runtime**: `GetModuleHandleA(NULL)` + arithmetic on its own image base. No scanning needed.

Anything requiring an actual page-attribute query, VAD walk, or RWX hunt is **not present** in Potassium.dll at rest. If any such logic exists it lives in the external `loader.exe` (per F11 — the manual-map resolver lives outside the runtime DLL).

## 7. Phase C contract

- **Do not import VirtualQuery / NtQueryVirtualMemory / VirtualProtect / ReadProcessMemory in runtime.dll.** Each adds a YARA-visible API string (via XOR-C4 hint-name entry) that Potassium does not emit.
- Memory-world needs for the Luau runtime shim (image base + module location + function pointer resolve) are covered by `GetModuleHandle{A,W}` + `GetProcAddress` + a single `K32GetModuleInformation` — all of which Potassium does import.
- Keep any VirtualProtect/VirtualQuery usage inside `corvus_external/loader.exe`, per F11's split-responsibility model. `runtime.dll` must stay memory-query-clean.

## 8. Limitations

- Bytes that live only post-decrypt in the 64 KiB encrypted `.rdata` blob at file offset `0x470000` (F09 finding) may contain additional name/hash literals not visible to this scan. This blob is unreadable at rest; Potassium's at-rest signature excludes it by design.
- Fork-local analysis — no runtime capture, no RPM of a live Potassium process. The claim is "at rest the DLL does not emit these imports" not "Potassium never calls any of these APIs at runtime".
- XOR-C4 is confirmed uniform per-byte (F07). No evidence of multi-byte or seeded encoding for API names. If a different scheme encrypts memory-API names while leaving other IMPORT names at XOR-C4, this scan would miss it — but Fork F07 established the whole IMPORT dir uses single-byte XOR-C4.

## 9. Evidence chain

- `.rdata` VA + size: `0x1803eb000` / `0xf2800` — from `pefile.PE` section walk this session.
- XOR-C4 scheme: F07 (byte-cited per-byte uniform 0xC4).
- FNV-1a seeds: F15 `0x811C9DC5` / `0x01000193` byte-cited at `FUN_1801307b0`.
- `GetModuleHandleA` call-site density: F19 `0x1803EB3B0` IAT slot, 3273 `FF25` + 70 `FF15`.
- `K32GetModuleInformation` single call: F19 import inventory.
- No direct syscalls: F06, re-confirmed here.

Binary closed.
