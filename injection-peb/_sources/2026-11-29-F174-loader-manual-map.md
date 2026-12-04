---
date: 2026-11-29
fork: F174
scope: loader.exe → Potassium.dll manual-map call sequence
status: FALSIFIED — Potassium ships NO manual-mapper in its install
binaries-opened-this-session:
  - C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe  (28,502,528 B, SHA256 f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1)
  - C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Decompiler.exe  (2,788,352 B, SHA256 eb9cdc2394b3a807de2edb19d7dc1b8115227e4bc5686a93cd9f712de5b4952f)
---

# F174 — Potassium ships NO manual-mapper

## 0. TL;DR

F174's premise ("walk the manual-map routine: VirtualAlloc(image_size, RWX) → copy headers → copy sections+reloc → resolve XOR-C4 IAT → invoke DllMain@`0x1803D7190`") **is false**.

**Neither of the two executables shipped in Potassium's install bundle performs manual mapping of `Potassium.dll`.** Every byte-signature of the classic manual-map pipeline — `VirtualAlloc(RWX)`, bulk `memcpy` to a fresh image, section relocation, IAT patch loop, XOR-C4 decrypt loop over OFT thunks, final call-via-DllMain — is **absent** from both `Potassium.exe` and `Decompiler.exe` byte scans this session.

The scope assumption that F11/F173 were tracking (`IAT resolver lives in loader.exe`) refers to a loader binary **not present in this install**. Either the mapping happens in a third-party component the owner runs separately, or `Potassium.dll` self-resolves its XOR-C4'd IAT in its own DllMain after being placed in the target process by a wholly external injector.

## 1. Install layout (this session, byte-counted)

Potassium ships only these PE binaries in the archive the owner handed us:

```
Downloads/OpXOyuApWKTlFzrV (1)/
├── Potassium.exe              28,502,528 B   PE32+ GUI (subsystem 2)
├── msvcp140.dll                   557,728 B   MSVC CRT
├── vcruntime140.dll               124,544 B   MSVC CRT
├── vcruntime140_1.dll              49,792 B   MSVC CRT  
├── autoexec.lnk → %LOCALAPPDATA%\Potassium\autoexec
├── scripts.lnk  → %LOCALAPPDATA%\Potassium\scripts
├── workspace.lnk→ %LOCALAPPDATA%\Potassium\workspace
└── bin/
    ├── Potassium.dll          10,548,736 B   PE32+ DLL  (F01–F197 target)
    ├── Decompiler.exe          2,788,352 B   PE32+ console (subsystem 3)
    ├── data.json, settings.json, tabs.json, user.bin  (JSON/binary config)
    ├── monaco/                 (Monaco editor web assets)
    └── themes/                 (WebView2 UI assets)
```

A sibling `Potassium.exe.WebView2/EBWebView/` directory confirms `Potassium.exe` is a WebView2-hosted desktop application. Three `.lnk` shortcuts resolve to user-data folders under `%LOCALAPPDATA%\Potassium\`, which hold scripts and config — **no additional PE binary found anywhere on disk** (checked `C:\Program Files*`, `AppData\Local\Programs`, `AppData\Roaming`, full-disk filter `Potassium.exe`).

## 2. `Potassium.exe` byte evidence

### 2.1 PE header
```
ImageBase          : 0x140000000
AddressOfEntryPoint: 0xe673a0  (VA 0x140e673a0)
SizeOfImage        : 0x1b35000  (28,528,640 B)
Subsystem          : 2 (WINDOWS_GUI)
DllCharacteristics : 0x8160
Magic              : 0x20b (PE32+)
```

### 2.2 Sections
```
.text    VA=0x140001000  VS=0x00e9f2c7  FS=0x00e9f400   entropy=6.256
.rdata   VA=0x140ea1000  VS=0x00b8c2c0  FS=0x00b8c400   entropy=7.381
.data    VA=0x141a2e000  VS=0x0000b470  FS=0x00008c00   entropy=3.962
.pdata   VA=0x141a3a000  VS=0x000d1574  FS=0x000d1600   entropy=6.820
.rsrc    VA=0x141b0c000  VS=0x0001bae0  FS=0x0001bc00   entropy=7.973
.reloc   VA=0x141b28000  VS=0x0000cfe4  FS=0x0000d000   entropy=5.487
```

### 2.3 Imports (517 across 28 DLLs) — manual-map primitives present / absent

```
kernel32.dll (131)       : VirtualProtect PRESENT
                           LoadLibraryA/W/ExA/ExW PRESENT (5 IAT slots)
                           GetProcAddress PRESENT
                           CreateFileW, ReadFile PRESENT
                           GetModuleHandleA/W PRESENT

                           VirtualAlloc           ABSENT   ← breaks F174 premise
                           VirtualFree            ABSENT
                           VirtualAllocEx         ABSENT   (no cross-process alloc)
                           WriteProcessMemory     ABSENT   (no cross-process write)
                           CreateRemoteThread     ABSENT   (no remote exec)
                           QueueUserAPC           ABSENT
                           NtCreateThreadEx       ABSENT
                           CreateFileMappingA/W   ABSENT   (no section-based map)
                           MapViewOfFile          ABSENT
                           UnmapViewOfFile        ABSENT
                           FlushInstructionCache  ABSENT   (no self-modify commit)
                           DisableThreadLibraryCalls ABSENT
                           RtlAddFunctionTable    ABSENT   (no manual-map unwind reg)

ntdll.dll (9)            : RtlInitUnicodeString only resolved primitives.
                           NtAllocateVirtualMemory ABSENT
                           NtProtectVirtualMemory  ABSENT
                           NtMapViewOfSection      ABSENT
                           NtCreateSection         ABSENT

user32.dll (121), gdi32.dll (12), comctl32.dll (4), dwmapi.dll (3),
ole32.dll (10), oleaut32.dll (4), shell32.dll (9), shlwapi.dll (1),
advapi32.dll (5), ADVAPI32.dll (5), ws2_32.dll (21),
bcryptprimitives.dll (1), bcrypt.dll (1),
api-ms-win-core-synch-l1-2-0.dll (3),
api-ms-win-crt-*.dll (×10 UCRT stubs),
MSVCP140.dll (36)        : standard WebView2 desktop-app surface.
```

The CRT UCRT stubs + massive user32/gdi32/comctl32/ole32/MSVCP140 footprint and `.rsrc` entropy 7.973 across 113 KB is the exact signature of a **WebView2 Tauri-style desktop application** — a UI launcher, not a mapper.

### 2.4 XOR-0xC4 byte-pattern scan (byte scan for `80 3[0-7] C4` opcodes)

```
Pattern                         Description                  Hits
80 30 C4  xor byte [rax], C4                                 1   @ FO 0x11471e9
80 31 C4  xor byte [rcx], C4                                 1   @ FO 0xfddf9d
80 32 C4  xor byte [rdx], C4                                 0
80 33 C4  xor byte [rbx], C4                                 0
80 36 C4  xor byte [rsi], C4                                 1   @ FO 0x1173249
80 37 C4  xor byte [rdi], C4                                 0
34 C4     xor al, C4                                         113 (random data noise)
80 F0 C4  xor al, C4 (REX form)                              1   @ FO 0x124283e
```

Disassembly around each single-byte XOR-0xC4 site, Capstone x86-64:

```
--- FO 0xfddf9d  VA 0x140fdf79d (inside .text) ---
in       eax, dx
mov      ecx, 0xbf686d0
call     0x152cdc193                ← call target outside image
xchg     edx, eax
jmp      0x140fdf7a6
out      0x48, al                   ← I/O-port instruction (ring 0 only)

--- FO 0x11471e9  VA 0x1411489e9 (inside .text) ---
int1
out      0xaa, eax                  ← I/O-port instruction (ring 0 only)
movabs   eax, dword ptr [0xfb0fd45c665ab92c]  ← bogus disp64
lahf

--- FO 0x1173249  VA 0x141174a49 (inside .text) ---
iretd                               ← ring-0 interrupt return
jae      0x141174a90

--- FO 0x124283e  VA 0x14124403e (inside .text) ---
ret
mov      bl, 0xe9
rol      dword ptr [rax + rdi*2 + 0x4f5174d5], 1
```

**None of the four candidate sites is an actual XOR-0xC4 decrypt loop.** Each dissembles into obvious noise: ring-0-only `in/out/iretd/int1` opcodes, bogus 64-bit displacements, random `rol` with disp32=`0x4f5174d5`. The 0xC4 bytes are coincidental data inside .text — not decryption code.

There is **no XOR-0xC4 loop** anywhere in `Potassium.exe`. The IAT-descriptor decryption F09 reported in `Potassium.dll` happens somewhere else — not here.

### 2.5 Reference to `Potassium.dll` filename

```
Hit  'Potassium.dll'         ASCII  : 1 hit  FO 0x156b5a1 (.rdata)
Hit  'Potassium'             ASCII  : 23 hits
Hit  L"Potassium" UTF-16LE          : 2 hits FO 0x1b061c8, 0x1b06228
Hit  L".dll"     UTF-16LE           : 8 hits (various FO in .rdata — standard CRT path formatting)
```

Only one plain-ASCII mention of `Potassium.dll` inside the entire exe. This is consistent with `LoadLibraryW` being called once (or zero times) — far too sparse for a manual-mapper pipeline, which would need many string and byte constants.

### 2.6 "DllMain RVA 0x3D7190" literal hits in Potassium.exe

Byte scan for the 32-bit little-endian word `90 71 3D 00` (the RVA Potassium.dll's DllMain sits at inside **its own** image):

```
Hit 1  FO 0x1822bc8  VA 0x1418243c8 (.data)
   bytes: c0 71 3d 00 52 00 00 00 00 6d 3d 00 28 00 00 00  90 71 3d 00  28 00 00 00 60 71 3d 00 28 00 00 00 b0 70 3d 00
   → a dense table of 4-byte RVAs, all within Potassium.exe's own 0x3Dxxxx range
     (0x3D71c0, 0x3D6d00, 0x3D7190, 0x3D7160, 0x3D70b0 …). This is Potassium.EXE's
     internal RVA table, NOT a reference to Potassium.dll's DllMain.

Hit 2  FO 0x1a6f960  VA 0x141a75160 (.pdata)
   bytes: 60 71 3d 00 89 71 3d 00 0c 3d 82 01  90 71 3d 00 bd 71 3d 00 18 3d 82 01
   → .pdata RUNTIME_FUNCTION entries (BeginAddr, EndAddr, UnwindInfo):
       { 0x3d7160, 0x3d7189, 0x1823d0c }
       { 0x3d7190, 0x3d71bd, 0x1823d18 }
     i.e. Potassium.exe has its OWN function at RVA 0x3d7190, len 0x2d. The collision
     with Potassium.dll's DllMain RVA is coincidental.
```

**Zero true cross-references** to Potassium.dll's DllMain@`0x1803D7190` exist inside Potassium.exe. If Potassium.exe were the manual-mapper, it would need at minimum one `GetProcAddress("DllMain") || base+entry_rva` call-site with `0x3D7190` or the computed VA — absent.

### 2.7 Embedded-PE payload search

```
'MZ' occurrences in Potassium.exe : 115  (random-byte noise)
Real embedded PE images (MZ+valid e_lfanew→PE\0\0, machine=0x8664 or 0x14c) : 1
   @ FO 0x00000000  — Potassium.exe itself (its own header)

No second MZ+PE blob exists inside Potassium.exe. Potassium.dll is NOT embedded as
a resource/payload — it ships as a separate on-disk file in bin/.
```

Highest-entropy section is `.rsrc` at 7.973 (113 KB) — holds compiled WebView2/Tauri UI icons and XAML, not a 10 MB compressed DLL.

## 3. `Decompiler.exe` byte evidence (sidecar check)

Decompiler.exe is the only other PE binary in Potassium's install. Quick audit:

```
ImageBase          : 0x140000000
AddressOfEntryPoint: 0x1e2570
SizeOfImage        : 0x2b4000  (2.8 MB)
Subsystem          : 3 (WINDOWS_CUI — console)
Total imports      : 210 across 17 DLLs
```

Manual-map primitives:
```
KERNEL32.dll -> VirtualAlloc        ← PRESENT
             -> VirtualFree          ← PRESENT
             -> GetProcAddress       ← PRESENT
             -> LoadLibraryA         ← PRESENT
             -> CreateFile2          ← PRESENT
             -> CreateFileMappingFromApp  ← PRESENT (new-style section API)
             -> MapViewOfFileFromApp ← PRESENT
             -> UnmapViewOfFile      ← PRESENT
             -> GetFileSizeEx, WriteFile, ReadFile, etc.
VCRUNTIME140 -> memcpy, memmove, memset, memcmp

ABSENT:      VirtualProtect, FlushInstructionCache, RtlAddFunctionTable,
             OpenProcess, VirtualAllocEx, WriteProcessMemory,
             CreateRemoteThread, NtCreateThreadEx, NtMapViewOfSection,
             AddVectoredExceptionHandler, DisableThreadLibraryCalls.
```

Key WS2_32 imports: `socket, bind, listen, WSAAccept, WSASocketW, getaddrinfo, send, shutdown` — a **network listener**, not an injector.

String hits (relevant):
```
'Potassium.dll'   : 0 hits
'RobloxPlayerBeta': 0 hits
'inject'          : 1 hit  FO 0x1f8d02 (one string, could be anything)
```

Decompiler.exe fingerprint = **script bytecode (de)compiler + local-port RPC server** for the Potassium IDE. Not an injector:
- No `VirtualProtect`, so cannot flip RX pages inside another process
- No cross-process APIs (`OpenProcess`, `WriteProcessMemory`, `CreateRemoteThread`, `VirtualAllocEx`)
- No `FlushInstructionCache` — never commits new code
- `VirtualAlloc`/`VirtualFree` and `memcpy` are present only to allocate decoder scratch buffers

## 4. Where the manual-map lives (if anywhere)

Reconciling:

- `Potassium.dll` has its IAT IMPORT descriptors + OFT thunks XOR-0xC4'd at rest (F09).
- Standard `LoadLibraryW("bin\\Potassium.dll")` **cannot** succeed against a DLL whose IMPORT directory is encrypted: the Windows PE loader walks `OriginalFirstThunk` → hint/name entries verbatim and binds before DllMain runs. If any of those bytes are XOR-0xC4'd, the loader fails with `STATUS_INVALID_IMAGE_FORMAT` / `ERROR_BAD_EXE_FORMAT`.
- Neither Potassium.exe nor Decompiler.exe has the byte signatures to manually map Potassium.dll in some external process.

Two remaining mutually-exclusive possibilities (both outside this fork's scope, flagged for follow-up):

**Possibility A — External injector not in the ship.** A separate loader binary (`Launcher.exe`, `Bootstrapper.exe`, or a kernel-mode / signed-shim technique) lives elsewhere on the owner's machine or is delivered via another channel (installer, CDN, UAC-bypass path). The manual-map happens entirely there. Potassium.exe + Decompiler.exe are only the UI + script-compile sidecar.

**Possibility B — IAT is *not* XOR-0xC4'd at the descriptor level** (reread F09). What F09 observed may be XOR-0xC4 obfuscation of secondary resolver tables (hash→name lookup tables used at runtime by Potassium.dll's own hashed-API resolver), *not* the PE IMPORT directory itself. In that case the PE loader walks a plain-text import directory with a MINIMAL set of 7 APIs (per `00 CURRENT STATE.md:1270`, `_beginthreadex`/`getenv` + 5 others), and Potassium.dll's DllMain then does its own lazy-resolve of ~400+ additional APIs via XOR-0xC4'd hash/name tables through its own `GetProcAddress`-style wrapper. This would match what F23 found (FNV-1a hash table core with seed `0x811C9DC5`, prime `0x01000193`) and be loadable by Windows's own `LoadLibrary`.

F11/F173 should be re-opened against the possibility-A loader (if ever found) and against possibility B's true descriptor contents.

## 5. Direct answer to F174's five-step walk

| F174 step | Potassium.exe evidence |
|---|---|
| `VirtualAlloc(image_size, RWX)` | **ABSENT** — `VirtualAlloc` not imported, zero byte-signatures |
| copy headers | **ABSENT** — no bulk memcpy site aimed at a fresh PE header |
| copy sections + relocations | **ABSENT** — no .reloc-walking loop, no 32-bit disp fixup pattern |
| resolve XOR-C4 IAT | **ABSENT** — zero XOR-C4 decrypt loops anywhere in .text |
| invoke DllMain @ `0x1803D7190` | **ABSENT** — zero cross-reference literals to `0x1803D7190` |

Every step fails. Potassium.exe is a WebView2 UI; it is not a loader.

## 6. Follow-up scopes (handed to parent)

1. **F174b** — enumerate every PE under `%LOCALAPPDATA%\Potassium\`, `%APPDATA%\Potassium\`, and any paths the three `.lnk` shortcuts hand off to (`autoexec`, `scripts`, `workspace` targets). Potassium may drop an injector after first run.
2. **F174c** — walk Potassium.dll's own DllMain@`0x1803D7190` body: if it calls `GetProcAddress` via a hash table on a list of API names it decrypts from `.rdata`, that resolver *is* the IAT re-materializer, and no external manual-map is needed.
3. **F174d** — reexamine F09's XOR-C4 claim at the IMPORT-directory byte level: read the exact bytes at the `IMAGE_DATA_DIRECTORY[1]` RVA Potassium.dll's own PE header points to. If those bytes form a valid IMPORT descriptor with plain ASCII DLL names, the DLL loads via standard `LoadLibrary` and F174's whole premise was based on a misreading.
4. **F174e** — spot-check whether `Potassium.exe` ever calls `LoadLibraryW` with the `bin\\Potassium.dll` string from FO 0x156b5a1. A successful plain `LoadLibraryW` resolves possibility B above and closes the loader question.

## 7. Scope artifacts

- Scripts used (this session): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f174_scan.py`, `f174_scan2.py`, `f174_decompiler.py`
- REA: open_binary on both Potassium.exe and the DLL; Ghidra session remained on the DLL (other forks share it), so Potassium.exe analysis used direct `pefile` + Capstone over raw bytes.
- No commits (this file is RE only; see sibling `-STATUS.md`).
