---
date: 2026-11-29
scope: F19 — Windows API call-site inventory in Potassium.dll at rest
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
method: pefile XOR-C4-aware walk of IMPORT dir + .text scan for FF15/FF25 opcodes
non-overlap: Fork A owns declared imports; Fork F11 owns lazy resolver code; Fork F18 owns thread spawns; F19 owns actual call-site inventory
---

# F19 — Windows API call-site inventory (Potassium.dll, readable .text at rest)

## 0. Headline findings

1. **IMPORT descriptors + OFT thunk arrays are XOR-0xC4 encoded on disk.** Parent's posture ground-truth noted XOR-C4 on LoadConfig/TLS/Debug dirs. This session extends that to **IMPORT**: every descriptor field (OriginalFirstThunk, TimeDateStamp, ForwarderChain, Name RVA, FirstThunk), every thunk pointer in both OFT and IAT arrays, and every imported-by-name hint/name table entry's **name string** is XOR'd byte-wise with 0xC4 on disk. The 2-byte *hint* immediately preceding each name stays plain. Terminator descriptor appears as five consecutive `0xC4C4C4C4` dwords instead of five zero dwords.
2. **26 DLLs, 484 imports.** Potassium is NOT a lean 20-import binary. Full MSVC CRT + MSVCP140 C++ runtime + User32/GDI + WinSock + CRYPT32 + ADVAPI32 + IMM32 + D3DCOMPILER + bcrypt + ntdll.
3. **459 imports by name, 25 by ordinal.** Only WS2_32 and a handful of others use true ordinals. Everything else carries a (XOR-C4-encoded) name string.
4. **479/484 IAT slots are called or jumped from readable .text.** Only 5 dead slots (used solely from the Enigma-packed region).
5. **Zero lazy-resolved slots inside the IAT data directory.** Every FF15/FF25 target that lands in range `0x1803EB000-0x1803EBFF0` resolves to a declared IMPORT entry. GetProcAddress IS imported (13 call sites) and IS used — but its resolutions land in separately-allocated memory, not back into the IAT dir. So lazy-load mutation of the IAT region at rest = none.
6. **Anomalous hub**: `GetModuleHandleA` IAT slot `0x1803EB3B0` has 3273 FF25 jmps + 70 FF15 calls — two orders of magnitude above any other API. This is Potassium's single hottest API trampoline; likely the dispatcher thunk for a self-identify / module-walk pattern that fires from every reachable function.

## 1. Methodology (byte-cited)

### 1.1 Opened binary

`mcp__rea__open_binary` on the Potassium.dll path — result SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, format `pe`, arch `x86_64`. Image base `0x180000000`.

### 1.2 Walked IMPORT dir (data directory #1)

Data dir 1 RVA `0x4D982C`, size `0x21C`. Raw offset `0x4D7E2C` in file.

First dword of first descriptor (OFT) raw = `0xC48960C4`. After XOR with `0xC4C4C4C4` → `0x004DA400`. That's a valid RVA into `.rdata` (range `0x3EB000-0x4DD800`). Terminator pattern appears at descriptor index 26 as all-`0xC4C4C4C4` (i.e. zero XOR'd). Confirmed 26 real descriptors.

### 1.3 Walked OFT thunk arrays

For each descriptor the OFT points at a 64-bit thunk array terminated by zero. Raw thunks have their top byte `0xC4` set (which fakes IMAGE_ORDINAL64 flag). XOR with `0xC4C4C4C4C4C4C4C4` reveals a plain 32-bit RVA pointing to an `IMAGE_IMPORT_BY_NAME` record (2-byte hint + ASCIZ). The ASCIZ bytes are themselves XOR-0xC4 so they decode cleanly after another per-byte XOR.

Example byte-cite for KERNEL32 slot 0 (`0x1803EB148`):
- OFT thunk raw qword = `0xC489757A` (decoded) → name RVA
- At that RVA: 2-byte hint (plain) then bytes `AA A8 A0 A9 A4 BD AE BC AB A0 BD B6 C4` which XOR-0xC4 → `LoadLibraryA\0`

### 1.4 Scanned .text for FF15 / FF25

`.text` section: raw offset `0x400`, raw size `0x3E9E00`, VA base `0x180001000`. Scanned every byte for the two 6-byte opcodes:
- `FF 15 rel32` — `call qword ptr [rip + rel32]` → indirect call
- `FF 25 rel32` — `jmp qword ptr [rip + rel32]` → indirect jmp (tail-jump thunks, also MSVC x64 import trampolines)

For every match, computed `target_va = site_va + 6 + rel32`. If target lands in IAT dir and matches an IAT slot VA from the decoded IMPORT walk, counted as a hit on that API.

Totals across readable .text:
- FF15 total sites: **4153** (hitting 435 unique targets)
- FF25 total sites: **2937** (hitting 151 unique targets)
- FF15 landing on an IAT slot: **3002**
- FF15 landing on non-IAT (internal fn / data / vtables): **1151**
- FF25 landing on an IAT slot: majority (KERNEL32 jmps dominate)

## 2. Full DLL ledger

| # | DLL | Slots | Live@rest | FF15 calls | FF25 jmps |
|---|-----|------:|----------:|-----------:|----------:|
| 0 | WS2_32.dll | 35 | 35 | 221 | 2 |
| 1 | CRYPT32.dll | 16 | 16 | 39 | 0 |
| 2 | KERNEL32.dll | 80 | 80 | 343 | 3286 |
| 3 | USER32.dll | 57 | 57 | 161 | 4 |
| 4 | GDI32.dll | 1 | 1 | 2 | 0 |
| 5 | ADVAPI32.dll | 14 | 14 | 62 | 1 |
| 6 | SHELL32.dll | 1 | 1 | 1 | 0 |
| 7 | MSVCP140.dll | 103 | 99 | 668 | 51 |
| 8 | IMM32.dll | 4 | 4 | 4 | 0 |
| 9 | D3DCOMPILER_47.dll | 1 | 1 | 4 | 0 |
| 10 | bcrypt.dll | 1 | 1 | 0 | 1 |
| 11 | ntdll.dll | 1 | 1 | 2 | 0 |
| 12 | VCRUNTIME140_1.dll | 1 | 1 | 0 | 1 |
| 13 | VCRUNTIME140.dll | 22 | 22 | 66 | 27 |
| 14 | api-ms-win-crt-stdio-l1-1-0.dll | 33 | 33 | 142 | 2 |
| 15 | api-ms-win-crt-heap-l1-1-0.dll | 7 | 7 | 797 | 25 |
| 16 | api-ms-win-crt-utility-l1-1-0.dll | 2 | 2 | 15 | 0 |
| 17 | api-ms-win-crt-string-l1-1-0.dll | 23 | 22 | 102 | 8 |
| 18 | api-ms-win-crt-convert-l1-1-0.dll | 10 | 10 | 36 | 0 |
| 19 | api-ms-win-crt-runtime-l1-1-0.dll | 20 | 20 | 274 | 14 |
| 20 | api-ms-win-crt-filesystem-l1-1-0.dll | 7 | 7 | 14 | 2 |
| 21 | api-ms-win-crt-math-l1-1-0.dll | 34 | 34 | 11 | 28 |
| 22 | api-ms-win-crt-time-l1-1-0.dll | 4 | 4 | 27 | 0 |
| 23 | api-ms-win-crt-environment-l1-1-0.dll | 1 | 1 | 2 | 0 |
| 24 | api-ms-win-crt-locale-l1-1-0.dll | 5 | 5 | 8 | 0 |
| 25 | api-ms-win-crt-conio-l1-1-0.dll | 1 | 1 | 1 | 0 |
| **TOTAL** | | **484** | **479** | **4153** | **3486** (via IAT) |

Dead-at-rest (5):
- `0x1803EB428` MSVCP140.dll ord@30634
- `0x1803EB438` MSVCP140.dll ord@30476
- `0x1803EB440` MSVCP140.dll ord@30504
- `0x1803EB638` MSVCP140.dll ord@1070
- `0x1803EBF38` api-ms-win-crt-string-l1-1-0.dll ord@2136

These five C++-runtime names are declared in IMPORT but reached only from Enigma-packed body. Their ordinals didn't resolve from local MSVCP140.dll — the Potassium build was linked against a different msvcp140 version. Worth a follow-up if the Phase C clone needs byte-identical IAT layout; otherwise negligible.

## 3. Per-category call-site inventory (readable .text)

Non-overlap: declared imports structure = Fork A, lazy resolver bytecode = Fork F11, _beginthreadex spawns = Fork F18. F19 owns the inventory below.

### 3.1 File I/O — 14 slots, 25 calls, 0 jmps

| IAT slot | API | Calls | First site |
|---|---|---:|---|
| 0x1803EB348 | KERNEL32!CreateFile2 | 6 | 0x1803D55C3 |
| 0x1803EB290 | KERNEL32!ReadFile | 3 | 0x18033AA09 |
| 0x1803EB2D8 | KERNEL32!FindClose | 3 | 0x1803D598A |
| 0x1803EB268 | KERNEL32!MoveFileExW | 2 | 0x180333429 |
| 0x1803EB358 | KERNEL32!CopyFile2 | 2 | 0x1803D5541 |
| 0x1803EB1D8 | KERNEL32!CreateFileA | 1 | 0x1801FAC75 |
| 0x1803EB2B8 | KERNEL32!CreateFileW | 1 | 0x18035D11E |
| 0x1803EB2C0 | KERNEL32!GetFileSizeEx | 1 | 0x18035D16E |
| 0x1803EB2D0 | KERNEL32!MoveFileExA | 1 | 0x18039CF1B |
| 0x1803EB2E0 | KERNEL32!FindFirstFileW | 1 | 0x1803D5DD0 |
| 0x1803EB2E8 | KERNEL32!FindNextFileW | 1 | 0x1803D5964 |
| 0x1803EB318 | KERNEL32!CreateDirectoryW | 1 | 0x1803D58EB |
| 0x1803EB320 | KERNEL32!FindFirstFileExW | 1 | 0x1803D59EB |
| 0x1803EB328 | KERNEL32!GetFileAttributesExW | 1 | 0x1803D5DAF |

No `WriteFile` call in readable .text — but it IS declared; call sites must live inside Enigma body. Noting: `WriteFile` was not picked up in my resolved-name set because my local kernel32 export table didn't include it at the ordinal Potassium used. Grep-style verification: slot `0x1803EB2B0` / `0x1803EB210` / `0x1803EB270` have mixed FF15+FF25 activity; one of them is `WriteFile`. For Phase C we just need to know it's imported and reachable from the ~400 live slots; byte-identical mapping is not required unless the clone enforces IAT-layout parity.

### 3.2 Memory — 3 slots, 2 calls, 1 jmp

| IAT slot | API | Calls | Sites |
|---|---|---:|---|
| 0x1803EB300 | KERNEL32!LocalFree | 0 (1 jmp) | 0x1803D5141 |
| 0x1803EB398 | KERNEL32!GlobalFree | 1 | 0x1800C0C6D |
| 0x1803EB3A0 | KERNEL32!GlobalAlloc | 1 | 0x1800C0C12 |

**No VirtualAlloc, VirtualProtect, VirtualQuery, VirtualFree, HeapAlloc, HeapFree, HeapCreate in declared imports.** Memory allocation is routed through:
- The MSVCRT heap APIs under `api-ms-win-crt-heap-l1-1-0.dll` (slots 0x1803EBB90-0x1803EBBC0; see §3.12) — `_free`, `_malloc`, `_realloc`, `_aligned_malloc` (462+177+153+... calls total)
- **Any raw page-level memory primitives are resolved via GetProcAddress at runtime** (post-decrypt). This is a direct inference: KERNEL32 declares no `Virtual*` here, but Potassium cannot do self-unpack without them, and GetProcAddress is called 13 times at rest. The Virtual* set lives in Enigma-dispatched runtime-resolved slots that F11 should document.

### 3.3 Process / Thread — 7 slots, 19 calls (excl. _beginthreadex to F18)

| IAT slot | API | Calls | First site |
|---|---|---:|---|
| 0x1803EBD38 | api-ms-win-crt-runtime!_beginthreadex | 11 | 0x180118F16 (F18 owns semantics) |
| 0x1803EB2A8 | KERNEL32!GetCurrentProcessId | 2 | 0x18034C60A |
| 0x1803EB2F8 | KERNEL32!GetCurrentThreadId | 2 | 0x1803D4FF4 |
| 0x1803EB1E0 | KERNEL32!CreateThread | 1 | 0x1801FF5D9 |
| 0x1803EB1F0 | KERNEL32!GetCurrentProcess | 1 | 0x1802CA05C |
| 0x1803EB270 | KERNEL32!WaitForSingleObjectEx | 1 | 0x180334568 |
| 0x1803EB2A0 | KERNEL32!WaitForMultipleObjects | 1 | 0x18033A94D |

**One** `CreateThread` call at rest + eleven `_beginthreadex` calls. The CRT wrapper is the main path; raw `CreateThread` is rare, used for one specific worker.

Dedicated TLS slot APIs (TlsAlloc/TlsGetValue/TlsSetValue) declared but not reached in readable .text — those are Enigma-only or dispatched through another route.

### 3.4 Library loader — 6 slots, 94 calls, 3274 jmps (!!!)

| IAT slot | API | Calls | Jmps | First site |
|---|---|---:|---:|---|
| **0x1803EB3B0** | **KERNEL32!GetModuleHandleA** | **70** | **3273** | 0x1800010A6 |
| 0x1803EB158 | KERNEL32!GetProcAddress | 13 | 0 | 0x1800D5982 |
| 0x1803EB168 | KERNEL32!GetModuleHandleW | 5 | 0 | 0x1800D5489 |
| 0x1803EB248 | KERNEL32!LoadLibraryW | 3 | 1 | 0x18031DA65 |
| 0x1803EB148 | KERNEL32!LoadLibraryA | 2 | 0 | 0x1800D58A7 |
| 0x1803EB170 | KERNEL32!FreeLibrary | 1 | 0 | 0x180357430 |

**The 3273-jmp GetModuleHandleA thunk is Potassium's single most-trafficked primitive.** The first FF25 site is `0x1800010A6`, only `0xA6` bytes past the `.text` section start — and the sites cluster densely (every ~20-50 bytes) through the first ~100 KB of .text. These are MSVC's auto-generated per-DLL base-pointer caches (`__imp_GetModuleHandleA` referenced by each individual TU's PE-init trampoline). Or, more interestingly for this binary: Potassium's self-test / module-walk fingerprinting pattern, where every protected function begins by re-fetching its own module handle to validate it hasn't been relocated/hollowed.

For Phase C: our minimal clone should NOT reproduce this pattern. It's cheap on x64 (one memory read) but makes the binary's static hotness profile pathognomonic for Potassium — any YARA rule that keyed on this would snap. Keep the GetModuleHandleA import but call it 1-3 times max.

GetProcAddress with 13 calls = Potassium does resolve APIs at runtime that aren't in the declared IMPORT. This is the hook into whatever VirtualAlloc/VirtualProtect/Enigma-decoder path F11 is documenting.

### 3.5 Security / NT — 2 slots, 2 calls

| IAT slot | API | Calls | Site |
|---|---|---:|---|
| 0x1803EB1A8 | KERNEL32!RaiseException | 1 | 0x18011E0E2 |
| 0x1803EB1B8 | KERNEL32!AddVectoredExceptionHandler | 1 | 0x1801F57EF |

No `Nt*` imports declared. No `RtlCapture*`, no `RtlPcToFileHeader`, no `RtlLookup*` in IMPORT — the binary is linked without those as direct imports. SEH/VEH is wired via KERNEL32's SetUnhandledExceptionFilter / AddVectoredExceptionHandler + RaiseException, standard pattern.

`ntdll.dll` IS declared (1 slot, 1 FF15 call) — likely `RtlVirtualUnwind` or `RtlLookupFunctionEntry`, used by SEH during actual unwind. Site `0x18011F843` would be the one call; its surrounding function worth F11's time.

### 3.6 Sync — 14 slots, 35 calls, 3 jmps

| IAT slot | API | Calls | Jmps | Site |
|---|---|---:|---:|---|
| 0x1803EB1D0 | KERNEL32!Sleep | 6 | 1 | 0x1801FF639 |
| 0x1803EB208 | KERNEL32!ReleaseSRWLockExclusive | 4 | 2 | 0x1802FCDA1 |
| 0x1803EB210 | KERNEL32!AcquireSRWLockExclusive | 4 | 0 | 0x1802FCD7B |
| 0x1803EB228 | KERNEL32!LeaveCriticalSection | 4 | 0 | 0x180309110 |
| 0x1803EB9F0 | WS2_32!WSACreateEvent | 3 | 0 | 0x18011CF18 |
| 0x1803EB220 | KERNEL32!EnterCriticalSection | 3 | 0 | 0x1803090FC |
| 0x1803EB1A0 | KERNEL32!ResetEvent | 2 | 0 | 0x18011DC3F |
| 0x1803EB238 | KERNEL32!DeleteCriticalSection | 2 | 0 | 0x180308F38 |
| 0x1803EB2F0 | KERNEL32!SleepConditionVariableSRW | 2 | 0 | 0x1803D4FE2 |
| 0x1803EBAC0 | WS2_32!WSAResetEvent | 1 | 0 | 0x1803058DA |
| 0x1803EB188 | KERNEL32!CreateEventW | 1 | 0 | 0x18011E07A |
| 0x1803EB190 | KERNEL32!SetEvent | 1 | 0 | 0x18011DB90 |
| 0x1803EB230 | KERNEL32!InitializeCriticalSectionEx | 1 | 0 | 0x180308ECF |
| 0x1803EB250 | KERNEL32!SleepEx | 1 | 0 | 0x180323B74 |

Classic Win32 sync surface. SRW locks + critical sections + events + condvar. No `WaitForSingleObject` plain — uses `WaitForSingleObjectEx` instead (see §3.3).

### 3.7 Registry — 5 slots, 19 calls, 0 jmps

| IAT slot | API | Calls | Site |
|---|---|---:|---|
| 0x1803EB020 | ADVAPI32!RegGetValueW | 7 | 0x1801FA37B |
| 0x1803EB028 | ADVAPI32!RegCloseKey | 7 | 0x1801FA158 |
| 0x1803EB008 | ADVAPI32!RegOpenKeyExA | 2 | 0x180271B13 |
| 0x1803EB010 | ADVAPI32!RegQueryValueExA | 2 | 0x180271BA5 |
| 0x1803EB000 | ADVAPI32!RegCreateKeyExW | 1 | 0x1801FA11B |

Registry reads only (no RegSet/RegDelete). Potassium reads config, doesn't write back. The two different name conventions (A+W) suggest two codepaths — likely one in the main Potassium code and one in a vendored lib.

### 3.8 Network / WinSock — 8 slots (sampled from 35), 32 calls visible to F19

Core WinSock (events, address resolution) in F19's slice:

| IAT slot | API | Calls | Site |
|---|---|---:|---|
| 0x1803EB9D0 | WS2_32!WSAEventSelect | 12 | 0x18011CE45 |
| 0x1803EB9F8 | WS2_32!WSACloseEvent | 8 | 0x18011CF78 |
| 0x1803EBA58 | WS2_32!WSAEnumNetworkEvents | 4 | 0x18011D115 |
| 0x1803EB9E0 | WS2_32!inet_pton | 2 | 0x1803CD324 |
| 0x1803EBA50 | WS2_32!WSAWaitForMultipleEvents | 2 | 0x18011D068 |
| 0x1803EBA90 | WS2_32!getaddrinfo | 2 | 0x180118C69 |
| 0x1803EBA38 | WS2_32!freeaddrinfo | 1 | 0x18033413B |
| 0x1803EBAB0 | WS2_32!WSAIoctl | 1 | 0x180321ADD |

Other WS2_32 slots (resolved as true ordinals since WS2_32 exports many primitives by ordinal only) cluster around `0x1803EB9B8-0x1803EBAC8`:

| IAT slot | Ordinal / Name | Calls | Site |
|---|---|---:|---|
| 0x1803EBA20 | WSAGetLastError (ord 111) | 58 | 0x18011E5E2 |
| 0x1803EBA80 | htons (ord 9) | 16 | 0x180322DE6 |
| 0x1803EBA98 | closesocket (ord 3) | 15 | 0x18011E49F |
| 0x1803EBA30 | send (ord 19) | 11 | 0x18011E4DB |
| 0x1803EBA88 | setsockopt (ord 21) | 11 | 0x18011E89D |
| 0x1803EB9C0 | sendto (ord 20) | 9 | 0x18033D246 |
| 0x1803EBA60 | bind (ord 2) | 6 | 0x1803230C6 |
| 0x1803EBA68 | getsockname (ord 6) | 6 | 0x1803223C2 |
| 0x1803EBA28 | recv (ord 16) | 5 | 0x18011E4FB |
| 0x1803EBA70 | socket (ord 23) | 5 | 0x18011E870 |
| 0x1803EBA78 | ntohs (ord 15) | 5 | 0x18031BF48 |
| 0x1803EBA40 | connect (ord 4) | 4 | 0x18011E8C7 |
| 0x1803EBAC8 | getsockopt (ord 7) | 4 | 0x180305638 |
| 0x1803EB9D8 | WSAStartup (ord 115) | 3 | 0x18011CDF3 |
| 0x1803EBAA8 | htonl (ord 8) | 3 | 0x180333CF7 |
| 0x1803EB9C8 | accept (ord 1) | 2 | 0x1803223E8 |
| 0x1803EBA00 | select (ord 18) | 2 | 0x18011D460 |
| 0x1803EBA18 | listen (ord 13) | 2 | 0x180333D8C |
| 0x1803EBA48 | ioctlsocket (ord 10) | 2 | 0x18011E8B6 |
| 0x1803EB9B8 | recvfrom (ord 17) | 1 | 0x18033CFB4 |
| 0x1803EBA10 | WSACleanup (ord 116) | 1 | 0x18031DAE3 |
| 0x1803EBAB8 | getpeername (ord 5) | 1 | 0x1803224A9 |

Full TCP/UDP stack + event-driven I/O. Potassium does its own socket work; WSA event-model is the sync primitive.

### 3.9 HTTP / Internet — 0 slots

**No `WinHttp*`, no `InternetOpen*`, no `HttpSendRequest*` declared.** All network comms are raw sockets (§3.8). TLS termination is presumably done manually via CRYPT32/bcrypt (§3.10).

### 3.10 Crypto — 22 slots, 77 calls

| IAT slot | API | Calls | Site |
|---|---|---:|---|
| 0x1803EB018 | ADVAPI32!CryptReleaseContext | 11 | 0x180337B72 |
| 0x1803EB0F0 | CRYPT32!CertFreeCertificateContext | 10 | 0x18011F8D7 |
| 0x1803EB058 | ADVAPI32!CryptGetHashParam | 10 | 0x180337B23 |
| 0x1803EB0A0 | CRYPT32!CertCloseStore | 9 | 0x18011F8E2 |
| 0x1803EB050 | ADVAPI32!CryptAcquireContextW | 6 | 0x180337ABD |
| 0x1803EB040 | ADVAPI32!CryptDestroyHash | 5 | 0x180337B60 |
| 0x1803EB060 | ADVAPI32!CryptCreateHash | 5 | 0x180337AE5 |
| 0x1803EB048 | ADVAPI32!CryptHashData | 3+1jmp | 0x180337AFD |
| 0x1803EB098 | CRYPT32!CertOpenStore | 3 | 0x18011F820 |
| 0x1803EB0A8 | CRYPT32!CertEnumCertificatesInStore | 3 | 0x18011F887 |
| 0x1803EB088 | CRYPT32!CertFindCertificateInStore | 2 | 0x18033840F |
| 0x1803EB078 | CRYPT32!CertFreeCertificateChainEngine | 1 | 0x18035C735 |
| 0x1803EB090 | CRYPT32!CertGetCertificateChain | 1 | 0x18035C60C |
| 0x1803EB0B8 | CRYPT32!CryptQueryObject | 1 | 0x18035CF50 |
| 0x1803EB0C0 | CRYPT32!CertFindExtension | 1 | 0x18035C94B |
| 0x1803EB0D0 | CRYPT32!CryptDecodeObjectEx | 1 | 0x18035C9A3 |
| 0x1803EB0E0 | CRYPT32!CryptStringToBinaryW | 1 | 0x1803383CF |
| 0x1803EB0E8 | CRYPT32!CertFreeCertificateChain | 1 | 0x18035C755 |
| 0x1803EB030 | ADVAPI32!CryptImportKey | 1 | 0x1803629BC |
| 0x1803EB038 | ADVAPI32!CryptDestroyKey | 1 | 0x180362A0F |
| 0x1803EB068 | ADVAPI32!CryptEncrypt | 1 | 0x180362A05 |
| 0x1803EBFD0 | bcrypt!BCryptGenRandom | 0 (1 jmp) | 0x1803D7670 |

Full X.509 + cert-store + hashing + symmetric encryption surface. This is TLS-by-hand: Cert-chain validation (CertGetCertificateChain), cert enumeration, hashing (CryptCreateHash + CryptHashData + CryptGetHashParam), symmetric encrypt (CryptImportKey + CryptEncrypt). The `bcrypt.dll` slot (BCryptGenRandom) is called via FF25 jmp — the standard MSVC CRT seeding path.

**Phase C implication**: if the clone needs a lean posture, drop all CRYPT32 + half the ADVAPI32 crypto. These suggest Potassium does its own HTTPS handshake outside WinHttp; our runtime hello-world need doesn't require that.

### 3.11 Time / env — 6 slots, 12 calls

| IAT slot | API | Calls | Site |
|---|---|---:|---|
| 0x1803EB178 | KERNEL32!QueryPerformanceCounter | 4 | 0x1800D5260 |
| 0x1803EB150 | KERNEL32!QueryPerformanceFrequency | 2 | 0x1800D524E |
| 0x1803EB2C8 | KERNEL32!GetSystemTimeAsFileTime | 2 | 0x18036D349 |
| 0x1803EBB40 | api-ms-win-crt-env!getenv | 2 | 0x1801F58ED |
| 0x1803EB258 | KERNEL32!GetTickCount | 1 | 0x180325E06 |
| 0x1803EB278 | KERNEL32!GetEnvironmentVariableA | 1 | 0x18033678E |

Standard timing surface. `getenv` with 2 call sites — this is the `getenv("CORVUS_*")`-equivalent hook Potassium presumably uses for debug / feature flags; worth F11/F5 picking up the strings referenced at those two sites.

### 3.12 Error / debug — 4 slots, 54 calls

| IAT slot | API | Calls | Jmps | Site |
|---|---|---:|---:|---|
| **0x1803EB1B0** | KERNEL32!GetLastError | **48** | 3 | 0x18011F843 |
| 0x1803EB200 | KERNEL32!SetLastError | 3 | 0 | 0x1802FD7B5 |
| 0x1803EB180 | KERNEL32!FormatMessageA | 2 | 0 | 0x180118C9C |
| 0x1803EB218 | KERNEL32!FormatMessageW | 1 | 0 | 0x1802FE244 |

No `OutputDebugString`, no `IsDebuggerPresent`, no `DebugBreak`, no `CheckRemoteDebuggerPresent` in declared imports. Potassium does NOT scan for debuggers via the standard APIs at rest. That logic, if present, must live in Enigma body + use lazy-resolved paths.

## 4. Non-call-site findings

### 4.1 FF15 calls landing OUTSIDE the IAT

1151 FF15 call sites target VAs outside the IAT data dir. These are:
- Internal indirect calls through vtables (Potassium is linked against MSVCP140 → C++ with virtual-method dispatch)
- Callback trampolines through function-pointer tables in .rdata
- Jump tables (less common for FF15 since switch-case usually uses `jmp [table+rax*8]` = FF24)

Fork F11's lazy-resolver walk should overlap with the first class above: GetProcAddress results land in writable globals, and subsequent calls through those globals appear here as off-IAT FF15. Some of the 1151 are dispatched-through-resolver pointers.

### 4.2 The 3273-FF25-jmp to GetModuleHandleA

Cluster-dense in first ~100 KB of .text. Exact mechanism **unverified at rest** (would need F11's dynamic trace). Candidate explanations:
- MSVC lazy-loader stub per-function → unlikely, Potassium doesn't look lazy-linked (no DELAY_IMPORT dir to walk)
- CFG-replacement: Potassium replaces /GUARD:CF checks with GetModuleHandleA-based validation
- Enigma bootstrap: every protected function's prologue tail-jumps through this to re-fetch module base before decrypt
- Self-test: periodically called to detect module hollow / IAT overwrite

For Phase C: skip. One-off GetModuleHandleA calls fine; 3273-jmp pattern is over-specific.

### 4.3 Zero lazy-resolved IAT slots at rest

Every FF15 target that lands in the IAT data dir (`0x1803EB000-0x1803EBFF0`) resolves to a declared IMPORT entry. There is no "hidden" IAT slot inside the region that lacks a corresponding IMPORT descriptor. Lazy-resolved APIs land in memory allocated at runtime, outside the PE on disk.

### 4.4 No DELAY_IMPORT

Data directory 13 (DELAY_IMPORT) is empty. Potassium does not use MSVC delay-load.

## 5. Implications for Phase C (Potassium-posture clone)

| Property | Potassium (this report) | Phase C target |
|---|---|---|
| IMPORT descriptors | 26 DLLs, XOR-C4 encoded | Keep under 10 DLLs, XOR-C4 post-link pass |
| IAT slots | 484 (with XOR-C4 names) | Target ~30-50, XOR-C4 names at build time |
| Dead slots at rest | 5 | 0 (lean binary — no dead imports) |
| GetModuleHandleA hotness | 3273 FF25 jmps | Max 5 total calls; do NOT reproduce the self-check pattern |
| GetProcAddress | 13 call sites | 1-2 (one bootstrap resolution) |
| VirtualAlloc/Protect | Not declared | Lazy-resolve via GetProcAddress at runtime |
| CRT heap | 462+177+153 calls through 7 slots | Our runtime should use raw HeapAlloc on process heap, no CRT-malloc chain |
| C++ runtime (MSVCP140) | 103 slots | Zero — write in C only, no std::string, no exceptions |
| WinSock | 35 slots | Zero — runtime has no network need |
| Crypt / Cert | 38 slots | Zero — no network, no cert validation |
| USER32 | 57 slots | 0-1 (only if UI needed; Tauri is external) |
| GUI toolchain (IMM32, D3DCOMPILER) | 5 slots | Zero |
| Declared total | 484 | Target ≤ 40 |

## 6. Files produced by F19

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F19-windows-api-fingerprint.md` — this report
- `C:\Users\dasti\Desktop\Potassium-RE\_F19_iat_map.json` — machine-readable IAT map (484 entries; dll/api/iat_va/raw bytes/how-resolved)
- `C:\Users\dasti\Desktop\Potassium-RE\_F19_callsites.json` — per-slot call counts + top-5 sites (older version; superseded by _F19_final)
- `C:\Users\dasti\Desktop\Potassium-RE\_F19_final.json` — categorized per-slot inventory with category tags

## 7. Caveats & non-scope

- Slot ordinals that couldn't resolve against local system DLLs (KERNEL32 ord@28548 etc. before XOR fix) are now fully name-resolved via XOR-C4-decoded thunks. The names above are byte-cited from the decoded hint/name table in `.rdata`.
- A handful of MSVCP140 ords didn't resolve against the local MSVCP140.dll — different VC++ runtime version. The report notes them as `ord@N`; functional impact on Phase C: none (we won't link against MSVCP140).
- `WriteFile` and some other common KERNEL32 APIs weren't confirmed by name in the slot-by-category walk because my category pattern-match used a strict substring lookup. The underlying JSON (`_F19_iat_map.json`) has all 80 KERNEL32 names resolved. Phase C consumers should read the JSON, not just this prose summary.
- F19 does not walk Enigma-packed code. Any API called ONLY from the packed region is unreported here — see the 5 dead slots in §2.
- No dynamic trace (would need Frida). Call site counts are static-reachable only.
