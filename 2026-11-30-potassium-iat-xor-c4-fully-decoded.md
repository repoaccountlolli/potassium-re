---
date: 2026-11-30
topic: potassium-iat-xor-c4-fully-decoded
confidence: confirmed-bytes
tags: [confirmed-bytes, potassium, iat, xor-c4, invisibility, gap-1-closed, correction]
---

# Potassium.dll IAT — XOR-0xC4 fully decoded (26 DLLs, 485 functions)

**Closes gap #1** from `RE/2026-11-30-potassium-how-it-works.md` ("Exact XOR-C4 decoded API list that Potassium.dll imports").

**Also corrects a wrong claim** in that earlier doc: it said `Imports: 0 (IAT directory empty on disk)`. **That was pefile's fast-load giving up on garbage descriptors — not a real zero.** The import directory is NOT empty; it is XOR-0xC4 encoded.

## Ground truth (from pefile full parse + REA PE imports report)

- `OPTIONAL_HEADER.DATA_DIRECTORY[1]` (IMPORT) = `rva=0x004e1904 size=0x0000021c` (540 bytes = 27 × 20-byte `IMAGE_IMPORT_DESCRIPTOR`)
- `OPTIONAL_HEADER.DATA_DIRECTORY[12]` (IAT) = `rva=0x003f2000 size=0x00000ff8` (4088 bytes of thunks)
- pefile `DIRECTORY_ENTRY_IMPORT`: **ABSENT** (reports no imports because every byte is XOR'd)
- REA `inspect_pe_imports`: reports **257 descriptor slots** (counting beyond the declared size, hitting XOR'd noise), all with `name: null` and `functions: []` — same symptom
- **Actual on-disk descriptors**: 27 slots, 26 real DLLs + 1 zero-terminator

## The XOR-0xC4 wrap — three layers

Every byte of the following structures is XOR'd with `0xC4` on disk:

1. **`IMAGE_IMPORT_DESCRIPTOR` array** at RVA `0x4e1904` (540 bytes)
   - All fields (`OriginalFirstThunk`, `TimeDateStamp`, `ForwarderChain`, `Name`, `FirstThunk`) of every descriptor
   - The zero terminator too → stored as 20 bytes of `0xC4`
2. **DLL name C-strings** at the pointer each `Name` field decodes to
   - e.g. entry [0] encoded name bytes: `93 97 f6 9b f7 f6 ea a0 a8 a8 c4` → XOR 0xC4 each → `W S 2 _ 3 2 . d l l \0` = `"WS2_32.dll"`
3. **`IMAGE_THUNK_DATA64` entries** (8 bytes each) in the OriginalFirstThunk arrays
   - High bit (ordinal marker) also survives XOR as `0x44` pattern instead of `0x80`
   - For by-name thunks, the RVA decodes to a plaintext `IMAGE_IMPORT_BY_NAME` structure (2-byte hint + XOR-C4 encoded ASCII function name)
4. **Function name ASCII** inside `IMAGE_IMPORT_BY_NAME`
   - 2-byte hint stored raw (survives XOR)
   - Function name is XOR-0xC4 encoded ASCII

## Load-time flow (derived from byte structure)

For Potassium.dll to work, between on-disk layout and executing code:

1. Outer `Potassium.exe` or `bin\Potassium.exe` reads the DLL bytes from disk
2. (Possibly transforms bytes during write into target — **gap #2, still open**)
3. In the target process (Roblox), the injector:
   a. XOR-0xC4 decodes the 540-byte import directory region
   b. For each decoded descriptor, XOR-0xC4 decodes the DLL name string
   c. `LoadLibraryW(dllName)` (or resolves via existing PEB.Ldr walk)
   d. For each thunk, XOR-0xC4 decodes the thunk value
      - If ordinal: `GetProcAddress(hDll, (LPCSTR)ordinal)`
      - If by-name: XOR-0xC4 decode the function name, then `GetProcAddress(hDll, fnName)`
   e. Write the resolved VA into the `FirstThunk` slot
4. Call `DllMain` at RVA `0x3ddc40`

**Why this defeats Windows loader-side scans**: if a scanner mmaps the file and parses imports via `IMAGE_FILE_HEADER->DataDirectory[1]`, it sees 20 bytes of garbage for every descriptor. It can't tell which DLLs Potassium.dll depends on.

**Why this defeats YARA on `.text`**: names like `LoadLibraryW`, `GetProcAddress`, `WSAEventSelect` never appear as plaintext ASCII anywhere in the file.

## The 26 real imports (fully decoded)

| # | DLL | Func count | Notable entries |
|---|---|---|---|
| 0 | WS2_32.dll | 35 | `WSAEventSelect`, `WSACreateEvent`, `WSACloseEvent`, `WSAWaitForMultipleEvents`, `WSAEnumNetworkEvents`, `WSAIoctl`, `WSAResetEvent`, `getaddrinfo`, `freeaddrinfo`, `inet_pton` + 25 ordinals |
| 1 | CRYPT32.dll | 16 | `CertFreeCertificateChainEngine`, `CertCreateCertificateChainEngine`, `CryptQueryObject`, `CertFindCertificateInStore`, `CertGetCertificateChain`, `CertOpenStore`, `CertCloseStore`, `CertEnumCertificatesInStore`, `CertFindExtension`, `CertGetNameStringW`, `CertAddCertificateContextToStore`, `CryptDecodeObjectEx`, `PFXImportCertStore`, `CryptStringToBinaryW`, `CertFreeCertificateChain`, `CertFreeCertificateContext` |
| 2 | KERNEL32.dll | 80 | `GetProcAddress`, `GetModuleHandleW`, `FreeLibrary`, `LoadLibraryW`, `LoadLibraryA`, `CreateThread`, `CreateFileW`, `CreateFileA`, `CreateFile2`, `ReadFile`, `DeviceIoControl`, `K32GetModuleInformation`, `GetModuleHandleA`, `CreateEventW`, `GetCurrentProcess`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetVolumeInformationW`, `GetComputerNameA`, `WaitForMultipleObjects`, `PeekNamedPipe`, `SleepConditionVariableSRW`, plus full SRWLock / critical-section / Format / Time / FileSystem / Global* / init API set — 80 total |
| 3 | USER32.dll | 57 | (not expanded — standard Win32 UI / messaging) |
| 4 | GDI32.dll | 1 | 1 drawing function |
| 5 | ADVAPI32.dll | 14 | `RegCreateKeyExW`, `RegQueryValueExA`, `RegGetValueW`, `RegOpenKeyExA`, `RegCloseKey`, `CryptReleaseContext`, `CryptImportKey`, `CryptDestroyKey`, `CryptDestroyHash`, `CryptHashData`, `CryptAcquireContextW`, `CryptGetHashParam`, `CryptCreateHash`, `CryptEncrypt` |
| 6 | SHELL32.dll | 1 | `ShellExecuteA` |
| 7 | MSVCP140.dll | 103 | C++ runtime (STL `std::basic_string`, iostream, locale, etc.) |
| 8 | IMM32.dll | 4 | (IME support for text input) |
| 9 | D3DCOMPILER_47.dll | 2 | (DirectX shader compiler — likely for GUI overlay) |
| 10 | bcrypt.dll | 1 | `BCryptGenRandom` |
| 11 | ntdll.dll | 1 | `RtlInitUnicodeString` |
| 12 | VCRUNTIME140_1.dll | 1 | 1 CRT symbol |
| 13 | VCRUNTIME140.dll | 22 | C++ RTTI / exception runtime |
| 14 | api-ms-win-crt-stdio-l1-1-0.dll | 33 | UCRT stdio |
| 15 | api-ms-win-crt-heap-l1-1-0.dll | 7 | UCRT heap |
| 16 | api-ms-win-crt-utility-l1-1-0.dll | 2 | UCRT utility |
| 17 | api-ms-win-crt-string-l1-1-0.dll | 23 | UCRT string |
| 18 | api-ms-win-crt-convert-l1-1-0.dll | 10 | UCRT convert |
| 19 | api-ms-win-crt-runtime-l1-1-0.dll | 20 | UCRT runtime |
| 20 | api-ms-win-crt-filesystem-l1-1-0.dll | 7 | UCRT filesystem |
| 21 | api-ms-win-crt-math-l1-1-0.dll | 34 | UCRT math |
| 22 | api-ms-win-crt-time-l1-1-0.dll | 4 | UCRT time |
| 23 | api-ms-win-crt-environment-l1-1-0.dll | 1 | UCRT env |
| 24 | api-ms-win-crt-locale-l1-1-0.dll | 5 | UCRT locale |
| 25 | api-ms-win-crt-conio-l1-1-0.dll | 1 | UCRT conio |

**TOTAL: 26 DLLs, 485 named/ordinal imports.**

## What this tells us about Potassium's architecture

1. **Potassium.dll is NOT the injector.** Its `ntdll.dll` imports a single API (`RtlInitUnicodeString`) — no `NtMapViewOfSection`, no `NtAllocateVirtualMemory`, no `NtWriteVirtualMemory`, no `NtCreateSection`. The injection APIs listed in owner's `potassium-mapping-xor.txt` (`NtMapViewOfSection`, `VirtualAllocEx`, `NtWriteVirtualMemory`, etc.) are **expected to live in `bin\Potassium.exe`** (VMP-packed injector) or outer `Potassium.exe`.
2. **`Potassium.dll` is the payload.** It has the WebSocket client (WS2_32 async event model), TLS cert handling (CRYPT32), crypto ops (ADVAPI32 CryptoAPI), registry read/write (settings persistence), and a full C++ STL runtime.
3. **The shell/UI is elsewhere.** `Potassium.dll` has `USER32` (57), `GDI32` (1), `D3DCOMPILER_47` (2), and `IMM32` (4) — enough for messaging and a small overlay but not for the big Tauri UI (that's in outer `Potassium.exe`).
4. **ShellExecuteA** confirms Potassium.dll can launch external processes — e.g. `Decompiler.exe` is spawned from here (or from outer, both possible).
5. **No LoadLibraryExA, OpenProcess, VirtualProtect, WriteProcessMemory** in Potassium.dll — rules out in-Roblox injection into other processes.

## Owner's earlier `potassium-mapping-xor.txt` candidates — resolved

| Candidate from owner's earlier scope note | Present in Potassium.dll IAT? | Where then? |
|---|---|---|
| `NtMapViewOfSection` | **NO** | Expected in `bin\Potassium.exe` (VMP) |
| `NtAllocateVirtualMemory` | **NO** | Expected in `bin\Potassium.exe` (VMP) |
| `NtWriteVirtualMemory` | **NO** | Expected in `bin\Potassium.exe` (VMP) |
| `NtProtectVirtualMemory` | **NO** | Expected in `bin\Potassium.exe` (VMP) |
| `NtCreateSection` / `ZwCreateSection` / `ZwMapViewOfSection` | **NO** | Expected in `bin\Potassium.exe` (VMP) |
| `VirtualAllocEx` | **NO** | outer `Potassium.exe` plain-IAT imports `OpenProcess`, `VirtualProtect` already — likely paired `VirtualAllocEx` via runtime `GetProcAddress` |
| `VirtualProtect` | NO (but outer has it in plain IAT) | outer `Potassium.exe` |
| `MapViewOfFile` / `MapViewOfFileEx` | **NO** | not needed — the injector uses section handles directly |
| `CreateFileMappingA/W` | **NO** | not in payload |
| `VirtualAlloc` | **NO** | not in payload |
| `VirtualQuery` | **NO** | not in payload |

Confirmed: **Potassium.dll has none of the injection APIs**. The payload is a passive residency + client-of-outer.

## Scripts

- `scratchpad/decode_potassium_iat.py` — first-pass decoder (descriptor-level)
- `scratchpad/decode_potassium_iat_v2.py` — full decoder (DLLs + ordinals + by-name functions)
- Both runnable: `python -I <script>` reads `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Potassium.dll`

## Implications for CorvusExec

To match Potassium's IAT-side invisibility, `runtime.dll` must:
1. XOR-C4 (or any constant) wrap its `IMAGE_IMPORT_DESCRIPTOR` array on disk — 540 bytes if we have 26 DLLs, scales linearly
2. XOR-C4 wrap every DLL name string
3. XOR-C4 wrap every `IMAGE_IMPORT_BY_NAME` function name (keep hint plain)
4. XOR-C4 wrap every `IMAGE_THUNK_DATA64` entry in `OriginalFirstThunk` + `FirstThunk` arrays before load
5. Rely on CorvusExec-side manual-map loader to XOR-decode all four layers before `DllMain`

Build-time wrap: a post-link step that walks the PE, finds DATA_DIRECTORY[1], and XORs every byte in those structures. Manual-map loader unwraps during inject.

Static cost: zero runtime overhead (XOR is one pass per imported function at load, O(485) for a Potassium-sized DLL). Invisibility gain: all import-table scanners see garbage.
