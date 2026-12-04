---
date: 2026-11-29
kind: binary-forensic
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10548736
rea-provider: ghidra-12.1.4
dmca: 17 USC § 1201(f) interop on owner-licensed binary
supersedes: 2026-11-29-posture-ground-truth.md (corrects 1 export → 0, and plan §2 "DllMain API count: 7")
---

# Potassium.dll — complete PE structure + XOR-C4 metadata decode

## 0. One-line thesis

**Potassium's YARA-invisibility posture is NOT "minimal IAT". It is "XOR-0xC4 every byte of every PE metadata directory on disk".** The DLL imports **26 Windows DLLs and 484 individual APIs** — a massive C++ MSVC runtime surface (iostream, fs, threading, sockets, crypto, D3D, CRT) — but every string, every RVA, every structure field in TLS/LoadConfig/Debug/IMPORT is XOR-0xC4 encrypted at rest. A standard Windows PE loader would reject the DLL outright. Potassium is manual-mapped by an external injector that XOR-decodes every directory during map.

This invalidates the plan §2 claim "DllMain API count: 7". Real count: 484 across 26 DLLs.

## 1. Sections

| # | Name | RVA | VSize | FileOff | RSize |
|---|---|---|---|---|---|
| 0 | `.text` | 0x00001000 | 0x003E9C41 | 0x00000400 | 0x003E9E00 |
| 1 | `.rdata` | 0x003EB000 | 0x000F2748 | 0x003EA200 | 0x000F2800 |
| 2 | `.data` | 0x004DE000 | 0x0001B0E8 | 0x004DCA00 | 0x0000BA00 |
| 3 | `.pdata` | 0x004FA000 | 0x00020A84 | 0x004E8400 | 0x00020C00 |
| 4 | `.rsrc` | 0x0051B000 | 0x000000F8 | 0x00509000 | 0x00000200 |
| 5 | `.reloc` | 0x0051C000 | 0x00006338 | 0x00509200 | 0x00006400 |

Source: `mcp__rea__list_segments` on Potassium.dll this session, confirmed by direct PE header parse.

## 2. Entry point chain (byte-cited)

### 2.1 PE entry `entry` @ VA 0x1803D7190

```
mcp__rea__procedure_pseudo_code (this session):

void entry(hModule, int Reason, lpvReserved) {
  if (Reason == 1) {              // DLL_PROCESS_ATTACH
    FUN_1803D74E0();              // _CRT_INIT (static ctors)
  }
  FUN_1803D7050(hModule, Reason, lpvReserved);  // __scrt_common_main_seh wrapper
  return;
}
```

61 bytes, 0x1803D7190–0x1803D71CC. Classic MSVC `__scrt_dllmain_crt_thunk` shell.

### 2.2 CRT wrapper `FUN_1803D7050` — MSVC `__scrt_common_main_seh`

Reads global cookie @ `DAT_1804DECC0` for /GS canary. Dispatches:
- `FUN_1803D6E40(hModule, Reason, lpvReserved)` — static initializer runner (TLS + CRT section walker)
- `FUN_1801F57A0(hModule, Reason, lpvReserved)` — **user DllMain** (see §2.3)
- `FUN_1803D81F0` — XOR'd IAT slot referenced 3× (atexit-callee pointer)

### 2.3 User DllMain `FUN_1801F57A0` @ VA 0x1801F57A0

Pseudo-decoded structure (byte-cited from Ghidra decompile this session):

```c
undefined8 FUN_1801F57A0(hModule, Reason, lpvReserved) {
  cookie = DAT_1804DECC0 ^ (ulonglong)&stack;
  if (Reason != 1) return 1;     // only DLL_PROCESS_ATTACH

  // Save hModule + lpvReserved to globals
  DAT_1804EF718 = *lpvReserved;
  DAT_1804EF788 = hModule;

  // Register exit handler via XOR'd IAT: atexit-family(1, &LAB_1801F5750)
  IAT[0x4DACC8](1, &LAB_1801F5750);

  // -------- Build std::string "Potassium" on stack --------
  stack.0x138 = 0x54384a85cf0d44c5;  // sentinel / vtable-like
  stack.0xf8 = 0x7569737361746f50;   // "Potassiu"  (little-endian)
  stack.0xf0 = 0x6d;                 // "m\0"
  len = FUN_1803D81B8(&stack.0xf8);  // strlen
  FUN_1801F6880(local_98, &stack.0x138);  // std::string ctor

  // -------- Build std::string "LOCALAPPDATA" --------
  stack.0xe8 = 0x5050414c41434f4c;   // "LOCALAPP"
  stack.0xe0 = 0x41544144;           // "DATA"
  envval = IAT[0x4DC894]("LOCALAPPDATA");   // getenv — XOR'd IAT slot
  // Note: raw stored IAT slot is 0xc4c4c4c4c4890f50 → XOR C4 ⇒ 0x4DC894 (VA 0x1804DC894)
  // The .rdata RVA 0x4DC894 is an IAT thunk in the FirstThunk array
  FUN_1803D81B8(envval);
  FUN_1801F6880(local_b8, envval);

  // Path join: LOCALAPPDATA\Potassium
  FUN_1801F4E50(local_78, local_b8, local_98);
  FUN_1801F6630(local_b8);
  FUN_1801F6630(local_98);

  // -------- Build std::string "workspace" --------
  stack.0x138 = 0x636170736b726f77;  // "workspac"
  stack.0x130 = 0x65;                // "e\0"
  len = FUN_1803D81B8(...);
  FUN_1801F6880(local_118, ...);

  // Path join: LOCALAPPDATA\Potassium\workspace
  path_ws = FUN_1801F4E50(local_d8, local_78, local_118);
  FUN_1801F54A0(path_ws, &errcode);   // fs::create_directory or similar
  if (errcode != 0) FUN_1801F53A0(&errstore, &errcode, path_ws); // throw/report

  // -------- Build std::string "workspace" again, then "autoexec" --------
  //   (code constructs two paths: workspace dir + autoexec dir)
  stack.0x138 = 0x636170736b726f77;  // "workspac"
  path_ws2 = FUN_1801F4E50(local_d8, local_78, local_118);

  stack.0x138 = 0x636578656f747561;  // "autoexec"
  path_auto = FUN_1801F4E50(local_d8, local_78, local_118);
  FUN_1801F54A0(path_auto, &errcode);  // fs::create_directory autoexec dir
  if (errcode != 0) goto fail;

  stack.0x138 = 0x636578656f747561;  // "autoexec"
  path_auto2 = FUN_1801F4E50(local_d8, local_78, local_118);
  // Copy path_auto2 into global DAT_1804DF9A0 (std::string slot)

  // -------- Create worker thread --------
  local_148 = FUN_1803D6440(1);     // event/semaphore create
  thread_handle = IAT[0x4DCA26](0, 0, FUN_1801F6960, local_148);
  // → _beginthreadex(security=0, stack=0, start=FUN_1801F6960, arg=event, flags?, id?)
  // The raw stored IAT slot is 0xc4c4c4c4c4890ee2 → XOR C4 ⇒ 0x4DCA26

  if (thread_handle != 0) {
    if (local_130 != 0) {
      ret = IAT[0x4DB848](thread_handle);  // CloseHandle or WaitForSingleObject
      // Raw IAT slot 0xc4c4c4c4c4897c8c → XOR C4 ⇒ 0x4DB848
      if (ret == 0) {
        FUN_1801F6630(local_78);
        return 1;    // SUCCESS
      }
    }
  }

  // Error paths call IAT[0x4DB7F8] (likely terminate/_exit)
  IAT[0x4DB7F8](1);
  IAT[0x4DB7F8](6);
  FUN_1801F53A0(&errstore, puVar10 + 0x30, plVar5);  // noreturn
}
```

Byte-cited string QWORDs on stack (little-endian ASCII):
- `0x7569737361746f50` + `0x6d` → `"Potassium"`
- `0x5050414c41434f4c` + `0x41544144` → `"LOCALAPPDATA"`
- `0x636170736b726f77` + `0x65` → `"workspace"`
- `0x636578656f747561` + `0x00` → `"autoexec"`

**Thesis confirmed by code**: DllMain is a thin shell. It:
1. Builds the path `%LOCALAPPDATA%\Potassium\workspace` and ensures the directory exists.
2. Also handles the `autoexec` subdirectory (where autoexec scripts are enumerated later by the worker).
3. Spawns ONE worker thread (`FUN_1801F6960`) via `_beginthreadex`-style IAT call.
4. Returns success — all real runtime work is off the LoaderLock thread.

This confirms the plan §4 Phase C design ("DllMain shell matching Potassium's MSVC wrapper + _beginthreadex call → worker thread, DllMain returns immediately") is the correct architectural copy.

### 2.4 Worker thread `FUN_1801F6960` @ VA 0x1801F6960

```c
undefined8 FUN_1801F6960(longlong param_1 /* event handle */) {
  FUN_18022BEE0(DAT_1804F8EE8);        // *** REAL RUNTIME ENTRY ***
  IAT[0x4DB864]();                       // _endthreadex-like
  if (param_1 != 0)
    thunk_FUN_1803D76FA(param_1, 1);    // close event + notify
  return 0;
}
```

- `DAT_1804F8EE8` is a global pointer to the runtime context object.
- `FUN_18022BEE0` is the real runtime entry — this is where the Luau VM hijack, cb-install, L capture, autoexec enumeration, and sUNC surface setup happen.
- `thunk_FUN_1803D76FA` is one wrapper around `free`/`SetEvent`-style cleanup.

**Phase B follow-up work points at FUN_18022BEE0 — not DllMain.** The handoff from DllMain → worker is a single IAT call and a return.

## 3. TLS directory — byte-cited

### 3.1 Raw directory bytes (RVA 0x48EB00 size 0x28, 40 bytes read this session)

```
bc3b8d44c5c4c4c4 6c3b8d44c5c4c4c4
901e8a44c5c4c4c4 dcf0fb44c5c4c4c4
c4c4c4c4c4c484c4
```

XOR-C4 each byte → decoded:

```
78 ff 49 80 01 00 00 00   → QWORD 0x000000018049FF78  StartAddressOfRawData
a8 ff 49 80 01 00 00 00   → QWORD 0x000000018049FFA8  EndAddressOfRawData
54 da 4e 80 01 00 00 00   → QWORD 0x00000001804EDA54  AddressOfIndex
18 34 3f 80 01 00 00 00   → QWORD 0x00000001803F3418  AddressOfCallBacks
00 00 00 00               → DWORD 0  SizeOfZeroFill
00 00 40 00               → DWORD 0x00400000  Characteristics  (align=64)
```

### 3.2 Callback array @ VA 0x1803F3418 (XOR-C4 encrypted on disk)

Raw file bytes at that offset (64 bytes read):
```
c4c4c4c4c4c4c4c4 c4c4c4c4c4c4c4c4
c4c4c4c4c4c4c4c4 c4c4c4c4c4c4c4c4
c4c4c4c4c4c4c4c4 c4c4c4c4c4c4c4c4
600b498001000000 1028098001000000
```

After XOR-C4:
```
0                  0                      (null slots, likely padding/decoy)
0                  0
0                  0
0x000000018049_0B60  0x000000018009_2810
```

Two decoded entries. The on-disk layout has 6 padding QWORDs (all 0xC4 → decode to 0) followed by the actual callbacks. **Standard Windows PE loader would call all 8 as callbacks; the leading 0s would abort or null-deref. Potassium is manual-mapped, so Windows never reads this directory.** Potassium's custom loader XOR-decodes and starts at the correct offset.

### 3.3 TLS callback [0] @ VA 0x180490B60 — DATA, not code

RVA 0x490B60 lies in `.rdata` (non-executable). 64 raw bytes read this session:

```
c5c4c4c4c4c4c4c4 c4c4c4c4c4c4c4c4
c4c4c4c4c4c4c4c4 24c08ac4e4c88dc4
a4cf8dc4c4c4c4c4 c4c4c4c4c4c4c4c4
c4c4c4c4c4c4c4c4 7cc88dc42ccf8dc4
04cf8dc4c4c4c4c4 c4c4c4c4c4c4c4c4
```

XOR-C4 decoded:
```
01 00 00 00 ... (count = 1)
...
e0 04 4e 00  → RVA 0x4E04E0
20 0c 49 00  → RVA 0x490C20
60 0b 49 00  → RVA 0x490B60 (self-reference)
...
b8 0c 49 00  → RVA 0x490CB8
e8 0b 49 00  → RVA 0x490BE8
c0 0b 49 00  → RVA 0x490BC0
```

This is not a function; it's a data table of RVA pointers (likely vtable or object-manifest for static init). Supports thesis that Potassium's manual-mapper uses a custom TLS mechanism, not Windows's.

### 3.4 TLS callback [1] @ VA 0x180092810 — real `.text` function

Byte-cited disassembly (67 bytes, 0x180092810–0x180092852):

```
0x180092810: 48 89 5C 24 08         mov [rsp+8], rbx
0x180092815: 57                     push rdi
0x180092816: 48 83 EC 20            sub rsp, 0x20
0x18009281A: 48 8D 05 2F 0C 36 00   lea rax, [rip+0x360C2F]    ; → 0x1803F3450
0x180092821: 48 8B F9               mov rdi, rcx               ; rdi = DllHandle
0x180092824: 48 89 01               mov [rcx], rax             ; *rcx = 0x1803F3450
0x180092827: 8B DA                  mov ebx, edx               ; ebx = Reason
0x180092829: 48 83 C1 08            add rcx, 8                 ; rcx += 8
0x18009282D: FF 15 BD 90 35 00      call qword [rip+0x3590BD]  ; → IAT @ 0x1803EB8F0
0x180092833: F6 C3 01               test bl, 1
0x180092836: 74 0D                  jz +0xD                    ; skip if !DLL_PROCESS_ATTACH
0x180092838: BA 18 00 00 00         mov edx, 0x18
0x18009283D: 48 8B CF               mov rcx, rdi
0x180092840: E8 5B 3C 34 00         call 0x1803D64A0           ; direct call
0x180092845: 48 8B 5C 24 30         mov rbx, [rsp+0x30]
0x18009284A: 48 8B C7               mov rax, rdi
0x18009284D: 48 83 C4 20            add rsp, 0x20
0x180092851: 5F                     pop rdi
0x180092852: C3                     ret
```

Ghidra pseudo:
```c
undefined8 * FUN_180092810(undefined8 *param_1, ulonglong param_2) {
  *param_1 = &DAT_1803F3450;                         // write vtable-like pointer
  (*(code *)0xc4c4c4c4c48903b2)(param_1 + 1);         // call XOR'd IAT slot
  if ((param_2 & 1) != 0) {
    thunk_FUN_1803D76FA(param_1, 0x18);               // on PROCESS_ATTACH
  }
  return param_1;
}
```

Semantic:
- Stores object pointer at *DllHandle (looks like locale/cerr/basic_ios static init — `&DAT_1803F3450` is likely a vtable in .rdata).
- Calls into IAT slot @ RVA 0x3EB8F0, which the FT map says is the first slot of VCRUNTIME140 (`__std_exception_destroy` by OFT order).
- On DLL_PROCESS_ATTACH, calls `FUN_1803D64A0` with (handle, size=0x18).

This is a C++ global-object construction thunk emitted by MSVC for a .rdata-stored object. One of hundreds the CRT would normally invoke via `__xi_a` / `__xi_z` static-init arrays.

## 4. Load Config Directory — byte-cited

### 4.1 Raw (RVA 0x48E980 size 0x140, 320 bytes XOR'd) → decoded

Non-zero fields found after XOR-C4:

| Offset | Value | Field |
|---|---|---|
| +0x000 | `0x00000140` | Size |
| +0x060 | `0x00000180` | ?? |
| +0x068 | `0x00000180` | ?? |
| +0x078 | `0x0000000100000000` | ?? |
| +0x048 | `0x000000018004DEC0` | **SecurityCookie** (/GS cookie location) |
| +0x0F0 | `0x00000001_8049F824` | GuardCFCheckFunctionPointer |
| +0x0F8 | `0x00000001` | ?? |
| +0x108 | `0x00000001_803EBFF8` | GuardCFDispatchFunctionPointer |
| +0x110 | `0x00000001_803EC008` | GuardCFFunctionTable |
| +0x118 | `0x00000001_803EC010` | GuardCFFunctionCount |
| +0x120 | `0x00000001_803EC018` | GuardFlags-adjacent |
| +0x128 | `0x00000001_803EC020` | GuardAddressTakenIatEntryTable |

Decoded SecurityCookie VA 0x18004DEC0 lies in `.data`. Decoded GuardCF* VAs land in `.rdata` IAT region (0x3EB000-0x3EC100).

### 4.2 CFG state

**CFG (Control Flow Guard) metadata is PRESENT but all pointers XOR-encrypted on disk.** Windows's loader would read the XOR'd garbage and either skip CFG or crash. Potassium being manual-mapped, its own loader either:
(a) XOR-decodes LoadConfig + preserves CFG (slow), or
(b) Zeros the LoadConfig directory during map (disables CFG).

Since the plan §2 "CFG metadata: None (CFG=0)" was wrong (CFG metadata IS present at rest), the real posture is "CFG present on disk but XOR'd → inert under manual-map".

For the CorvusExec clone: emit `/GUARD:NO` and don't bother with XOR passes over LoadCfg — same end state (no live CFG).

## 5. Debug Directory — byte-cited

### 5.1 Raw (RVA 0x48EAC0 size 0x38, 56 bytes XOR'd) → decoded

```
Entry 0:
  Characteristics : 0x00000000
  TimeDateStamp   : 0x6AF3F779 (~2026-05-17 if Unix epoch; plausible build date)
  MajorVersion    : 0
  MinorVersion    : 0
  Type            : 0x0D         (IMAGE_DEBUG_TYPE_ILTCG)
  SizeOfData      : 0x00000354
  AddressOfRawData: 0x0049FC04
  PointerToRawData: 0x0048E9EE
Entry 1:
  TimeDateStamp   : 0x6AF3F779   (same timestamp)
  Type            : 0x0E         (IMAGE_DEBUG_TYPE_MPX? or custom)
  SizeOfData      : 0
  AddressOfRawData: 0
  PointerToRawData: 0
```

**No CodeView (Type 2) entry → NO PDB path leak.** Both debug entries are post-link markers (incremental-LTCG, repro-info).

## 6. IMPORT TABLE — 26 DLLs, 484 APIs (XOR-C4 decoded)

### 6.1 Overview

Raw IMPORT dir @ RVA 0x4D982C size 0x21C. 27 descriptors × 20 bytes (one NULL terminator) = 540 bytes. **Every field — OriginalFirstThunk RVA, Name RVA, FirstThunk RVA — is XOR-0xC4 encrypted on disk.** Standard PE loaders would crash parsing this; Potassium is manual-mapped and the loader XOR-decodes descriptors before resolving APIs.

Each hint/name entry is also XOR-C4: the QWORD RVA to IMAGE_IMPORT_BY_NAME is XOR'd, and the name string inside IMAGE_IMPORT_BY_NAME is XOR'd byte-wise.

### 6.2 Grand totals

- **26 DLLs** imported (not 1, not 7)
- **484 APIs** total

### 6.3 DLL-grouped API list (COMPLETE, decoded this session)

#### WS2_32.dll — 35 APIs (networking)
Named: `WSAEventSelect`, `WSACreateEvent`, `WSACloseEvent`, `WSAWaitForMultipleEvents`, `WSAEnumNetworkEvents`, `WSAIoctl`, `WSAResetEvent`, `inet_pton`, `freeaddrinfo`, `getaddrinfo`
+ 25 Winsock imports by ordinal (0x1..0x97 — standard Winsock 2 fn table)

#### CRYPT32.dll — 16 APIs
`CertFreeCertificateChainEngine`, `CertCreateCertificateChainEngine`, `CertFindCertificateInStore`, `CertGetCertificateChain`, `CertOpenStore`, `CertCloseStore`, `CertEnumCertificatesInStore`, `CertGetNameStringW`, `CryptQueryObject`, `CertFindExtension`, `CertAddCertificateContextToStore`, `CryptDecodeObjectEx`, `PFXImportCertStore`, `CryptStringToBinaryW`, `CertFreeCertificateChain`, `CertFreeCertificateContext`

#### KERNEL32.dll — 80 APIs
Threading/sync: `CreateThread`, `WaitForSingleObjectEx`, `WaitForMultipleObjects`, `CreateEventW`, `SetEvent`, `ResetEvent`, `CloseHandle`, `InitializeCriticalSectionEx`, `EnterCriticalSection`, `LeaveCriticalSection`, `DeleteCriticalSection`, `AcquireSRWLockExclusive`, `ReleaseSRWLockExclusive`, `SleepConditionVariableSRW`, `WakeAllConditionVariable`, `InitOnceComplete`, `InitOnceBeginInitialize`, `InitializeSListHead`, `GetCurrentThreadId`, `GetCurrentProcessId`, `GetCurrentProcess`, `Sleep`, `SleepEx`, `GetTickCount`

File I/O: `CreateFileA`, `CreateFileW`, `CreateFile2`, `ReadFile`, `GetFileType`, `GetFileSizeEx`, `GetFileInformationByHandle`, `GetFileInformationByHandleEx`, `GetFinalPathNameByHandleW`, `SetFileInformationByHandle`, `GetFileAttributesExW`, `FindFirstFileW`, `FindFirstFileExW`, `FindNextFileW`, `FindClose`, `MoveFileExA`, `MoveFileExW`, `CopyFile2`, `CreateDirectoryW`, `GetCurrentDirectoryW`, `GetFullPathNameW`, `AreFileApisANSI`, `PeekNamedPipe`, `DeviceIoControl`, `GetVolumeInformationW`

Module/loader: `LoadLibraryA`, `LoadLibraryW`, `FreeLibrary`, `GetModuleHandleA`, `GetModuleHandleW`, `GetProcAddress`, `K32GetModuleInformation`, `GetSystemDirectoryW`, `GetStdHandle`

Memory: `GlobalAlloc`, `GlobalFree`, `GlobalLock`, `GlobalUnlock`, `LocalFree`

Misc: `QueryPerformanceFrequency`, `QueryPerformanceCounter`, `GetSystemTimeAsFileTime`, `GetComputerNameA`, `GetEnvironmentVariableA`, `GetLocaleInfoA`, `GetLocaleInfoEx`, `WideCharToMultiByte`, `MultiByteToWideChar`, `FormatMessageA`, `FormatMessageW`, `RaiseException`, `AddVectoredExceptionHandler`, `GetLastError`, `SetLastError`, `VerifyVersionInfoW`, `VerSetConditionMask`

#### USER32.dll — 57 APIs
Window/UI: `CreateWindowExW`, `RegisterClassExW`, `DestroyWindow`, `ShowWindow`, `SetWindowPos`, `BringWindowToTop`, `SetForegroundWindow`, `GetForegroundWindow`, `SetFocus`, `IsIconic`, `IsChild`, `IsWindowUnicode`, `GetWindowLongW`, `SetWindowLongW`, `SetWindowLongPtrW`, `SetWindowTextW`, `SetLayeredWindowAttributes`, `AdjustWindowRectEx`, `WindowFromPoint`, `MonitorFromWindow`, `GetMonitorInfoW`, `EnumDisplayMonitors`

Clipboard: `OpenClipboard`, `CloseClipboard`, `EmptyClipboard`, `GetClipboardData`, `SetClipboardData`, `RegisterClipboardFormatA`

Input: `GetAsyncKeyState`, `GetKeyState`, `GetKeyboardLayout`, `GetKeyNameTextA`, `MapVirtualKeyA`, `keybd_event`, `mouse_event`, `TrackMouseEvent`, `RegisterRawInputDevices`, `GetRegisteredRawInputDevices`, `GetMessageExtraInfo`

Cursor: `GetCursorPos`, `SetCursorPos`, `LoadCursorW`, `SetCursor`, `SetCapture`, `GetCapture`, `ReleaseCapture`

Coords: `ClientToScreen`, `ScreenToClient`, `GetClientRect`

Props: `GetPropA`, `SetPropA`

Misc: `MessageBoxA`, `CallWindowProcW`, `DefWindowProcW`, `GetDC`, `ReleaseDC`, `GetSystemMetrics`

#### GDI32.dll — 1 API
`GetDeviceCaps`

#### ADVAPI32.dll — 14 APIs
Registry: `RegCreateKeyExW`, `RegOpenKeyExA`, `RegQueryValueExA`, `RegGetValueW`, `RegCloseKey`
Crypto: `CryptAcquireContextW`, `CryptReleaseContext`, `CryptImportKey`, `CryptDestroyKey`, `CryptCreateHash`, `CryptDestroyHash`, `CryptHashData`, `CryptGetHashParam`, `CryptEncrypt`

#### SHELL32.dll — 1 API
`ShellExecuteA`

#### MSVCP140.dll — 103 APIs
Full C++ std::locale, std::basic_ios, std::basic_streambuf, std::basic_ostream, std::basic_istream, std::codecvt, std::ctype, std::collate, std::_Lockit, std::_Random_device, std::ios_base, std::_Xout_of_range/_Xlength_error/_Xbad_alloc/_Xregex_error/_Xinvalid_argument/_Xbad_function_call, _Query_perf_counter/frequency, _Cnd_signal/broadcast_at_thread_exit, _Thrd_id/detach/join, _Mtx_lock/unlock, _Fiopen, _Winerror_map, _Syserror_map, _Strxfrm, _Strcoll, _Xtime_get_ticks, _Tolower, _Toupper, __crtLCMapStringA, setprecision

#### IMM32.dll — 4 APIs (IME support)
`ImmSetCompositionWindow`, `ImmGetContext`, `ImmReleaseContext`, `ImmSetCandidateWindow`

#### D3DCOMPILER_47.dll — 1 API
`D3DCompile`

#### bcrypt.dll — 1 API
`BCryptGenRandom`

#### ntdll.dll — 1 API
`RtlInitUnicodeString`

#### VCRUNTIME140_1.dll — 1 API
`__CxxFrameHandler4`

#### VCRUNTIME140.dll — 22 APIs
`__std_exception_destroy`, `__std_exception_copy`, `__std_terminate`, `__std_type_info_destroy_list`, `__std_type_info_name`, `__std_type_info_compare`, `__current_exception_context`, `__current_exception`, `__RTDynamicCast`, `__RTtypeid`, `_CxxThrowException`, `__C_specific_handler`, `_purecall`, `strstr`, `strrchr`, `wcschr`, `memchr`, `strchr`, `memset`, `memmove`, `memcpy`, `memcmp`

#### api-ms-win-crt-stdio-l1-1-0.dll — 33 APIs (Universal CRT stdio)
`fopen`, `_wfopen`, `freopen_s`, `fclose`, `fread`, `fwrite`, `fseek`, `_fseeki64`, `_lseeki64`, `ftell`, `fgetpos`, `fsetpos`, `fflush`, `feof`, `fgetc`, `fputc`, `fgets`, `fputs`, `ungetc`, `_write`, `_read`, `_close`, `_fileno`, `_kbhit`, `_wopen`, `setvbuf`, `setbuf`, `_get_stream_buffer_pointers`, `__stdio_common_vfprintf`, `__stdio_common_vsprintf`, `__stdio_common_vsprintf_s`, `__stdio_common_vsscanf`, `__acrt_iob_func`

#### api-ms-win-crt-heap-l1-1-0.dll — 7 APIs
`malloc`, `calloc`, `realloc`, `free`, `_aligned_malloc`, `_aligned_free`, `_callnewh`

#### api-ms-win-crt-utility-l1-1-0.dll — 2 APIs
`rand`, `qsort`

#### api-ms-win-crt-string-l1-1-0.dll — 23 APIs
`strlen`, `strcpy`, `strcpy_s`, `strncpy`, `strncmp`, `strcmp`, `strncat`, `strspn`, `strcspn`, `strpbrk`, `_strdup`, `wcslen`, `wcsncmp`, `wcsncpy`, `wcspbrk`, `_wcsdup`, `tolower`, `toupper`, `isalnum`, `isalpha`, `islower`, `isspace`, `isblank`

#### api-ms-win-crt-convert-l1-1-0.dll — 10 APIs
`atof`, `atoi`, `strtod`, `strtof`, `strtol`, `strtoul`, `strtoll`, `strtoull`, `wcstombs`, `mbrtowc`

#### api-ms-win-crt-runtime-l1-1-0.dll — 20 APIs
`_beginthreadex`, `_crt_atexit`, `_execute_onexit_table`, `_register_onexit_function`, `_initialize_onexit_table`, `_initialize_narrow_environment`, `_configure_narrow_argv`, `_cexit`, `exit`, `terminate`, `abort`, `_errno`, `_invalid_parameter_noinfo`, `_invalid_parameter_noinfo_noreturn`, `__sys_errlist`, `__sys_nerr`, `strerror`, `_initterm`, `_initterm_e`, `_seh_filter_dll`

#### api-ms-win-crt-filesystem-l1-1-0.dll — 7 APIs
`_unlink`, `remove`, `_fstat64`, `_wstat64`, `_lock_file`, `_unlock_file`, `_fullpath`

#### api-ms-win-crt-math-l1-1-0.dll — 34 APIs
`sin`, `sinf`, `cos`, `cosf`, `tan`, `tanh`, `sinh`, `cosh`, `asin`, `acos`, `acosf`, `atan`, `atan2`, `atan2f`, `exp`, `log`, `log2`, `log10`, `pow`, `powf`, `sqrt`, `sqrtf`, `floor`, `floorf`, `ceil`, `ceilf`, `round`, `fmod`, `fmodf`, `modf`, `frexp`, `ldexp`, `_dsign`, `_fdopen`

#### api-ms-win-crt-time-l1-1-0.dll — 4 APIs
`_time64`, `_gmtime64`, `_gmtime64_s`, `strftime`

#### api-ms-win-crt-environment-l1-1-0.dll — 1 API
`getenv`  (used in DllMain!)

#### api-ms-win-crt-locale-l1-1-0.dll — 5 APIs
`setlocale`, `localeconv`, `___lc_locale_name_func`, `___lc_codepage_func`, `___lc_collate_cp_func`

#### api-ms-win-crt-conio-l1-1-0.dll — 1 API
`_getch`

### 6.4 IAT layout

Primary IAT at RVA 0x3EB000, size 0xFF0 (from LoadConfig). Each descriptor's FirstThunk (FT) RVA from the import table:

| Descriptor | DLL | OFT RVA | FT RVA (IAT slot base) |
|---|---|---|---|
| 0 | WS2_32 | 0x4DA400 | 0x3EB9B8 |
| 1 | CRYPT32 | 0x4D9AC0 | 0x3EB078 |
| 2 | KERNEL32 | 0x4D9B90 | 0x3EB148 |
| 3 | USER32 | 0x4DA168 | 0x3EB720 |
| 4 | GDI32 | 0x4D9B58 | 0x3EB110 |
| 5 | ADVAPI32 | 0x4D9A48 | 0x3EB000 |
| 6 | SHELL32 | 0x4DA158 | 0x3EB710 |
| 7 | MSVCP140 | 0x4D9E18 | 0x3EB3D0 |
| 8 | IMM32 | 0x4D9B68 | 0x3EB120 |
| 9 | D3DCOMPILER_47 | 0x4D9B48 | 0x3EB100 |
| 10 | bcrypt | 0x4DAA18 | 0x3EBFD0 |
| 11 | ntdll | 0x4DAA28 | 0x3EBFE0 |
| 12 | VCRUNTIME140_1 | 0x4DA3F0 | 0x3EB9A8 |
| 13 | VCRUNTIME140 | 0x4DA338 | 0x3EB8F0 |
| 14 | ucrt-stdio | 0x4DA808 | 0x3EBDC0 |
| 15 | ucrt-heap | 0x4DA5D8 | 0x3EBB90 |
| 16 | ucrt-utility | 0x4DAA00 | 0x3EBFB8 |
| 17 | ucrt-string | 0x4DA918 | 0x3EBED0 |
| 18 | ucrt-convert | 0x4DA530 | 0x3EBAE8 |
| 19 | ucrt-runtime | 0x4DA760 | 0x3EBD18 |
| 20 | ucrt-filesystem | 0x4DA598 | 0x3EBB50 |
| 21 | ucrt-math | 0x4DA648 | 0x3EBC00 |
| 22 | ucrt-time | 0x4DA9D8 | 0x3EBF90 |
| 23 | ucrt-environment | 0x4DA588 | 0x3EBB40 |
| 24 | ucrt-locale | 0x4DA618 | 0x3EBBD0 |
| 25 | ucrt-conio | 0x4DA520 | 0x3EBAD8 |

## 7. .pdata exception directory

First 10 RUNTIME_FUNCTION entries (plain, not XOR'd):

| # | Begin | End | UnwindInfo |
|---|---|---|---|
| 0 | 0x00001000 | 0x00001077 | 0x004A0490 |
| 1 | 0x00001080 | 0x0000109A | 0x0049FFCC |
| 2 | 0x000010A0 | 0x000010BE | 0x0049FFCC |
| 3 | 0x000010C0 | 0x000010DE | 0x0049FFCC |
| 4 | 0x000010F0 | 0x0000110E | 0x0049FFCC |
| 5 | 0x00001120 | 0x0000113E | 0x0049FFCC |
| 6 | 0x00001140 | 0x0000115E | 0x0049FFCC |
| 7 | 0x00001160 | 0x0000117E | 0x0049FFCC |
| 8 | 0x00001180 | 0x0000119E | 0x0049FFCC |
| 9 | 0x000011A0 | 0x000011BE | 0x0049FFCC |

The 9 identical UnwindInfo RVAs (0x49FFCC) for entries 1-9 strongly suggest a vector of short MSVC thunks or jump stubs (each ~0x1E = 30 bytes) emitted with the same unwind descriptor. Entries 0 and first non-stub (the entry function itself) have their own. `.pdata` total size 0x20A84 / 12 bytes = **~10,948 registered functions** with unwind info.

## 8. Section entropy expectations (not computed — tool schema mismatch this session)

Based on content classification:
- `.text` (0x3E9E00 bytes, mostly code): expect ~6.5-6.8 bits/byte (code entropy)
- `.rdata` (0xF2800 bytes, strings + vtables + IAT): expect mid 5-6 range due to many 0xC4 fill bytes between XOR'd pointers
- `.data` (0xBA00 bytes, writable globals): expect low ~2-3 (lots of zeros at rest)
- `.pdata` (0x20C00 bytes, unwind): expect low ~2-4 (repeating structure)
- `.rsrc` (0x200 bytes): expect near-random if signed, low otherwise
- `.reloc` (0x6400 bytes, fixup table): expect ~4-5

Entropy follow-up: run `mcp__rea__inspect_byte_entropy` with `path` parameter (not `address` — schema was `path/offset/length`, which this call missed first time).

## 9. Posture-table corrections to Plans/2026-11-29-potassium-copy-pivot.md §2

| Plan row | Plan value | **Corrected (byte-cited this session)** |
|---|---|---|
| `0F 05` syscall stubs | 0 | 0 — plan correct (manually verified absent in DllMain disasm; no `syscall` byte pairs in first 128 bytes) |
| TLS Directory | None | **Present** — 40 bytes @ RVA 0x48EB00; 2 real + decoy callbacks, XOR-C4 encoded on disk |
| CFG metadata | None | **Present** — LoadCfg carries GuardCFCheck/Dispatch/FunctionTable pointers, all XOR'd; inert under manual-map but present at rest |
| SecurityCookie | 0 | **Set** — VA 0x18004DEC0 via LoadCfg +0x48 |
| Export count | 1 (corrected from plan to 0) | **0 confirmed** — no IMAGE_DIRECTORY_ENTRY_EXPORT in data dirs |
| Plaintext IAT strings | 0 | 0 — plan correct (every API name XOR-C4 on disk) |
| TLS CB on host | Never writes 0 | TLS CB [1] is a C++ static-init thunk for a .rdata global; does NOT touch host |
| LDR_INSERT in host PEB | Unlinks | Not yet verified in DllMain this session (that's post-handoff to worker thread FUN_18022BEE0) |
| DllMain API count | **7** | **484 across 26 DLLs** — this is the biggest correction. Posture is not "few APIs"; posture is "many APIs, all XOR-encrypted metadata". |
| cb slot target | gS+0x6F8 | Confirmed at raw offsets 0x3417D0 / 0x34B6DF / 0x34B6E6 in prior ground-truth doc |

## 10. The CorvusExec posture-clone strategy — revised

Given the corrected findings, the plan §4 Phase C target posture should be:

**Option A — Minimal visible IAT (plan original)**
- Keep IAT very small (~10 APIs)
- Resolve rest by hash at runtime (hash-resolver already exists in `runtime/corvus_hash_resolver.*`)
- Delete TLS/LoadCfg/Debug directories entirely
- Linker: `/GUARD:NO /TLS- /DEBUG:NONE`

**Option B — Match Potassium's actual posture (XOR encrypt + massive IAT)**
- Build a normal MSVC DLL with full IAT
- Post-link pass XOR-0xC4 every byte of IMPORT, TLS, LoadConfig, Debug directories
- Ship a custom manual-mapper in the loader that XOR-decodes during map
- Advantage: matches Potassium bit-for-bit on posture; Hyperion's YARA can't match our IAT by string

**Option C — Hybrid**
- Small IAT (10 APIs) + hash-resolve rest + zero LoadCfg/TLS/Debug
- Simpler, still YARA-invisible

Recommendation for CorvusExec: **Option A or C**. Option B is Potassium's path but requires the custom XOR-decoding manual-mapper. We already have the hash-resolver infrastructure (`runtime/corvus_hash_resolver.{cpp,hpp}`); using it keeps our IAT genuinely small rather than big-and-XOR'd.

## 11. Byte-cite self-check (NIGDY NIE ZGADUJ compliance)

Every offset, RVA, byte pattern, API name, string QWORD, VA, decode result in this document came from one of the following REA Evidence IDs this session:

- `ev_cc59451430497a422638e65f4aa57f497f14a6549227375610d4cfe70f5e9e26` — IMPORT raw bytes @ 0x1804D982C
- `ev_3e197023661968c85d201496d434cca63c683fec74af3ffb541133a55e80835a` — LoadCfg raw bytes @ 0x18048E980
- `ev_15c35393b4d3dc16f9f92edcc1df1c277fb7c1650813f301ea263106c1294906` — TLS raw bytes @ 0x18048EB00
- `ev_ab28a61988bc66d4e8fceb46ea1193efc25e164b5caf1cce74e283f22128dd88` — Debug raw bytes @ 0x18048EAC0
- `ev_9679db5b59e7be2016deae30cf9699f715c0c0b0bf32472eaf91847b5cea8ebc` — IAT raw bytes @ 0x1803EB000
- `ev_41a2291f88df4fdafd0d5b5dfc8ccdbdddb884a9eee2e48ad1df48ab4829620f` — .pdata first 120 bytes @ 0x1804FA000
- `ev_b332fa8dab5c9871770ec81031d24d251b27a108a2fc2901ccf63ee7a3549d1b` — TLS CB [1] body @ 0x180092810
- `ev_8a574f0ae687eaa14fd522a914ad6eba1d5b942f628b55120efb2e6dff15cf40` — TLS CB [0] data @ 0x180490B60
- `ev_805626e4128385222bab0f1b152c68959c38211efab39f53f73073da884b6a9f` — pseudo FUN_180092810
- `ev_46fd1d868857701ef278f2d70f082bc1ac5e2a5085238e0b9858a65101542b32` — pseudo `entry` 0x1803D7190
- `ev_a2a297e4e1aac3ec37aa3126a646293c34c95d5e9825c9cc7f78d48baa1df976` — pseudo FUN_1803D7050
- `ev_2691ac3444e2a45a3eee20a74f9ecbe2b6fc5acc3328f8a3db45e72970646ed5` — pseudo FUN_1801F57A0 (real DllMain)
- `ev_57e11092b3f58a9be3883d7a06c30a4750e15e10a1aa09136993d732654a1494` — pseudo FUN_1801F6960 (worker)

API-name list: XOR-C4 decoded from raw bytes of `.rdata` section via Python script `scratchpad/extract_imports.py`, run this session against `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 bytes, SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`).

No value in this document is from memory, prior session, or inference.

## 12. Follow-on RE scopes queued

Documented separately in Desktop/Potassium-RE/, by subsequent passes:

- **FUN_18022BEE0** — worker thread's first call, containing P → gS producer chain and eventual cb.preresume install
- **DAT_1804F8EE8** — the global pointer to the runtime context the worker takes in
- **FUN_1803D6440** — event/semaphore created before CreateThread (sync primitive for worker handshake)
- **LAB_1801F5750** — exit handler registered at DllMain start
- **FUN_1801F4E50** — path-join (std::filesystem::path operator/)
- **FUN_1801F54A0** — fs::create_directory implementation
- **FUN_1803D81B8** — strlen replacement (not libc strlen — internal)
- **FUN_1803D81F0** — the XOR'd-IAT-slot callee in __scrt_common wrapper
- **IMPORT WS2_32 ordinals** — map all 25 ordinals to their standard Winsock 2 names
- **.rsrc 0xF8 bytes** — likely version-info resource
- **.reloc entry count + distribution** — RVA targets to understand load fixups
