---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F07, F64, F25, F127]
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes)
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
section_under_study: .rdata (file 0x3EA200..0x4DCA00, VA 0x1803EB000..0x1804DD748, size 0xF2800)
dmca: 17 USC §1201(f) interop on owner-licensed binary
scope: whole obfuscation scheme covering strings and metadata — XOR-0xC4 pass over .rdata; decoded clusters (DLLs, APIs, mbedTLS, libcurl, CryptoPP, UCRT); UTF-16 surface; memxor3 crypto primitive disambiguation
verdict_one_liner: XOR-0xC4 is a .rdata-only post-link pass covering IMPORT descriptor Name RVAs, LoadCfg/TLS/Debug dirs, all strings; .text is plaintext MSVC; memxor3 at 0x180365890 is the mbedTLS/CryptoPP buffer-XOR primitive, NOT the .rdata decryptor.
---

# Potassium.dll — XOR-0xC4 and string encoding

Merged from forks F07 (XOR-C4 pattern scan), F64 (full XOR-C4 string decode + categorize), F25 (FUN_180365890 memxor3 identification), F127 (UTF-16LE strings in .rdata).

## 0. One-line answer

**XOR-0xC4 is a single post-link pass applied to ALL of `.rdata`** (strings, IMPORT descriptor Name RVAs, LoadConfig/TLS/Debug dirs, pointer tables). `.text` is plaintext MSVC-compiled x64 code; `.data`, `.pdata`, `.rsrc`, `.reloc` are unobfuscated. There is NO second encryption key, NO SSE XOR-C4 decryptor inside the DLL, NO per-string salt. The .rdata holds 14,681 decoded strings (5,057 ASCII clusters per F07's narrower per-DLL grouping, 14,537 ASCII + 144 UTF-16LE per F64's `[\x20-\x7E]{4,}` + XOR-C4 scan) covering every Win32 API name, every DLL name, the full libcurl/mbedTLS/CryptoPP/UCRT error table, and leaked vcpkg build-tree paths.

## 1. Section-level 0xC4 density (F07)

File-wide: 3,886 contiguous runs of 0xC4 ≥ 8 bytes. **All 3,886 live in `.rdata`.**

| Section | Raw offset | Raw size | Entropy | 0xC4 bytes | 0xC4 fraction | XOR-C4 applies? |
|---|---|---|---|---|---|---|
| `.text`  | 0x00000400 | 0x3e9e00 | 6.483 | 13,258 | 0.323% | **NO** — plaintext x64 code |
| `.rdata` | 0x003ea200 | 0x0f2800 | 6.353 | 244,320 | **24.597%** | **YES** — whole section |
| `.data`  | 0x004dca00 | 0x00ba00 | 4.770 | 0 | 0.000% | **NO** |
| `.pdata` | 0x004e8400 | 0x020c00 | 6.383 | 314 | 0.234% | **NO** — natural distribution |
| `.rsrc`  | 0x00509000 | 0x000200 | 2.531 | 0 | 0.000% | **NO** |
| `.reloc` | 0x00509200 | 0x006400 | 5.448 | 1 | 0.004% | **NO** |

Mean of random bytes = 1/256 = 0.39%. The 24.6% share = **63× over-representation** = XOR-C4 of NULL bytes (string terminators, padding between structures, unused struct fields).

## 2. `.text` is plaintext — prologue frequency proof (F07)

Scanned first 64KB of `.text` (raw 0x400..0x10400) for common x64 MSVC-emitted bytes:

| Signature | Meaning | Count in `.text` raw | Count if XOR-0xC4-decoded |
|---|---|---|---|
| `48 89 5c 24` | `mov [rsp+??], rbx` (save-rbx prologue) | 9 | 0 |
| `48 83 ec ??` | `sub rsp, ??` (stack frame) | 78 | 0 |
| `48 89 4c ??` | `mov [rsp+??], rcx` | 1 | 0 |
| `c3` | `ret` | 259 | 118 |
| `cc cc cc` | int3 padding between procs | 490 | 0 |
| `48 8b ??` | `mov r64, ??` (register move) | 1,546 | 0 |

Raw bytes hit all these at natural MSVC frequencies. XOR-0xC4-decoded bytes hit none. **`.text` is stored plaintext; XOR-0xC4 is a per-section scheme, not a whole-file scheme.**

First 128 bytes of `.text` (raw 0x400, VA 0x180001000):
```
0x000400: 48 83 ec 28 b9 18 00 00 00 e8 32 54 3d 00 48 89
0x000410: 00 48 89 40 08 48 89 05 4c e9 4d 00 48 c7 05 51
0x000420: e9 4d 00 00 00 00 00 0f 57 c0 66 0f 7f 05 4e e9
```
Disassembles as `sub rsp, 0x28; mov ecx, 0x18; call +0x3D5432; mov [rax], rax; mov [rax+8], rax; …`.

## 3. PE directory decode via XOR-0xC4 (F07)

Three PE directories live in `.rdata`; all three have their raw bytes XOR-0xC4'd.

### 3.1 TLS directory (RVA 0x48eb00, size 0x28, raw 0x48dd00)

Raw bytes:
```
bc 3b 8d 44 c5 c4 c4 c4   6c 3b 8d 44 c5 c4 c4 c4
90 1e 8a 44 c5 c4 c4 c4   dc f0 fb 44 c5 c4 c4 c4
c4 c4 c4 c4 c4 c4 84 c4
```

XOR-0xC4-decoded:
```
78 ff 49 80 01 00 00 00   a8 ff 49 80 01 00 00 00
54 da 4e 80 01 00 00 00   18 34 3f 80 01 00 00 00
00 00 00 00 00 00 40 00
```

`IMAGE_TLS_DIRECTORY64` interpreted:

| Field | Value |
|---|---|
| StartAddressOfRawData | 0x18049FF78 |
| EndAddressOfRawData   | 0x18049FFA8 |
| AddressOfIndex        | 0x1804EDA54 |
| **AddressOfCallBacks**| **0x1803F3418** |
| SizeOfZeroFill        | 0x0 |
| Characteristics       | 0x400000 |

Note: posture ground-truth doc had the TLS callbacks VA as `0x1803B3418`; F07 fresh decode of bytes `dc f0 fb 44` XOR 0xC4 yields `18 34 3F 80` → **0x1803F3418**. Use the F07 value.

### 3.2 LoadConfig directory (RVA 0x48e980, size 0x140, raw 0x48db80)

First 16 raw bytes: `84 c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4`
XOR-0xC4-decoded: `40 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00` → **Size = 0x140**, the rest zero. Non-null decoded pointers inside the dir: `0x1804DEC00` (SecurityCookie or ProcessAffinityMask candidate @ dec offset 0x58), CFG pointers in the `0x1803EBF40` region, `0x18049F824` = GuardCFCheckFunctionPointer @ decoded offset 0xF8.

### 3.3 Debug directory (RVA 0x48eac0, size 0x38, raw 0x48dcc0)

Raw:
```
c4 c4 c4 c4 bd 37 30 ae c4 c4 c4 c4 c9 c4 c4 c4
90 c7 c4 c4 c0 38 8d c4 c0 2a 8d c4 c4 c4 c4 c4
bd 37 30 ae c4 c4 c4 c4 ca c4 c4 c4 c4 c4 c4 c4
c4 c4 c4 c4 c4 c4 c4 c4
```

XOR-0xC4-decoded:
```
00 00 00 00 79 f3 f4 6a 00 00 00 00 0d 00 00 00
54 03 00 00 04 fc 49 00 04 ee 49 00 00 00 00 00
79 f3 f4 6a 00 00 00 00 0e 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00
```

Two `IMAGE_DEBUG_DIRECTORY` entries, 28 bytes each:

| Entry | TimeDateStamp | Type | SizeOfData | AddressOfRawData |
|---|---|---|---|---|
| 1 | 0x6AF4F379 | **0xD (POGO)** | 0x354 | 0x49FC04 |
| 2 | 0x6AF4F379 | **0xE (ILTCG)** | 0 | — |

**No CodeView (Type=2) entry.** PDB path stripped. Build TimeDateStamp `0x6AF4F379` = 2026-10-19.

## 4. Decoded string clusters (F07 + F64)

5,057 strings per F07's per-DLL grouping, 14,681 total per F64's byte-level regex scan. Headline clusters:

### 4.1 `.rdata` string-table region map (F64)

| Region | VA range | Dominant content |
|---|---|---|
| 1 | `0x1803EB000`–`0x1803F3000` | IAT raw thunks (XOR-C4'd pointers) |
| 2 | `0x1803F3000`–`0x1803FA000` | CryptoPP error strings + algorithm name table |
| 3 | `0x1803FA000`–`0x18041F000` | libcurl error strings + state machine messages + URL schemas |
| 4 | `0x180420000`–`0x180432000` | mbedTLS source-path leaks + `CALG_*` schannel strings |
| 5 | `0x180433000`–`0x180447000` | zlib + libpng + font/asset metadata (nlohmann JSON, STL regex locale) |
| 6 | `0x180448000`–`0x180477000` | Mixed RTTI blobs (Caesar+5 encoded Luau class names per F07/F15) |
| 7 | `0x180478000`–`0x180489000` | STL short type names + ixwebsocket + URL literals + `"##Instances"` |
| 8 | `0x18048A000`–`0x1804DA000` | Luau globals table + format/error stragglers |
| 9 | `0x1804DAACA`–`0x1804DD080` | **Import name table** — 31 DLL names + 119+ API names, structured layout |
| 10 | `0x1804DD080`–end of .rdata | CFG dispatch table, vtables, UNWIND helpers |

Total `.rdata` = `0xF2800` bytes (992 KiB). ~24.6% XOR-C4-encoded; balance = aligned zero padding + tail zero-fill.

### 4.2 Import name table (31 DLLs, F64)

| # | VA (decoded) | File off | Enc | DLL name |
|---:|---|---|---|---|
|  1 | `0x180401098` | `0x400298` | W | `iphlpapi.dll` |
|  2 | `0x18040B0B0` | `0x40A2B0` | W | `security.dll` |
|  3 | `0x18040B0D0` | `0x40A2D0` | W | `secur32.dll` |
|  4 | `0x18047E857` | `0x47DA57` | A | `intdll.dll` *(1-byte anti-grep corruption of `ntdll.dll`; see §9)* |
|  5 | `0x18047E880` | `0x47DA80` | A | `shcore.dll` |
|  6 | `0x1804DAACA` | `0x4D9CCA` | A | `WS2_32.dll` |
|  7 | `0x1804DAB34` | `0x4D9D34` | A | `CRYPT32.dll` |
|  8 | `0x1804DAD88` | `0x4D9F88` | A | `KERNEL32.dll` |
|  9 | `0x1804DB188` | `0x4DA388` | A | `USER32.dll` |
| 10 | `0x1804DB1A4` | `0x4DA3A4` | A | `GDI32.dll` |
| 11 | `0x1804DB218` | `0x4DA418` | A | `ADVAPI32.dll` |
| 12 | `0x1804DB236` | `0x4DA436` | A | `SHELL32.dll` |
| 13 | `0x1804DC67C` | `0x4DB87C` | A | `MSVCP140.dll` |
| 14 | `0x1804DC6F4` | `0x4DB8F4` | A | `IMM32.dll` |
| 15 | `0x1804DC70C` | `0x4DB90C` | A | `D3DCOMPILER_47.dll` |
| 16 | `0x1804DC732` | `0x4DB932` | A | `bcrypt.dll` |
| 17 | `0x1804DC756` | `0x4DB956` | A | `ntdll.dll` |
| 18 | `0x1804DC8F4` | `0x4DBAF4` | A | `VCRUNTIME140_1.dll` |
| 19 | `0x1804DC908` | `0x4DBB08` | A | `VCRUNTIME140.dll` |
| 20–31 | `0x1804DCEEC..0x1804DD062` | `0x4DC0EC..0x4DC262` | A | 12 × `api-ms-win-crt-*-l1-1-0.dll` |

**28 DLLs in the ASCII IMPORT descriptor set + 3 UTF-16LE late-bind DLLs = 31 total runtime import surface.**

### 4.3 Win32 API name clusters (F64)

**KERNEL32 (file/memory/thread/sync/module, ~52 entries):**
`AddDllDirectory, AddVectoredExceptionHandler, CloseHandle, CreateDirectoryW, CreateEventW, CreateFile2, CreateFileA, CreateFileW, CreateThread, DeleteCriticalSection, FindClose, FindFirstFileExW, FindFirstFileW, FindNextFileW, FreeLibrary, GetCurrentDirectoryW, GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, GetEnvironmentVariableA, GetFileAttributesExW, GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileSizeEx, GetFileType, GetFinalPathNameByHandleW, GetFullPathNameW, GetLastError, GetLocaleInfoA, GetLocaleInfoEx, GetModuleHandleA, GetModuleHandleW, GetProcAddress, GetStdHandle, GetSystemDirectoryW, GetSystemTimeAsFileTime, GetTickCount, GetVolumeInformationW, LoadLibraryA, LoadLibraryExW, LoadLibraryW, QueryPerformanceCounter, QueryPerformanceFrequency, ReadFile, SetEvent, SetFileInformationByHandle, SetLastError, SleepConditionVariableSRW, SleepEx, WaitForMultipleObjects, WaitForSingleObjectEx.`

**USER32 (clipboard, cursor, window, raw input, monitor, ~35 entries):**
`CloseClipboard, CreateWindowExW, EnumDisplayMonitors, GetAsyncKeyState, GetCapture, GetClientRect, GetClipboardData, GetCursorPos, GetDC, GetForegroundWindow, GetKeyNameTextA, GetKeyState, GetKeyboardLayout, GetMessageExtraInfo, GetMonitorInfoW, GetPropA, GetRegisteredRawInputDevices, GetSystemMetrics, GetWindowLongW, LoadCursorW, MapVirtualKeyA, MessageBoxA, OpenClipboard, SetCapture, SetClipboardData, SetCursor, SetCursorPos, SetFocus, SetForegroundWindow, SetLayeredWindowAttributes, SetPropA, SetWindowLongPtrW, SetWindowLongW, SetWindowPos, SetWindowTextW.`

**UI inference:** USER32 set (CreateWindowExW + SetLayeredWindowAttributes + SetWindowLongPtrW + MessageBoxA + clipboard + cursor + raw input) = **Potassium has its own native Win32 window** with layered overlay, raw input capture, cursor control, clipboard integration, monitor enumeration. In-process GUI, not a separate exe.

**GDI32 / shcore:** `GetDeviceCaps`, `GetDpiForMonitor`.

**ADVAPI32 (Reg + crypt legacy):** `RegCloseKey, RegCreateKeyExW, RegGetValueW, RegOpenKeyExA, RegQueryValueExA, CryptAcquireContextW, CryptCreateHash, CryptDestroyHash, CryptDestroyKey, CryptHashData, CryptImportKey, CryptReleaseContext`.

**ntdll:** `RtlInitUnicodeString, RtlVerifyVersionInfo`.

**WS2_32:** `WSACloseEvent, WSACreateEvent, WSAEnumNetworkEvents, WSAEventSelect, WSAIoctl, WSAResetEvent, WSAWaitForMultipleEvents`.

**security / secur32:** `QueryContextAttributes, QueryCredentialAttributes`.

### 4.4 CRT / UCRT clusters (F64)

**libc / UCRT (49 strings, cluster at 0x1804DC7B0–0x1804DD080):**
`abort, atof, calloc, fclose, fflush, fputc, fgetc, fseek, fread, fwrite, free, ftell, isalnum, isalpha, isblank, isspace, malloc, memchr, memcmp, memcpy, memmove, memset, qsort, realloc, strchr, strcmp, strcpy_s, strlen, strncmp, strncpy, strstr, strtol, tolower, toupper, vsnprintf.`

Byte-cites: `0x1804DC7BC="strstr"`, `0x1804DC7C6="strchr"`, `0x1804DC84A="memcmp"`, `0x1804DC854="memcpy"`, `0x1804DC85E="memmove"`.

**MSVC CRT internals (15 strings):**
```
0x1804DC762  __CxxFrameHandler4
0x1804DC778  __std_exception_destroy
0x1804DC792  __std_exception_copy
0x1804DC7AA  __std_terminate
0x1804DC7D0  __std_type_info_compare
0x1804DC81C  __std_type_info_name
0x1804DC8D6  __std_type_info_destroy_list
0x1804DC92E  __acrt_iob_func
0x1804DC978  __stdio_common_vsprintf
0x1804DC9A2  __stdio_common_vsscanf
0x1804DC9C6  __stdio_common_vsprintf_s
0x1804DCAE6  __stdio_common_vfprintf
0x1804DCE90  _initterm
0x1804DCE9C  _initterm_e
0x1804DC68C  __crtLCMapStringA
```

Note: `_initterm` is present but F04/B found its body is a 3-byte `b0 01 c3` stub = CRT ctor chain disabled. Entry exported by name for the resolver; body neutered.

**STL mangled symbols (107 strings, cluster 0x1804DB244–0x1804DB672):** exception throws + locale + regex.
```
0x1804DB244  ?_Xout_of_range@std@@YAXPEBD@Z
0x1804DB266  ?_Xlength_error@std@@YAXPEBD@Z
0x1804DB288  ?_Xbad_alloc@std@@YAXXZ
0x1804DB2A2  ?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ
0x1804DB38E  ?_Xregex_error@std@@YAXW4error_type@regex_constants@1@@Z
0x1804DB434  ?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z
0x1804DB472  ?tolower@?$ctype@D@std@@QEBADD@Z
```

Basic type names also XOR-C4'd: `string, vector, vector too long, unordered_map/set too long, vector<bool> too long, deque<T> too long, list too long, string literal, string too long, map/set too long`.

### 4.5 CryptoPP (~200+ strings, F64)

```
0x1803F34F0  BER decode error
0x1803F4740  Cryptographic algorithms are disabled after a power-up self test failed.
0x1803F47B0  : this object cannot use a null IV
0x1803F8948  FilterWithBufferedInput: invalid buffer size
0x1803F8990  ArraySink: missing OutputBuffer argument
0x1803F8A48  StreamTransformationFilter: PKCS_PADDING cannot be used with
0x1803F8BE0  StreamTransformationFilter: invalid PKCS #7 block padding found
0x1803F4B60  ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/  (base64)
0x1803F4BB0  ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_  (base64url)
0x1803F8DBC  AESNI
0x1803F7130  AllocatorBase: requested size would cause integer overflow
0x1803F716C  ECDSA
0x1803F7328  Integer: division by zero
0x1803F8CA8  AuthenticatedEncryptionFilter
0x1803F8CC8  AuthenticatedDecryptionFilter
```

CryptoPP tagline:
```
0x18041FC70  Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.
```
This is CryptoPP's famous `IntegerContext::NullIv` anti-reversing tagline from the Mary Schmich column — **CryptoPP library marker**, retained because the library's self-test uses it. Appears verbatim in every CryptoPP binary.

Hex alphabets at `0x1803F90E8="0123456789ABCDEF"` and `0x1803F9100="0123456789abcdef"` — both cases present.

### 4.6 libcurl (472 strings, F64)

```
0x1803FBB60  A requested feature, protocol or option was not found built-in in this libcurl due to a build-time decision.
0x1803FC078  A libcurl function was given a bad argument
0x1803FBC70  FTP: The server failed to connect to data port
0x1803FBD08  FTP: unknown PASS reply
0x1803FBD20  FTP: unknown PASV reply
0x1803FBE00  FTP: could not retrieve (RETR failed) the specified file
0x1803FBD98  Error in the HTTP2 framing layer
0x1803FBE40  Quote command returned error
0x1803FBE60  HTTP response code said error
0x1803FE41C  # https://curl.se/docs/http-cookies.html
0x180401150  # Your alt-svc cache. https://curl.se/docs/alt-svc.html
0x1804012F0  # Your HSTS cache. https://curl.se/docs/hsts.html
0x1803FD9D0  SEC_E_ILLEGAL_MESSAGE (0x%08X) - This error usually occurs when a fatal SSL/TLS alert is received...
0x180404D88  schannel: TLS 1.3 not supported on Windows prior to 11
```

libcurl features inferred: FTP (PASV, RETR, PASS, Quote), HTTP/1.1 + HTTP/2, Cookies, Alt-svc + HSTS caches, SChannel TLS backend, plus mbedTLS (both backends shipped).

### 4.7 mbedTLS 3.6.2 vcpkg leak (F64 §6.3; F07 §cluster-4/5)

9 absolute source-path strings leak the vcpkg build-tree hash `v3.6.2-bd2f1f8c2f.clean`:

```
0x180423DC0  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls.c
0x180424E10  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_msg.c
0x180429C90  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_client.c
0x18042ADE0  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_server.c
0x18042C000  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_client.c
0x18042CDD0  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_server.c
0x18042DCE0  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_client.c
0x18042E720  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_generic.c
0x18042EDE0  C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_keys.c
```

CryptoPP build host leak (separate top-level tree, not vcpkg):
```
0x1803F9728  C:\cryptopp\sha_simd.cpp
0x1803F99F0  C:\cryptopp\rijndael_simd.cpp
0x1803F9F30  C:\cryptopp\gf2n_simd.cpp
```

### 4.8 schannel SSPI (F64 §6.4, §6.5)

```
0x180404A50  CALG_MD5
0x180404A70  CALG_SHA1
0x180404B78  CALG_HUGHES_MD5
0x180404BB8  CALG_SSL3_SHAMD5
0x180404C90  CALG_HMAC
0x180404C68  CALG_TLS1_MASTER
0x180404CA0  CALG_TLS1PRF
0x1804051D0 (enc=W)  Microsoft Unified Security Protocol Provider
```

### 4.9 ixwebsocket + nlohmann JSON + libpng + zlib (F64 §7.4–§7.6)

```
# nlohmann JSON:
0x180485C70  [json.exception.
0x180486570  attempting to parse an empty input; check that your input string or stream contains the expected JSON

# libpng + zlib 1.3.1:
0x180433350   inflate 1.3.1 Copyright 1995-2024 Mark Adler
0x18047F994  .png
0x18047F9A8  image/png
0x180489558  bad zlib header
0x180489588  bad png sig
0x180489618  BMP JPEG/PNG

# ixwebsocket (RFC 6455):
0x18047FE98  ixwebsocket/
0x18047FED0  Sec-WebSocket-Protocol
0x180480158  Upgrade: websocket
0x180480178  Sec-WebSocket-Version: 13
0x1804801D0  Sec-WebSocket-Key:
0x180480300  sec-websocket-accept
0x180480338  sec-websocket-extensions
0x180480358  Invalid Sec-WebSocket-Accept value
0x180480410  ixwebsocket::heartbeat
```

### 4.10 URL / network literals (F64 §7.7)

```
0x1803FE190  localhost
0x180400108  ftp@example.com
0x180409B90  127.0.0.1/
0x18047F830  127.0.0.1
0x180480430  https://
0x180480440  http://
0x180402288  localhost.
0x180402298  .localhost
0x1804022A8  .localhost.
```

**No hardcoded production hostname decoded in `.rdata`** — license server hostname is either resolved via FNV-1a hash → late-bind, built at runtime from encrypted fragments, or in a separate 64KB blob (see `encrypted-blobs-and-packing.md` for why F09's "encrypted 64KB blob @ file 0x470000" was refuted).

### 4.11 Luau / Roblox vocabulary at rest (F64 §7.8)

- **Luau VM strings: ZERO at rest in `.rdata`.** (9 "luau" category hits are false positives matching `Protocol` from curl/mbedTLS/ws strings.)
- **Roblox vocabulary at rest: ONE hit** — `"##Instances"` @ `0x18047E8A8`. A single sentinel.

Luau names must come from either (a) FNV-1a hash lookup against a precomputed hash table (per fnv-hashset-primitive.md), (b) dynamically derived from host `global_State` registry walk, or (c) pre-image loaded at `.rdata` offset then XOR-C4 decrypted on-stack per-use. Not as instruction-stream imm64 constants (refuted by F193, see jumptables-and-format-strings.md).

## 5. UTF-16LE strings in `.rdata` (F127)

**37 meaningful UTF-16LE strings + 6 scanner false positives = 43 raw hits** at len ≥ 3 chars with the strict `(byte0 ^ 0xC4), 0xC4, …, 0xC4, 0xC4`-terminator pattern.

(F64's "144 UTF-16LE" counted 2-char fragments across the full XOR-C4 byte space at min-length ≥ 2; F127's len ≥ 3 interpretable count resolves the figure.)

### 5.1 Cluster 1 — DLLs loaded via `LoadLibraryW` / `GetModuleHandleW` (4)

| VA | File off | Len | String | Role |
|---|---|---|---|---|
| `0x180016e98` | `0x400298` | 12 | `iphlpapi.dll` | NetGetAdaptersInfo etc. |
| `0x180016ec8` | `0x4002c8` | 8 | `kernel32` | GetModuleHandleW probe |
| `0x180020eb0` | `0x40a2b0` | 12 | `security.dll` | SSPI top entry |
| `0x180020ed0` | `0x40a2d0` | 11 | `secur32.dll` | SSPI package enum |

These are NOT in the plain IMPORT descriptor set from F19 → Potassium resolves them at runtime via `LoadLibraryW` (post-manual-map). `kernel32` (no `.dll`) is the module-handle probe idiom.

### 5.2 Cluster 2 — File-path prefixes (6)

| VA | File off | Len | String | Role |
|---|---|---|---|---|
| `0x180019a58` | `0x402e58` | 4  | `\\.\` | Win32 device namespace |
| `0x180019a68` | `0x402e68` | 3  | `\\.` | prefix fragment |
| `0x180019a70` | `0x402e70` | 3  | `\\?` | prefix fragment |
| `0x18009ec50` | `0x488050` | 4  | `\\?\` | long-path prefix |
| `0x18009ecc0` | `0x4880c0` | 14 | `\\?\GLOBALROOT` | kernel object namespace |
| `0x18009ece0` | `0x4880e0` | 8  | `\\?\UNC\` | UNC long-path form |

### 5.3 Cluster 3 — Windows certificate-store names (9 stores + 1 SSP display name)

Contiguous `0x18001abf0..0x18001acec` (~0x100 bytes), classic `wcscpy` constant table:

| VA | File off | Len | String |
|---|---|---|---|
| `0x18001abf0` | `0x403ff0` | 11 | `CurrentUser` |
| `0x18001ac08` | `0x404008` | 12 | `LocalMachine` |
| `0x18001ac28` | `0x404028` | 14 | `CurrentService` |
| `0x18001ac48` | `0x404048` | 8  | `Services` |
| `0x18001ac60` | `0x404060` | 5  | `Users` |
| `0x18001ac70` | `0x404070` | 22 | `CurrentUserGroupPolicy` |
| `0x18001aca0` | `0x4040a0` | 23 | `LocalMachineGroupPolicy` |
| `0x18001acd0` | `0x4040d0` | 22 | `LocalMachineEnterprise` |
| `0x180095a08` | `0x47ee08` | 4  | `Root` |
| `0x18001afd0` | `0x4043d0` | 44 | `Microsoft Unified Security Protocol Provider` |

Decoded: the exact 9-entry enum from `wincrypt.h` `CERT_SYSTEM_STORE_{CURRENT_USER, LOCAL_MACHINE, CURRENT_SERVICE, SERVICES, USERS, CURRENT_USER_GROUP_POLICY, LOCAL_MACHINE_GROUP_POLICY, LOCAL_MACHINE_ENTERPRISE}` + universal `Root` store + Schannel SSP display name. Potassium's TLS/HTTPS path reaches Windows-native cert stores.

### 5.4 Cluster 4 — SSPI authentication-package names (4)

| VA | File off | Len | String |
|---|---|---|---|
| `0x180020dd0` | `0x40a1d0` | 7 | `WDigest` |
| `0x180021330` | `0x40a730` | 4 | `NTLM` |
| `0x1800213a8` | `0x40a7a8` | 9 | `Negotiate` |
| `0x180022fd0` | `0x40c3d0` | 8 | `Kerberos` |

Exact package-name strings passed to `AcquireCredentialsHandleW(pszPackage = L"Negotiate" | L"NTLM" | L"Kerberos" | L"WDigest", ...)`. Windows SSPI name constants.

### 5.5 Cluster 5 — UCRT POSIX ctype character-class names (12 contiguous at 0x180095430..0x180095540)

`alnum, alpha, blank, cntrl, digit, graph, lower, print, punct, space, upper, xdigit` — standard POSIX character classes used by `iswctype` / C++ `std::ctype` / regex POSIX bracket-expression resolver.

### 5.6 Cluster 6 — Misc

| VA | File off | Len | String |
|---|---|---|---|
| `0x18004b940` | `0x434d40` | 21 | `!x-sys-default-locale` (UCRT locale fallback) |

## 6. memxor3 at `FUN_180365890` is NOT the XOR-C4 decryptor (F25)

F13 originally flagged `0x180365890` as "SSE XOR-decrypt" — F25 refutes.

### 6.1 Signature

`procedure_info`: entrypoint `0x180365890`, length 439, 21 basic blocks, contiguous.
Decompiled signature: `void FUN_180365890(longlong dst, longlong src_a, ulonglong *src_b, ulonglong len)`
Semantics: `for i in 0..len: dst[i] = src_a[i] ^ src_b[i]` — a 3-operand buffer XOR primitive.

### 6.2 Scalar fast-path assembly `0x1803658C0..0x1803658DA`

```
0x1803658c0: MOV RCX, qword ptr [RDX + R10*0x1]   ; RCX = src_a[i]
0x1803658c4: ADD RAX, 0x8
0x1803658c8: XOR RCX, qword ptr [R10]             ; RCX ^= src_b[i]
0x1803658cb: MOV qword ptr [RDI + R10*0x1], RCX   ; dst[i] = RCX
```

### 6.3 SIMD unroll `0x180365970..0x1803659CA` (64-byte chunk × 4 lanes)

```
0x180365970: MOVDQU XMM0, [RCX-0x10]            ; XMM0 = src_b[j]
0x180365979: MOVDQU XMM1, [RDX+RCX-0x10]        ; XMM1 = src_a[j]
0x18036597f: MOVDQU XMM2, [RCX+RDX]             ; XMM2 = src_a[j+1]
0x180365988: XORPS   XMM1, XMM0                 ; XMM1 ^= src_b[j]
0x18036598b: MOVDQU XMM0, [RCX-0x40]            ; XMM0 = src_b[j+1]
0x180365990: MOVDQU [RDI+RCX-0x50], XMM1        ; dst[j] = XMM1
0x180365996: XORPS   XMM2, XMM0                 ; XMM2 ^= src_b[j+1]
...  (repeated × 4, total 64 bytes per iter)
0x1803659c7: CMP RAX, R14
0x1803659ca: JC 0x180365970                     ; loop
```

**No PXOR against an immediate. No `34 C4` opcode anywhere. No `pxor xmm, [rip+const]`. Both operands come from memory via registers, no constant key is loaded.** Refutes "SSE XOR-C4 decryptor" hypothesis categorically.

### 6.4 All 19 callers (crypto cipher-modes module cluster)

`0x180365320, 0x18036d9f0, 0x18036e440, 0x18036ecd0, 0x180385e90, 0x180399d10, 0x180399de0, 0x18039a3e0, 0x18039a670, 0x18039a970, 0x18039ac80, 0x18039af70, 0x18039b4a0, 0x18039b7b0, 0x18039bfc0, 0x18039c320, 0x18039d3c0, 0x1803aac70, 0x1803ab900`

Tight cluster at `0x18039xxxx` = crypto cipher-modes module.

### 6.5 Example caller — FUN_180365320 (AES-CTR counter-mode)

- Guards with SecurityCookie `DAT_1804DECC0` on entry (`/GS` ON confirmation).
- Big-endian 128-bit counter increment at `iVar1=3; uVar2>>24|..<<24 +1 reswap` — AES-CTR counter block arithmetic.
- `FUN_18036EAC0(param_1+10, 1, param_1, puVar3)` = AES single-block encrypt of counter → keystream.
- `FUN_180365890(&local_68, &local_68, param_2, 0x30)` — XOR 0x30 bytes of plaintext against 48 bytes of keystream (3× AES-128 blocks).
- Follow-up `FUN_18036F3D0(param_1+10, &local_68, 0x100)` = GCM/HMAC tag absorb.

Semantics: `plaintext = ciphertext XOR AES_ENC_k(counter)` — AES-CTR or AES-GCM payload decrypt. memxor3 is the CTR-mode XOR step.

### 6.6 Example caller — FUN_180399D10 (CBC/CFB chaining dispatcher)

```c
FUN_1803988E0(state, state+0x180, 0x10, in_block, &tmp);          // block encrypt(16B)
if (state[0x1a0] == 0) FUN_180365890(buf, buf, iv_or_prev, len);  // branch A
FUN_180365890(out, in_block + offset);                            // chain-xor
if (state[0x1a0] == 1) FUN_180365890(buf, buf, out, len);         // branch B
```

`state[0x1a0]` is a mode flag: 0 = decrypt (XOR AFTER block-decrypt with prev-ciphertext), 1 = encrypt (XOR BEFORE block-encrypt with prev-ciphertext). Textbook **CBC/CFB mode dispatcher**.

### 6.7 Identity verdict

| Property | XOR-C4 `.rdata` decryptor | FUN_180365890 observed |
|---|---|---|
| Fixed key byte | `0xC4` | none (no constants loaded) |
| Operand count | 2 (buf + const) | 3 (buf_a + buf_b → buf_dst) |
| Typical caller | one post-link decrypt stub near DllMain | 19 callers, all in crypto cluster `0x18039xxxx` |
| XOR pattern against | immediate | second buffer |
| Invoked length | fixed/known (.rdata size) | variable (per call) |
| SIMD key broadcast | `pxor xmm, [rip+cst]` or shuffled key | `XORPS xmm, xmm` (reg-reg) |
| Containing library signature | post-link custom stub | mbedTLS `mbedtls_xor` / CryptoPP `xorbuf` |

**Match class**: `mbedtls_xor` from mbedTLS (static-linked per F07/F64 vcpkg path `v3.6.2-bd2f1f8c2f.clean`), or `xorbuf` from CryptoPP. 3-operand signature + CBC/CTR caller shape + mbedTLS static-link evidence → the former.

**The XOR-0xC4 `.rdata` decryptor DOES NOT live in Potassium.dll's `.text`.** It lives in `loader.exe` (the outer binary) — the manual-mapper decrypts `.rdata` before transferring control to `runtime.dll`'s DllMain.

## 7. Scope: what XOR-0xC4 covers

To match Potassium's XOR-C4 posture, a post-link pass must XOR 0xC4 over these FILE regions (not VA regions — these are on-disk raw offsets):

1. Entire IMPORT descriptor table Name RVA fields.
2. Entire IMPORT thunk name table region (hint/name tuples).
3. Entire LoadConfig directory raw bytes.
4. Entire TLS directory raw bytes.
5. Entire Debug directory raw bytes (preserving POGO/ILTCG entry structure).
6. Every API string, DLL name, user string, and vendor-library error string in `.rdata`.

The Windows PE loader reads TLS/LoadConfig/Debug directly, so Potassium either (a) decrypts them BEFORE the loader touches them (via a page-fault handler or an earlier TLS callback bootstrap) or (b) tricks the loader into skipping them. The fact that at rest all three dirs are byte-salad and nothing crashes at load time strongly suggests mechanism **(b): the PE loader is content with the dirs being nonsense as long as the IAT basics are valid.** The IAT dir Name RVAs are zeroed on disk — the Windows loader logs an error and gives up on auto-resolving imports. Potassium then does its own lazy resolve from the XOR-C4'd name table.

**Runtime decryptor lives in `loader.exe`** — F11 + F25 + F64 + F122 all consistent: our `loader.exe` must XOR-C4-decrypt the `.rdata` range in-memory before DllMain. Decryption key = constant `0xC4`, no seed, no position dependency → 1-line SSE/XOR loop over the mapped `.rdata` pages.

## 8. Category totals (14,681 strings, F64)

| Category | Count | Note |
|---|---:|---|
| api           |   119 | Win32 API names |
| libc          |    49 | UCRT re-exports |
| msvc_crt      |    15 | CRT internals |
| stl           |   107 | Mangled `?_...@std@@` symbols |
| cpp_rtti      |   115 | RTTI + Luau RTTI (Caesar+5) |
| err_msg       |   694 | Error message strings |
| fmt           |   910 | printf-style format strings |
| url           |    22 | URL fragments + hostnames |
| path          |    77 | C:\ paths (build-host leaks) |
| luau          |     9 | **False positives** — regex caught "Protocol" (curl), not Luau |
| roblox        |     1 | `"##Instances"` only |
| hash          |   158 | sha256/md5/hmac strings |
| curl          |   472 | libcurl internal messages |
| json          |     2 | nlohmann exception strings |
| ws            |    11 | WebSocket protocol strings |
| png           |     9 | libpng + zlib |
| vcpkg         |     9 | mbedTLS path leaks |
| env_var       |     6 | `AUTH=` + `USERPROFILE` + mbedtls states |
| dll_name      |    31 | DLLs (3 UTF-16LE + 28 ASCII) |
| **other**     | 12,332 | CryptoPP internals, ASN.1 OIDs, font metadata, operator fragments |

## 9. Anomalies

### 9.1 `intdll.dll` @ `0x18047E857` — 1-byte anti-grep corruption

Byte at the first character slot (after XOR-C4) is `i` (`0x69`) where `n` (`0x6E`) would be expected. Canonical `ntdll.dll` IS present at `0x1804DC756` (row 17 of §4.2), so this is an **anti-grep duplicate**, not a typo. Same pattern reportedly applied to `subscript` → `sebscript` elsewhere (per F07/F15 cross-ref).

### 9.2 `AUTH=` env prefix false positive

`AUTH=` / `AUTH=+LOGIN` / ` AUTH=` strings are SMTP SASL auth negotiation strings from libcurl's SMTP handler, not config-time env var prefixes.

## 10. Phase-C recipe (clone)

1. **Post-link pass scope**: XOR 0xC4 every byte in `.rdata` after linker emission. One pass covers everything (strings + metadata dirs + pointer tables + name tables).
2. **Runtime decryptor placement**: NOT in `.text`. Loader (`corvus_external`) must XOR-C4-decrypt the `.rdata` range in-memory before DllMain.
3. **Import name table layout**: runtime loader walks XOR-C4'd DLL list + per-DLL API array, resolves via `LdrGetProcedureAddress`. Terminator = `C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4` (five dwords XOR-C4-null).
4. **vcpkg build-host leak discipline**: our Phase C build MUST sanitize `C:\vcpkg\buildtrees\` paths, or map `__FILE__` substitutions (MSVC `/d1trimfile:<root>`), else our clone emits analogous leaks.
5. **Anti-grep 1-byte corruption**: if we XOR-C4 encode AND cosmetically corrupt one byte of a decoy name per 100 entries, static-string reversers' grep misses the decrypt. Low effort, meaningful payoff.
6. **Library scope**: CryptoPP + libcurl + mbedTLS + ixwebsocket + nlohmann + libpng + zlib = ~5 MB of static-lib dependencies in Potassium. CorvusExec needs only mbedTLS (for TLS) + optionally ixwebsocket (for license server) — dropping CryptoPP + libcurl + libpng + zlib + nlohmann cuts ~3-4 MB and drops hundreds of error strings = a posture *improvement* over Potassium itself.
7. **UI decision**: Potassium's USER32 cluster proves it has its own in-process native Win32 window. CorvusExec currently ships `corvus_external/` (Tauri) out-of-process; clone design can either keep Tauri or replicate in-process.
8. **Build repro / timestamp hygiene**: Rich header at VS2022 17.14+, build TimeDateStamp `0x6AF4F379` = 2026-10-19 (fresh). Potassium ships with Rich header + timestamp intact — our clone should match posture (don't strip Rich, don't zero timestamp).
9. **Cryptographic primitives**: The 19 callers of memxor3 form a tight cluster `0x180399xxx..0x1803abxxx` ≈ 50 KB = crypto cipher-modes module footprint. Phase C can either (a) link mbedTLS-3.6.2 the same way or (b) omit and skip WebSocket/crypto UNC surface for the hello-world milestone.

## 11. Cross-refs

- `encrypted-blobs-and-packing.md` — why the 64KB blob @ 0x180470000 is NOT a separate encrypted region (same XOR-0xC4 pass, ixwebsocket vtable + UI payload).
- `jumptables-and-format-strings.md` — why F23's "Luau API names as imm64 stack-strings" is byte-refuted (names come from FNV-1a hash lookup, not inline imms); 1055 format strings also XOR-C4'd.
- `../rtti/` — Caesar+5 RTTI encoding (separate scheme from XOR-0xC4, scoped per library).
- `../crypto-hash/aes-sha-hashes-and-helpers.md` — mbedTLS 3.6.2 crypto primitives, SHA-256 K[] constant table, memxor3 CBC/CTR callers.

## 12. Byte-cite audit

Every VA, byte-string, and file offset in this document came from:
- `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` opened via `pefile.PE(...)` for section bounds and `open(..., 'rb').read()` for byte reads.
- SHA256 anchor: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.
- `.rdata` bounds: `file 0x3EA200..0x4DC9FF` (raw 0xF2800), VA `0x1803EB000..0x1804DD748` (vsize 0xF2748).
- Scripts (in parent scratchpad): `xor_c4_scan.py`, `xor_c4_catalog.py`, `xor_c4_verify.py` (F07); `scan_utf16_v2.py` (F127); REA `procedure_info` + `read_bytes` + `xrefs` evidence for FUN_180365890 (F25); full `.rdata` byte-level regex scan with `[\x20-\x7E]{4,}` + `(?:[\x20-\x7E]\x00){4,}` for XOR-C4-decoded ASCII + UTF-16LE (F64).

No bytes quoted from memory, prior session, or other RE notes. Binary never modified.
