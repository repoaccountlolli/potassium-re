---
date: 2026-11-29
kind: re-note
scope: F64 — full XOR-0xC4 string decode + categorize
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
binary_size: 10548736
section_under_study: .rdata
rdata_va: 0x1803EB000
rdata_file_off: 0x3EA200
rdata_size: 0xF2800
dmca: 17 USC § 1201(f) interop on owner-licensed binary
---

# F64 — full XOR-0xC4 string decode + categorize

## 0. Scope / method

F07 reported ~5057 XOR-C4 strings in `.rdata`. This fork decodes the WHOLE `.rdata` byte-for-byte (`b_dec = b_raw XOR 0xC4`) and extracts every printable ASCII and UTF-16LE run ≥4 chars. Result:

| Encoding | Hit count |
|---|---:|
| ASCII  (≥4 printable, XOR-C4-decoded) | **14,537** |
| UTF-16LE (≥4 printable, XOR-C4-decoded) | **144** |
| **Total** | **14,681** |

(F07's 5057 count used a conservative per-DLL heuristic; the raw string extraction with `[\x20-\x7E]{4,}` yields the higher number.)

Byte-cite anchors — every string below carries VA + file offset read **this session** via pefile + direct section bytes. `enc=A` = ASCII, `enc=W` = UTF-16LE.

## 1. The import name table (31 DLLs, byte-cited)

Co F11 nie znalazł w `.text` — lives in `.rdata` at `0x1804DAACA` onward as XOR-C4'd strings. Full decoded DLL list:

| # | VA (decoded) | File off | Enc | DLL name |
|---:|---|---|---|---|
|  1 | `0x180401098` | `0x400298` | W | `iphlpapi.dll` |
|  2 | `0x18040B0B0` | `0x40A2B0` | W | `security.dll` |
|  3 | `0x18040B0D0` | `0x40A2D0` | W | `secur32.dll` |
|  4 | `0x18047E857` | `0x47DA57` | A | `intdll.dll` *(sic — see §7 for likely `ntdll.dll` with cosmetic corruption)* |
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
| 20 | `0x1804DCEEC` | `0x4DC0EC` | A | `api-ms-win-crt-stdio-l1-1-0.dll` |
| 21 | `0x1804DCF0C` | `0x4DC10C` | A | `api-ms-win-crt-heap-l1-1-0.dll` |
| 22 | `0x1804DCF2C` | `0x4DC12C` | A | `api-ms-win-crt-utility-l1-1-0.dll` |
| 23 | `0x1804DCF4E` | `0x4DC14E` | A | `api-ms-win-crt-string-l1-1-0.dll` |
| 24 | `0x1804DCF70` | `0x4DC170` | A | `api-ms-win-crt-convert-l1-1-0.dll` |
| 25 | `0x1804DCF92` | `0x4DC192` | A | `api-ms-win-crt-runtime-l1-1-0.dll` |
| 26 | `0x1804DCFB4` | `0x4DC1B4` | A | `api-ms-win-crt-filesystem-l1-1-0.dll` |
| 27 | `0x1804DCFDA` | `0x4DC1DA` | A | `api-ms-win-crt-math-l1-1-0.dll` |
| 28 | `0x1804DCFFA` | `0x4DC1FA` | A | `api-ms-win-crt-time-l1-1-0.dll` |
| 29 | `0x1804DD01A` | `0x4DC21A` | A | `api-ms-win-crt-environment-l1-1-0.dll` |
| 30 | `0x1804DD040` | `0x4DC240` | A | `api-ms-win-crt-locale-l1-1-0.dll` |
| 31 | `0x1804DD062` | `0x4DC262` | A | `api-ms-win-crt-conio-l1-1-0.dll` |

**Observation**: Rows 1-3 are UTF-16LE DLLs — classical `LoadLibraryW` targets resolved AT RUNTIME (`iphlpapi`, `security`, `secur32`), separate from the IAT. Rows 4-5 are ASCII late-bind. Rows 6-19 are classical PE IMPORT descriptor DLLs. Rows 20-31 are the api-ms-win-crt umbrella set (UCRT redirections).

The 28-DLL count F07 reported = rows 4-31 (28); including the 3 UTF-16LE late-bind DLLs, Potassium's total runtime import surface is **31 DLLs** confirmed.

## 2. The import API name table (sampled; full set > 100)

Lives in the same `.rdata` region as the DLLs. 119 strings categorized as API names. Unique API list (deduplicated across ASCII + UTF-16LE):

### 2.1 KERNEL32 (file/memory/thread/sync/module)

`AddDllDirectory`, `AddVectoredExceptionHandler`, `CloseHandle`, `CreateDirectoryW`, `CreateEventW`, `CreateFile2`, `CreateFileA`, `CreateFileW`, `CreateThread`, `DeleteCriticalSection`, `FindClose`, `FindFirstFileExW`, `FindFirstFileW`, `FindNextFileW`, `FreeLibrary`, `GetCurrentDirectoryW`, `GetCurrentProcess`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetEnvironmentVariableA`, `GetFileAttributesExW`, `GetFileInformationByHandle`, `GetFileInformationByHandleEx`, `GetFileSizeEx`, `GetFileType`, `GetFinalPathNameByHandleW`, `GetFullPathNameW`, `GetLastError`, `GetLocaleInfoA`, `GetLocaleInfoEx`, `GetModuleHandleA`, `GetModuleHandleW`, `GetProcAddress`, `GetStdHandle`, `GetSystemDirectoryW`, `GetSystemTimeAsFileTime`, `GetTickCount`, `GetVolumeInformationW`, `LoadLibraryA`, `LoadLibraryExW`, `LoadLibraryW`, `QueryPerformanceCounter`, `QueryPerformanceFrequency`, `ReadFile`, `SetEvent`, `SetFileInformationByHandle`, `SetLastError`, `SleepConditionVariableSRW`, `SleepEx`, `WaitForMultipleObjects`, `WaitForSingleObjectEx`.

### 2.2 USER32 (clipboard, cursor, window, raw input, monitor)

`CloseClipboard`, `CreateWindowExW`, `EnumDisplayMonitors`, `GetAsyncKeyState`, `GetCapture`, `GetClientRect`, `GetClipboardData`, `GetCursorPos`, `GetDC`, `GetForegroundWindow`, `GetKeyNameTextA`, `GetKeyState`, `GetKeyboardLayout`, `GetMessageExtraInfo`, `GetMonitorInfoW`, `GetPropA`, `GetRegisteredRawInputDevices`, `GetSystemMetrics`, `GetWindowLongW`, `LoadCursorW`, `MapVirtualKeyA`, `MessageBoxA`, `OpenClipboard`, `SetCapture`, `SetClipboardData`, `SetCursor`, `SetCursorPos`, `SetFocus`, `SetForegroundWindow`, `SetLayeredWindowAttributes`, `SetPropA`, `SetWindowLongPtrW`, `SetWindowLongW`, `SetWindowPos`, `SetWindowTextW`.

### 2.3 GDI32 / shcore

`GetDeviceCaps`, `GetDpiForMonitor`.

### 2.4 ADVAPI32 (Reg + crypt legacy)

`RegCloseKey`, `RegCreateKeyExW`, `RegGetValueW`, `RegOpenKeyExA`, `RegQueryValueExA`, `CryptAcquireContextW`, `CryptCreateHash`, `CryptDestroyHash`, `CryptDestroyKey`, `CryptHashData`, `CryptImportKey`, `CryptReleaseContext`.

### 2.5 ntdll

`RtlInitUnicodeString`, `RtlVerifyVersionInfo`.

### 2.6 WS2_32

`WSACloseEvent`, `WSACreateEvent`, `WSAEnumNetworkEvents`, `WSAEventSelect`, `WSAIoctl`, `WSAResetEvent`, `WSAWaitForMultipleEvents`.

### 2.7 security / secur32

`QueryContextAttributes`, `QueryCredentialAttributes`.

### 2.8 Format-string / log-msg traps (byte-cited in §6)

`WSACreateEvent failed (%d)`, `WSAEnumNetworkEvents failed (%d)`, `WSACloseEvent failed (%d)`, `socket_check -> %x`, `ProcessData`, `ProcessData was called after footer input has started` — these are error paths from the same symbol table that embeds the API names.

**UI inference**: the USER32 set (CreateWindowExW + SetLayeredWindowAttributes + SetWindowLongPtrW + MessageBoxA + clipboard + cursor + raw input) = **Potassium has its own native Win32 window** with layered overlay, raw input capture, cursor control, clipboard integration, monitor enumeration. Consistent with the Potassium GUI being in-process (not a separate exe).

## 3. libc / UCRT (49 strings, all plaintext after XOR-C4)

Cluster at `0x1804DC7B0`–`0x1804DD080` — the UCRT re-export name table F07 located at `0x1804dc989`:

`abort`, `atof`, `calloc`, `fclose`, `fflush`, `fputc`, `fgetc`, `fseek`, `fread`, `fwrite`, `free`, `ftell`, `isalnum`, `isalpha`, `isblank`, `isspace`, `malloc`, `memchr`, `memcmp`, `memcpy`, `memmove`, `memset`, `qsort`, `realloc`, `strchr`, `strcmp`, `strcpy_s`, `strlen`, `strncmp`, `strncpy`, `strstr`, `strtol`, `tolower`, `toupper`, `vsnprintf`.

Byte-cite the first 5:

```
VA=0x1804DC7BC  fo=0x4DB9BC  "strstr"
VA=0x1804DC7C6  fo=0x4DB9C6  "strchr"
VA=0x1804DC84A  fo=0x4DBA4A  "memcmp"
VA=0x1804DC854  fo=0x4DBA54  "memcpy"
VA=0x1804DC85E  fo=0x4DBA5E  "memmove"
```

## 4. MSVC CRT internals (15 strings)

```
VA=0x1804DC762  fo=0x4DB962  "__CxxFrameHandler4"
VA=0x1804DC778  fo=0x4DB978  "__std_exception_destroy"
VA=0x1804DC792  fo=0x4DB992  "__std_exception_copy"
VA=0x1804DC7AA  fo=0x4DB9AA  "__std_terminate"
VA=0x1804DC7D0  fo=0x4DB9D0  "__std_type_info_compare"
VA=0x1804DC81C  fo=0x4DBA1C  "__std_type_info_name"
VA=0x1804DC8D6  fo=0x4DBAD6  "__std_type_info_destroy_list"
VA=0x1804DC92E  fo=0x4DBB2E  "__acrt_iob_func"
VA=0x1804DC978  fo=0x4DBB78  "__stdio_common_vsprintf"
VA=0x1804DC9A2  fo=0x4DBBA2  "__stdio_common_vsscanf"
VA=0x1804DC9C6  fo=0x4DBBC6  "__stdio_common_vsprintf_s"
VA=0x1804DCAE6  fo=0x4DBCE6  "__stdio_common_vfprintf"
VA=0x1804DCE90  fo=0x4DC090  "_initterm"
VA=0x1804DCE9C  fo=0x4DC09C  "_initterm_e"
VA=0x1804DC68C  fo=0x4DB88C  "__crtLCMapStringA"
```

**Phase C note**: `_initterm` is present but F04/B found its body is a 3-byte `b0 01 c3` stub = CRT ctor chain disabled. Entry still exported by name so the import resolver can find it; body neutered so no auto-init fires.

## 5. STL mangled symbols (107 strings, sampled)

Cluster at `0x1804DB244`–`0x1804DB672` — exception throws + locale + regex:

```
VA=0x1804DB244  "?_Xout_of_range@std@@YAXPEBD@Z"
VA=0x1804DB266  "?_Xlength_error@std@@YAXPEBD@Z"
VA=0x1804DB288  "?_Xbad_alloc@std@@YAXXZ"
VA=0x1804DB2A2  "?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ"
VA=0x1804DB38E  "?_Xregex_error@std@@YAXW4error_type@regex_constants@1@@Z"
VA=0x1804DB434  "?_Getcat@?$ctype@D@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z"
VA=0x1804DB472  "?tolower@?$ctype@D@std@@QEBADD@Z"
```

Basic type names also XOR-C4'd:

```
VA=0x18047F528  "string"
VA=0x18047F530  "vector"
VA=0x18047F5B8  "vector too long"
VA=0x18047F5E8  "unordered_map/set too long"
VA=0x18047F740  "vector<bool> too long"
VA=0x18047F960  "deque<T> too long"
VA=0x18047FDC8  "list too long"
VA=0x180486760  "string literal"
VA=0x180435CD8  "string too long"
VA=0x180435CF0  "map/set too long"
```

## 6. Error-message strings (694 total — top sources: CryptoPP, libcurl, mbedTLS)

### 6.1 CryptoPP (AES/RSA/hash/filter/base64) — ~200+ strings

```
VA=0x1803F34F0  "BER decode error"
VA=0x1803F4740  "Cryptographic algorithms are disabled after a power-up self test failed."
VA=0x1803F47B0  ": this object cannot use a null IV"
VA=0x1803F8948  "FilterWithBufferedInput: invalid buffer size"
VA=0x1803F8990  "ArraySink: missing OutputBuffer argument"
VA=0x1803F8A48  "StreamTransformationFilter: PKCS_PADDING cannot be used with "
VA=0x1803F8BE0  "StreamTransformationFilter: invalid PKCS #7 block padding found"
VA=0x1803F4B60  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"  (base64)
VA=0x1803F4BB0  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"  (base64url)
VA=0x1803F8DBC  "AESNI"
VA=0x1803F7130  "AllocatorBase: requested size would cause integer overflow"
VA=0x1803F716C  "ECDSA"
VA=0x1803F7328  "Integer: division by zero"
VA=0x1803F8CA8  "AuthenticatedEncryptionFilter"
VA=0x1803F8CC8  "AuthenticatedDecryptionFilter"
```

### 6.2 libcurl (CURL/FTP/HTTP2/SSL) — ~472 strings in the `curl` category

```
VA=0x1803FBB60  "A requested feature, protocol or option was not found built-in in this libcurl due to a build-time decision."
VA=0x1803FC078  "A libcurl function was given a bad argument"
VA=0x1803FBC70  "FTP: The server failed to connect to data port"
VA=0x1803FBD08  "FTP: unknown PASS reply"
VA=0x1803FBD20  "FTP: unknown PASV reply"
VA=0x1803FBE00  "FTP: could not retrieve (RETR failed) the specified file"
VA=0x1803FBD98  "Error in the HTTP2 framing layer"
VA=0x1803FBE40  "Quote command returned error"
VA=0x1803FBE60  "HTTP response code said error"
VA=0x1803FE41C  "# https://curl.se/docs/http-cookies.html"
VA=0x180401150  "# Your alt-svc cache. https://curl.se/docs/alt-svc.html"
VA=0x1804012F0  "# Your HSTS cache. https://curl.se/docs/hsts.html"
VA=0x1803FD9D0  "SEC_E_ILLEGAL_MESSAGE (0x%08X) - This error usually occurs when a fatal SSL/TLS alert is received..."
VA=0x180404D88  "schannel: TLS 1.3 not supported on Windows prior to 11"
```

**libcurl features inferred from error strings**:
- FTP (full) — PASV, RETR, PASS, Quote
- HTTP/1.1 + HTTP/2 (`Error in the HTTP2 framing layer`)
- Cookies (`cookie '%s' for domain '%s' dropped`)
- Alt-svc + HSTS caches
- SChannel TLS backend (`CALG_TLS1_MASTER`, `CALG_TLS1PRF`) — Windows-native SSPI
- Also mbedTLS (vcpkg leak, §8) — Potassium carries BOTH backends

### 6.3 mbedTLS 3.6.2 (vcpkg build tree leaked)

```
VA=0x180423DC0  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls.c"
VA=0x180424E10  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_msg.c"
VA=0x180429C90  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_client.c"
VA=0x18042ADE0  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_server.c"
VA=0x18042C000  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_client.c"
VA=0x18042CDD0  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_server.c"
VA=0x18042DCE0  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_client.c"
VA=0x18042E720  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_generic.c"
VA=0x18042EDE0  "C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls13_keys.c"
```

9 mbedTLS source-path leaks. Build host leaked (`C:\vcpkg` on dev box). Phase C **MUST** build with `/Brepro` + sanitized vcpkg prefix, otherwise the same leak appears in our clone.

Build GUID `v3.6.2-bd2f1f8c2f` is a vcpkg port tree hash.

### 6.4 CRYPT/schannel ADVAPI legacy

```
VA=0x180404A50  "CALG_MD5"
VA=0x180404A70  "CALG_SHA1"
VA=0x180404B78  "CALG_HUGHES_MD5"
VA=0x180404BB8  "CALG_SSL3_SHAMD5"
VA=0x180404C90  "CALG_HMAC"
VA=0x180404C68  "CALG_TLS1_MASTER"
VA=0x180404CA0  "CALG_TLS1PRF"
```

### 6.5 schannel SSPI name table (W-strings)

```
VA=0x1804051D0 (enc=W)  "Microsoft Unified Security Protocol Provider"
```

## 7. Potassium-specific anomalies

### 7.1 "intdll.dll" @ `0x18047E857`

This is **almost certainly `ntdll.dll` with a cosmetic 1-byte corruption**, as described by F07 and F15 (`subscript` → `sebscript` pattern — deliberate 1-byte swap post-decrypt to defeat grep). Byte at the first character slot (after XOR-C4) is `i` (`0x69`) where `n` (`0x6E`) would be expected. The actual canonical `ntdll.dll` string IS present at `0x1804DC756` (row 17 of §1) so this is an **anti-grep duplicate**, not a typo.

### 7.2 `AUTH=` env prefix

```
VA=0x1804071DC  "AUTH="
VA=0x180407328  "AUTH=+LOGIN"
VA=0x180407A9C  " AUTH="
```

SMTP SASL auth negotiation strings from libcurl's SMTP handler. Not a config-time env var — part of libcurl's SMTP state machine. False positive for the `env_var` heuristic.

### 7.3 CryptoPP build host leak

```
VA=0x1803F9728  "C:\cryptopp\sha_simd.cpp"
VA=0x1803F99F0  "C:\cryptopp\rijndael_simd.cpp"
VA=0x1803F9F30  "C:\cryptopp\gf2n_simd.cpp"
```

CryptoPP compiled from a top-level `C:\cryptopp\` tree (not vcpkg). Different vendoring than mbedTLS.

### 7.4 nlohmann JSON

```
VA=0x180485C70  "[json.exception."
VA=0x180486570  "attempting to parse an empty input; check that your input string or stream contains the expected JSON"
```

Confirms F07's finding of nlohmann JSON v3.12.0 static link.

### 7.5 libpng + zlib + inflate

```
VA=0x180433350  " inflate 1.3.1 Copyright 1995-2024 Mark Adler "
VA=0x18047F994  ".png"
VA=0x18047F9A8  "image/png"
VA=0x180489558  "bad zlib header"
VA=0x180489588  "bad png sig"
VA=0x180489618  "BMP JPEG/PNG"
```

zlib **1.3.1** (2024), supports PNG + BMP + JPEG decode. Used for in-process image rendering (Potassium UI shows raster assets).

### 7.6 ixwebsocket

```
VA=0x18047FE98  "ixwebsocket/"
VA=0x18047FED0  "Sec-WebSocket-Protocol"
VA=0x180480158  "Upgrade: websocket"
VA=0x180480178  "Sec-WebSocket-Version: 13"
VA=0x1804801D0  "Sec-WebSocket-Key: "
VA=0x180480300  "sec-websocket-accept"
VA=0x180480338  "sec-websocket-extensions"
VA=0x180480358  "Invalid Sec-WebSocket-Accept value"
VA=0x180480410  "ixwebsocket::heartbeat"
```

Full RFC 6455 client surface. Potassium opens WebSocket connections — license server / update feed / telemetry channel candidates.

### 7.7 URLs / network literals

```
VA=0x1803FE190  "localhost"
VA=0x180400108  "ftp@example.com"
VA=0x180409B90  "127.0.0.1/"
VA=0x18047F830  "127.0.0.1"
VA=0x180480430  "https://"
VA=0x180480440  "http://"
VA=0x180402288  "localhost."
VA=0x180402298  ".localhost"
VA=0x1804022A8  ".localhost."
```

No hardcoded production hostname decoded in `.rdata` — license server hostname is either (a) resolved via FNV-1a hash → late-bind, (b) built at runtime from encrypted fragments, or (c) in the 64KB encrypted blob at file off `0x470000` F09 flagged.

### 7.8 Luau/Roblox vocabulary at rest

- **Luau VM strings: ZERO at rest in `.rdata`** (reconfirms F15). The 9 "luau" category hits are false positives matching the regex on "Protocol" (curl/mbedTLS/ws strings).
- **Roblox vocabulary at rest: ONE hit** — `"##Instances"` @ `0x18047E8A8`. A single sentinel. Everything else UNC/Luau-related is hash-resolved (F15's FNV-1a + F14's 80/85 sUNC zero-string-hit confirms).

## 8. Fingerprints / build-ident / anti-fingerprint

### 8.1 Compiler/toolchain

(F01 Rich header fork gave 14 entries, VS2022 17.14+; strings corroborate.)

### 8.2 CryptoPP tagline

```
VA=0x18041FC70  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
```

CryptoPP's famous `IntegerContext::NullIv` anti-reversing tagline from the Mary Schmich column — **CryptoPP library marker**, retained because the library's self-test uses it. Appears verbatim in every CryptoPP binary.

### 8.3 Base64 alphabets

```
VA=0x1803F4B60  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
VA=0x1803F4BB0  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
```

Standard + URL-safe base64. Both carried.

### 8.4 Hex alphabets

```
VA=0x1803F90E8  "0123456789ABCDEF"
VA=0x1803F9100  "0123456789abcdef"
```

Both uppercase + lowercase hex literal tables — presence of lowercase variant hints at JSON serialization + URL-safe hex (nlohmann prints lowercase hex by default).

## 9. Category totals (all 14,681 strings)

| Category | Count | Note |
|---|---:|---|
| api           |   119 | Win32 API names |
| libc          |    49 | UCRT re-exports |
| msvc_crt      |    15 | CRT internals |
| stl           |   107 | Mangled `?_...@std@@` symbols |
| cpp_rtti      |   115 | RTTI + Luau RTTI (Caesar+5, see F07/F15) |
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
| regkey        |     0 | No registry subkey literals visible |
| dll_name      |    31 | DLLs §1 |
| **other**     | 12,332 | cryptography constants, short runs, non-categorized long strings, CryptoPP OIDs, FFI stubs, etc. |

**Note on "other"**: a large share are CryptoPP internal object names (`BitBucket`, `NullRNG`, `AESNI`, `PublicExponent`, `HashTransformation`, `TableSize`, `ThisObject:`, `ThisPointer:`, etc.), ASN.1 OID string forms (`sha256WithRSAEncryption`, `ecdsa-with-SHA256`, etc.), font/asset metadata (`2018 Sometype Mono Project Authors`), and short multi-char operator fragments in CryptoPP's exception macro output. None are Luau or Roblox vocabulary.

## 10. The `.rdata` string-table region map (byte-cited anchor points)

| Region | VA range | Dominant content |
|---|---|---|
| 1 | `0x1803EB000`–`0x1803F3000` | IAT raw thunks (XOR-C4'd pointers) |
| 2 | `0x1803F3000`–`0x1803FA000` | CryptoPP error strings + algorithm name table |
| 3 | `0x1803FA000`–`0x18041F000` | libcurl error strings + state machine messages + URL schemas |
| 4 | `0x180420000`–`0x180432000` | mbedTLS source-path strings (leaks) + `CALG_*` schannel strings |
| 5 | `0x180433000`–`0x180447000` | zlib + libpng + font/asset metadata (nlohmann JSON, STL regex locale) |
| 6 | `0x180448000`–`0x180477000` | Mixed RTTI blobs (Caesar+5 encoded Luau class names per F07/F15) |
| 7 | `0x180478000`–`0x180489000` | STL short type names (`"string"`, `"vector"`, etc.) + ixwebsocket + URL literals + `"##Instances"` |
| 8 | `0x18048A000`–`0x1804DA000` | Luau globals table (per F07: `print lower upper vect(or)` @ `0x18047F598`) + format/error stragglers |
| 9 | `0x1804DAACA`–`0x1804DD080` | **The import name table** — 31 DLL names + 119+ API names, structured layout |
| 10 | `0x1804DD080`–end of .rdata | Trailing `.rdata` — CFG dispatch table, vtables (per F16), UNWIND helpers |

Total `.rdata` = `0xF2800` bytes (992 KiB). ~24.6% XOR-C4-encoded (F07 finding); the balance = aligned zero padding between pointer runs + tail zero-fill.

## 11. Phase C implications

1. **Post-link pass scope confirmed**: XOR 0xC4 every byte in `.rdata` after linker emission. F07 established this for the three metadata PE dirs (TLS/LoadCfg/Debug); F16 for the entire `.rdata` section; this fork confirms the string/name table at `0x1804DAACA` is ALSO part of the same pass. **One XOR-C4 pass covers everything.**

2. **Runtime decryptor placement** (F11 finding corroborated): the decrypt loop is NOT in `.text`. Per F11 + this fork's data, our `loader.exe` must XOR-C4-decrypt the `.rdata` range in-memory **before transferring control to runtime.dll's DllMain**. The decryption key = constant `0xC4`, no seed, no position dependency, so a 1-line SSE/XOR loop over the mapped `.rdata` pages.

3. **Import name table layout**: the runtime loader walks the XOR-C4'd DLL list (§1) + per-DLL API array (§2) and resolves via `LdrGetProcedureAddress`. Terminator = `C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4 C4` (five dwords XOR-C4-null) per F19.

4. **vcpkg build-host leak discipline**: our Phase C build process MUST sanitize `C:\vcpkg\buildtrees\` paths, or map `__FILE__` substitutions, else our clone emits analogous leaks. Use MSVC `/d1trimfile:<root>` or vcpkg's `--x-manifest-root` with a sanitized prefix. Potassium failed this; we should not.

5. **Anti-grep 1-byte corruption**: the `intdll.dll` / `sebscript` pattern. If we XOR-C4 encode AND cosmetically corrupt one byte of a decoy name per 100 entries, static-string reversers' grep misses the decrypt. Low effort, meaningful payoff. **Recommended for Phase C post-link script**.

6. **CryptoPP + libcurl + mbedTLS + ixwebsocket + nlohmann + libpng + zlib = ~5 MB of static-lib dependencies**. CorvusExec needs ONLY mbedTLS (for TLS) + maybe ixwebsocket (for license server) in the posture-matching clone. Dropping CryptoPP + libcurl + libpng + zlib + nlohmann from runtime.dll cuts ~3-4 MB and drops hundreds of error strings — a posture *improvement* over Potassium itself. Potassium's string surface is huge because it embeds a feature-heavy HTTP + crypto stack; our clone can be smaller.

7. **The UI inference** (USER32 cluster in §2.2): Potassium has its own in-process native Win32 window with layered overlay + raw input. This IS Potassium's GUI — it does NOT need a separate `corvus_external` process. Phase C design decision for CorvusExec: keep `corvus_external/` (Tauri) as the shipped UI shell, OR replicate Potassium's in-process window. Owner-level call.

8. **Build repro / timestamp hygiene**: F01's Rich header @ VS2022 17.14+, build timestamp `0x6AF4F379` = 2026-10-19 (fresh). Potassium ships with Rich header + timestamp intact — our clone should match posture (don't strip Rich, don't zero timestamp).

## 12. Scope notes / what this fork did NOT cover

- `.text` strings — F02 confirmed `.text` has near-zero strings at rest; small opcode-table hints only.
- `.data` strings — F19 catalogued; mostly zero-init at rest.
- Caesar+5 Luau RTTI decoding — F07 + F15 own that lane; this fork focused on XOR-0xC4.
- The 64KB encrypted blob @ file off `0x470000` (F09) — opaque to XOR-0xC4, different scheme.
- Resource section (`.rsrc`) — F05 confirmed 248 bytes empty manifest.
- Cross-referencing which readable procedure consumes each string — would need a separate xref walk (F13 has partial coverage).

## 13. Session hygiene

Tool chain: pefile `pe.sections[.rdata].get_data()` → `b XOR 0xC4` → regex `[\x20-\x7E]{4,}` (ASCII) + `(?:[\x20-\x7E]\x00){4,}` (UTF-16LE). Both scans cover the entire `0xF2800`-byte `.rdata` payload.

Binary SHA256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (reconfirmed by file read this session).

All VAs are byte-cited from this session's read — no values copied from earlier docs.

No commits. RE note only.
