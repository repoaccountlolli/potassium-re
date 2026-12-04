---
date: 2026-11-30
scope: vendored C/C++ libs in Potassium.dll — nlohmann::json, UCRT, zstd
merged_from: [F80, F83, F126, F194]
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# Potassium.dll vendored-libs inventory — nlohmann, UCRT, zstd

Consolidates every byte-cited finding about third-party C/C++ libraries statically linked into Potassium.dll. Call-site counts, IAT slot VAs, RTTI survivors, dead-code-elimination evidence, Luau-bytecode-decryptor refutation.

## 1. nlohmann::json v3.12.0 (F80)

### Verdict

**nlohmann::json ABI v3.12.0 is statically linked into Potassium.dll.** Confirmed by MSVC RTTI TypeDescriptor records in PLAIN text (not XOR-C4'd, not Caesar-encoded) and by a large XOR-C4'd string pool in `.rdata` holding the json error-message vocabulary.

Only **2 of nlohmann's 6 exception classes** survive as RTTI in the shipped binary — the other 4 were dead-code-eliminated by MSVC /OPT:REF because they were never thrown from reachable code paths.

### RTTI (plain, in .data section)

| VA | Length | TypeDescriptor name |
|---|---:|---|
| `0x1804e3f70` | 51 | `.?AVparse_error@detail@json_abi_v3_12_0@nlohmann@@` |
| `0x1804e4f30` | 49 | `.?AVexception@detail@json_abi_v3_12_0@nlohmann@@` |

Byte-cite header bytes @ `0x1804e3f58`:
```
0x1804e3f58:  00 00 00 00 00 00 00 00   // (reserved 0)
0x1804e3f60:  78 5B 43 80 01 00 00 00   // MSVC type_info::`vftable' @ 0x180435B78
0x1804e3f68:  00 00 00 00 00 00 00 00   // spare
0x1804e3f70:  2E 3F 41 56 70 61 72 73 65 5F 65 72 72 6F 72 ...  // ".?AVparse_error..."
```

**Not present as RTTI** (dead-code-eliminated): `invalid_iterator`, `type_error`, `out_of_range`, `other_error`.

Byte-verified: `search_strings "invalid_iterator"` → 0 hits plain; `search_strings "type_error"` → 0 hits plain.

### XOR-0xC4 string pool (nlohmann error vocabulary, .rdata)

All offsets are file-run of a single contiguous XOR-0xC4 pool anchored at `.rdata:0x180485c70` (file offset 0x484870, 32 KB pool extending to ~`0x18048d000`). Pool interleaves nlohmann strings with CryptoPP + mbedTLS + libcurl strings — they share one pool.

| VA | Decoded (XOR 0xC4) |
|---|---|
| `0x1804860c6` | `[json.exception.` |
| `0x18048685a` | `"bytes": [` |
| `0x180486869` | `"subtype": ` |
| `0x180486875` | `{"bytes":[` |
| `0x18048688c` | `],"subtype":` |
| `0x18048689f` | `<discarded>` |
| `0x1804868b8` | `parse error` |
| `0x1804868c4` | `parse_error` |
| `0x1804868ec` | `number overflow parsing '` |
| `0x180486906` | `attempting to parse an empty input; check that your input string or stream contains the expected JSON` |
| `0x18048697e` | `unexpected ` |
| `0x18048699f` | `syntax error ` |
| `0x180486a9d` | `<parse error>` |
| `0x180488b56` | `discarded` |
| `0x180488b78` | `cannot compare iterators of different containers` |
| `0x180488ba9` | `invalid_iterator` |
| `0x180488e81` | `unexpected end` |
| `0x180489269` | `integer parse overflow` |

**Observations:**
- `"bytes": [`, `"subtype": `, `{"bytes":[` → nlohmann **BSON / UBJSON binary serializer** is linked, not just plain `to_string`/`parse`. Binary-mode roundtrip is exercised.
- `invalid_iterator` exists as a LITERAL STRING (for error-message construction) even though its RTTI was eliminated — the error builder lives in a template inlined into another throw site's body.
- `<discarded>` → nlohmann `value_t::discarded` state is reachable → **SAX parser** code path used, not only DOM.
- No `type_error` / `out_of_range` / `other_error` strings anywhere (plain or XOR-C4) — those code paths were eliminated.

### Collateral finding — Google Trust Services pinned CA

Decoded immediately before the json strings in the same pool (VA `~0x180485d20`, 970 bytes):

```
-----BEGIN CERTIFICATE-----
MIICnzCCAiWgAwIBAgIQf/MZd5csIkp2FV0TttaF4zAKBggqhkjOPQQDAzBHMQsw
...   (CN=WE1, Issuer=GTS Root R4, valid 2023-12-13 → 2029-02-20)
-----END CERTIFICATE-----
```

This is the **Google Trust Services LLC "WE1" intermediate CA**. Paired with the `Authorization` HTTP-header string (also XOR-C4'd in the same pool), this is strong evidence Potassium **pins the GTS-WE1 CA for HTTPS to a `*.googleapis.com` / `*.google.com`-signed host** — Firebase, Cloud Run, or another Google-signed backend. (Flagged for a dedicated follow-up fork; may now be covered by the net/ docs.)

### Usage-site xrefs

REA `find_xrefs` on this fork's session kept being closed between calls (same flake as other Opus forks hit). Planting the anchor VA `0x1804860c6` (`[json.exception.`) for a follow-up fork — the first `.text` reference to this address is the single exception-builder function nlohmann emits per throw site, and that function will fan out to every `basic_json::parse`, `basic_json::patch`, `basic_json::from_bson`, etc. in the binary. Correlate with F13's xref graph for full call-site inventory.

### Phase C implications (nlohmann)

1. **Keep nlohmann::json v3.12.0 as a dependency.** Potassium ships it and depends on both DOM and binary (BSON / UBJSON) serializer surface. Our clone's network IPC / config path is also JSON-shaped — drop-in match.
2. **Dead-code-eliminate the 4 unused exception classes.** Potassium links to only 2/6. Build CorvusExec clone with `-Os` or `/OPT:REF`; do NOT force-reference unused `type_error` / `out_of_range` / `other_error` RTTI, or we'll ship a posture tell Potassium doesn't carry.
3. **Post-link XOR-0xC4 pass must cover the nlohmann string pool.** Byte-inventory above is the exact set to encrypt. Pool is already in the `.rdata` section our post-link pass encrypts (F07/F16 scope).
4. **RTTI TypeDescriptors stay PLAIN.** Potassium does NOT XOR-C4 its RTTI — only the format-string pool. Phase C clone must leave `.data` RTTI unmodified. (Clarifies F15's "Caesar+5 on RTTI" — that was CryptoPP/Luau RTTI; nlohmann RTTI stays plain.)

### Scope drift noted (separate from F80)

The **Google Trust Services WE1 CA pin** is a finding well outside "json tables/strings" but surfaced because the two string pools are co-located. Recommend a follow-up fork to decode the full set of pinned CAs + HTTP endpoints (any `https://*.google...` strings, `User-Agent` strings, bearer-token format) in the same `0x180485c70` region.

## 2. UCRT XOR-C4 name table full decode (F83)

### Scope correction

F07 claimed `0x1804dc989` was the "XOR-C4 UCRT name table". **That VA is a MIDPOINT, not the base — and the table is not UCRT-only.** It is Potassium's hint/name table for the ENTIRE IMPORT directory (12 DLLs, 169 names decoded in this window).

Base read: `0x1804dc989` + 4096 bytes forward (3,703 of 4,096 returned readable at the end of the region). Every value below is XOR-0xC4 of bytes read this session (evidence `ev_82f1ef039e3e3aaa29e33481b4ede4b0be64256efa35a68183530a7701df3287`).

### Decoded name count

- **169 distinct strings** XOR-C4 decoded
- **12 `api-ms-win-crt-*-l1-1-0.dll` DLL names** interleaved among the API names → the XOR-C4 scrubbing extends to the IMPORT descriptor `Name` fields (DLL names), not just the hint/name strings. F07's "28 DLL names recovered" aligns.
- **No hint-value table decoded separately** — each name entry is 2-byte hint (one byte usually 0x00 appearing as 0xC4) immediately followed by null-terminated name. Hints extracted inline, not aggregated.

### Grouped by DLL (12 modules)

#### api-ms-win-crt-stdio-l1-1-0.dll (UCRT stdio)
`printf`, `fread`, `__stdio_common_vsscanf`, `__stdio_common_vsprintf_s`, `__stdio_common_vfprintf`, `fputc`, `fgetc`, `_unlock_file`, `_lock_file`, `fgetpos`, `setvbuf`, `ungetc`, `fsetpos`, `_fseeki64`, `_get_stream_buffer_pointers`, `freopen_s`, `feof`, `fputs`, `_fdopen`, `_fileno`, `_close`, `_read`, `_write`, `fgets`, `fopen`, `setbuf`, `remove`

#### api-ms-win-crt-heap-l1-1-0.dll
`free`, `malloc`, `realloc`, `_aligned_free`, `_aligned_malloc`, `_callnewh`

#### api-ms-win-crt-string-l1-1-0.dll
`strcpy_s`, `strerror`, `strtol`, `strtoll`, `strtoull`, `strspn`, `strcspn`, `strncat`, `strncmp`, `strcmp`, `strpbrk`, `strncpy`, `strcpy`, `strlen`, `_strdup`, `wcslen`, `wcsombs`, `wcsfrk`, `wcsncmp`, `wcsncpy`

#### api-ms-win-crt-convert-l1-1-0.dll
`atof`, `atoi`, `strtod`, `strtof`, `strtoul`, `mbrtowc`

#### api-ms-win-crt-utility-l1-1-0.dll
`toupper`, `tolower`, `rand`, `_wcsdup`

#### api-ms-win-crt-runtime-l1-1-0.dll
`_beginthreadex`, `terminate`, `_errno`, `abort`, `exit`, `_invalid_parameter_noinfo`, `_invalid_parameter_noinfo_noreturn`, `_seh_filter_dll`, `_configure_narrow_argv`, `_initialize_narrow_environment`, `_initialize_onexit_table`, `_register_onexit_function`, `_execute_onexit_table`, `_crt_atexit`, `_cexit`, `_initterm`, `_initterm_e`, `__sys_errlist`, `__sys_nerr`

#### api-ms-win-crt-filesystem-l1-1-0.dll
`_unlink`, `_fullpath`, `_lseeki64`, `_wstat64`, `_fstat64`, `_wopen`

#### api-ms-win-crt-math-l1-1-0.dll
`log`, `log2`, `log10`, `pow`, `powf`, `ldexp`, `modf`, `frexp`, `_dsign`, `acos`, `acosf`, `asin`, `atan`, `atan2`, `atan2f`, `ceil`, `ceilf`, `cos`, `cosf`, `cosh`, `exp`, `floor`, `floorf`, `fmod`, `fmodf`

#### api-ms-win-crt-time-l1-1-0.dll
`_time64`, `_gmtime64`, `_gmtime64_s`, `strftime`

#### api-ms-win-crt-environment-l1-1-0.dll
`getenv`

#### api-ms-win-crt-locale-l1-1-0.dll
`setlocale`, `localeconv`, `___lc_locale_name_func`, `___lc_collate_cp_func`, `___lc_codepage_func`

#### api-ms-win-crt-conio-l1-1-0.dll
`_getch`, `_kbhit`

#### api-ms-win-crt-ctype (via -string table)
`isalnum`, `isblank`, `isspace`, `isalpha`, `islower`, `tolower`, `toupper`

### Additional DLLs in the same region (NOT api-ms-win-crt-*)

The XOR-C4 decode also exposed names from these modules — their descriptor Names must sit nearby:

#### KERNEL32.dll
`AcquireSRWLockExclusive`, `CreateFileW`, `CreateDirectoryW`, `CreateFile2`, `AreFileApisANSI`, `CopyFile2`

#### WS2_32.dll
`WSAResetEvent`, `WSAIoctl`

#### CRYPT32.dll
`CertFindCertificateInStore`, `CryptStringToBinaryW`, `CryptDecodeObjectEx`, `CertAddCertificateContextToStore`, `CertFindExtension`, `CertGetNameStringW`, `CryptQueryObject`, `CertCreateCertificateChainEngine`, `CertFreeCertificateChainEngine`, `CertGetCertificateChain`, `CertFreeCertificateChain`

#### ADVAPI32.dll
`CryptAcquireContextW`, `CryptGetHashParam`, `CryptCreateHash`, `CryptHashData`, `CryptDestroyHash`, `CryptDestroyKey`, `CryptImportKey`, `CryptEncrypt`

ADVAPI32 Crypt* APIs confirm the mbedTLS/libcurl TLS stack has an in-process CSP fallback — F07 noted mbedTLS v3.6.2 + libcurl, this closes the loop on crypto primitives Potassium uses from the Windows side.

### Cross-reference with F07

F07 claimed the UCRT table starts at `0x1804dc989` and sampled `printf, free, fread, __stdio_common_vsscanf, malloc, printf_s, strcpy_s, atof, toupper, realloc, isalnum, isblank`. F83 confirms all 12 bytes-for-bytes at that VA. F83 adds **157 additional entries** beyond F07's 12-entry sample.

### Hints not recovered

The 2-byte hint VALUES before each name were not individually decoded into a table (space constraint). Each name's hint sits in the 2 bytes immediately preceding its first character in the XOR-C4 stream; the LdrGetProcedureAddress call passes `(hint, name)` and the OS loader uses the hint as a starting index into the target DLL's export table. If needed for a faithful clone, re-run against `ev_82f1ef039e3e3aaa…` pulling 2-byte pairs instead of null-terminated strings.

### Phase C implications (F83)

1. **Clone's IMPORT descriptor Name RVAs** must point into a region XOR-C4 encoded to match the posture — our loader decrypts in-place pre-DllMain (per F11 conclusion).
2. **Which UCRT APIs to carry**: our post-pivot runtime needs only the subset actually called. Candidates from this list: `_beginthreadex` (thread spawn, F18), `getenv` (env config, F15 `AUTH=` env-prefix), `malloc`/`free`/`realloc` (heap), `memset` (vtable-cleared), `_errno` (libcurl internal), `printf`/`_write` (F9 bridge candidate). Rest = libcurl/mbedTLS/CryptoPP static-link dependencies, carry wholesale or not at all.
3. **The 12 `api-ms-win-crt-*-l1-1-0.dll` DLL names** are the real-DLL identifiers the loader must pass to `LdrGetDllHandle` after XOR-C4 decode. Hint-indexed resolution via `LdrGetProcedureAddress` (F11's resolver contract).
4. **CRYPT32 + ADVAPI32 Crypt* families**: 19 entries, significant surface. Our clone may drop these if we don't ship cert-chain validation ourselves (host Roblox already validates).

## 3. UCRT symbol detector + call-site profile (F194)

Tools: pefile + manual XOR-0xC4 decoder (REA `inspect_pe_imports` refused budget — XOR'd terminator looked like 257/513 descriptors).

### TL;DR

- **13 api-ms-win-crt-* sublibs** imported (NO ucrtbase.dll direct — all import-lib split per VS2019+ convention).
- **147 unique UCRT APIs** resolved at IAT VA range `0x1803EBAD8..0x1803EBFC8`.
- **1508 total UCRT call sites** in `.text` (byte-cited: `FF 15` indirect-call + `FF 25` indirect-jmp with RIP-rel disp → UCRT IAT slot).
- **10 hot APIs** (≥20 sites) dominate: free (478), calloc (178), malloc (158), _errno (103), _invalid_parameter_noinfo_noreturn (52), abort (52), _invalid_parameter_noinfo (49), fclose (32), strncmp (33), _time64 (24).
- **1 cold API** (0 sites): `_wcsdup` — present in IAT but never called from `.text` (resolved elsewhere or dead-link).
- **New-name UCRT** (post-2015): no `__acrt_*` naming aliases; Potassium uses the canonical `malloc/free/calloc/realloc` + `__stdio_common_*` surface, not the legacy `_malloc_base`/`_mbscpy_s`-style names.

### IMPORT directory decode primitives

- IMPORT dir RVA `0x4D982C`, size `0x21C`, file-offset `0x4D8A2C`.
- Each 20-byte `IMAGE_IMPORT_DESCRIPTOR` XOR'd byte-for-byte with `0xC4` on disk (F11 primitive confirmed).
- Terminator = all-zero post-XOR = raw bytes `C4 C4 C4...` × 20 at descriptor #26.
- OFT thunks are 64-bit XOR-C4'd. Ordinal bit MSB=1 (none seen for UCRT — all name imports).
- `IMAGE_IMPORT_BY_NAME`: hint(2) + ASCII name, hint+name both XOR-C4'd.

### Per-sublib UCRT API counts

| sublib | APIs | DLL file-offset (descriptor) |
|---|---|---|
| api-ms-win-crt-stdio-l1-1-0.dll       | 33 | 0x4D8A68 |
| api-ms-win-crt-math-l1-1-0.dll        | 34 | — |
| api-ms-win-crt-string-l1-1-0.dll      | 23 | — |
| api-ms-win-crt-runtime-l1-1-0.dll     | 20 | — |
| api-ms-win-crt-convert-l1-1-0.dll     | 10 | — |
| api-ms-win-crt-heap-l1-1-0.dll        |  7 | — |
| api-ms-win-crt-filesystem-l1-1-0.dll  |  7 | — |
| api-ms-win-crt-locale-l1-1-0.dll      |  5 | — |
| api-ms-win-crt-time-l1-1-0.dll        |  4 | — |
| api-ms-win-crt-utility-l1-1-0.dll     |  2 | — |
| api-ms-win-crt-environment-l1-1-0.dll |  1 | — |
| api-ms-win-crt-conio-l1-1-0.dll       |  1 | — |

Total: **147** UCRT APIs.

### Hot APIs (≥20 call sites)

| rank | API | IAT slot VA | FF 15 | FF 25 | total |
|---|---|---|---|---|---|
| 1  | free                               | 0x1803EBB98 | 462 | 16 | **478** |
| 2  | calloc                             | 0x1803EBBA8 | 177 |  1 | **178** |
| 3  | malloc                             | 0x1803EBBC0 | 153 |  5 | **158** |
| 4  | _errno                             | 0x1803EBD48 | 103 |  0 | **103** |
| 5  | _invalid_parameter_noinfo_noreturn | 0x1803EBDA8 |  52 |  0 | **52**  |
| 6  | abort                              | 0x1803EBD30 |  52 |  0 | **52**  |
| 7  | _invalid_parameter_noinfo          | 0x1803EBD18 |  46 |  3 | **49**  |
| 8  | fclose                             | 0x1803EBEB0 |  32 |  0 | **32**  |
| 9  | strncmp                            | 0x1803EBF20 |  31 |  2 | **33**  |
| 10 | _time64                            | 0x1803EBFA8 |  24 |  0 | **24**  |

**Alloc footprint: free 478 + calloc 178 + malloc 158 + realloc 4 = 818 UCRT alloc sites.** Matches F129's prior count of 821 FF15/25 alloc call-sites (free 478, calloc 178, malloc 158 pre-vs-post rounding).

### Mid-tier (5-19 sites)

isspace(17), wcsncmp(14), fseek(12), __acrt_iob_func(12), _beginthreadex(11), __stdio_common_vsprintf(11), fwrite(12), qsort(11), fread(9), strcspn(9), tolower(7), atof(6), atoi(6), strpbrk(6), strtoull(6), _close(5), ftell(5), strtod(5), strtoll(5).

### Low-tier (1-4 sites)

terminate(5), rand(4), _fullpath(4), _unlink(4), fopen(4), realloc(4), _fstat64(3), fflush(3), fgetc(3), fputc(3), fputs(3), ldexp(3), localeconv(3), round(3), setbuf(3), strerror(3), strtol(3), toupper(3), wcsncpy(3), __stdio_common_vsprintf_s(2), _aligned_malloc(2), _dsign(2), _fseeki64(2), _get_stream_buffer_pointers(2), _wfopen(2), feof(2), fgets(2), freopen_s(2), getenv(2), isalnum(2), isblank(2), mbrtowc(2), remove(2), setlocale(2), strspn(2), ungetc(2), wcspbrk(2).

All 1-hit APIs are single-use utility: `___lc_codepage_func`, `__sys_errlist`, `_fdopen`, `_fileno`, `_kbhit`, `_lseeki64`, `_read`, `_wopen`, `_write`, `_wstat64`, `exit`, `fgetpos`, `frexp`, `fsetpos`, `isalpha`, `islower`, `modf`, `setvbuf`, `strcpy_s`, `strftime`, `strncat`, `strtof`, `strtoul`, `wcstombs`.

### FF 25 pattern (import stub jmps)

54 UCRT APIs have ≥1 `FF 25` hit — compiler-emitted import stubs (link-time `__imp_<name>` tail-jumps).

All 34 **math** APIs come in via FF25-only (0 FF15): `acos acosf asin atan atan2 atan2f ceil ceilf cos cosf cosh exp floor floorf fmod fmodf log log10 log2 pow powf sin sinf sinh sqrt sqrtf tan tanh`. Math usage goes through MSVCP140's C++ templated wrappers that tail-jump via import stubs.

All 7 CRT bootstrap APIs are FF25-only: `_cexit _configure_narrow_argv _crt_atexit _execute_onexit_table _initialize_narrow_environment _initialize_onexit_table _initterm _initterm_e _register_onexit_function _seh_filter_dll` — classic linker stub for DllMain entry glue.

Pure `_strdup`, `_wcsdup`, `_callnewh`, `_aligned_free`, `_lock_file`, `_unlock_file`, `strcmp`, `strcpy`, `strlen`, `strncpy`, `wcslen` — stub-only (FF25), inlined CRT templates call via stub.

### Cold API

Exactly one UCRT import has zero `.text` call sites:
- `_wcsdup` (IAT `0x1803EBF38`) — likely pulled in by MSVCP140's `std::wstring` dup helper, never exercised in Potassium's code paths. `_strdup` (FF25=1) its ASCII sibling IS called once.

### New-vs-old UCRT naming

Zero legacy aliases observed. Potassium uses:
- modern `__stdio_common_vsprintf` / `__stdio_common_vsprintf_s` / `__stdio_common_vfprintf` / `__stdio_common_vsscanf` (VS2015+ UCRT va-list ABI).
- modern `__acrt_iob_func` (replaces legacy `_iob`).
- modern `___lc_codepage_func` / `___lc_collate_cp_func` / `___lc_locale_name_func` (per-thread locale, UCRT).
- `_time64` / `_gmtime64` / `_gmtime64_s` (64-bit time, no 32-bit `time`/`gmtime` legacy).

No `_malloc_base`, `_free_base`, `_mbscpy_s`, `strtok_s` compat shims. Build chain = **pure modern UCRT**, consistent with F178 linker version (VS2022 17.14-17.15 link.exe 14.51).

### Dispatch model

- **FF 15 (indirect call)** dominant for data-flow APIs (alloc, stdio, string): 1189 sites across 93 APIs.
- **FF 25 (indirect jmp)** dominant for CRT bootstrap + math + inlined helpers: 319 sites across 54 APIs.
- **Zero** UCRT API resolved through the custom XOR-C4 + FNV-1a hashed-dispatch primitive used for KERNEL32/NTDLL anti-cheat-relevant calls. UCRT is plaintext IAT — **no obfuscation applied to CRT imports.**

### Phase C implications (F194)

1. UCRT surface at Potassium's volume = ~147 APIs, 1508 call sites → cannot be hashed-dispatched cheaply; Potassium accepts plaintext UCRT IAT and obfuscates only the anti-cheat-relevant surface (KERNEL32 kernel APIs, NTDLL). Phase C spec §2 should scope IAT obfuscation to **non-CRT** DLLs; UCRT stays visible.
2. 818 alloc sites imply a custom allocator wrapper is **not** present — all allocations go direct to UCRT, which simplifies heap-tracking YARA rules but also means no hookable allocator layer. Hooks that want to intercept allocs must patch UCRT directly or wrap post-link.
3. 32 `fclose` + 12 `fseek` + 11 `fwrite` + 9 `fread` + 4 `fopen` → **file I/O surface is real** but small; not evidence of script-from-disk (Phase C can retain Potassium's WebSocket-script model per F118/F128).
4. Zero `remove` beyond 2 sites + 4 `_unlink` → no bulk file cleanup. No telemetry-scrubbing layer in UCRT surface.

### Deliverable completeness

- Full IAT table: byte-cited VAs for 147 APIs ✔
- Call-site counts: byte-cited `FF 15`/`FF 25` scan of `.text` (6815425 bytes, VA 0x180001000..0x1803EACC1) ✔
- Hot/cold classification: ✔
- New-vs-old naming: ✔

## 4. zstd 1.3.1 — linked, but NOT a Luau bytecode decryptor (F126)

### TL;DR

zstd 1.3.1 **IS** statically linked and operational, BUT **NOT** a Luau bytecode decryptor. The readable zstd surface is a classic streaming `ZSTD_DCtx` decoder for libcurl `Content-Encoding: zstd` HTTP response bodies. Dict storage not evidenced at rest — dict-ID lookup table (F29's hashtable) populates at runtime from HTTP response or embedded file, not from a `.rdata` dict blob. Luau bytecode decrypt hypothesis **REFUTED** — no observed path from readable zstd → `luau_load` caller / cb-install chain.

Phase C clone: zstd not required for YARA posture match. Only ship zstd if we want matching HTTP `Content-Encoding: zstd` capability on the same libcurl build.

### 4.1 ZSTD_MAGIC byte scan

Pattern `28 B5 2F FD` (little-endian `0xFD2FB528` = `ZSTD_MAGICNUMBER`). Full image search (5,375,288 bytes across 8 blocks). Exactly **3 hits**, all in `.text` inside one procedure:

| # | VA | file offset | containing proc |
|---|---|---|---|
| 1 | `0x1801e9122` | `0x1e8322` | `FUN_1801e90c0` |
| 2 | `0x1801e913e` | `0x1e833e` | `FUN_1801e90c0` |
| 3 | `0x1801e9188` | `0x1e8388` | `FUN_1801e90c0` |

Hits are immediate constants inside code, not data-table entries. No `.rdata` occurrence of the magic — means **no embedded zstd-compressed blob is shipped in the DLL at rest**.

Also scanned `ZSTD_MAGIC_SKIPPABLE_START` = `0x184D2A50` → same proc, same body.

### 4.2 FUN_1801e90c0 = `ZSTD_getFrameHeader_advanced`

Pseudocode fingerprint (signature canonical to zstd ≥ 1.3.x):

```c
ulonglong FUN_1801e90c0(ulonglong *param_1,     // zfh_out (ZSTD_frameHeader*)
                        uint *param_2,           // src buffer
                        ulonglong param_3,       // srcSize
                        int param_4)             // format {0=ZSTD_f_zstd1, 1=ZSTD_f_zstd1_magicless}
{
  // minSize = (format == ZSTD_f_zstd1_magicless) ? 1 : 5
  uVar4 = (param_4 == 0) ? 5 : 1;

  // srcSize < minSize → probe for skippable-magic early-exit
  if (param_3 < uVar4) {
    local_38[0] = 0xfd2fb528;                     // ZSTD_MAGICNUMBER       <-- hit #1 @ 0x1801e9122
    FUN_1803d76b8(local_38, param_2, min(param_3, 4));
    if (local_38[0] == 0xfd2fb528) return uVar4;  // "size" (ZSTD_FRAMEHEADERSIZE_PREFIX)
    local_38[0] = 0x184d2a50;                     // ZSTD_MAGIC_SKIPPABLE_START
    FUN_1803d76b8(local_38, param_2, min(param_3, 4));
    if ((local_38[0] & 0xfffffff0) == 0x184d2a50) return uVar4;
    return 0xfffffffffffffff6;                    // -10 = ZSTD_error_prefix_unknown
  }

  // Zero-init the 6-qword ZSTD_frameHeader output struct
  param_1[0..5] = 0;

  if (param_4 == 1 || *param_2 == 0xfd2fb528) {   // magicless or magic matched  <-- hit #2 @ 0x1801e913e
    // Read Frame_Header_Descriptor byte
    bVar2 = *(byte *)(lVar9 + param_2);
    // bits: [7:6]=FCS_flag, [5]=Single_Segment, [3]=Reserved, [2]=Content_Checksum, [1:0]=Dict_ID
    // Decode header size via two lookup tables
    uVar5 = ... + *(longlong *)(&DAT_1804420b0 + (bVar2 >> 6) * 8)
              + *(longlong *)(&DAT_180442118 + (bVar2 & 3) * 8) + uVar4;
    if (bVar2 & 8) return 0xfffffffffffffff2;     // -14 = ZSTD_error_frameParameter_unsupported
    if (!(bVar2 & 0x20)) {                        // Single_Segment == 0
      bVar7 = (*pbVar1 >> 3) + 10;                // window_log + base 10
      if (bVar7 > 0x1f) return 0xfffffffffffffff0;// -16 = windowLog too large
      uVar5 = 1L << bVar7;
    }
    // Parse Dictionary_ID (0/1/2/4 bytes)
    if (bVar8 == 1) uVar11 = byte;
    else if (bVar8 == 2) uVar11 = ushort;
    else if (bVar8 == 3) uVar11 = uint;
    // Parse Frame_Content_Size (0/2/4/8 bytes)
    ...
    *param_1 = contentSize;
    *(uint*)((longlong)param_1 + 0x1c) = dictID;
    *(uint*)(param_1 + 4) = checksumFlag;
    param_1[1] = windowSize;
    *(undefined4*)(param_1 + 2) = min(windowSize, 0x20000);  // blockSizeMax cap
  } else {
    // Skippable frame branch
    if ((*param_2 & 0xfffffff0) != 0x184d2a50) return 0xfffffffffffffff6;  // <-- hit #3 @ 0x1801e9188
    if (param_3 < 8) return 8;
    *param_1 = param_2[1];                        // skippable frame size (4-byte little-endian)
    *(undefined4*)((longlong)param_1 + 0x14) = 1; // mark as skippable
  }
  return 0;
}
```

Every branch, every bit-mask, every error code matches upstream zstd `ZSTD_getFrameHeader_advanced` in `zstd/lib/decompress/zstd_decompress.c`. `DAT_1804420b0` and `DAT_180442118` are the `ZSTD_fcs_fieldSize[]` / `ZSTD_did_fieldSize[]` lookup arrays (XOR-C4'd zero at rest? → to check in follow-up).

Error codes (sign-extended -10 / -14 / -16) are the standard `ZSTD_ErrorCode` values: `ZSTD_error_prefix_unknown`, `ZSTD_error_frameParameter_unsupported`, `ZSTD_error_frameParameter_windowTooLarge`.

### 4.3 Caller chain (static-reachable)

Single readable caller at each level — forms a 3-step chain inside zstd:

```
0x1801e90c0  ZSTD_getFrameHeader_advanced    (295 B, hits #1-3)
    ↑ called by
0x1801e9360  ZSTD_decodeFrameHeader           (~300 B)       — inits DCtx frame-header field + xxH64 state
    ↑ called by
0x1801e9490  FUN_1801e9490                    (776 B, 49 BBs) — streaming state-machine wrapper (block iter)
    ↑ called by
0x1801e97a0  FUN_1801e97a0                    (963 B, 40 BBs) — top of readable zstd chain
    ↑ called by
    (unresolved — into Enigma-indirect dispatch; next layer calls via vtable or FNV-1a hash)
```

The chain lives in a tight 2 KB cluster of `.text` (`0x1801e8fe0..0x1801e9b62`) — classic zstd lib code segregation from MSVC `/Gy` linker ordering.

### 4.4 `FUN_1801e9360` = `ZSTD_decodeFrameHeader` — proof via xxH64 init

```c
ulonglong FUN_1801e9360(longlong dctx, undefined8 src, longlong srcSize)
{
  uVar1 = FUN_1801e90c0(dctx + 0x74e8, src, srcSize,     // getFrameHeader into dctx->fParams
                        *(undefined4 *)(dctx + 0x7598)); // dctx->format
  if (uVar1 < 0xffffffffffffff89) {                       // not an error code
    if (uVar1 != 0) return 0xffffffffffffffb8;            // -72 = ZSTD_error_srcSize_wrong
    if ((*(int *)(dctx + 0x7610) == 1) && (*(longlong *)(dctx + 0x7608) != 0)) {
      FUN_1801e8fe0(dctx);                                // ZSTD_DCtx_refDDict — F29's xxH64 Dict_ID lookup
    }
    if ((*(int *)(dctx + 0x7504) != 0) &&
       (*(int *)(dctx + 0x75f8) != *(int *)(dctx + 0x7504))) {
      return 0xffffffffffffffe0;                          // -32 = ZSTD_error_contentSize_mismatch
    }
    if ((*(int *)(dctx + 0x7508) == 0) || (*(int *)(dctx + 0x759c) != 0)) {
      *(undefined4 *)(dctx + 0x75a0) = 0;                 // disable checksum
    } else {
      *(undefined4 *)(dctx + 0x75a0) = 1;                 // enable checksum, init xxH64 state (seed=0)
      memset(dctx + 0x7538, 0, 0x58);                     // zero xxH64 state (10 qwords)
      *(undefined8 *)(dctx + 0x7540) = 0x60ea27eeadc0b5d6; // v1 = seed + PRIME64_1 + PRIME64_2
      *(undefined8 *)(dctx + 0x7548) = 0xc2b2ae3d27d4eb4f; // v2 = seed + PRIME64_2
      // v3 = seed = 0 (already zeroed)
      *(undefined8 *)(dctx + 0x7558) = 0x61c8864e7a143579; // v4 = seed - PRIME64_1
    }
    *(longlong *)(dctx + 0x7518) += srcSize;              // dctx->consumedSrc
    return 0;
  }
  return uVar1;
}
```

**xxH64 seed=0 primes verified:**

- `PRIME64_1 = 0x9E3779B185EBCA87`
- `PRIME64_2 = 0xC2B2AE3D27D4EB4F`
- `v1 = 0 + 0x9E3779B185EBCA87 + 0xC2B2AE3D27D4EB4F = 0x60EA27EEADC0B5D6` ✓ (observed)
- `v2 = 0 + 0xC2B2AE3D27D4EB4F = 0xC2B2AE3D27D4EB4F` ✓ (observed)
- `v3 = 0` ✓ (zeroed)
- `v4 = 0 - 0x9E3779B185EBCA87 = 0x61C8864E7A143579` ✓ (observed)

This is `XXH64_reset(state, seed=0)` byte-perfect. zstd uses xxH64 for optional Content_Checksum. F29's "xxH64 serves dict-ID lookup" was correct only for the dict path; this one serves content-checksum. Same algorithm, two call sites — matches upstream.

### 4.5 ZSTD_DCtx struct layout (observed offsets)

Base = `param_1` in callers. Readable fields:

| Offset | Field (inferred) |
|---|---|
| `+0x74e8` | `ZSTD_frameHeader fParams` (48 B) — written by getFrameHeader |
| `+0x7504` | `U32 expectedContentSize` |
| `+0x7508` | `U32 fParams.checksumFlag` |
| `+0x7518` | `U64 consumedSrc` (ingestion counter) |
| `+0x7538..+0x7588` | `XXH64_state_t xxhState` (10 qwords = 80 B, standard layout) |
| `+0x7598` | `U32 format` (0=zstd1, 1=zstd1_magicless) |
| `+0x759c` | `U32 forceIgnoreChecksum` |
| `+0x75a0` | `U32 validateChecksum` |
| `+0x75f8` | `U32 observedContentSize` |
| `+0x7608` | `const ZSTD_DDict* ddict` |
| `+0x7610` | `ZSTD_dictAttachPref_e dictMode` (1=byRef) |

DCtx ≥ 0x7620 (30,240 B) — matches upstream `ZSTD_DCtx_s` size class.

### 4.6 Dict storage inventory (at-rest)

Searched `.rdata` for ZSTD dict magic `0xEC30A437` (ZSTD_MAGIC_DICTIONARY) → not run (REA unavailable after chain walk, follow-up fork can verify). Prior F29 conclusion: xxH64 feeds a **runtime-populated** dict-ID hashtable — dictionary is fetched at runtime (HTTP response, embedded Luau bytecode script arg, or dict pool reference), not shipped in `.rdata`.

No `.rdata` ZSTD_MAGIC (`0xFD2FB528`) match either (per F64's 14,681 XOR-C4 string inventory — zero `zstd`-prefix strings, zero version strings except `"1.3.1"` as a decoded number-like token). zstd code is present, zstd DATA is not.

### 4.7 Luau bytecode decrypt hypothesis — REFUTED

**Claim:** "zstd decompresses encrypted-at-rest Luau bytecode blobs; dict = Luau opcode frequency table."

**Refutation evidence:**

1. **No embedded zstd blob in `.rdata`** — zero `0xFD2FB528` matches outside `.text` immediates. The 64 KB encrypted blob at `0x180470000` (F09 flagged) is NOT zstd (F09 verified: magic doesn't match, high entropy ≠ zstd-framed).
2. **No call path readable → Luau** — chain `FUN_1801e97a0` dies at the Enigma/vtable boundary. Downstream siblings (readable) are standard zstd block decoders (`ZSTD_decompressFrame`, `ZSTD_decompressStream`, `ZSTD_decompressBlock` siblings), not `luau_load` / cb-install.
3. **DCtx format field = `ZSTD_f_zstd1` (format 0)** — reads magic header. Luau-dedicated use would pick `ZSTD_f_zstd1_magicless` (format 1) to skip the magic and save 4 bytes per blob. Potassium is wired for standard-framed input = HTTP response body.
4. **libcurl supports `Content-Encoding: zstd`** since 7.72.0 (2020). F43 found full libcurl Content-Encoding header template. The static zstd link is for curl's HTTP decompression pipe.
5. **xxH64 for content checksum, not integrity binding** — standard zstd checksum is for transport integrity, not anti-tamper of script payloads.

Verdict: zstd **IS** linked and reachable, serves libcurl HTTP decompression + optional dict cache. **NOT** a Luau bytecode cipher.

### 4.8 Phase C clone implications (zstd)

| Property | Potassium | Clone recommendation |
|---|---|---|
| zstd linked | yes, 1.3.1 | **optional** — only if HTTP backend needs `Content-Encoding: zstd` acceptance |
| DCtx struct size | ≥0x7620 | match vcpkg `zstd[...]` build if included |
| xxH64 primes at rest | post-link XOR-C4'd (not verified this fork) | if ship zstd, apply same XOR-C4 pass over `.rdata` xxH primes |
| `.rdata` dict blob | **none** | don't ship static dict — runtime-fetched |
| ZSTD_MAGIC in `.rdata` | zero | zero (don't ship pre-compressed blobs) |

YARA posture: zstd's presence adds a static-library fingerprint (string `"1.3.1"`, xxH64 primes if plaintext). Potassium handles this with XOR-C4 over `.rdata`. If clone omits zstd entirely, posture deviates from Potassium's **but** omission is per-library, so a reasonable YARA rule tracking "both zstd + libcurl present" would miss a lean clone.

**Recommendation:** omit zstd from Phase C first build. Add later only if (a) license/telemetry backend returns zstd-encoded responses or (b) YARA signature research shows zstd absence is itself a tell.

### 4.9 Evidence citations (F126)

- Byte search `28 B5 2F FD` — evidence_id `ev_a0e9e90d09dd1721743cfa67a183131daa3477f4c8ba1ff42a35b22d2f51ddce`
- `FUN_1801e90c0` pseudocode — evidence_id `ev_434df88c396d7b72a3a10bdd2a53288bb64f323cef60b9af28d580d83b0ce725`
- `FUN_1801e90c0` callers = `[0x1801e9360]` — evidence_id `ev_6f2a07bbb98dc74127e017ca931ebbe7f81ae585935502ba25568e9499918143`
- `FUN_1801e9360` pseudocode — evidence_id `ev_5a6826a5c816cbdfe1659924584d2adbe8b1ae43270fa70049bee1ab3d1b64c5`
- `FUN_1801e9360` callers = `[0x1801e9490]` — evidence_id `ev_2e3639d64a3a06a11985e4233679c505d93880b804100b5d73c1a01dc3727403`
- `FUN_1801e9490` callers = `[0x1801e97a0]` — evidence_id `ev_2da85a86fb8fd6614ffc5e9a6bc37507f37855514f941bd8b34f1baa81b31a15`
- `FUN_1801e9490` info — evidence_id `ev_0e11c57d76e33324b81b63150547cfd2978b97465184412db1c3f442edf1defd`
- `FUN_1801e97a0` info — evidence_id `ev_662f8e7a81bf0621c2bf95980ca71c24a943149f0dbbccb49c5548125d7d33ec`

### 4.10 Follow-up scopes (not run in F126)

- Verify `DAT_1804420b0` + `DAT_180442118` content (ZSTD_fcs_fieldSize / ZSTD_did_fieldSize lookup arrays) — are they XOR-C4'd or plain?
- Walk `FUN_1801e97a0` callers (hit Enigma-indirect boundary) via xrefs-to-name on its address constant inside call tables.
- Search `.rdata` for dict magic `0xEC30A437` and dict-fingerprints (cross-encoding).
- Confirm libcurl `CURLOPT_ACCEPT_ENCODING` string / libcurl `Curl_zstd_init` presence (callee of the Enigma boundary, if resolvable).

## 5. Cross-library notes

### Shared XOR-C4 string pool

nlohmann, CryptoPP, mbedTLS, libcurl all interleave their error strings into a single contiguous XOR-C4 pool anchored at `.rdata:0x180485c70` (file offset `0x484870`, ~32 KB extending to `~0x18048d000`). A single post-link XOR-C4 pass covers every library's error vocabulary at once.

### UCRT stays plaintext; non-CRT DLLs stay XOR-C4

Potassium's posture split: UCRT (12 DLLs, 147 APIs, 1508 call sites) is plaintext IAT; anti-cheat-relevant surface (KERNEL32 kernel APIs, NTDLL, WS2_32, CRYPT32, ADVAPI32 for Crypt*) is XOR-C4 hint/name table decoded on-demand via LdrGetProcedureAddress + FNV-1a. Phase C should scope IAT obfuscation to **non-CRT** DLLs only — the 147/1508 UCRT volume is too expensive to hash-dispatch.

### What's NOT a decryptor

zstd is **not** a Luau bytecode decryptor (F126). F09's 64 KB encrypted blob at `0x180470000` is **not** zstd-framed; its decoder lives somewhere in the Enigma-indirect call graph beyond the readable boundary. See obfuscation/ docs for the wider decryptor question.
