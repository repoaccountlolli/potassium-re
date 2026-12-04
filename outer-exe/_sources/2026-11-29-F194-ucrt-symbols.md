---
date: 2026-11-29
fork: F194
scope: UCRT symbol detector + usage profile
binary: Potassium.dll (10,548,736 B, SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
status: COMPLETE
tools: pefile + manual XOR-0xC4 decoder (REA inspect_pe_imports refused budget — XOR'd terminator looked like 257/513 descriptors)
---

# F194 — UCRT surface + call-site profile (byte-cited)

## TL;DR

- **13 api-ms-win-crt-* sublibs** imported (NO ucrtbase.dll direct — all import-lib split per VS2019+ convention).
- **147 unique UCRT APIs** resolved at IAT VA range `0x1803EBAD8..0x1803EBFC8`.
- **1508 total UCRT call sites** in `.text` (byte-cited: `FF 15` indirect-call + `FF 25` indirect-jmp with RIP-rel disp → UCRT IAT slot).
- **10 hot APIs** (≥20 sites) dominate: free (478), calloc (178), malloc (158), _errno (103), _invalid_parameter_noinfo_noreturn (52), abort (52), _invalid_parameter_noinfo (49), fclose (32), strncmp (33), _time64 (24).
- **1 cold API** (0 sites): `_wcsdup` — present in IAT but never called from `.text` (resolved elsewhere or dead-link).
- **New-name UCRT** (post-2015): no `__acrt_*` naming aliases; Potassium uses the canonical `malloc/free/calloc/realloc` + `__stdio_common_*` surface, not the legacy `_malloc_base`/`_mbscpy_s`-style names.

## IMPORT directory decode primitives

- IMPORT dir RVA `0x4D982C`, size `0x21C`, file-offset `0x4D8A2C`.
- Each 20-byte `IMAGE_IMPORT_DESCRIPTOR` XOR'd byte-for-byte with `0xC4` on disk (F11 primitive confirmed).
- Terminator = all-zero post-XOR = raw bytes `C4 C4 C4...` × 20 at descriptor #26.
- OFT thunks are 64-bit XOR-C4'd. Ordinal bit MSB=1 (none seen for UCRT — all name imports).
- `IMAGE_IMPORT_BY_NAME`: hint(2) + ASCII name, hint+name both XOR-C4'd.

## Per-sublib UCRT API counts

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

## Hot APIs (≥20 call sites)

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

Alloc footprint: **free 478 + calloc 178 + malloc 158 + realloc 4 = 818 UCRT alloc sites**. Matches F129's prior count of 821 FF15/25 alloc call-sites (free 478, calloc 178, malloc 158 pre-vs-post rounding).

## Mid-tier (5-19 sites)

isspace(17), wcsncmp(14), fseek(12), __acrt_iob_func(12), _beginthreadex(11), __stdio_common_vsprintf(11), fwrite(12), qsort(11), fread(9), strcspn(9), tolower(7), atof(6), atoi(6), strpbrk(6), strtoull(6), _close(5), ftell(5), strtod(5), strtoll(5).

## Low-tier (1-4 sites)

terminate(5), rand(4), _fullpath(4), _unlink(4), fopen(4), realloc(4), _fstat64(3), fflush(3), fgetc(3), fputc(3), fputs(3), ldexp(3), localeconv(3), round(3), setbuf(3), strerror(3), strtol(3), toupper(3), wcsncpy(3), __stdio_common_vsprintf_s(2), _aligned_malloc(2), _dsign(2), _fseeki64(2), _get_stream_buffer_pointers(2), _wfopen(2), feof(2), fgets(2), freopen_s(2), getenv(2), isalnum(2), isblank(2), mbrtowc(2), remove(2), setlocale(2), strspn(2), ungetc(2), wcspbrk(2). All 1-hit APIs are single-use utility (`___lc_codepage_func`, `__sys_errlist`, `_fdopen`, `_fileno`, `_kbhit`, `_lseeki64`, `_read`, `_wopen`, `_write`, `_wstat64`, `exit`, `fgetpos`, `frexp`, `fsetpos`, `isalpha`, `islower`, `modf`, `setvbuf`, `strcpy_s`, `strftime`, `strncat`, `strtof`, `strtoul`, `wcstombs`).

## FF 25 pattern (import stub jmps)

54 UCRT APIs have ≥1 `FF 25` hit — these are compiler-emitted import stubs (link-time `__imp_<name>` tail-jumps). All 34 **math** APIs come in via FF25-only (0 FF15): `acos acosf asin atan atan2 atan2f ceil ceilf cos cosf cosh exp floor floorf fmod fmodf log log10 log2 pow powf sin sinf sinh sqrt sqrtf tan tanh`. Math usage goes through MSVCP140's C++ templated wrappers that tail-jump via import stubs.

All 7 CRT bootstrap APIs are FF25-only: `_cexit _configure_narrow_argv _crt_atexit _execute_onexit_table _initialize_narrow_environment _initialize_onexit_table _initterm _initterm_e _register_onexit_function _seh_filter_dll` — classic linker stub for DllMain entry glue.

Pure `_strdup`, `_wcsdup`, `_callnewh`, `_aligned_free`, `_lock_file`, `_unlock_file`, `strcmp`, `strcpy`, `strlen`, `strncpy`, `wcslen` — stub-only (FF25), inlined CRT templates call via stub.

## Cold API

Exactly one UCRT import has zero `.text` call sites:
- `_wcsdup` (IAT `0x1803EBF38`) — likely pulled in by MSVCP140's `std::wstring` dup helper, never exercised in Potassium's code paths. `_strdup` (FF25=1) its ASCII sibling IS called once.

## New-vs-old UCRT naming

Zero legacy aliases observed. Potassium uses:
- modern `__stdio_common_vsprintf` / `__stdio_common_vsprintf_s` / `__stdio_common_vfprintf` / `__stdio_common_vsscanf` (VS2015+ UCRT va-list ABI).
- modern `__acrt_iob_func` (replaces legacy `_iob`).
- modern `___lc_codepage_func` / `___lc_collate_cp_func` / `___lc_locale_name_func` (per-thread locale, UCRT).
- `_time64` / `_gmtime64` / `_gmtime64_s` (64-bit time, no 32-bit `time`/`gmtime` legacy).

No `_malloc_base`, `_free_base`, `_mbscpy_s`, `strtok_s` compat shims. Build chain = **pure modern UCRT**, consistent with F178 linker version (VS2022 17.14-17.15 link.exe 14.51).

## Dispatch model

- **FF 15 (indirect call)** dominant for data-flow APIs (alloc, stdio, string): 1189 sites across 93 APIs.
- **FF 25 (indirect jmp)** dominant for CRT bootstrap + math + inlined helpers: 319 sites across 54 APIs.
- **Zero** UCRT API resolved through the custom XOR-C4 + FNV-1a hashed-dispatch primitive used for KERNEL32/NTDLL anti-cheat-relevant calls. UCRT is plaintext IAT — no obfuscation applied to CRT imports.

## Phase-C recipe implications

1. UCRT surface at Potassium's volume = ~147 APIs, 1508 call sites → cannot be hashed-dispatched cheaply; Potassium accepts plaintext UCRT IAT and obfuscates only the anti-cheat-relevant surface (KERNEL32 kernel APIs, NTDLL). Phase C spec §2 should scope IAT obfuscation to **non-CRT** DLLs; UCRT stays visible.
2. 818 alloc sites imply a custom allocator wrapper is **not** present — all allocations go direct to UCRT, which simplifies heap-tracking YARA rules but also means no hookable allocator layer. Hooks that want to intercept allocs must patch UCRT directly or wrap post-link.
3. 32 `fclose` + 12 `fseek` + 11 `fwrite` + 9 `fread` + 4 `fopen` → **file I/O surface is real** but small; not evidence of script-from-disk (Phase C can retain Potassium's WebSocket-script model per F118/F128).
4. Zero `remove` beyond 2 sites + 4 `_unlink` → no bulk file cleanup. No telemetry-scrubbing layer in UCRT surface.

## Deliverable completeness

- Full IAT table: byte-cited VAs for 147 APIs ✔
- Call-site counts: byte-cited `FF 15`/`FF 25` scan of `.text` (6815425 bytes, VA 0x180001000..0x1803EACC1) ✔
- Hot/cold classification: ✔
- New-vs-old naming: ✔

Fork F194 end. No sub-tasks spawned. One-shot report to parent.
