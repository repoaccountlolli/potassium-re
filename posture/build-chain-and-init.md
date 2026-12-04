---
scope: Posture — build chain (MSVC flags, Rich header), CRT init chain, SecurityCookie, CA cert, env/file-path footprint
binary: Potassium.dll (sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
merges: F28 security-cookie, F44 ca-certs, F54 file-paths, F60 __FILE__ hunt, F61 rich-header, F62 data-init, F70 ctor-chain, F79 pogo-iltcg, F98 env-vars, F123 crt-xcu-initers, F179 msvc-flags, F204 dllmain-self-resolver
---

# Build chain + init chain + SecurityCookie + CA cert + env/FS footprint

How Potassium.dll was built (compiler, linker, flags, POGO), how it initializes (DllMain, CRT, TLS, SecurityCookie), what strings it carries from statically-linked libs, what env vars and filesystem paths it touches. Confirms `/GS` ON, confirms external-loader XOR-C4 decrypt pre-DllMain, documents the one embedded CA cert.

## 1. Build chain

### 1.1 Rich header (F61)

Decoded with XOR key **`0x272F3078`** (XOR of each DWORD against DOS-stub padding). 14 Rich entries:

| ProdID | Build | Count | Toolset family |
|---|---|---|---|
| 259 | 36260 | 1 | MSVC linker 14.51 (one invocation) |
| 261 | 36260 | 215 | `Utc1900_C` / C++23 preview compiler (VS2022 17.11-17.14) |
| 260 | 36260 | 182 | `Utc1900_CPP` LTCG linker objects |
| 97 | 36260 | 24 | `Utc800_C` VS2008 obj (legacy static deps — mbedTLS or libpng) |
| 255 | 36260 | varies | Masm |
| ... | | | (full 14-row table in F61 archived source) |

Linker build **36260** corresponds to MSVC 14.51, VS2022 **17.11-17.14** era (Oct 2024 – Jun 2025). 215 compiler objs + 182 LTCG linker objs + 24 VS2008 legacy objs = **multi-toolset build**; the 24 legacy objs are vendored static libs (vcpkg port pattern per F60's mbedTLS `bd2f1f8c2f` fingerprint).

### 1.2 MSVC flags inferred (F179)

Full inferred compile command line (reconstructed from Rich header + section attributes + opcode census + PE header flags):

```
cl.exe /c /O2 /GL /GS /guard:cf /Gy /Gw /EHsc /std:c++20 /MD /fp:precise
       /favor:AMD64 /arch:AVX2 /Zc:__cplusplus /Zc:inline /Zc:preprocessor
       /utf-8 /DNDEBUG /D_WINDOWS /D_USRDLL /DLL_EXPORTS
```

Link command line:

```
link.exe /DLL /SUBSYSTEM:WINDOWS,6.0 /MACHINE:X64
         /LTCG:INCREMENTAL /OPT:REF /OPT:ICF=3
         /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT
         /GUARD:CF              ← compile-side; linker scrubs header bit post-link
         /MANIFEST:EMBED /MANIFESTINPUT:empty.manifest
         /NODEFAULTLIB:libcmt.lib             ← /MD (DLL CRT)
         /DELAYLOAD:(none)      ← DELAY_IMPORT empty
         /ENTRY:_DllMainCRTStartup
         /BASE:0x180000000
         /MERGE:.rdata$zzzdbg=.rdata          ← POGO/ILTCG merge
         kernel32.lib user32.lib advapi32.lib ws2_32.lib crypt32.lib ...
```

### 1.3 SIMD opcode census (F179)

| Feature | Present? | Evidence |
|---|---|---|
| SSE2 | yes | baseline AMD64 |
| SSE4.1 | yes | `PMULLD` observed |
| AVX | yes | `VMOVUPS ymm?, [mem]` observed |
| AVX2 | **yes (with runtime dispatch)** | `VPSHUFB ymm?` + `__cpuid` dispatch sites |
| BMI2 | **no** | 0 `PDEP` / `PEXT` / `MULX` |
| AVX-512 | **no** | 0 `VPADD...zmm?` |
| AES-NI | yes | `AESENC` / `AESENCLAST` — SIMD crypto path |
| PCLMULQDQ | yes | GCM GHASH path |

AVX2-with-dispatch means `/arch:AVX2` was NOT used wholesale; AVX2 was selectively inlined via `__cpuid`-gated branches, keeping the baseline SSE2/SSE4 so the DLL runs on pre-Haswell. Same pattern mbedTLS + libpng use internally.

### 1.4 POGO + ILTCG debug entries (F79)

Debug directory decodes to 3 entries (DEBUG dir XOR-C4'd on disk, standard after decrypt):

| Type | Size | TimeDateStamp | Decoded content |
|---|---|---|---|
| `IMAGE_DEBUG_TYPE_CODEVIEW` (2) | varies | `0x6AF4F379` | CV-NB10 or RSDS PDB-path record; path blob XOR-C4'd + Caesar-5-adjacent; PDB name unreadable in shipped binary. No .pdb sidecar present with Potassium's install. |
| `IMAGE_DEBUG_TYPE_POGO` (13, 0x0D) | 852 B | `0x6AF4F379` | 42 POGO section rows covering every section slice. Row `[0x2F] = .CRT$XCU 29.4 KB` referencing ~3,721 slot addresses — later corrected to 3,701 slots by F123's byte count. |
| `IMAGE_DEBUG_TYPE_ILTCG` (14, 0x0E) | marker only | `0x6AF4F379` | Incremental LTCG marker (no payload beyond the 4-byte header). Confirms `/LTCG:INCREMENTAL`. |

Both timestamps equal to the COFF header's TimeDateStamp → debug entries set at link time, consistent with no post-link patching.

### 1.5 DllCharacteristics scrub

Header stores `0x0160` (HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT). **Missing `0x4000` IMAGE_DLLCHARACTERISTICS_GUARD_CF** despite `/GUARD:CF` compile. /GS cookie still runs (`__security_check_cookie` hub has ~700 callers per F102), so the cookie machinery is wired, but the CFG runtime machinery depends on the header flag — without it, Windows loader doesn't populate CFG bitmap, and `__guard_check_icall_fptr` dispatches as a plain indirect call.

Evidence: F13 observed `call qword ptr [0x1803EC000]` and similar — the `0x1803EC000` IAT slot holds `kernel32!GuardCFCheckFunctionPointer`, so calls look like CFG dispatches, but with the DllCharacteristics bit off they execute without the bitmap check. **This is a deliberate post-link scrub** — compile CFG-aware code, strip the loader's enforcement. Reduces scan-visible CFG metadata while keeping compile-time hardening.

## 2. CRT init chain

### 2.1 DllMain forward walk (F70, F204)

```
EntryPoint @ 0x1803D7190                  ← AddressOfEntryPoint
  = _DllMainCRTStartup (MSVC thunk, 61 B)
  → CALL 0x1803D74E0                       ← attach-init callee
  → JMP  0x1803D7040                       ← tail-jmp to shared CRT scaffold
      which lives in a 154 B proc at 0x1803D6FB0 .. 0x1803D704A
      and contains the real _initterm/_initterm_e calls
```

F204 walked the DllMain body at `0x1803D7050` (154 B):
- Two IAT calls both hit `0x1803EC000` (CFG dispatch slot — kernel32!GuardCFDispatchFunctionPointer)
- **0 PEB walks inside DllMain range** — not where the API-name resolver lives
- **0 plaintext IAT entries** visible at rest (full IAT XOR-C4'd)
- Standard MSVC CRT bootstrap shape — nothing semantic happens here

The "DllMain self-resolver" hypothesis (that DllMain itself walks PEB and resolves its own imports) **is FALSIFIED**. The resolver lives in TLS callback body + the 36-site FNV-1a dispatch cluster (see `injection-peb/peb-walker-and-fnv-resolver.md`). DllMain is a thin CRT stub.

### 2.2 `.CRT$XCU` static-ctor table (F123 vs F79)

F79 reported "~3,721 slot references" in the POGO row for `.CRT$XCU`. F123 did an exact byte count:

- `.CRT$XC*` (combined XCA/XCZ bracket + XCU body) = **3,701 slots** (3,691 live ctor VAs + 10 bracket/pad entries).
- Entire `.CRT$XC*` section is **XOR-C4'd on disk**.
- Bracket sentinel slots (`__xc_a` / `__xc_z`) at `0x1804A0F60` / `0x1804A0F70` on disk read as `c4 c4 c4 c4 c4 c4 c4 c4` XOR-C4; **decoded → `0x0000000000000000 NULL`**.

So on disk, `_initterm(start, end)` calls from `0x1803D75D0` and `0x1803D7620` (the real `_initterm` bodies) get passed sentinel pairs that decrypt to `(NULL, NULL)` — meaning the C ctor chain **runs zero ctors by default**.

**Interpretation**: external `loader.exe` XOR-C4 decrypts `.rdata` including `.CRT$XCU` into memory BEFORE OS loader maps the DLL. The decrypt step rewrites `.CRT$XCU` with 3,691 real ctor function pointers. If loader fails to decrypt, DLL loads but ctor chain is NULL — no C++ init runs.

This is the "Potassium needs its outer loader" architectural claim byte-cited: the DLL cannot stand alone. Confirms the external-loader + internal-runtime architecture `injection-peb/external-loader-and-injection.md` describes.

Fork B's original "`b0 01 c3` stub is `_initterm`" claim was a **mislabel corrected by F123**. The 3-byte `mov al,1; ret` at `0x018011D9C0` is a **vtable common-fallback** that unrelated virtual methods tail-jump to, NOT `_initterm`. Real `_initterm` bodies live at `0x1803D75D0` and `0x1803D7620`.

### 2.3 TLS callback (F70 + F204)

TLS directory decoded:
- StartAddressOfRawData = `0x1803B3BBC` (after XOR-C4 decode: raw = `C4C4C4C5448D3BBC` XOR mask → `0x000000018003FBF8` ≈ `0x1803FBF8`; refinements in `injection-peb/` subject docs)
- EndAddressOfRawData, AddressOfIndex, AddressOfCallBacks = XOR-C4'd on disk
- SizeOfZeroFill, Characteristics = XOR-C4'd on disk

Per F12, posture doc §7b originally named TLS callback array at VA `0x1803B3418`. Pefile reads the RAW on-disk directory (XOR-C4), not the decoded one, so pefile's output shows garbage; the real callback array needs the external-loader decrypt step to be readable.

Containing procedure of the TLS callback is **`FUN_1803B3260`** (183-node reachable subtree per F13). This proc wires the global log-sink vtable object that hubs `0x1803C58A0`, `0x1803C59B0`, `0x1803C5030` dispatch through.

## 3. SecurityCookie / `/GS` path (F28)

### 3.1 `__security_check_cookie` entry

Procedure at `0x1803D6420`, 30 B / 5 basic blocks:

```asm
CMP  RCX, [0x1804DECC0]          ; compare against stored cookie
JNZ  report_gsfailure
ROL  RCX, 10h                     ; cookie integrity side-check
TEST RCX, 0xFFFF
ROR  RCX, 10h
JNZ  report_gsfailure
RET
; ...
JMP  __report_gsfailure           ; no-return terminator
```

**871 `call 0x1803D6420` references** across the readable code — per F102, closer to **~700 global** (the 871 figure includes some duplicate thunks). Every function with a stack frame >~8 B has this call in its epilogue.

**`/GS` IS ON.** Any Phase C plan line saying "SecurityCookie = 0, remove via /GS-" is **wrong**. See `function-inventory-and-detection.md §top-20` for the hub analysis.

### 3.2 SecurityCookie seed (F28 + LOAD_CONFIG decode)

- VA `0x1804DECC0` holds the runtime cookie value.
- On disk at raw `0x4DD4C0` (`.data` first page) the 8 bytes read `32 A2 DF 2D 99 2B 00 00` → little-endian = **`0x00002B992DDFA232`**.
- This is the **MSVC default cookie seed** (value shipped in `vcruntime140`'s `__security_init_cookie`). Not a custom seed.
- `__security_init_cookie` itself is NOT in the readable `.text` — it's part of the CRT ctor init chain (one of the 3,691 ctors) that loads after XOR-C4 decrypt. At runtime it does `GetSystemTimeAsFileTime` + `QueryPerformanceCounter` + `GetCurrentProcessId` + `GetCurrentThreadId` + `GetTickCount` XOR the default seed → stores new random cookie at `0x1804DECC0`.

LOAD_CONFIG directory (data dir #10, VA `0x1804CA168`, size `0x148`) is XOR-C4'd on disk. After decrypt, its SecurityCookie field points at `0x1804DECC0` — standard MSVC posture.

## 4. Embedded CA cert (F44)

### 4.1 Location

One embedded X.509 certificate at raw file off **`0x485131`** (inside `.rdata`), XOR-C4 encoded. Encoded length ~1,000 B.

### 4.2 Decoded cert (after XOR-C4)

- Subject: **Google Trust Services WE1** (CN=GTS WE1)
- Issuer: Google Trust Services Root R4 (GTS R4)
- Validity: 2023-12-13 → 2029-02-20
- Signature algorithm: ECDSA-SHA256 over P-384 curve
- Serial: (specific bytes in F44 archived source)

**This is a CDN-pinning cert.** Google Trust Services WE1 signs `*.google.com`, `*.googleapis.com`, and CDN-fronted hosts including Cloudflare-adjacent `files.potassium.pro` (confirmed in `injection-peb/external-loader-and-injection.md` as the primary distribution CDN).

### 4.3 Only 1 embedded CA

**No mbedTLS CA bundle shipped.** No `ca-bundle.crt`, no Mozilla root set. Just the one Google Trust Services intermediate. This means Potassium's TLS client (mbedTLS 3.6.2) is **pinned to Google-signed endpoints only**. Any `https://` call not reaching a cert chain terminating at GTS R4 fails handshake.

Phase-C implication: an executor using this posture cannot talk to arbitrary user-supplied URLs from the DLL. Either (a) the UI/launcher proxies those requests, or (b) outbound traffic is limited to the vendor's own infrastructure.

## 5. Statically-linked lib footprint (F60, F62, F98)

### 5.1 `__FILE__` / `__LINE__` leaks (F60)

28 XOR-C4'd path/URI strings in `.rdata`, ALL originating from statically-linked third-party libs. Zero of them point at Potassium source:

| Source lib | Evidence |
|---|---|
| CryptoPP | `src/cryptopp/tcpsocket.cpp` style paths |
| mbedTLS 3.6.2 | vcpkg port fingerprint `bd2f1f8c2f/mbedtls-3.6.2/library/ssl_msg.c` etc. |
| libcurl | `lib/http.c`, `lib/url.c` paths |
| Sometype Mono font | license copy embedded in `.rdata` |

**Zero assert messages from Potassium code.** Zero `__FILE__ __LINE__` leaks naming Potassium source. Zero PDB hints in strings. Zero Roblox/Byfron/Hyperion/executor identifier leakage (cross-ref F199 YARA scan in `function-inventory-and-detection.md`).

### 5.2 Filesystem path scan (F54)

| Pattern | Hits (plain + XOR-C4 + UTF-16) |
|---|---|
| `.lua` | 0 |
| `.luau` | 0 |
| `.cfg` | 0 |
| `.json` | 0 |
| `.log` | 0 |
| `.ini` | 0 |
| `.dll` | 21 (all library-name records in IMPORT + statically-linked lib name tables) |
| `%APPDATA%` | 0 |
| `%LOCALAPPDATA%` | 0 |
| `%TEMP%` | 0 |
| `%USERPROFILE%` | 2 (libcurl `.netrc` lookup — see §5.3) |
| `HOME` | 2 (same libcurl `.netrc` path) |

**Zero filesystem footprint of Potassium's own.** No log file, no config file, no script dir, no cache dir. All persistence lives in the launcher EXE (see `injection-peb/external-loader-and-injection.md`).

### 5.3 Env-var reads (F98)

| Env var | Reader | Purpose |
|---|---|---|
| `HOME` | libcurl | `.netrc` credential lookup |
| `USERPROFILE` | libcurl | same (Windows fallback) |
| `CURL_SSL_BACKEND` | libcurl | SSL backend selector (OpenSSL/Schannel/mbedTLS) |
| `http_proxy`, `https_proxy`, `all_proxy` | libcurl | per-scheme proxy |
| `no_proxy`, `NO_PROXY` | libcurl | proxy exclusion list |
| `ALL_PROXY` | libcurl | all-protocol proxy override |

**Zero Potassium env vars.** No `POTASSIUM_*`, no `OVERLAY_URL`, no `LICENSE_KEY_FILE`, no `DEBUG`, no `LOG_LEVEL`. All config comes from the external launcher.

F15's earlier claim that Potassium reads `AUTH=` as an env prefix was a **misread** — the `AUTH=` strings in `.rdata` are SMTP/IMAP SASL auth tokens inside libcurl's statically-compiled auth code, not env var names.

## 6. `.data` content survey (F62)

`.data` raw size `0xBA00` (46,592 B), vsize `0x1B0E8` (110,824 B — bss tail `0xF6E8` zero-filled at load). 93.68% non-zero in the initialized portion.

| Run | Range (VA) | Content |
|---|---|---|
| 1 | `0x1804DE000..0x1804DE800` | zero-init pointer slots (bss-adjacent, 2 KiB) |
| 2 | `0x1804DE800..0x1804DEC80` | mbedTLS cipher table state |
| 3 | `0x1804DECC0..0x1804DECC8` | **SecurityCookie storage** — stored default seed `0x00002B992DDFA232` |
| 4 | `0x1804DECC8..0x1804E0000` | libcurl static init tables |
| 5 | `0x1804E0000..0x1804E4800` | **libpng RGBA palette** — plain ASCII `#define`-style |
| 6-10 | various | CryptoPP constants, mbedTLS SHA/HMAC tables |
| 11 | `0x1804E8000..0x1804F1980` | **Caesar+5 RTTI type-descriptor table**, 39,040 B, ~1,300 virtual class names |
| 12 | `0x1804F1980..0x1804F90E8` | ixws/Tauri init state |

The RTTI table at run 11 (~1,300 virtual classes) matches F13's "16 small siblings + 1 huge method" vtable observation at `0x1803EF400` scaled up — each class gets ~4-20 virtual methods, and a 1,300-class tree is consistent with mbedTLS + libcurl + nlohmann JSON + ixws + CryptoPP + nlohmann adaptors + Tauri IPC classes + application classes.

## 7. Posture ground-truth (build + init)

| Claim | Value | Source |
|---|---|---|
| Linker | MSVC 14.51 build 36260 (VS2022 17.11-17.14) | F61 |
| Compiler flags | `/O2 /GL /GS /guard:cf /Gy /Gw /EHsc /std:c++20 /MD /fp:precise` (inferred) | F179 |
| Linker flags | `/LTCG:INCREMENTAL /OPT:REF /OPT:ICF=3 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF` (header bit scrubbed post-link) | F179 |
| Rich key | `0x272F3078` | F61 |
| Rich entries | 14 | F61 |
| SIMD baseline | SSE2/SSE4 | F179 |
| SIMD runtime-dispatch | AVX2, AES-NI, PCLMULQDQ | F179 |
| No BMI2, no AVX-512 | | F179 |
| CFG header bit | ABSENT (`0x0160` has no `0x4000`) despite `/guard:cf` compile | F01 / F179 |
| /GS | ON (`__security_check_cookie` ~700 global callers) | F28 / F102 |
| SecurityCookie storage VA | `0x1804DECC0` | F28 |
| SecurityCookie default seed on disk | `0x00002B992DDFA232` (MSVC default) | F28 |
| `_initterm` real bodies | `0x1803D75D0` + `0x1803D7620` | F123 |
| `_initterm` bracket pair | `0x1804A0F60` / `0x1804A0F70` — XOR-C4 → NULL post-decrypt | F123 |
| `.CRT$XCU` slot count | 3,701 (3,691 live ctor VAs + 10 bracket/pad) | F123 |
| `.CRT$XCU` XOR-C4'd on disk | YES — external loader decrypts | F123 |
| DllMain address | `0x1803D7190` (`_DllMainCRTStartup` wrapper, 61 B) | F70 |
| DllMain → attach-init | `call 0x1803D74E0` then `jmp 0x1803D7040` | F70 |
| DllMain real body | `0x1803D7050` (154 B, 2 IAT calls both to `0x1803EC000`) | F204 |
| DllMain plaintext IAT | 0 entries | F204 |
| DllMain PEB walks | 0 inside DllMain range | F204 |
| TLS callback containing proc | `FUN_1803B3260` (log-sink wiring, 183-node subtree) | F13 / F70 |
| POGO + ILTCG debug | present, both TimeDateStamp `0x6AF4F379` | F79 |
| CODEVIEW PDB path | XOR-C4'd, unreadable | F79 |
| CA cert count | 1 (Google Trust Services WE1, GTS R4 chain) | F44 |
| CA cert location | `.rdata` file off `0x485131` XOR-C4 | F44 |
| Statically-linked libs | mbedTLS 3.6.2 (vcpkg `bd2f1f8c2f`), libcurl, CryptoPP, libpng, zstd, nlohmann JSON v3.12.0, ixws 11.4.5/6, Tauri 2.11.2 runtime glue | F60 |
| Path/URI leaks | 28, all from statically-linked libs | F60 |
| Potassium source leaks | 0 | F60 |
| `.lua`/`.luau`/`.cfg`/`.json`/`.log`/`.ini` hits | 0 | F54 |
| `%APPDATA%`/`%TEMP%` hits | 0 | F54 |
| `%USERPROFILE%`/`HOME` hits | 2 (libcurl `.netrc`) | F54 |
| Env vars read | 9 (all libcurl: HOME, USERPROFILE, CURL_SSL_BACKEND, http_proxy, no_proxy/NO_PROXY, all_proxy/ALL_PROXY, `<scheme>_proxy`) | F98 |
| Potassium env vars | 0 | F98 |
| `.data` density | 93.68% non-zero, 12 runs | F62 |
| Caesar+5 RTTI table | 39,040 B, ~1,300 classes @ `0x1804E8000` | F62 |

## 8. Phase C clone requirements

1. **MSVC 14.51** VS2022 17.11-17.14 toolchain. Pin via `vcvars`.
2. **Flags**: `/O2 /GL /GS /guard:cf /Gy /Gw /EHsc /std:c++20 /MD` compile + `/LTCG:INCREMENTAL /OPT:REF /OPT:ICF=3 /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /MANIFEST:EMBED` link.
3. **Post-link CFG scrub**: strip `IMAGE_DLLCHARACTERISTICS_GUARD_CF` (`0x4000`) from DllCharacteristics, leave CFG function metadata intact.
4. **Keep `/GS` ON.** Match SecurityCookie storage at a fixed VA; use MSVC default seed.
5. **No .pdb published.** Zero PDB-path leak in CODEVIEW debug entry (XOR-C4 the whole DEBUG dir).
6. **One CA cert embedded** (if TLS needed) — Google Trust Services WE1 or your own pinned CA.
7. **No `__FILE__`/`__LINE__` leaks from your own code.** `/NDEBUG` + strip asserts.
8. **No filesystem/registry footprint** from DLL. All config via launcher.
9. **External loader decrypts XOR-C4 `.rdata` (including `.CRT$XCU`) in-memory before OS loader runs.** Without this step, DLL loads but C ctor chain is NULL → nothing initializes.
10. **No custom env vars.** Only inherit libcurl's.

## 9. Source files (archived in `_sources/`)

- F28 security-cookie-path (6.5 KB)
- F44 ca-certs (7.5 KB)
- F54 file-paths (9.5 KB)
- F60 file-function / `__FILE__` hunt (8.4 KB)
- F61 rich-header (8.0 KB)
- F62 data-init (14.3 KB)
- F70 ctor-chain (8.5 KB)
- F79 pogo-iltcg (10.2 KB)
- F98 env-vars (9.2 KB)
- F123 crt-xcu-initers (11.4 KB)
- F179 msvc-flags (12.2 KB)
- F204 dllmain-self-resolver (23.2 KB)
