---
date: 2026-11-29
scope: F07 — XOR-0xC4 obfuscation pattern full scan
status: COMPLETE
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes)
---

# F07 — XOR-0xC4 obfuscation pattern catalog

## TL;DR

**XOR-0xC4 obfuscation is applied ONLY to `.rdata` (and the three PE directories that live inside it: LoadConfig, TLS, Debug + the IMPORT descriptor Name RVAs).**

`.text` is plaintext x64 code. `.data`, `.pdata`, `.rsrc`, `.reloc` are unobfuscated.

The entire Windows API string table, mbedTLS internals, libcurl internals, and 28 imported DLL names live in `.rdata` as XOR-0xC4 byte streams. A static scanner reading the binary at rest sees garbage where a normal binary would show its import strings.

## Section-level 0xC4 density

File-wide: 3,886 contiguous runs of 0xC4 ≥ 8 bytes. **All 3,886 of them live in `.rdata`.**

| Section | Raw offset | Raw size | Entropy | 0xC4 bytes | 0xC4 fraction | XOR-C4 applies? |
|---|---|---|---|---|---|---|
| `.text`  | 0x00000400 | 0x3e9e00 | 6.483 | 13,258 | 0.323% | **NO** — plaintext x64 code |
| `.rdata` | 0x003ea200 | 0x0f2800 | 6.353 | 244,320 | **24.597%** | **YES** — whole section |
| `.data`  | 0x004dca00 | 0x00ba00 | 4.770 | 0 | 0.000% | **NO** |
| `.pdata` | 0x004e8400 | 0x020c00 | 6.383 | 314 | 0.234% | **NO** — natural distribution |
| `.rsrc`  | 0x00509000 | 0x000200 | 2.531 | 0 | 0.000% | **NO** |
| `.reloc` | 0x00509200 | 0x006400 | 5.448 | 1 | 0.004% | **NO** |

24.6% of `.rdata` is 0xC4 bytes. Mean of random bytes = 1/256 = 0.39%. The 63× over-representation = XOR-C4 of nulls (string terminators, padding between structures, unused struct fields).

## .text is plaintext (proof by prologue frequency)

Scanned first 64KB of `.text` (raw 0x400..0x10400) for common x64 MSVC-emitted bytes:

| Signature | Meaning | Count in `.text` raw | Count if XOR-0xC4-decoded |
|---|---|---|---|
| `48 89 5c 24` | `mov [rsp+??], rbx` (save-rbx prologue) | 9 | 0 |
| `48 83 ec ??` | `sub rsp, ??` (stack frame) | 78 | 0 |
| `48 89 4c ??` | `mov [rsp+??], rcx` | 1 | 0 |
| `c3` | `ret` | 259 | 118 |
| `cc cc cc` | int3 padding between procs | 490 | 0 |
| `48 8b ??` | `mov r64, ??` (register move) | 1,546 | 0 |

Raw bytes hit all these at natural MSVC frequencies. XOR-0xC4-decoded bytes hit none of them. **Conclusion: `.text` is stored plaintext; XOR-0xC4 is a per-section scheme, not a whole-file scheme.**

Byte-cited first 128 bytes of `.text` (raw 0x400, VA 0x180001000):
```
0x000400: 48 83 ec 28 b9 18 00 00 00 e8 32 54 3d 00 48 89
0x000410: 00 48 89 40 08 48 89 05 4c e9 4d 00 48 c7 05 51
0x000420: e9 4d 00 00 00 00 00 0f 57 c0 66 0f 7f 05 4e e9
...
```

Disassembles as a normal MSVC function: `sub rsp, 0x28; mov ecx, 0x18; call +0x3D5432; mov [rax], rax; mov [rax+8], rax; ...`.

## PE directory decode via XOR-0xC4 (bytes read + decode)

All three PE directories that live in `.rdata` have their raw bytes XOR-0xC4'd.

### TLS directory (RVA 0x48eb00, size 0x28, raw file offset 0x48dd00)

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

Interpreted as `IMAGE_TLS_DIRECTORY64`:
| Field | Value |
|---|---|
| StartAddressOfRawData | 0x18049FF78 |
| EndAddressOfRawData   | 0x18049FFA8 |
| AddressOfIndex        | 0x1804EDA54 |
| **AddressOfCallBacks**| **0x1803F3418** |
| SizeOfZeroFill        | 0x0 |
| Characteristics       | 0x400000 |

**⚠ Discrepancy with ground-truth doc (sibling file `2026-11-29-posture-ground-truth.md` §4, §7, §7b):** Ground-truth claims `AddressOfCallBacks = 0x1803B3418`. My fresh byte decode this session gives **0x1803F3418** — byte positions `dc f0 fb 44` XOR 0xC4 yield `18 34 3F 80`, not `18 34 3B 80`. The ground-truth value appears to be a typo (`3B` instead of `3F`). **Fork C (TLS body walker) should use `0x1803F3418`, not the ground-truth value.** Flagging and moving on.

### LoadConfig directory (RVA 0x48e980, size 0x140, raw file offset 0x48db80)

First 16 raw bytes: `84 c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4`

XOR-0xC4-decoded: `40 01 00 00 00 00 00 00 00 00 00 00 00 00 00 00`

First field = **Size = 0x140** (matches the directory size). TimeDateStamp, versions, GlobalFlagsClear/Set, CriticalSectionDefaultTimeout — all zero, which is XOR-C4'd to raw 0xC4 runs. That's why LoadConfig decoded cleanly under XOR-C4 but raw-looked as 0xC4 filler.

Non-null decoded pointers inside the dir (bytes decoded from raw regions, as LE qwords):
- `0x1804DEC00` (@ XOR dec offset 0x58, SecurityCookie? or ProcessAffinityMask?)
- `0x18 03E BF 40` region — CFG pointers
- At decoded offset 0xF8: `0x18049F824` — GuardCFCheckFunctionPointer
- ... multiple other `0x180...` pointers dispersed through the 0x140-byte dir

### Debug directory (RVA 0x48eac0, size 0x38, raw file offset 0x48dcc0)

Raw: `c4 c4 c4 c4 bd 37 30 ae c4 c4 c4 c4 c9 c4 c4 c4 90 c7 c4 c4 c0 38 8d c4 c0 2a 8d c4 c4 c4 c4 c4 bd 37 30 ae c4 c4 c4 c4 ca c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4`

XOR-0xC4-decoded: `00 00 00 00 79 f3 f4 6a 00 00 00 00 0d 00 00 00 54 03 00 00 04 fc 49 00 04 ee 49 00 00 00 00 00 79 f3 f4 6a 00 00 00 00 0e 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00`

Two `IMAGE_DEBUG_DIRECTORY` entries (28 bytes each):

**Entry 1:**
- Characteristics = 0
- TimeDateStamp = **0x6AF4F379** (build time)
- MajorVersion = 0
- MinorVersion = 0
- Type = **0xD (POGO)** — profile-guided optimization info
- SizeOfData = 0x354
- AddressOfRawData = 0x49FC04
- PointerToRawData = 0x49EE04

**Entry 2:**
- TimeDateStamp = 0x6AF4F379
- Type = **0xE (ILTCG)** — incremental link-time code generation
- SizeOfData = 0 (ILTCG dirs often empty, just presence marker)

**No CodeView (Type=2) entry.** PDB path stripped from Debug dir. Only POGO + ILTCG tags survive.

## .rdata XOR-C4 string clusters (5,057 decoded strings, 668 clusters)

### Cluster-1 — kernel/user/crypto APIs (count 266, start 0x4D9C3A)
Byte-cited samples (file offset → decoded ASCII):
```
0x004d9c3a  freeaddrinfo
0x004d9c4a  getaddrinfo
0x004d9c58  WSAEnumNetworkEvents
0x004d9cca  WS2_32.dll
0x004d9d34  CRYPT32.dll
0x004d9d42  GetModuleHandleA
0x004d9d56  MultiByteToWideChar
0x004d9dce  LoadLibraryA
0x004d9dfa  GetProcAddress
0x004d9e22  GetModuleHandleW
0x004d9e36  FreeLibrary
0x004d9f12  Sleep
0x004d9f28  CreateThread
0x004d9f88  KERNEL32.dll
0x004dbc28  _beginthreadex
0x004dbd96  getenv
```
This cluster is the primary IAT string table — the function names the lazy resolver decrypts at runtime.

### Cluster-2 — libcurl error strings (count 262, start 0x3FACC0)
Contains "No error", "Unsupported protocol", "SSL connect error", etc. Full libcurl error message catalog embedded.

### Cluster-3 — TLS/mbedTLS ciphersuite names (count 170, start 0x427388)
Every TLS 1.2 / TLS 1.3 ciphersuite: `TLS1-3-AES-256-GCM-SHA384`, `TLS-ECDHE-ECDSA-WITH-CHACHA20-POLY1305-SHA256`, etc.

### Cluster-4 — mbedTLS server-side source refs (count 132, start 0x429FE0)
Contains the literal mbedTLS source path: `C:\vcpkg\buildtrees\mbedtls\src\v3.6.2-bd2f1f8c2f.clean\library\ssl_tls12_server.c`. **vcpkg build-tree path leaked via assertion-string table.**

### Cluster-5 — mbedTLS client-side source refs (count 128, start 0x428E90)
Same vcpkg tree, `ssl_tls12_client.c`.

### Cluster-6 — MSVC CRT names (count 125, start 0x4DBE94)
`_time64`, `_wcsdup`, `__sys_errlist`, `_fstat64`, `fgets`, `fopen`, etc. Full CRT export set.

### Cluster-7 — TLS 1.3 client code strings (count 111, start 0x42B200)
mbedTLS v3.6.2 `ssl_tls13_client.c`.

### Cluster-8 — Luau-salient string-lib candidates
At `0x47e79c`: `print` (nullterm), context after decode: `lower\0\0\0upper`. Likely Luau `string.lower / string.upper / print` global namespace. **Needs Fork E cross-check against Luau API tables.**

### Cluster-9 — MbedTLS algorithm names (count 80, start 0x421260)
`AES-128-ECB`, `AES-192-ECB`, ..., `AES-256-GCM`, `CAMELLIA-256-GCM`.

### Cluster-10 — TLS 1.3 PSK/binder strings (count 76, start 0x42C0E0)

Full catalog saved out-of-band: `scratchpad\xor_c4_strings_full.txt` (5,057 entries).

## 28 DLL imports XOR-C4'd in .rdata

| File offset | DLL name (XOR-C4 decoded) |
|---|---|
| 0x4d9cca | WS2_32.dll |
| 0x4d9d34 | CRYPT32.dll |
| 0x4d9f88 | KERNEL32.dll |
| 0x4da388 | USER32.dll |
| 0x4da3a4 | GDI32.dll |
| 0x4da418 | ADVAPI32.dll |
| 0x4da436 | SHELL32.dll |
| 0x4db87c | MSVCP140.dll |
| 0x4db8f4 | IMM32.dll |
| 0x4db90c | D3DCOMPILER_47.dll |
| 0x4db932 | bcrypt.dll |
| 0x4db956 | ntdll.dll |
| 0x4dbaf4 | VCRUNTIME140_1.dll |
| 0x4dbb08 | VCRUNTIME140.dll |
| 0x4da80 | shcore.dll |
| 0x4dc0ec | api-ms-win-crt-stdio-l1-1-0.dll |
| 0x4dc10c | api-ms-win-crt-heap-l1-1-0.dll |
| 0x4dc12c | api-ms-win-crt-utility-l1-1-0.dll |
| 0x4dc14e | api-ms-win-crt-string-l1-1-0.dll |
| 0x4dc170 | api-ms-win-crt-convert-l1-1-0.dll |
| 0x4dc192 | api-ms-win-crt-runtime-l1-1-0.dll |
| 0x4dc1b4 | api-ms-win-crt-filesystem-l1-1-0.dll |
| 0x4dc1da | api-ms-win-crt-math-l1-1-0.dll |
| 0x4dc1fa | api-ms-win-crt-time-l1-1-0.dll |
| 0x4dc21a | api-ms-win-crt-environment-l1-1-0.dll |
| 0x4dc240 | api-ms-win-crt-locale-l1-1-0.dll |
| 0x4dc262 | api-ms-win-crt-conio-l1-1-0.dll |

**Architectural implication for Phase C:**
Potassium's RUNTIME import surface is ≈28 DLLs + hundreds of APIs. At rest, a YARA scanner sees ZERO of these — just XOR-C4 bytes in .rdata. The "lean import" posture that reference binaries like Real.exe achieve by truly importing few DLLs, Potassium achieves by **hiding a maximal IAT** behind XOR-C4 lazy resolution.

This supersedes any ground-truth claim of "≤7 DllMain APIs" / "Phase C must match ≤7 imports": the ≤7 figure refers to what runs **during DllMain itself** (statically reachable from the thunk), not Potassium's total runtime API surface, which is huge. For posture match it only matters that none of these strings are visible at rest — the XOR-C4 pass over .rdata is what achieves that.

## Hypothesis: XOR-C4 scope answer

**Is XOR-0xC4 the ENTIRE obfuscation scheme?** No — it is a `.rdata`-only scheme covering:
1. All import/API strings in the IAT name table
2. DLL name strings (28 entries)
3. All embedded library strings (mbedTLS + libcurl error + debug tables)
4. The three PE directories that live in `.rdata`: LoadConfig, TLS, Debug
5. IMPORT descriptor Name RVAs (already noted by ground-truth)

**What else is going on?** The `.text` section is plaintext MSVC-compiled x64 code at rest — XOR-C4 is NOT applied to code. There is no evidence from F07's perspective of a second obfuscation layer on `.text` at rest (no entropy spike beyond 6.483, no plausible "re-decode" under any single-byte XOR). The ground-truth doc mentions "Enigma-packed body" at a different layer — F07 does not confirm or refute that; F07 confirms only that the obfuscation covered by F07 scope (XOR-C4) does NOT touch `.text`.

If Potassium's active body IS Enigma-packed, that packing is a separate pass that either (a) encrypts a sub-region of `.text` with a key only decrypted at runtime, (b) encrypts stub bodies individually with per-function keys, or (c) does virtualization (Enigma supports VM layer). F07 scope does not go deeper than XOR-C4 pattern.

## Post-link build pass recipe (for Phase C clone)

To match Potassium's XOR-C4 posture, a post-link pass must XOR 0xC4 over the following FILE regions (not VA regions — these are on-disk raw offsets):

1. The entire IMPORT descriptor table Name RVA fields (Fork A has the exact offsets).
2. The entire IMPORT thunk name table region (where `hint/name` tuples live).
3. The entire LoadConfig directory raw bytes.
4. The entire TLS directory raw bytes.
5. The entire Debug directory raw bytes (preserving POGO/ILTCG entry structure).
6. Every API string, DLL name, and user string that lives in `.rdata`.

The loader then XOR-decrypts these regions at runtime before the loader needs them. For the PE directories specifically: the Windows PE loader reads TLS/LoadConfig/Debug directly, so Potassium must either (a) decrypt them BEFORE the loader touches them (via a page-fault handler or an earlier TLS callback bootstrap) or (b) trick the loader into skipping them. The fact that at rest all three dirs are byte-salad and nothing crashes at load time strongly suggests mechanism (b): **the PE loader is content with the dirs being nonsense as long as the IAT basics (which Windows really does touch) are valid.** The IAT dir Name RVAs are zeroed on disk (per ground-truth) — the Windows loader logs an error and gives up on auto-resolving imports. Potassium then does its own lazy resolve from the XOR-C4'd name table.

## Open questions deferred to other forks

- **Fork C (TLS body walker):** TLS CB actually fires at **VA 0x1803F3418** per F07 fresh decode (not 0x1803B3418 as ground-truth stated). Please re-verify the single-byte difference by reading TLS dir raw bytes 24-27 (`dc f0 fb 44`) and XOR-ing with 0xC4.
- **Fork E (strings):** The `print / lower / upper` cluster at 0x47e79c — is this Luau's `_G.print / string.lower / string.upper` metatable init, or is it CRT/mbedTLS? If Luau, this is a direct byte-citation of Potassium's embedded Luau VM.
- **Full catalog:** `scratchpad\xor_c4_strings_full.txt` (5,057 entries, ~400KB) — exceeds hard cap to inline. Available for cross-reference.

## Files produced

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F07-xor-c4-pattern-scan-STATUS.md` (status, written first)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F07-xor-c4-pattern-scan.md` (this file)
- `scratchpad\xor_c4_strings_full.txt` (5,057-entry full XOR-C4 string catalog — kept in scratchpad for size reasons)
- `scratchpad\xor_c4_scan.py`, `xor_c4_catalog.py`, `xor_c4_verify.py` (reproducible)

No code commits. RE note only.
