# R3-02: where is the inner Potassium.dll?

Date: 2026-12-01 (scan run 2026-11-30). Method: pefile + capstone + python stdlib, plus brotli / zstandard / lz4 wheels already in the user site. No REA. No network. Nothing downloaded or executed.

## 0. Target verification (read this session)

| Item | Value | Source |
|---|---|---|
| Outer | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | file listing |
| Outer size | 28,502,528 B (0x1B2EA00) | scan script output |
| Outer SHA256 | `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` | `sha256sum` |
| Sibling `bin\Potassium.dll` | 10,582,016 B, SHA256 prefix `2f7e7a1ca9642aab` (= build B) | `sha256sum`, `ls -la` |
| Sibling `bin\Decompiler.exe` | 2,788,352 B | `ls -la` |
| Sibling `bin\Potassium.dll.imports.txt` | 0 B | `ls -la` |

Outer PE header (validated): PE32+, Machine 0x8664, 6 sections, ImageBase 0x140000000, AddressOfEntryPoint RVA 0xE673A0, e_lfanew 0x128.

Section table:

| Name | VA | VSize | RawPtr | RawSize | Entropy |
|---|---|---|---|---|---|
| .text | 0x001000 | 0xE9F2C7 | 0x000400 | 0xE9F400 | 6.256 |
| .rdata | 0xEA1000 | 0xB8C2C0 | 0xE9F800 | 0xB8C400 | 7.381 |
| .data | 0x1A2E000 | 0xB470 | 0x1A2BC00 | 0x8C00 | 3.962 |
| .pdata | 0x1A3A000 | 0xD1574 | 0x1A34800 | 0xD1600 | 6.820 |
| .rsrc | 0x1B0C000 | 0x1BAE0 | 0x1B05E00 | 0x1BC00 | 7.973 |
| .reloc | 0x1B28000 | 0xCFE4 | 0x1B21A00 | 0xD000 | 5.487 |

Data directories of note: IMPORT RVA 0x1A29544 (0x244), RESOURCE RVA 0x1B0C000 (0x1BAE0), TLS RVA 0x1743980 (0x28), LOAD_CONFIG RVA 0x1743640 (0x140).

## 1. Resource table (every .rsrc entry)

Walk: `pefile.DIRECTORY_ENTRY_RESOURCE`. Script: `scratchpad\r3\s1_pe.py`.

| Type / name / lang | RVA | File off | Size | Entropy | Head |
|---|---|---|---|---|---|
| RT_ICON / 1 / 1033 | 0x1B0C4B0 | 0x1B062B0 | 0xE7FF | 7.985 | PNG (89 50 4E 47) |
| RT_ICON / 2 / 1033 | 0x1B1ACB0 | 0x1B14AB0 | 0x4FC6 | 7.982 | PNG |
| RT_ICON / 3 / 1033 | 0x1B1FC78 | 0x1B19A78 | 0x33CC | 7.970 | PNG |
| RT_ICON / 4 / 1033 | 0x1B23048 | 0x1B1CE48 | 0x1B00 | 7.964 | PNG |
| RT_ICON / 5 / 1033 | 0x1B24B48 | 0x1B1E948 | 0x0EB4 | 7.942 | PNG |
| RT_ICON / 6 / 1033 | 0x1B25A00 | 0x1B1F800 | 0x0BA9 | 7.931 | PNG |
| RT_ICON / 7 / 1033 | 0x1B265B0 | 0x1B203B0 | 0x075E | 7.911 | PNG |
| RT_ICON / 8 / 1033 | 0x1B26D10 | 0x1B20B10 | 0x04A4 | 7.771 | PNG |
| RT_ICON / 9 / 1033 | 0x1B271B8 | 0x1B20FB8 | 0x03D7 | 7.713 | PNG |
| RT_ICON / 10 / 1033 | 0x1B27590 | 0x1B21390 | 0x0290 | 7.654 | PNG |
| RT_GROUP_ICON / 32512 / 1033 | 0x1B27820 | 0x1B21620 | 0x0092 | 3.117 | icon dir |
| RT_VERSION / 1 / 1033 | 0x1B0C2E0 | 0x1B060E0 | 0x01D0 | 3.162 | VS_VERSION_INFO (UTF-16) |
| RT_MANIFEST / 1 / 1033 | 0x1B278B8 | 0x1B216B8 | 0x0225 | 4.950 | `<assembly xmlns=...` |

Totals: 13 entries. No RT_RCDATA, no custom type, no entry >= 10 MB. Largest is 59,391 B (an icon PNG). Entries total about 113 KB, which is the whole .rsrc raw size (0x1BC00). **The resource table holds no inner DLL.**

## 2. PE-header scan (MZ + e_lfanew -> PE\0\0, all offsets)

Script: `scratchpad\r3\s2_scan.py`.

Validated MZ + PE hits: **1**.
- `MZ@0x0`, e_lfanew 0x128, `PE@0x128`, AMD64, 6 sections, PE32+, ImageBase 0x140000000, EntryRVA 0xE673A0.

Raw `PE\0\0` occurrences: 20 total.
- 0x128 (the outer's own header). Validated above.
- 19 more, all in `.text` raw range (file 0x400..0xE9F800). None has an MZ header at a valid e_lfanew before it. They are code or data constants, not embedded images:
  0x615E85, 0x615EA5, 0x6160B6, 0x6160D6, 0x6162C0, 0x6162E0, 0x616468, 0x616488, 0x6165EE, 0x61660E, 0x616703, 0x616723, 0x616AE7, 0x616B07, 0x7000D2, 0x700144, 0xE66CE8, 0xE670D2, 0xE6E433.

Single-byte XOR wrap test (keys 0..255, DOS-header prefix `MZ 90 00 03 00 00 00 04 00 00 00 FF FF 00 00` and PE sig `PE 00 00 64 86`): only key **0x00** (plaintext) hits. No single-byte-XOR-wrapped PE.

Plaintext window test: 256 B windows sampled from the sibling DLL (entropy >= 6.0, 84 windows) found in outer: **0**. From the sibling Decompiler.exe (56 windows): 1 hit at outer 0x173D9BA, a 256 B shared constant, not a PE embed.

Periodic XOR test: for `d[i]^d[i+k]` on 64 KB samples at 0xEB0000, 0x1200000, 0x1670000, k in 1..256, the lowest entropy was about 7.996 (baseline 7.99). No short repeating XOR key.

## 3. Compression-magic scan (whole file)

Script: `scratchpad\r3\s2_scan.py`, `s3_zlib_ent.py`. Each raw magic hit was also run through a real decoder.

| Format | Raw magic hits | Decoder-validated result |
|---|---|---|
| zlib (78 01/5E/9C/DA) | 4,621 raw 2-byte matches (141 + 124 + 4,356) | 7 streams decode >= 4 KB, **all 7 are PNG IDAT streams inside the RT_ICON PNGs** (0x1B062D9, 0x1B14AD9, 0x1B19AA1, 0x1B1CE71, 0x1B1E971, 0x1B1F829, 0x1B203D9; each = PNG base + 0x29). |
| gzip 1F 8B 08 | 2 (0x102213D, 0x142388A) | both fail: "unknown header flags set" |
| zip PK 03 04 | 8 | 0 structurally sane (csz/usz/name check fails) |
| lzma-alone 5D 00 00 | 279 raw | 0 decode >= 4 KB |
| zstd 28 B5 2F FD / 25 B5 2F FD | 0 | n/a |
| lz4 04 22 4D 18 | 0 | n/a |
| bzip2 "BZh" | 0 | n/a |
| xz FD 37 7A 58 5A 00 | 0 | n/a |
| 7z 37 7A BC AF 27 1C | 0 | n/a |
| cab MSCF | 0 | n/a |

Decoder probes at every 4 KB start inside the high-entropy runs (section 4):
- zlib, gzip, raw-deflate, bz2, lzma-xz, lzma-alone, lzma-raw: all fail at the run starts (0xEB0000, 0xEC0000, 0x1200000, 0x1470000, 0x1670000, 0x1680000, 0x1B10000).
- zstandard (zstd frame and raw): none succeeded across the first 0x20000 of the 0xEB0000 run.
- brotli: 24 candidate 4 KB starts produced outputs of exactly 2,064,288 B with no `PE\0\0` and no `MZ` at offset 0. The identical size and random-looking output point to a wrapper artifact. **Brotli is inconclusive for this file. It is not a positive hit.**

## 4. Entropy histogram (64 KB chunks)

Script: `scratchpad\r3\s3_zlib_ent.py`. Full per-chunk table: `scratchpad\r3\s3.out`.

- Chunks: 435 (last chunk partial). Chunks > 7.95: **96**.
- Histogram (bin lower edge: count): 3.25:1, 3.50:2, 4.00:3, 4.25:6, 4.50:1, 4.75:17, 5.00:43, 5.25:13, 5.50:23, 5.75:59, 6.00:80, 6.25:80, 6.50:6, 6.75:2, 7.00:1, 7.50:1, 7.75:97.

High-entropy runs (> 7.95):

| Run | File off | Size | Chunks | Maps to | Verdict |
|---|---|---|---|---|---|
| A | 0x00EB0000 .. 0x01480000 | **6,094,848 B** (5.81 MiB) | 93 | .rdata (0xEA1000+) | opaque, not decoded (see below) |
| B | 0x01670000 .. 0x01690000 | 131,072 B (0.12 MiB) | 2 | .rdata, after the frontend | opaque, not decoded |
| C | 0x01B10000 .. 0x01B20000 | 65,536 B | 1 | .rsrc PNG icons | PNG data, expected |

Context:
- 0x00EA0000 chunk = 7.798 (below threshold). At 4 KB granularity, sporadic pages > 7.95 begin at 0xEA3800, so run A's first dense chunk is 0xEB0000.
- Run A ends at 0x1480000 (chunk 0x1480000 = 6.790, 0x1490000 = 5.858). The 4 KB table shows isolated high pages at 0x1484000 and 0x1485000 before the drop.
- Frontend (per your brief, 0x01487800..0x0166B800): 64 KB chunks 0x1490000..0x1650000 sit at 4.8 to 6.3 and 0x1660000 = 7.132. Consistent with a text/JS bundle.
- Run B is preceded by 0x166C000..0x1672000 mixed high pages, then 0x1674000..0x1681000 dense. Entropy drops after 0x1690000 (6.324).
- Below 0x1690000, .rdata runs 4.2 to 6.5 (plaintext-like tables and strings).

**The largest opaque run is 6,094,848 B. The sibling Potassium.dll is 10,582,016 B. Even if run A were a compressed DLL, the ratio would be about 0.576, and no decoder reads it.**

## 5. Candidate locations, one by one

**5a. Run A, 0xEB0000..0x1480000 (6.09 MB, entropy ~7.99, .rdata).**
- File 0xEB0000 .. 0x1480000 maps to RVA 0xEB1800 .. 0x1481800 (.rdata delta: VA - raw = 0x1800), VA 0x140EB1800 .. 0x141481800.
- Not a plaintext PE (no MZ/PE hit). Not a single-byte XOR PE. No short XOR period. Decoder probes negative (section 3).
- Size is below the DLL size, so it cannot be a raw DLL.
- Status: **unidentified opaque blob, not the inner DLL.** The `.rdata` string table (section 6) makes it unlikely to hold Potassium.dll.

**5b. Run B, 0x1670000..0x1690000 (131 KB, .rdata).**
- Too small for the 10.58 MB DLL. Status: **unidentified, not the inner DLL.** (This is the "blob 2" from the brief. Only 128 KB of high entropy after 0x166B800, not 10 MB.)

**5c. .rsrc.** Section 1. PNG icons, version info, manifest. **No inner DLL.**

**5d. Rust `include_bytes!` / plaintext `.rdata` pairs.** The MZ scan found one validated PE. The only PE at 0x0 is the outer itself. **Not present.**

**5e. TLS callback VA 0x140B7C820 (RVA 0xB7C820, file 0xB7BC20).** Body disassembled with capstone (70 instructions, `scratchpad\r3\s8_tls.py`). Bytes:

```
140b7c820: 55                 push rbp
140b7c821: 56                 push rsi
140b7c822: 57                 push rdi
140b7c823: 4883ec30           sub rsp, 0x30
140b7c827: 488d6c2430         lea rbp, [rsp+0x30]
140b7c82c: 48c745f8feffffff   mov qword [rbp-8], -2
140b7c834: 83fa03             cmp edx, 3
140b7c837: 7408               je 0x140b7c841
140b7c839: 85d2               test edx, edx
140b7c83b: 0f85fe000000       jne 0x140b7c93f           ; exit unless reason 0 or 3
140b7c841: 8b0521cbeb00       mov eax, [rip+0xebcb21]   ; _tls_index
140b7c847: 65488b0c2558000000 mov rcx, gs:[0x58]        ; TEB.ThreadLocalStoragePointer
140b7c850: 488b04c1           mov rax, [rcx+rax*8]
140b7c854: 4883b8a802000000   cmp qword [rax+0x2a8], 0
140b7c85c: 7549               jne 0x140b7c8a7           ; "already borrowed" panic path
...                                                     ; loop: pop (fn, arg) from list at [rdi+0x10], call rax
140b7c89f: ffd0               call rax                  ; run TLS destructor
...
140b7c93f: 90                 nop
140b7c940: 4883c430           add rsp, 0x30
140b7c944: 5f / 5e / 5d       pop rdi / rsi / rbp
140b7c947: c3                 ret
```

Reading: the callback runs only when `edx == 3` (DLL_THREAD_DETACH) or `edx == 0` (DLL_PROCESS_DETACH). Constants verified in the installed Windows SDK: `winnt.h` lines 24772-24773 (`DLL_THREAD_DETACH 3`, `DLL_PROCESS_DETACH 0`). It walks the per-thread TLS destructor list (`[TLS slot + 0x2A8]`, entries `(fn, arg)` of 16 bytes), calls each, and resets the list. This is the Rust std `thread_local!` destructor runner. It makes no reference to `.rdata`, `.rsrc`, or any blob, and **it is not a decoder.**

Only one TLS callback exists (`cb[0] = 0x140b7c820`, `cb[1] = 0`, array at RVA 0xEA2A80).

**5f. The download path (strings, not network).** The outer contains a file-name table and remote-host strings around file offset 0x156B5A0 (RVA 0x156CDA0):
- `Potassium.dll` (file 0x156B5A1, ASCII), `Potassium.exe`, `Decompiler.exe`
- `https://files.potassium.pro/`
- `hashes` appears in the adjacent string table (exact use not traced)
- `Couldn't download`, `resource response is missing 'version'`, `version response is missing 'version'`, `os error 225 contains a virus`, `Windows Defender flagged ... removed it. Add Potassium's folder to Defender's exclusions`
- `Injector not found. Turn off your antivirus and restart Potassium.` (file 0x1579740)
- `download_binaries` (file 0x15F6882), `compile_moonscript`

These strings say the DLL is a downloaded and installed binary, placed beside the EXE in `bin\`. The 10.58 MB sibling is what the downloader wrote. **The call site that builds the `bin\Potassium.dll` path and the LoadLibrary that uses it were not located in this pass.** Next xref targets: RVA 0x156CDA0 (string), and the `LoadLibraryW`/`LoadLibraryExW` callers (the outer has 4 LoadLibrary string references).

## 6. Verdict

**The inner Potassium.dll is not embedded in outer Potassium.exe.** No form was found:
- Not a PE resource (no RT_RCDATA or custom type; .rsrc is icons, version, and manifest).
- Not a plaintext PE in .rdata or .text (only the outer PE is validated; 64-byte and 256-byte windows of the sibling DLL match 0 times).
- Not a single-byte-XOR or repeating-XOR wrapped PE.
- Not a zlib, gzip, bz2, lzma, xz, zstd, or lz4 stream at any validated offset. Brotli is inconclusive.
- No opaque region is large enough (largest 6.09 MB vs DLL 10.58 MB).
- The TLS callback is the Rust TLS destructor runner, not a decoder.

What the binary does contain is a **download and install path**: remote base `https://files.potassium.pro/`, file names `Potassium.dll` / `Potassium.exe` / `Decompiler.exe`, a `hashes` table, and download-failure and Defender strings. The DLL lives on disk as `bin\Potassium.dll` (build B, SHA prefix 2f7e7a1c), **a sibling file, not an embedded blob.**

Round-2 Gap 1b ("0 0xC4 runs means not XOR-C4 embedded") is consistent with this: the DLL is not in the outer at all.

## 7. Not verified / open

- The downloader code path and the LoadLibrary site are not byte-cited. Only the strings are.
- `hashes` (string table) is seen; whether the outer checks the DLL against a hash is not traced.
- Run A (6.09 MB opaque, .rdata 0xEB0000..0x1480000) and run B (128 KB, 0x1670000..0x1690000) are not identified. They may be a bundled asset, a Tauri resource, or an encrypted config. Not a DLL. Next step: xref from `.rdata` pointers into those ranges.
- Brotli probe is inconclusive (wrapper artifact). A correct brotli decode would need a known stream boundary.
- No network fetch of `files.potassium.pro` was made. Downloading or fetching remote files needs explicit approval, and was not requested.
- The 0-byte `bin\Potassium.dll.imports.txt` is an empty stub in the sibling dir, not analysed.

## 8. Scripts (scratchpad, reproducible)

`C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r3\`:
- `s1_pe.py`: sections, data dirs, resource walk, TLS, import DLLs
- `s2_scan.py`: MZ+PE validation, PE\0\0 occurrences, compression magic counts
- `s3_zlib_ent.py` + `s3.out`: zlib/gzip/zip validation, 64 KB entropy table
- `s4_bounds.py` + `s4.out`: 4 KB entropy at run edges
- `s5_xor_dec.py`, `s6_brotli.py`: XOR period test, decoder probes
- `s7_refs.py`, `s9_planted.py`, `s10_plain.py`: string and window matches
- `s8_tls.py`: TLS callback disassembly (capstone)
