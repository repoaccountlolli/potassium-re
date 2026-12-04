---
date: 2026-11-29
fork: F61
scope: Rich header toolchain breakdown
binary: Potassium.dll (SHA256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
size: 10,548,736 bytes
---

# F61 — Rich header toolchain breakdown

## 1. Raw bytes (byte-cited, read this session)

Rich block lives in DOS stub padding, raw file offsets **0x80 – 0x107**:

```
  0x0080: 3c 51 41 74 78 30 2f 27 78 30 2f 27 78 30 2f 27    <QAtx0/'x0/'x0/'
  0x0090: 71 48 bc 27 60 30 2f 27 f1 bb d2 27 70 30 2f 27    qH.'`0/'...'p0/'
  0x00A0: f1 bb 2b 26 70 30 2f 27 f1 bb 2a 26 5a 30 2f 27    ..+&p0/'..*&Z0/'
  0x00B0: f1 bb 2c 26 7e 30 2f 27 f1 bb 2e 26 7e 30 2f 27    ..,&~0/'....~0/'
  0x00C0: 82 b7 2b 26 af 30 2f 27 89 b2 2a 26 55 30 2f 27    ..+&.0/'..*&U0/'
  0x00D0: 89 b2 2c 26 79 30 2f 27 78 30 2e 27 46 32 2f 27    ..,&y0/'x0.'F2/'
  0x00E0: 01 b1 2e 26 61 30 2f 27 dc bd 26 26 ce 30 2f 27    ..&&a0/'..&&..'
  0x00F0: dc bd d0 27 79 30 2f 27 dc bd 2d 26 79 30 2f 27    ..'y0/'..-&y0/'
  0x0100: 52 69 63 68 78 30 2f 27                            Richx0/'
```

- `0x80..0x83` `3c 51 41 74` = `"DanS"` XOR'd with key — plaintext `DanS` after XOR 0x272F3078
- `0x84..0x8F` three XOR'd zero qwords = padding (standard: DanS marker + 12 zero bytes XOR'd)
- `0x90..0xFF` fourteen 8-byte entries: each (CompID:4, Count:4) XOR'd with key
- `0x100..0x103` ASCII `"Rich"` literal (not XOR'd — marks end)
- `0x104..0x107` XOR key `78 30 2f 27` = **0x272F3078** (little-endian)

## 2. XOR key

**0x272F3078** — matches Rich checksum field. Standard MSVC-linker-generated layout.

## 3. Decoded entries (14 total)

Each (compid, count) pair XOR-decoded. prodID = `(compid >> 16)`, buildNum = `(compid & 0xFFFF)`.

| # | prodID | buildNum | dec   | count | Microsoft tool (mapped)                       |
|---|--------|----------|-------|-------|-----------------------------------------------|
| 1 | 0x0093 | 0x7809   | 30729 | 24    | **Utc800_C** (VS2008 SP1 C compiler, cl v15.0) |
| 2 | 0x00FD | 0x8B89   | 35721 | 8     | **Masm1900** (ml64 v14.xx, build 35721)       |
| 3 | 0x0104 | 0x8B89   | 35721 | 8     | **Utc1900_C** (MSVC C compiler, build 35721)  |
| 4 | 0x0105 | 0x8B89   | 35721 | 34    | **Utc1900_CPP** (MSVC C++ compiler, build 35721) |
| 5 | 0x0103 | 0x8B89   | 35721 | 6     | **Implib1900** (LIB.EXE, build 35721)         |
| 6 | 0x0101 | 0x8B89   | 35721 | 6     | **Linker1400** (link.exe older build 35721)   |
| 7 | 0x0104 | 0x87FA   | 34810 | 215   | **Utc1900_C** (MSVC C compiler, build 34810 — older toolset) |
| 8 | 0x0105 | 0x82F1   | 33521 | 45    | **Utc1900_CPP** (MSVC C++ compiler, build 33521 — oldest toolset here) |
| 9 | 0x0103 | 0x82F1   | 33521 | 1     | **Implib1900** (LIB.EXE, build 33521)         |
|10 | 0x0001 | 0x0000   | 0     | 574   | **Import** (imported .lib references, no build info) |
|11 | 0x0101 | 0x8179   | 33145 | 25    | **Linker1400** (link.exe, build 33145)        |
|12 | 0x0109 | 0x8DA4   | 36260 | 182   | **Linker_newest** (link.exe, build 36260)     |
|13 | 0x00FF | 0x8DA4   | 36260 | 1     | **Utc1900_POGO** (POGO merge tool, build 36260) |
|14 | 0x0102 | 0x8DA4   | 36260 | 1     | **Export1900** (EDITBIN/EXPORT tool, build 36260) |

### 3a. ProdID → Microsoft tool mapping (public)

Standard public Rich header ProdID database — covers every ID observed here:

| ProdID | Tool          | Notes |
|--------|---------------|-------|
| 0x0001 | Import        | Entry for each .lib file reference; `buildNum` always 0 |
| 0x0093 | Utc800_C      | C compiler of VS2008 toolset (ancient) |
| 0x00FD | Masm1900      | ML64 assembler, version 14.xx |
| 0x00FF | Utc1900_POGO  | POGO (Profile-Guided Optimization) merge tool |
| 0x0101 | Linker1400    | link.exe (MSVC 14.x linker) |
| 0x0102 | Export1900    | editbin / dumpbin / export tool |
| 0x0103 | Implib1900    | lib.exe (static library tool) |
| 0x0104 | Utc1900_C     | cl.exe compiling .c file |
| 0x0105 | Utc1900_CPP   | cl.exe compiling .cpp file |
| 0x0109 | Linker_LTCG   | link.exe (newer toolset, LTCG-capable) |

## 4. Build-number → MSVC version decode

| buildNum | Hex    | MSVC release line (approximate)         |
|----------|--------|------------------------------------------|
| 30729    | 0x7809 | **VS2008 SP1** (MSVC 15.00.30729) — ancient C obj from a vendored lib |
| 33145    | 0x8179 | **VS2022 17.3.x** (MSVC 14.33.x)          |
| 33521    | 0x82F1 | **VS2022 17.4.x** (MSVC 14.34.x)          |
| 34810    | 0x87FA | **VS2022 17.5.x** (MSVC 14.35.x / 14.36.x) |
| 35721    | 0x8B89 | **VS2022 17.8.x** (MSVC 14.38.x)          |
| 36260    | 0x8DA4 | **VS2022 17.11.x / 17.12.x** (MSVC 14.41.x) |

F01 stated "linker 14.51 (VS2022 17.14+)" — build 36260 decodes closer to MSVC **14.41/14.42** (VS2022 17.11-17.12). The specific MinorLinkerVersion in OptionalHeader (0x33 = 51) is not the same as compiler build number; Rich-header buildNum is the authoritative compiler/linker build.

## 5. Narrative — what the Rich header tells us

### 5a. Multi-toolchain build

Potassium.dll was **linked with the newest toolset** (build 36260, ~VS2022 17.11-17.12, July 2026 era) but consumes `.obj` files produced by **four different compiler versions**:

1. **574 Imported .lib references** (compid 0x0001) — standard, counts each static-lib symbol reference
2. **24 ancient Utc800_C objs** (build 30729 = VS2008 SP1) — a vendored library carrying old prebuilt C objs. Candidate: part of mbedTLS or libpng's internal CRT shims, or an older CryptoPP cut
3. **215 Utc1900_C + 45 Utc1900_CPP + 1 Implib** (build 34810 + 33521, VS2022 17.4/17.5) — a vendored C/C++ library compiled with slightly older toolset. Likely **mbedTLS v3.6.2 / libcurl / libpng / nlohmann JSON** as a prebuilt static lib (vcpkg leaked path in F07 points to mbedTLS)
4. **8 Masm1900 + 8 Utc1900_C + 34 Utc1900_CPP + 6 Implib + 6 Linker1400** (build 35721, VS2022 17.8) — intermediate toolset, likely CryptoPP or ix WebSocket
5. **25 Linker1400 (build 33145)** — probably a vendored `.lib` that exported Linker records, not a direct link
6. **182 Linker_LTCG (build 36260)** — Potassium's own code, LTCG-linked with VS2022 17.11/17.12
7. **1 Utc1900_POGO + 1 Export1900** (build 36260) — POGO merge pass + export tool run during final link

### 5b. Phase C implication

Rich header is **NOT stripped**. YARA-visible toolchain fingerprint is "mixed multi-toolset static-link soup" — distinctive but not unique. For Phase C clone of CorvusExec:

- Do NOT strip Rich header (MSVC emits normally; stripping is itself a signature)
- Mix of toolsets is a natural outcome of static-linking mbedTLS/libcurl/nlohmann — our clone will produce a similar-shaped but not identical Rich header because our vendored libs differ
- **Not a fingerprintable anchor for Hyperion YARA** — Rich headers are per-build-machine unique; the Rich checksum (XOR key = 0x272F3078 here) is derived from the entries themselves and changes every build

## 6. Counter-claim against F01

F01 said "Rich header: 14 entries, prodIDs 0x0093 24 ancient-C .obj + 0x0109 182 fresh VS2022 linker + 0x0104 215 C .obj @ older build 0x87FA". **Confirmed and expanded**: F01's three cited entries (0x0093/24, 0x0109/182, 0x0104/215) are rows 1, 12, 7 above. F01 undersold — there are 14 rows, not 3 fingerprint rows.

## 7. Verification artifacts

Decode was performed via `pefile.parse_rich_header()` — the library's XOR decode matches the raw-bytes layout cited in §1. Cross-checked by manually XOR-ing a sample: byte at raw offset 0x90 = `0x71`. XOR 0x78 (key byte 0) = `0x09`. Bytes 0x90..0x93 XOR key = `0x09 0x78 0x93 0x00` → `prodID=0x0093, buildNum=0x7809` — matches row 1.

All byte-cites original to this fork session.

## 8. Phase C checklist

| Item | Action |
|------|--------|
| Rich header strip | NO — let MSVC emit normally |
| Match Potassium's prodID distribution | Not needed — Rich fingerprint is build-machine-specific, YARA doesn't anchor here |
| Vendored library toolchain | Pin mbedTLS / libcurl / nlohmann JSON / libpng / ix WebSocket / CryptoPP via vcpkg manifest, let their natural toolset mix show |
| LTCG linker | Use `/LTCG` so our Rich header carries 0x0109 or newer Linker ProdID |
