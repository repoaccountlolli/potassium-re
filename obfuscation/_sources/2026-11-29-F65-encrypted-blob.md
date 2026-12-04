---
date: 2026-11-29
kind: binary-forensic
scope: F65 — "encrypted 64KB blob" @ file offset 0x470000
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: resolved
---

# F65 — the "encrypted 64KB blob" is ImGui UI payload, not encrypted bytecode

## TL;DR

**F09's "one 64KB encrypted .rdata blob @ file offset 0x470000" is NOT encrypted.** It is XOR-0xC4 encoded (same scheme F07 documented for the rest of `.rdata`), and after XOR-0xC4 decode it contains:

1. **Embedded ImGui compressed font data** (likely `ProggyClean_compressed_data` or stb_compress'd variant) — blob[0x0..~0xA000], high-entropy because compressed TTF binary is high-entropy, NOT because it's encrypted.
2. **ImGui UI string table** (menu labels, widget IDs with `##` prefix, format strings, color-picker labels, WebSocket error strings) — blob[~0xD000..0xF000].
3. **Luau/Lua keyword table** (`and`, `break`, `function`, `print`, ...) — mixed into the string region.
4. **Pointer table** of 505 in-image VAs (271 unique) — blob[0xE000..0x10000], lookup structure for the string/func table above.

**Entropy at rest is 7.25 for the whole 64KB because high-entropy compressed-font + mixed strings/padding average there. There is NO second encryption layer.** The earlier "encrypted blob" framing was wrong.

## Byte evidence

### Layout

Blob file offset: `0x470000`. Section: **.rdata** (raw 0x3EA200..0x4DCA00, rva 0x3EB000..0x4DD748).

VA mapping: `blob_rva_start = 0x3EB000 + (0x470000 - 0x3EA200) = 0x470E00`
→ **blob VA range: `0x180470E00 .. 0x180480E00`**

### Entropy per 4KB sub-window (RAW, before XOR-C4)

```
+0x0000: 7.3539     +0x8000: 7.3331
+0x1000: 7.3477     +0x9000: 7.3123
+0x2000: 7.3786     +0xa000: 7.1627
+0x3000: 7.4323     +0xb000: 7.1536
+0x4000: 7.4180     +0xc000: 7.0945
+0x5000: 7.3946     +0xd000: 6.4892   <-- entropy drops (strings start)
+0x6000: 7.4167     +0xe000: 4.6090   <-- strings + pointer table
+0x7000: 7.3846     +0xf000: 4.5596   <-- pointer table
```

XOR-C4 whole-blob entropy: 7.2539 (unchanged — XOR with constant is bijective, byte distribution identical).

### Single-byte key sweep (first 8KB)

Tried all 256 single-byte XOR keys against the first 8KB of the blob. All yielded entropies in the 7.2–7.4 range. **No single-byte key unlocks the first region to low entropy.** That region is either (a) compressed data (TTF font, stb_compress output), (b) a different cipher. Based on content below, (a).

### XOR-C4 decode — ASCII strings recovered

Every byte XOR'd against 0xC4, then scanned for ASCII runs ≥6 chars. Representative hits:

| blob offset | Decoded ASCII (post-XOR-C4) |
|---|---|
| `+0x0d99c` | `true` |
| `+0x0d9a4` | `cmap` |
| `+0x0d9ac` | `loca` |
| `+0x0d9b4` | `head` |
| `+0x0d9bc` | `glyf` |
| `+0x0d9c4` | `hhea` |
| `+0x0d9cc` | `hmtx` |
| `+0x0d9d4` | `kern` |
| `+0x0d9dc` | `GPOS` |
| `+0x0d9e8` | `ProggyClean.ttf, %dpx` |
| `+0x0d9fc` | `%s, %.0fpx` |
| `+0x0dea8` | `context` |
| `+0x0e078` | `BGRA` |
| `+0x0e080` | `HSV\0Hex\0` |
| `+0x0e0a0` | `Copy as.` |
| `+0x0e0e8` | `##selectable` |
| `+0x0e0f8` | `##previe[w]` |
| `+0x0e128` | `false` |
| `+0x0e138` | `N/A` |
| `+0x0e698` | `and` |
| `+0x0e69c` | `break` |
| `+0x0e788` | `function` |
| `+0x0e79c` | `print` |
| `+0x0f178` | `Abnormal closure` |

**Identifiers**:
- `cmap`/`loca`/`head`/`glyf`/`hhea`/`hmtx`/`kern`/`GPOS` — TrueType font **table tags**.
- `ProggyClean.ttf, %dpx` — ImGui default font filename + size format.
- `##selectable`, `##preview`, `Copy as.`, `BGRA`, `HSV`, `Hex`, `N/A` — **ImGui** widget labels and ID separators.
- `and`, `break`, `function`, `print` — **Luau/Lua keyword table** (keywords for the scripting layer's parser or syntax highlighter).
- `Abnormal closure` — **WebSocket close code 1006** text.

### Pointer-table region (blob+0xE000..0x10000)

After XOR-C4, this 8KB region contains in-image VAs at 8-byte stride:
- **505 total VA entries, 271 unique**.
- Top-repeated VAs:

```
0x1801186d0  x161   <-- repeated 161 times
0x1800c27f0  x48
0x18047ec1c  x4
0x18047ec58  x4
0x1800fc570  x4
0x18011d9c0  x4     <-- F09 identified this as _initterm stub (b0 01 c3)
0x180118650  x3
0x180119660  x3
0x18047ec38  x2
0x18047ec78  x2
```

`0x1801186d0` (x161 refs from the table) is almost certainly a shared no-op/default/stub function; `0x18011d9c0` is already-identified as the 3-byte `_initterm` stub. Several targets in the `0x18047ec**` range point back into the blob itself — these are **string-to-function-pointer dispatch entries**.

### Xref density from .text into the blob

Scanned all of `.text` (VA 0x180001000..0x1803EB000) for RIP-relative references (`48 8d XX / 4c 8d XX / 48 8b XX / 48 89 XX / FF 25 / FF 15`) whose disp32 targets land inside `[0x180470E00, 0x180480E00)`.

- **Total xrefs into blob: 885**
- **Xrefs into pointer-table / string region (blob+0xE000..0x10000): 684**
- **Xrefs into first 56KB (font data region, blob+0..0xD000): ~201**

Representative xref sites:
```
0x18000b0fa  48 8d 15  -> 0x18047ff78 (blob+0xf178)  = "Abnormal closure"
0x18000e8a9  48 8d 15  -> 0x18047ef28 (blob+0xe128)  = "false"
0x18000e8f5  48 8d 15  -> 0x18047f588 (blob+0xe788)  = "function"
0x1800cf2bb  48 8d 3d  -> 0x18047e80c (blob+0xda0c)
0x1800d4f83  4c 8d 05  -> 0x18047e838 (blob+0xda38)
```

The dense xref cluster around `0x18000Exxx` is Potassium's **Luau keyword dispatcher / syntax-highlight table** — it loads pointers to `and`/`break`/`function`/`print`/etc. as it tokenizes or categorizes identifiers.

The dense cluster around `0x1800b???` references WebSocket / ix-WebSocket error messages (F07 and F19 both confirmed ix-WebSocket statically linked).

## Interpretation

| Blob region | Content | Why high entropy |
|---|---|---|
| `[0x0000..0xA000]` | Compressed font blob (likely ImGui-style stb_compress'd `ProggyClean_compressed_data`) | Compressed binary ≈ random bytes |
| `[0xA000..0xD000]` | Font table metadata + more compressed payload | Mixed |
| `[0xD000..0xE000]` | XOR-C4 ASCII strings (font-table tags, format strings) | Mixed ASCII + nulls |
| `[0xE000..0xF000]` | XOR-C4 ASCII strings (ImGui widget IDs, Luau keywords, color/WebSocket strings) | Mixed ASCII + nulls (entropy drops to 4.6) |
| `[0xF000..0x10000]` | XOR-C4 pointer table (505 in-image VAs, 271 unique) | Low variance of top VA byte (0x01), repeating patterns |

## Phase C implication

**Previous assumption (plan §1 and posture ground-truth): this blob is encrypted bytecode / VM program / dispatch key material. WRONG.**

**Corrected finding: this blob is the ImGui UI payload — embedded font + widget strings + Luau keyword table for the in-process overlay.**

Phase C options:
1. **Skip entirely.** CorvusExec ships `corvus_external/` Tauri UI out-of-process. The clone's `runtime.dll` has no in-process overlay, so no embedded font, no ImGui strings, no in-process Luau syntax highlighter. Dropping this blob removes 64KB of `.rdata` and ~885 LEA-into-table instructions from `.text`.
2. **Reproduce.** If posture match requires `.rdata` size ≥ Potassium's, include an equivalent XOR-C4 blob of placeholder strings + a font. Posture difference without it: clone's `.rdata` size is ~1MB-64KB = ~960KB vs Potassium's 1MB. Not a YARA-visible signature since Hyperion scans `.text`.

Recommendation: **skip**. Dropping the ImGui payload shrinks the clone and removes a distinctive content fingerprint (the "ProggyClean.ttf" string is a 1-of-4 executor identifier — the Madium `refs/_quorum-peek/v2-nov/Bin/Madium-Module.dll` also bundles ImGui). Keeping it would be a *liability*, not stealth.

## What this doesn't answer

- Where does the compressed font pointer land in `.text`? (the function that calls `ImFontAtlas::AddFontFromMemoryCompressedTTF` or equivalent — one `lea` into blob+0..0xA000 plus a size, then atlas build.)
- How many of the 271 unique VAs in the pointer table are also in F13's 334 readable-xref nodes? (F13 covers only DllMain-reachable; the ImGui pointer table is reached via Enigma indirect dispatch, matches F13's "95.6% unreachable statically" number.)

Both are strictly Phase-E (UI) concerns. Not Phase-C blockers.

## Byte-cite trail

- File read: `pefile` / `open` on `Potassium.dll`, sha256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.
- Blob bytes read from file offsets `0x470000..0x480000` (64KB).
- XOR-C4 performed inline in this session (`bytes(b ^ 0xC4 for b in blob)`).
- Section headers decoded from raw PE bytes (section header table at file `0x220`, 6 sections, blob lands in `.rdata`).
- Xref scan: linear decode of `.text` instruction stream at every byte offset, matching `48 8D xx / 4C 8D xx / 48 8B xx / 48 89 xx / FF 25 / FF 15` patterns with `disp32` resolution to target VA, filter by `[0x180470E00, 0x180480E00)`.
- REA session opened on Potassium.dll and closed at end of fork.

End F65.
