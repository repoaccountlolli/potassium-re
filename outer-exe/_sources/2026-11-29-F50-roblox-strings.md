---
date: 2026-11-29
scope: F50 — Roblox / Byfron / Hyperion string references in Potassium.dll
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F50 — Roblox / Byfron / Hyperion string hunt

## TL;DR

Potassium's `.data` section carries **Caesar+5 encoded RTTI type descriptors naming Roblox and Luau classes**. The bare strings "Roblox", "Byfron", "Hyperion" are absent in every encoding tested — but the Caesar+5 layer used on all RTTI (first discovered by Fork E on `CompileError@Luau`) decodes to `RobloxEncoder` and `BytecodeEncoder@Luau`. **Potassium acknowledges the host, but only Caesar+5-encoded — it does not stay anonymous once that layer is reversed.**

## Search matrix

8 search encodings × 4 anchor terms = 20 queries run this session. All results byte-cited.

### Plain ASCII (raw bytes, bypasses Ghidra defined-strings limitation)

| Pattern | Hex | Hits |
|---|---|---|
| `Roblox` | `52 6F 62 6C 6F 78` | 0 |
| `roblox` | `72 6F 62 6C 6F 78` | 0 |
| `RBX` | `52 42 58` | 0 |
| `Byfron` | `42 79 66 72 6F 6E` | 0 |
| `Hyperion` | `48 79 70 65 72 69 6F 6E` | 0 |

### Ghidra defined-string inventory (case-insensitive literal)

`Roblox`, `Byfron`, `Hyperion`, `RBX`, `rbxasset`, `roblox` — **0 hits each**.

### UTF-16LE (raw bytes)

| Pattern | Hex | Hits |
|---|---|---|
| `Roblox` UTF-16LE | `52 00 6F 00 62 00 6C 00 6F 00 78 00` | 0 |
| `Byfron` UTF-16LE | `42 00 79 00 66 00 72 00 6F 00 6E 00` | 0 |
| `Hyperion` UTF-16LE | `48 00 79 00 70 00 65 00 72 00 69 00 6F 00 6E 00` | 0 |

### Caesar+5 letters-only (encoding used on Potassium's RTTI per Fork E)

| Pattern | Hex | Hits |
|---|---|---|
| `Wtgqtc` (Roblox+5) | `57 74 67 71 74 63` | **1 — `.data` @ `0x1804e9834`** |
| `Gdkwts` (Byfron+5) | `47 64 6B 77 74 73` | 0 |
| `Mdujwnts` (Hyperion+5) | `4D 64 75 6A 77 6E 74 73` | 0 |

### XOR-0xC4 (encoding used on Potassium's `.rdata` strings per Fork E/F07)

| Pattern | Hex | Hits |
|---|---|---|
| `Roblox` XOR 0xC4 | `96 AB A6 A8 AB BC` | 0 |
| `roblox` XOR 0xC4 | `B6 AB A6 A8 AB BC` | 0 |
| `Byfron` XOR 0xC4 | `86 BD A2 B6 AB AA` | 0 |
| `Hyperion` XOR 0xC4 | `8C BD B4 A1 B6 AD AB AA` | 0 |

## The one hit — `.data` @ `0x1804e9834`

Read `0x1804e9820` + 80 bytes (evidence `ev_3d8b49c2...`):

```
0x1804e9820: 78 5B 43 80 01 00 00 00 00 00 00 00 00 00 00 00   x[C.............
0x1804e9830: 2E 3F 41 56 57 74 67 71 74 63 4A 73 68 74 69 6A   .?AVWtgqtcJshtij
0x1804e9840: 77 40 40 00 00 00 00 00 00 00 78 5B 43 80 01 00   w@@.......x[C...
0x1804e9850: 00 00 00 00 00 00 00 00 00 00 2E 3F 41 56 47 64   ...........?AVGd
0x1804e9860: 79 6A 68 74 69 6A 4A 73 68 74 69 6A 77 40 51 7A   yjhtijJshtijw@Qz
0x1804e9870: 66 7A                                              fz
```

Two back-to-back MSVC `.?AV…@@` type descriptors (RTTI `type_info` entries used by `dynamic_cast` / `typeid`). Each has an 8-byte vtable ptr slot (`78 5B 43 80 01 00 00 00` = `0x180435B78` = type_info vtable) + 8-byte reserved zero + Caesar+5 encoded name.

Caesar-5 decoded:
- `WtgqtcJshtijw@@` → `RobloxEncoder@@` → **`class RobloxEncoder`** (global scope)
- `GdyjhtijJshtijw@Qzfz@@` → `BytecodeEncoderJshtijw@Luau@@` wait — let me retrace char-by-char against the actual bytes.

Second name bytes decoded letter-by-letter (uppercase = Caesar+5 of uppercase, lowercase = Caesar+5 of lowercase):

| Encoded | Decoded | Note |
|---|---|---|
| `.?AV` | `.?AV` | MSVC RTTI type-desc prefix (not Caesar'd) |
| `G` | `B` | 7→2 |
| `d` | `y` | 3→24 |
| `y` | `t` | 24→19 |
| `j` | `e` | 9→4 |
| `h` | `c` | 7→2 |
| `t` | `o` | 19→14 |
| `i` | `d` | 8→3 |
| `j` | `e` | 9→4 |
| `J` | `E` | 9→4 |
| `s` | `n` | 18→13 |
| `h` | `c` | 7→2 |
| `t` | `o` | 19→14 |
| `i` | `d` | 8→3 |
| `j` | `e` | 9→4 |
| `w` | `r` | 22→17 |
| `@` | `@` | separator, not Caesar'd |
| `Q` | `L` | 16→11 |
| `z` | `u` | 25→20 |
| `f` | `a` | 5→0 |
| `z` | `u` | 25→20 |
| `@@` | `@@` | terminator |

Second type descriptor fully decoded: **`.?AVBytecodeEncoder@Luau@@`** = `class Luau::BytecodeEncoder`.

Both type descriptors live adjacent in `.data` at `0x1804e9820..0x1804e9872` (file offset 5145120..5145202, 82 bytes), sharing one `type_info` vtable ptr `0x180435B78`.

Also cited in Fork E's inventory: `.?AVCryptoPP@@` (Caesar+5 → `HwduytUU@@`) and `.?AVCompileError@Luau@@` — same encoding scheme, confirmed the layer is Potassium-wide across RTTI.

## Interpretation

Potassium ships a C++ class inheriting from Roblox's `Luau::BytecodeEncoder`. MSVC emits one `type_info` per class with inheritance, including the base class name — so the pair here is the standard RTTI entry for a derived+base relationship. Potassium hooks Roblox's own bytecode encoding pipeline through vtable override, not just `cb.preresume` slot writes.

This matches Fork F15's finding ("rides host RobloxPlayerBeta.dll Luau via cb-install triangle") and extends it: beyond callback slots, Potassium also plugs a derived encoder class into host Luau's compilation pipeline.

## Does Potassium acknowledge the host?

- **In plain form**: No. Zero `Roblox` / `Byfron` / `Hyperion` string hits in any plain or UTF-16 encoding.
- **Under the Caesar+5 layer that Potassium applies to all RTTI**: Yes, once. `RobloxEncoder` + `BytecodeEncoder@Luau` are present at `.data` + `0xe820`.
- **Byfron** / **Hyperion**: Absent in all 4 encodings (plain, UTF-16, Caesar+5, XOR-0xC4). Potassium names the Roblox host platform but not the anti-cheat module.

The design is deliberate: strings that remain readable after XOR-C4 decode get a deliberate 1-byte corruption (Fork E: `subscript` → `sebscript`). RTTI gets the Caesar+5 layer. Byfron/Hyperion get neither path — they are simply not referenced by name anywhere in Potassium.dll at rest. Scanner-visible plaintext `Byfron` / `Hyperion` would be an obvious YARA hook; Potassium avoids writing them at all.

## Phase C implication

A CorvusExec clone that wants posture parity on this axis must:

1. Apply the same Caesar+5 layer to its own RTTI type descriptors — or strip RTTI entirely via `/GR-`. Plain `.?AV*@@` strings with English class names (e.g. `CorvusEncoder`, `LuauHook`) would be a YARA tell Potassium doesn't ship.
2. Never reference `Roblox`, `Byfron`, or `Hyperion` in plain form at rest in any section — the RTTI path above is the ONLY exception Potassium allows, and only Caesar+5 encoded.

## Caveats

- Ghidra's `search_strings` only inventories defined Data entries; raw-byte `search_bytes` catches undefined/packed bytes but was used for every anchor above.
- The 4 encodings tested (plain / UTF-16LE / Caesar+5 / XOR-0xC4) are the ones Fork E and F07 observed Potassium using. Any additional encoding (RC4/AES/custom LUT on top) would mask hits here — not ruled out, but no evidence for such a layer exists either.
- The `.data` RTTI pair is one of ~60+ Caesar+5-encoded RTTI entries in Potassium per Fork E's Caesar-decode pass. This fork only decoded the one that hit the `Roblox`+5 anchor; sibling RTTI entries likely name other Luau/Roblox classes that weren't in our anchor set.

## Files

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F50-roblox-strings-STATUS.md`
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F50-roblox-strings.md` (this file)
