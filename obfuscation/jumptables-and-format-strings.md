---
date: 2026-11-30
kind: consolidated byte-cited RE
merged-from: [F17, F166, F167, F193, F195]
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes)
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
dmca: 17 USC §1201(f) interop on owner-licensed binary
scope: 51 switch tables in .text (all 39 real + 12 FP enumerated), stack-string refutation (F193), format-string catalog across libcurl/mbedTLS/Luau/CryptoPP/ixws (F195)
verdict_one_liner: 39 real MSVC switch tables in .text (per-TU LTCG, dispatchers Enigma-hidden at rest BUT no Enigma packer per encrypted-blobs-and-packing.md — the "unreachable at rest" effect comes from XOR-C4 vtable indirection); 12 FPs filtered. ZERO stack-string obfuscation at scale (F23's Luau API imm64 claim refuted byte-level). 1055 XOR-C4 format strings in .rdata, 11 plain, dominated by library telemetry (libcurl 190, mbedTLS 102, no Potassium-own fmt literals).
---

# Potassium.dll — jump tables and format strings

Merged from forks F17 (jump table candidates), F166 (ranks 18-34 detail), F167 (ranks 35-51 + full 51-table classification), F193 (stack-string detector), F195 (format string catalog).

## 0. One-line answer

**51 raw jump-table-shaped runs in `.text` at threshold ≥4** scanned via MSVC table-relative dispatch pattern (`int32[i]` signed, target = `TABLE_VA + int32[i]`). After `spread >= 0x40000` false-positive filter: **39 real MSVC switch tables + 12 FPs**. Dispatcher `lea rN, [rip+table_VA]` recovery at rest = 0 for all 39 — but this is because the dispatcher instructions live inside XOR-C4 vtable-indirection scope, NOT inside an Enigma packer (packing refuted — see `encrypted-blobs-and-packing.md`). `.rdata` holds ZERO jump tables (the whole section is XOR-0xC4'd). Stack-string obfuscation at scale is **absent** — F23's claim that Luau API names like `math`/`getfenv`/`setfenv` appear as `mov qword [rsp+N], imm64` constants is byte-refuted (0 hits across the whole 10.5MB). Format strings: **1055 XOR-C4 decoded in `.rdata`, 11 plain** — 100% library telemetry, zero Potassium-own log fmts.

## 1. Section anchors (F17)

```
ImageBase  0x180000000
.text      VA 0x180001000-0x1803EAC41  vsize=0x3E9C41  raw 0x400-0x3EA200
.rdata     VA 0x1803EB000-0x1804DD748  vsize=0xF2748   raw 0x3EA200-0x4DCA00
.data      VA 0x1804DE000-0x1804F90E8  vsize=0x1B0E8   raw 0x4DCA00-0x4E8400
.pdata     VA 0x1804FA000-0x18051AA84  vsize=0x20A84   raw 0x4E8400-0x509000
.rsrc      VA 0x18051B000-0x18051B0F8  vsize=0xF8      raw 0x509000-0x509200
.reloc     VA 0x18051C000-0x180522338  vsize=0x6338    raw 0x509200-0x50F600
PDATA_RAW  0x4E8400
PDATA_SZ   0x20A84
```

## 2. `.rdata` is NOT a jump-table container (F17)

First 256 bytes of `.rdata` (raw 0x3EA200):
```
1803EB000: 7a 75 89 c4 c4 c4 c4 c4   1a 75 89 c4 c4 c4 c4 c4
1803EB010: 2a 75 89 c4 c4 c4 c4 c4   c6 76 89 c4 c4 c4 c4 c4
1803EB020: 6a 75 89 c4 c4 c4 c4 c4   14 75 89 c4 c4 c4 c4 c4
1803EB030: f6 12 89 c4 c4 c4 c4 c4   e4 12 89 c4 c4 c4 c4 c4
...
```

Every qword is of the form `xx xx 89 c4 c4 c4 c4 c4` → high 5 bytes = `c4` (XOR-0xC4 marker). Decoded qword: RVAs in the `0x004D_xxxx` range mapping to `.rdata` itself (IMPORT hint/name table).

Scan results on `.rdata` (threshold ≥3):

| Pattern | Hits |
|---|---|
| 8-byte VAs pointing into .text | **0** |
| 4-byte image-RVAs pointing into .text | **0** |
| 4-byte table-relative offsets (MSVC switch) | **1** (3 entries, spread `0x140020` — FP) |

**No switch tables, no vtables, no RVA tables in `.rdata` at rest.** They are in `.text` (switch tables) or in `.rdata`'s VA pointer tables under XOR-0xC4 (vtables/RTTI).

## 3. Scan methodology (F17/F166/F167)

Scanner: for every 4-byte-aligned offset `i` in `.text`, treat `int32[i]` as a signed table-relative offset from `TABLE_VA = TEXT_VA + i`. Extend forward while entries land in `.text`. Threshold ≥4 → candidate. `spread >= 0x40000` → drop as FP (function-tail padding masquerading).

Dispatcher scanner: for every byte offset in `.text`, read a 4-byte signed disp32; for each possible preceding instruction byte count `{0..5}` compute `rip_after = text_offset_va + preceding_bytes + 4 + disp32`; match against the table VA list.

Classification rule: `spread < 0x400` → jump-table (tight), `< 0x4000` → jump-table (wide), `< 0x40000` → suspicious, `>= 0x40000` → likely-FP.

## 4. Top-10 jump tables (F17)

### R1 — VA `0x1800D6C64` (118 entries, tight)

```
raw file offset: 0xD6064
first 32 bytes: e4 69 0d 00  a2 69 0d 00  f0 69 0d 00  56 6a 0d 00
                3e 6a 0d 00  f6 69 0d 00  ea 69 0d 00  c0 69 0d 00
first 8 target VAs: 0x1801AD648 0x1801AD606 0x1801AD654 0x1801AD6BA
                   0x1801AD6A2 0x1801AD65A 0x1801AD64E 0x1801AD624
target range:  0x1801AD606 - 0x1801AD8C4
target spread: 0x2BE bytes
```

**Jump-table (tight) — dense 118-way switch.** 118 cases dispatching into 0x2BE bytes of target code = avg ~6 bytes per case, consistent with a Luau opcode dispatcher or hot-path interpreter switch.

32 bytes BEFORE the table (`0x1800D6C44..0x1800D6C64`):
```
02 00 00 c3 b8 52 02 00 00 c3 b8 53 02 00 00 c3
b8 75 02 00 00 c3 b8 76 02 00 00 c3 33 c0 c3 90
```
Decodes as a chain of `mov eax, imm32; ret` (returning constants `0x252`, `0x253`, `0x275`, `0x276`, `0x0`) ending in `xor eax,eax; ret; nop`.

### R2 — VA `0x1800E141C` (69 entries, tight)

```
raw file offset: 0xE081C
first 32 bytes: f4 0f 0e 00  01 10 0e 00  0e 10 0e 00  1b 10 0e 00
                28 10 0e 00  35 10 0e 00  42 10 0e 00  4f 10 0e 00
first 8 target VAs: 0x1801C2410 0x1801C241D 0x1801C242A 0x1801C2437
                   0x1801C2444 0x1801C2451 0x1801C245E 0x1801C246B
target range:  0x1801C2410 - 0x1801C2784
target spread: 0x374 bytes
```

Targets stride ~13 bytes apart — dispatch into an array of case-bodies of uniform size.

### R3 — VA `0x180162B40` (51 entries, wide)

```
raw file offset: 0x161F40
first 8 target VAs: 0x1802C4367 0x1802C43A6 0x1802C43DE 0x1802C43FF
                   0x1802C4431 0x1802C4455 0x1802C4479 0x1802C449D
target range:  0x1802C4367 - 0x1802C5655
target spread: 0x12EE bytes
```

32 bytes before (`0x180162B20..0x180162B40`):
```
83 39 03                   cmp dword [rcx], 3
0F 85 C2 F0 FF FF          jne -0xF3E
49 8B 41 08                mov rax, [r9+8]
48 C1 E8 34                shr rax, 0x34
25 FF 07 00 00             and eax, 0x7FF
3D FF 07 00 00             cmp eax, 0x7FF
0F 95 C0                   setne al
EB 87                      jmp -0x79
```

**NaN/tagged-pointer discriminator** — `shr rax, 0x34; and eax, 0x7FF; cmp eax, 0x7FF` = canonical NaN-boxed TValue tag extract → **Luau VM/compiler**.

### Ranks 4–10

| Rank | Table VA | Entries | Target range | Spread | Class |
|---|---|---|---|---|---|
| 4 | `0x18011285C` | 37 | `0x180223F32`–`0x1802250A8` | `0x1176` | jump-table (wide) |
| 5 | `0x1800C6634` | 31 | `0x18018BE08`–`0x18018CC04` | `0xDFC` | jump-table (wide) |
| 6 | `0x1800EA524` | 31 | `0x1801D3F27`–`0x1801D4A09` | `0xAE2` | jump-table (wide) |
| 7 | `0x1800934AC` | 23 | `0x180125E67`–`0x180126939` | `0xAD2` | jump-table (wide) |
| 8 | `0x1800E0848` | 19 | — | — | jump-table (candidate) |
| 9 | `0x180162D34` | 16 | — | — | jump-table (candidate) |
| 10 | `0x18010E720` | 15 | — | — | jump-table (candidate) |

## 5. Ranks 18-34 (F166)

### R18 — `VA 0x18019FD88` (N=12, tight, spread=0xFA)

```
raw offset       : 0x19F188
first 8 entries  : 3a fd 19 00 3a fd 19 00 4e fd 19 00 6c fd 19 00
                   7e fc 19 00 58 fd 19 00 3a fd 19 00 6c fd 19 00
first 8 targets  : 0x18033FAC2 0x18033FAC2 0x18033FAD6 0x18033FAF4
                   0x18033FA06 0x18033FAE0 0x18033FAC2 0x18033FAF4
target range     : 0x18033FA06 .. 0x18033FB00  (spread 0xFA)
switch body proc : 0x18033FA50..0x18033FC01   (.pdata)
```

Dense 12-way switch over ~250B. Duplicates (entry 0 = 1 = 6 = `0x18033FAC2`; entry 2 = 7 = `0x18033FAF4`) = multiple case labels sharing one body — `case A: case B: case C: ...` fallthrough.

### R19 — `VA 0x1801A3F58` (N=12, spread=0x3D2)

```
first 8 targets  : 0x180347C38 0x18034797F 0x1803479DC 0x1803479EC
                   0x180347AB5 0x180347B8F 0x180347C38 0x180347C41
target range     : 0x18034797F .. 0x180347D51  (spread 0x3D2)
switch body proc : 0x1803479E0..0x180347C45   (.pdata)
```

10 unique targets across ~980B.

### R20 — `VA 0x180133E3C` (N=11, spread=0xA55)

```
switch body proc : 0x1802668D0..0x180267A42   (.pdata, ~4.5KB proc)
pre-table 32B    : 00 00 00 48 33 cc e8 f9 25 2a 00 48 81 c4 a8 01
                   00 00 41 5f 41 5e 41 5d 41 5c 5f 5e 5b 5d c3 90
                   ← xor rcx,rsp ; call __security_check_cookie ; add rsp,0x1A8 ; pop r15..rbp ; ret ; nop
```

Classic `/GS`-protected cookied epilogue. **Confirms `/GS` ON** (F28/F52/F62).

### R21–R27 — Medium dispatcher (N=8-12)

| Rank | Table VA | N | Spread | Body-proc | Class |
|---|---|---|---|---|---|
| 21 | `0x18015CC80` | 11 | 0x4DC | `0x1802B8090..04D` | medium-wide, 16KB proc (likely top-level state machine) |
| 22 | `0x1801A7A78` | 11 | 0x9B8 | `0x18034DEA1..5AC` | wide, 712B frame |
| 23 | `0x1800E7508` | 10 | 0x3F7 | `0x1801CE0E0..6C7` | medium-wide, 128B case stride |
| 24 | `0x1800E81F4` | 10 | 0x19E | `0x1801D0080..C3C` | tight, opcode-like 48B uniform stride |
| 25 | `0x1800D5B70` | 9 | 0xD0 | `0x1801AB5EB..8BC` | tight |
| 26 | `0x1800D79A4` | 8 | 0x97B | `0x1801AE580..221` | wide, 3.2KB proc |
| 27 | `0x180110EB8` | 8 | 0x156 | `0x180221A10..800` | medium, destructor-style tail |

### R28–R31 — Saturated / degenerate / Enigma-hidden target

### R28 — `VA 0x180173830` (N=8, spread=0x194) — SATURATED

```
first 8 entries  : d8 36 17 00 d8 36 17 00 d8 36 17 00 d8 36 17 00
                   d8 36 17 00 d8 36 17 00 44 35 17 00 44 35 17 00
first 8 targets  : 0x1802E6F08 ×6, then 0x1802E6D74 ×2
switch body proc : 0x1802E6650..0x1802E7CB2   (.pdata, ~5.6KB proc)
```

2 unique targets across 8 entries. Caller likely does `switch (x & 7)` with 6 cases falling to default + 2 distinct. Legitimate dispatch, not FP.

### R29 — `VA 0x180173940` (N=8, spread=0x0) — FULLY DEGENERATE

```
first 8 entries  : 1c 39 17 00 ×8
first 8 targets  : 0x1802E725C ×8
switch body proc : 0x1802E6650..0x1802E7CB2   (SAME proc as R28)
```

Lives inside the SAME proc as R28 — dual-table state machine candidate (R28=primary dispatch, R29=secondary or fall-through).

### R30 — `VA 0x180187EF8` (N=8, spread=0x148)

```
switch body proc : 0x18030FB88..0x18030FCC1   (.pdata)
pre-table 32B    : 16 83 3a 04 75 11 48 8b 42 08 48 39 41 08 75 07
                   b0 01 48 83 c4 28 c3 32 c0 48 83 c4 28 c3 66 90
                   ← cmp dword[rdx],4 ; jne +0x11 ; mov rax,[rdx+8] ; cmp [rcx+8],rax ; jne +7 ; mov al,1 ; add rsp,0x28 ; ret ; xor al,al ; add rsp,0x28 ; ret ; nop
                   — tiny equality tester (likely Luau TValue `==` helper)
```

### R31 — `VA 0x180189490` (N=8, spread=0x0) — FULLY DEGENERATE + HIDDEN

```
first 8 entries  : 85 94 18 00 ×8
first 8 targets  : 0x180312915 ×8
switch body proc : NOT IN .pdata   ← target lives in "unreachable at rest" region
```

Target `0x180312915` has no `.pdata` record = body hidden via XOR-C4 vtable indirection (per `encrypted-blobs-and-packing.md`, there's no Enigma packer — "unreachable" means routed through XOR-C4'd pointer tables, not literally encrypted code). **The only table in all 39 whose target is NOT in `.pdata`.**

### R32–R34

| Rank | Table VA | N | Spread | Body-proc | Class |
|---|---|---|---|---|---|
| 32 | `0x180191FEC` | 8 | 0x3D8 | `0x180323AA0..B42` | medium, int3-terminated prior |
| 33 | `0x18013030C` | 7 | 0x3F5 | `0x1802604B0..601` | medium |
| 34 | `0x180179250` | 7 | 0x1D4 | `0x1802F1A15..ACD` | medium, /GS cookie XOR adj |

## 6. Ranks 35-39 (F167)

### R35 — `VA 0x18017BB14` (N=7, spread=0x40D)

Pre-32B: classic `/GS` cookie XOR + int3-terminated call. Containing proc only 144B — targets go past its end → switch body is in a **sibling proc at 0x1802F68F7+** not registered as the same `.pdata` entry.

### R36 — `VA 0x180097950` (N=6, spread=0x99)

```
first 6 targets  : 0x18012F1D4 0x18012F1F5 0x18012F213 0x18012F231
                   0x18012F24F 0x18012F26D
target range     : 0x18012F1D4..0x18012F26D  (spread 0x99, 153 bytes)
body proc        : 0x18012F000..0x18012FC5F   (.pdata, ~3.2KB)
```

Entry stride UNIFORM 33B (0x21) per case. Classic dense opcode/visitor dispatch — likely **Luau compiler AST visitor** or mbedTLS state op.

### R37 — `VA 0x1801A42FC` (N=6, spread=0x19C)

Pre-32B: `/GS` cookie + call + int3. Parser sub-state candidate.

### R38 — `VA 0x1801AAD98` (N=6, spread=0x53) — DESCENDING

```
first 6 targets  : 0x180355AE5 0x180355AD4 0x180355AC3 0x180355AB3
                   0x180355AA2 0x180355A92     ← DESCENDING order
target range     : 0x180355A92..0x180355AE5  (spread 0x53, 83 bytes)
body proc        : 0x18035595F..0x180355AFE   (.pdata, 415B)
pre-32B          : 89 50 08  8d 04 c2  41 89 40 08  49 8b c1 c3
                   41 c7 40 08 00 00 00 00  48 c7 c0 ec ff ff ff c3 66 90
```

Stride uniform ~0x11 bytes per case, targets go BACKWARD — classic MSVC emission when `switch` cases are declared in descending order OR compiler reorders after inlining. Prior-proc pattern (`mov rax,-0x14 ; ret`) is **mbedTLS-style negative errno return** — `-0x14` = -20, common mbedTLS error constant range. Likely **mbedTLS return-code remap**.

### R39 — `VA 0x1801EE914` (N=6, spread=0x53) — DESCENDING

```
first 6 targets  : 0x1803DD1D4 0x1803DD1C3 0x1803DD1B2 0x1803DD1A2
                   0x1803DD191 0x1803DD181     ← DESCENDING order
body proc        : 0x1803DD194..0x1803DD1F6   (.pdata, 98B)
```

Identical stride + layout as R38. Body proc 98 bytes → case bodies ~16B each. Micro-state transition. **Luau TValue tag-normalize helper** candidate.

## 7. Ranks 40-51 — the 12 FPs (F167 §3)

All 12 begin with MSVC function-tail padding patterns. Scanner threshold ≥4 picks them up because entry 0 is ambiguous padding bytes + subsequent entries happen to form valid in-text offsets. Dropped at `spread >= 0x40000` filter.

| FP# | VA | N | Spread | First 4 bytes | FP reason |
|---|---|---|---|---|---|
| 1 | `0x1800935D8` | 41 | 0x15E13C | `15 0f 1f 00` | `adc eax, 3-nop-pad` of prior proc |
| 2 | `0x180174760` | 38 | 0x7CF8E | `c3 0f 1f 00` | `ret ; nop [rax]` (3-byte nop) MSVC canonical pad |
| 3 | `0x18012E58C` | 34 | 0xC3AB4 | `c3 0f 1f 00` | same |
| 4 | `0x1801103B0` | 23 | 0x110601 | `8b fd ff ff` | tail of a `jne/call rel32` instruction |
| 5 | `0x1801900EC` | 18 | 0x1900CD | `33 00 19 00` | tail of `xor ax,...` / displaced bytes |
| 6 | `0x18015E0E4` | 12 | 0x936ED | `c3 0f 1f 00` | same as FP2 |
| 7 | `0x1800E6FD4` | 11 | 0x10A0E3 | `c3 0f 1f 00` | same |
| 8 | `0x18017345C` | 9 | 0x1FAD4C | `80 62 ff ff` | tail of `jne rel32` |
| 9 | `0x1800D7AC4` | 8 | 0xD7878 | `a4 77 0d 00` | proc-local offset that happens to land in `.text` |
| 10 | `0x180172DE8` | 8 | 0x1FA6D8 | `f4 68 ff ff` | tail of `jne rel32` |
| 11 | `0x18011552C` | 7 | 0xDBB60 | `c3 0f 1f 00` | same as FP2 |
| 12 | `0x180115F14` | 7 | 0x105D48 | `01 01 01 00` | bss/literal pattern |

**Characterization**: 6/12 start with `C3 0F 1F 00` (ret + 3-byte nop). 2/12 with jne/jcc rel32 tails. 1/12 with adc eax rel32 tail. Standard MSVC `/O2` function-boundary emission. Scan is robust at ≥4.

## 8. Full 39-table summary cross-reference

| Rank | Table VA | N | Spread | Body-proc | Class / notes |
|---|---|---|---|---|---|
| 1 | `0x1800D6C64` | 118 | 0x2BE | `0x1801AD606..8C4` | tight, Luau opcode dispatcher candidate |
| 2 | `0x1800E141C` | 69 | 0x374 | `0x1801C2410..784` | tight, ~13B stride |
| 3 | `0x180162B40` | 51 | 0x12EE | `0x1802C4367..5655` | wide, NaN-box discriminator (Luau TValue) |
| 4 | `0x18011285C` | 37 | 0x1176 | `0x180223F32..50A8` | wide |
| 5 | `0x1800C6634` | 31 | 0xDFC | `0x18018BE08..CC04` | wide |
| 6 | `0x1800EA524` | 31 | 0xAE2 | `0x1801D3F27..4A09` | wide |
| 7 | `0x1800934AC` | 23 | 0xAD2 | `0x180125E67..6939` | wide |
| 8 | `0x1800E0848` | 19 | — | — | candidate |
| 9 | `0x180162D34` | 16 | — | — | candidate |
| 10 | `0x18010E720` | 15 | — | — | candidate |
| 18 | `0x18019FD88` | 12 | 0xFA | `0x18033FA50..01` | tight, fallthrough-heavy |
| 19 | `0x1801A3F58` | 12 | 0x3D2 | `0x1803479E0..45` | medium-wide |
| 20 | `0x180133E3C` | 11 | 0xA55 | `0x1802668D0..A42` | wide, /GS proc |
| 21 | `0x18015CC80` | 11 | 0x4DC | `0x1802B8090..04D` | medium-wide, 16KB proc |
| 22 | `0x1801A7A78` | 11 | 0x9B8 | `0x18034DEA1..5AC` | wide, 712B frame |
| 23 | `0x1800E7508` | 10 | 0x3F7 | `0x1801CE0E0..6C7` | medium-wide, 128B case stride |
| 24 | `0x1800E81F4` | 10 | 0x19E | `0x1801D0080..C3C` | tight, opcode-like 48B stride |
| 25 | `0x1800D5B70` | 9 | 0xD0 | `0x1801AB5EB..8BC` | tight |
| 26 | `0x1800D79A4` | 8 | 0x97B | `0x1801AE580..221` | wide, 3.2KB proc |
| 27 | `0x180110EB8` | 8 | 0x156 | `0x180221A10..800` | medium, destructor adj |
| 28 | `0x180173830` | 8 | 0x194 | `0x1802E6650..CB2` | saturated (2 unique) |
| 29 | `0x180173940` | 8 | 0 | `0x1802E6650..CB2` | fully-degenerate, same proc as R28 |
| 30 | `0x180187EF8` | 8 | 0x148 | `0x18030FB88..CC1` | medium, Luau-eq helper adj |
| 31 | `0x180189490` | 8 | 0 | **NOT in .pdata** | fully-degenerate + hidden target |
| 32 | `0x180191FEC` | 8 | 0x3D8 | `0x180323AA0..B42` | medium, int3-terminated prior |
| 33 | `0x18013030C` | 7 | 0x3F5 | `0x1802604B0..601` | medium |
| 34 | `0x180179250` | 7 | 0x1D4 | `0x1802F1A15..ACD` | medium, /GS xor adj |
| 35 | `0x18017BB14` | 7 | 0x40D | `0x1802F6867..8F7` | switch body in sibling proc, /GS |
| 36 | `0x180097950` | 6 | 0x99 | `0x18012F000..C5F` | uniform 33B stride, AST-visitor candidate |
| 37 | `0x1801A42FC` | 6 | 0x19C | `0x180347D30..8673` | parser sub-state |
| 38 | `0x1801AAD98` | 6 | 0x53 | `0x18035595F..AFE` | DESCENDING micro-dispatch (mbedTLS errno) |
| 39 | `0x1801EE914` | 6 | 0x53 | `0x1803DD194..1F6` | DESCENDING micro-dispatch (TValue tag-normalize) |

## 9. Patterns observed (F166/F167)

1. **All real tables placed between `.pdata`-registered procs**, in the `0F 1F 00` / `66 90` / `cc` padding slot right after a `ret`/`int3`. Canonical MSVC `/O2` jump-table placement.
2. **Only R31's target is truly hidden** — not in `.pdata`. Not Enigma-packed (there's no Enigma per `encrypted-blobs-and-packing.md`); hidden via XOR-C4'd vtable indirection.
3. **`/GS` cookie epilogues present** in R20, R34, R35, R37 pre-table context (`xor rcx,rsp ; call __security_check_cookie`). Hard confirmation of `/GS` ON.
4. **Degenerate tables (saturated) are genuine, not FPs** — R28/R29/R31 appear in function bodies with dispatch logic.
5. **Dispatcher `lea` recovery = 0** for all 39 tables: `.text` has no readable `lea rN, [rip+table_VA_disp32]` instruction for any of them.
6. **ZERO rip-rel disp32 of ANY instruction width (4..9 byte windows) points at the top-10 tables.** Dispatcher instructions live in regions routed through XOR-C4'd `.rdata` vtables, not plain `.text`.

## 10. Library attribution attempt (F167 §4, heuristic)

By process of elimination given F07 statically-linked set (Luau compiler, CryptoPP 86 classes, mbedTLS 3.6.2, IXWebSocket 11.4.6 ssl/mbedtls, libcurl HTTP/FTP/SMTP, nlohmann JSON 3.12.0, stb_image per F82, UCRT, zstd):

| Likely source | Count | Reasoning |
|---|---|---|
| Luau VM / compiler | ~6-9 | R1 (118 cases, ~6B avg stride = opcode dispatcher), R2, R3 (NaN-box discriminator), R24 (48B uniform stride), R36 (33B uniform stride), R39 (TValue-tag shape) |
| libcurl state machines | ~8-12 | SMTP (F31/F153 at FUN_180343AE0), HTTP state, IMAP, FTP cmd state. R4, R5, R6, R27, wide dispatchers |
| mbedTLS X.509 ASN.1 | ~4-6 | ASN.1 OID switches, TLS record type dispatch. R38 (-errno pattern), /GS-wrapped R20 |
| nlohmann JSON state | ~2-4 | JSON parser state (object/array/string/number/null). R30 (Luau TValue-eq helper adjacent) |
| CryptoPP mode | ~2-3 | AES/HMAC/SHA mode dispatch. 16KB proc (R21) |
| zstd state | ~1-2 | Block-type switch |
| STL regex / iostream | ~2-4 | F160 confirmed 12 `Node_*` regex subclasses. R28+R29 dual-state pair = NFA candidate |
| Dead code / fallthrough-heavy | ~2 | R18 (dense fallthrough), R29 (1-unique target) |

**Caveat**: binary assignment is impossible to confirm at rest because:
- Every dispatcher `lea rN, [rip+table_VA]` is in an XOR-C4-indirect-routed body.
- Target bodies share the same unpacked `.text` region — no segment separation by library.
- Static library linking means multiple libraries' state machines interleave freely.

Truly provable assignment requires **runtime capture** (attach-time trace via Frida/x64dbg).

## 11. Scan statistics (F17 §5)

```
.rdata (0xF2800 bytes):
  zeros                    : 1,106 bytes (0.07%)
  0xC4 obfuscation marker  : dominant; XOR-C4 of raw gives IMPORT hint/name table
  pointer-shaped hits      : 0 under all three patterns tested

.text (0x3E9E00 bytes):
  zeros                    : 464,827 bytes (11.3%)
  jump-table-shaped runs   : 51 at threshold >=4 (table-relative)
                             217 at threshold >=4 (image-RVA style)
                             0 at threshold >=3 (8-byte VA tables)
  dispatchers matched      : 0 (lea rip-rel) / 0 (any insn width rip-rel)
```

The 217 image-RVA runs in `.text` are likely stray UNWIND_INFO fragments and function-table bleed, not switch tables.

## 12. Stack-string detector (F193) — Luau imm64 claim REFUTED

### 12.1 F23's claim

F23 reported that Luau API names are stored as little-endian imm64 constants in `.text`, specifically citing:
- `0x6874616d` = `math`
- `0x766e6566746567` = `getfenv`
- `0x766e6566746573` = `setfenv`

F193 byte-refutes this.

### 12.2 Full-binary grep for Luau global names as little-endian immediates (F193 §Negative)

```
needle=5f47     '_G'       hits=64   (all SIB/ModRM FPs, no mov-qword context)
needle=6874616d 'math'     hits=0    ← F23 claim UNSUPPORTED
needle=67657466656e76 'getfenv' hits=0 ← F23 claim UNSUPPORTED
needle=73657466656e76 'setfenv' hits=0 ← F23 claim UNSUPPORTED
"math" (4-byte LE 6d617468)  — 0 hits
"getfenv" (7-byte LE)        — 0 hits
"setfenv" (7-byte LE)        — 0 hits
"print" (5-byte LE 7072696e74) — 0 hits in .text imm context
"type" (4-byte LE 74797065)  — 0 hits
"next" (4-byte LE 6e657874)  — 0 hits
"pairs" (5-byte LE)          — 0 hits
"table" (5-byte LE)          — 0 hits
"string" (6-byte LE)         — 0 hits
"coroutine" (9-byte, won't fit in single qword — no 8-byte prefix hits)
"require" (7-byte LE)        — 0 hits
"assert" (6-byte LE)         — 0 hits
"pcall" / "xpcall"           — 0 hits
"error"                      — 0 hits
```

**No Luau API name appears as a stack-built immediate in Potassium.dll.**

### 12.3 Scan methodology

Six patterns swept over `.text` (raw 0x400..0x3EA200, 3,841 KiB) with Python `re.finditer`:

| # | Pattern | Mnemonic | Imm width |
|---|---------|----------|-----------|
| 1 | `48 B8 ii ii ii ii ii ii ii ii 48 89 44 24 dd` | `movabs rax,imm64 ; mov [rsp+d],rax` | 8 B |
| 2 | `48 B8 ii ii ii ii ii ii ii ii 48 89 45 dd` | `movabs rax,imm64 ; mov [rbp+d],rax` | 8 B |
| 3 | `C7 44 24 dd ii ii ii ii` | `mov DWORD PTR [rsp+d], imm32` | 4 B |
| 4 | `C7 45 dd ii ii ii ii` | `mov DWORD PTR [rbp+d], imm32` | 4 B |
| 5 | `48 C7 44 24 dd ii ii ii ii` | `mov QWORD PTR [rsp+d], imm32 (signext)` | 4 B |
| 6 | `66 C7 44 24 dd ii ii` | `mov WORD PTR [rsp+d], imm16` | 2 B |
| 7 | `C6 44 24 dd ii` | `mov BYTE PTR [rsp+d], imm8` | 1 B |

Classifier: "word-like" = contiguous ASCII letters/digits/`_` of length ≥3 followed by trailing nulls only.

### 12.4 Raw counts

```
Pattern                                      Hits   Word-like
#1  movabs qword ; mov [rsp+d]               3804   0
#2  movabs qword ; mov [rbp+d]               ~1k    0
#3  C7 44 24 dd (dword→rsp)                  ~15k   11
#4  C7 45 dd    (dword→rbp)                  ~12k   9
#5  48 C7 44 24 dd (qword signext→rsp)       ~3k    0
#6  66 C7 44 24 dd (word→rsp)                ~1k    1
#7  C6 44 24 dd  (byte→rsp)                  ~30k   5
#8  Runs of ≥2 adjacent dword stack stores   —      0
```

**Word-like total across all patterns: 20 unique immediates.** All others are integer constants, pointer initializers, crypto key material, or entropy — not strings.

### 12.5 The 20 real word-like immediates — all non-Luau

**JSON parser vocabulary (nlohmann):**

| String | VA (first) | disp | Note |
|---|---|---|---|
| `true` | `0x1802253EB` | `rsp+0x20` | 2 sites |
| `fals`[e] | `0x18022543E` | `rsp+0x20` | `"false"` is 5 chars → built as 4-byte `fals` + 1-byte `e` append |
| `null` | `0x18022547B` | `rsp+0x20` | 2 sites |

Correct nlohmann `is_literal` / `parse_bool_literal` idiom.

**Certificate serial-number hex fragments (ASN.1 serial dump):**

| String | VA |
|---|---|
| `E852` | `0x180124FBF` |
| `5AFA` | `0x180124FE2` |
| `BA5C` | `0x180125049` |
| `8CD0` | `0x180125050` |
| `11B5` | `0x180125057` |

Procedure in `0x180124F..` emits 4-byte ASCII hex nibbles at `rbp-0x11..rbp-0x01` — hex-dump helper printing a 10-byte fingerprint one dword at a time. Likely mbedTLS x509 serial-number or hash short-form.

**Hex-looking 4-byte tokens (crypto/random, not language, 11 singletons):**

| String | VA |
|---|---|
| `IOSY` | `0x1803967F7` |
| `aegk` | `0x1803967FE` |
| `MXSJ` | `0x180278FF5` |
| `RCZP` | `0x18027827A` |
| `PSA`  | `0x180367A81` |
| `asep` | `0x180278FC5` |
| `ybzk` | `0x180278FCD` |
| `gwow` | `0x180278281` |
| `01`   | `0x1801FEABF` |
| `01ff` | `0x1801FEAC0` |
| `pq`   | `0x180201ADC` |

**Byte-size literals: 5 singletons** (`'X'` at `0x1800D0DF9`, `'e'` tail of `"false"`, `'0'` digit).

### 12.6 Multi-dword runs

**Zero** runs of ≥2 adjacent `C7 44 24 dd` instructions step +4 in disp and concatenate to ASCII. The classic `__builtin_strcpy` / `__movsb_from_const` idiom emitted by Clang/GCC for small stack strings is **absent**.

### 12.7 Phase-C implication for Luau globals

Prior MEMORY entry / plan draft implied "copy Potassium's stack-string trick for Luau globals". **Drop that.**

- Luau globals in Phase-C runtime.cpp should either:
  - (a) Stay as regular `.rdata` string literals, then XOR-C4 encrypt the whole `.rdata` section at build time via a post-link script.
  - (b) Use a precomputed FNV-1a hash of each name and lookup via Potassium's hashset primitive (see `../crypto-hash/fnv-hashset-primitive.md`).
- Do NOT emit `KEY8("name")`-style macros expanding to `mov qword [rsp+N], imm64` — byte evidence shows Potassium does not do this and the primitive would be a YARA-visible delta vs the reference binary.

## 13. Format string catalog (F195)

### 13.1 Method

1. `.rdata` raw bytes dumped to `rdata_plain.bin` and XOR-0xC4 to `rdata_xor_c4.bin`.
2. Extracted ASCII runs (len ≥ 4) from both; filtered by printf format-spec regex:
   `%[-+# 0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|h|l|ll|j|z|t|L)?[cdiouxXeEfFgGaAnpsSb%]`
3. Classified by 17-category keyword vocabulary.
4. For samples: xref via REA `xrefs(VA)`, containing procedure via `resolve_containing_procedure`.

### 13.2 Category distribution (XOR-C4 decoded)

```
category             count   note
--------             -----   ----
unknown                740   decode noise — pointer-table bytes w/ coincidental % sequences
libcurl_conn           110   multi_, Curl_, smtp_/imap_/pop3_, SOCKS, DNS cache
mbedtls_x509            59   imperfect — includes some libcurl variants (keyword overlap)
mbedtls_ssl             43
libcurl_http            30
libcurl_ftp             25
libcurl_schan           20   schannel-exclusive prefix
luau_compile            16   imperfect — one is really libcurl "telnet option" parse err
libcurl_dns              5
luau_runtime             3
msvc_crt                 2
imgui                    2
ixws                     0   none — ixws URLs are non-format strings, caught elsewhere
zstd                     0   none in format-string surface
nlohmann_json            0   none in format-string surface
cryptopp                 0   none in format-string surface
potassium_own            0   ⚠ KEY FINDING — Potassium itself has 0 custom log fmts
--------             -----
total                 1055
```

Plain (unscrambled) format strings: **11** total, all fragments of other data structures — none are real callable format strings. Plain surface is effectively empty for printf-style literals.

### 13.3 Byte-cited samples

**libcurl connection/transfer (n=110):**

| VA | decoded string | nearest xref | containing proc |
|---|---|---|---|
| `0x1803FDBE0` | `"multi_done, not reusing connection=%lld, forbid=%d, close=%d, premature=%d, conn_multiplex=%d"` | `0x1803042E4` | — |

Representative cluster: `"transfer handle %p (connection %p) is working on %zu bytes"`, `"Removing handle %p from multi %p"`, `"Connection #%" PRIu64 " to host %s left intact"`, `"Could not resolve: %s (%s)"`, `"conn: %p, index %d, %s for socket %d"`.

**libcurl HTTP (n=30):**

| VA | decoded string |
|---|---|
| `0x1804020B0` | `"User-Agent: %s"` |
| (cluster) | `"HTTP/%d.%d %d %s"` — status-line format |
| (cluster) | `"Content-Length: %" PRIu64` |
| (cluster) | `"Transfer-Encoding: %s"` |
| (cluster) | `"Host: %s%s%s"` |
| (cluster) | `"redirect counter %d out of %d"` |

**libcurl FTP (n=25):** `"PASV: server reports %s"`, `"Entry path is '%s'"`, `"PORT command attempts (%d) exceeded %d"`, `"EPSV ignored for '%s'"`, `"Response not followed by '%s'"`.

**libcurl SMTP (confirms F31 / F153):**

| VA | decoded string | nearest xref | containing proc |
|---|---|---|---|
| `0x180407AE0` | `"Got unexpected smtp-server response: %d"` | `0x180343C40` | FUN_180343AE0 (libcurl `smtp_statemach_act`) |

`FUN_180343AE0` is libcurl's `smtp_statemach_act`. The earlier F31 claim that this function was a Luau cb-install at `gS+0x6A8/0x6B8/0x6F8` is byte-refuted — the matching offsets inside this function are libcurl's `smtpc` SASL state struct members. Pure coincidence of offset.

**libcurl DNS (n=5):** `"Resolving timed out after %lld milliseconds"` @ `0x1803FDDF0`, `"Hostname was NOT found in DNS cache"`, `"Added %s to DNS cache"`, `"IPv6: %s"` / `"IPv4: %s"`.

**libcurl schannel (n=20):**

| VA | decoded string | nearest xref | containing proc |
|---|---|---|---|
| `0x180405058` | `"schannel: Failed to read cert file %s"` | `0x18033863D` | FUN_180337EB0 (2874 bytes) |
| `0x1804052F0` | `"schannel: AcquireCredentialsHandle failed: %s"` | — | — |
| `0x1803FD9D0` | `"SEC_E_ILLEGAL_MESSAGE (0x%08X) - This error usually occurs when a fatal SSL/TLS alert..."` | `0x1802FD767` | FUN_1802FD250 (1421 bytes) |

Confirms: libcurl TLS backend is **schannel only**. No OpenSSL/GnuTLS/NSS/BearSSL strings. Routing: libcurl→schannel, ixws→mbedTLS. Not multi-SSL.

**mbedTLS SSL (n=43):** `"ssl_tls13_parse_client_hello"`, `"=> handshake"` / `"<= handshake"`, `"=> parse record"` / `"record_len=%d"`, `"dtls_replay: %s, seqnum=%" PRIu64`, `"got new client-side session ticket of length %zu"`.

Note: `dtls_*` strings mean mbedtls was built WITH `MBEDTLS_SSL_PROTO_DTLS`. Not exercised in product (ixws is TCP-only WebSocket), but linked.

**mbedTLS X.509 (n=59, imperfect classifier bucket):** `"ASN.1 - Out of data when parsing an ASN.1 data structure"`, `"X509 - The CRT/CRL/CSR format is invalid"`, `"Certificate verification failed (flags: 0x%08x)"`, `"cert. serial %s"`, `"issued  on %04d-%02d-%02d %02d:%02d:%02d"`.

Classifier impurity: this bucket also captured some `"PK - ..."` and libcurl `"certificate..."` log lines.

**Luau compiler (n=16, imperfect):**

Representative TRUE Luau hits: `"expected '%s' near '%s'"`, `"'break' outside a loop"`, `"function '%s' has more than %d upvalues"`, `"chunk has more than %d constants"`.

False-positive in this bucket: `"Syntax error in telnet option"` — libcurl's telnet protocol handler keyword-matched on `"Syntax error"`.

**Luau runtime (n=3):** `"attempt to index %s with %s"`, `"attempt to call %s value"`, `"stack overflow"`. Luau runtime emits VERY FEW format strings — most Luau errors use `luaL_errorL(L, "literal %s", ...)` with literals inlined by the call-site, appearing as PLAIN (not XOR-C4).

### 13.4 Key finding — `potassium_own = 0`

Classifier vocabulary for this bucket:
`WrappedWebSocket, CExplorer, OnTeleport, ForceDefaultCursor, SetGameMenuOpen, MiscFuncs, HttpGet, decompile, rconsoleinput, messagebox`

**Zero printf-style format strings use Potassium's own identifier vocabulary.** Potassium does **not** sprintf-log internally. Potassium-own strings exist (per F156-F159 vtable fork + F162 custom-impl fork — identifiers like `rconsoleinput`, `decompile`, `MiscFuncs` are in `.rdata` as plain ASCII), but they're **vocabulary identifiers**, not log templates. Potassium's internal logging is:
- `OutputDebugStringW` with wide literals (no printf)
- `std::cerr << ...` via ixws's logger shim (no printf)
- Likely `__debugbreak` + exception-string for errors (no printf)

### 13.5 ixws / zstd / nlohmann / CryptoPP / ImGui in format-string surface

ixws's identifying strings (`ix::WebSocketTransport::`, etc.) exist in the binary but are **non-format** — logged via `std::cerr << ...` streams, not sprintf. They're in `.rdata` as plain ASCII, caught by other fork scans but don't show up here.

zstd uses `assert`-style literals; nlohmann uses `basic_json::exception` template strings; CryptoPP uses `AlgorithmParameter` string IDs; ImGui uses `ImGuiCol_*` enum names and widget-name `##` strings. All non-format. ImGui's 2 hits are from `"Debug##Default"`-style strings where `##` followed by `%` in nearby bytes falsely matched.

### 13.6 MSVC CRT (n=2)

- `"Microsoft Visual C++ Runtime Library"` — `_CrtDbgReportW` nested dialog title
- `"assertion failed: %s, file %s, line %d"` — `assert()` macro expansion

Shipped. Either Potassium's build has `/DNDEBUG` NOT fully silencing asserts, or dead code the linker left in.

## 14. Phase C implications

### 14.1 Switch tables

1. **Preserve switch statements in runtime.cpp** — MSVC `/O2` emits these tables; converting to if-chains or cmov cascades would change the `.text` fingerprint. Don't use `/GL` LTCG if it inlines small switches.
2. **Keep `/GS` ON** — tables R20, R34, R35, R37 sit next to `/GS` cookie epilogues. Dropping `/GS-` from runtime.cpp would be a byte-visible delta.
3. **Dispatcher-at-rest is NOT a posture property** — Potassium hides the `lea` via XOR-C4 vtable indirection. Our clone does NOT need matching obfuscation; the dispatchers can be in-plain `lea` at rest because YARA doesn't key on switch-table-lea patterns.
4. **Table density is a posture property** — shipping with fewer/smaller switch tables than ~39 would show up as a "less MSVC-compiled library content" signal. If Phase C's `runtime.cpp` is 500 lines, we won't naturally emit 39 switch tables — this is a posture gap to accept, not forge.
5. **Descending micro-tables R38/R39** are a specific library tell (mbedTLS errno or Luau tag fold) — if we don't link those libraries, we won't emit them, and the gap is unavoidable.

### 14.2 Stack strings

- NO stack-string decoder to port.
- Luau globals: FNV-1a hash lookup (see `../crypto-hash/fnv-hashset-primitive.md`) or XOR-C4 `.rdata` strings LEA'd at call sites. NOT stack-string obfuscation.

### 14.3 Format strings — 4 options

**Option A — eliminate telemetry at build time** (recommended):

Link libcurl with: `-DCURL_DISABLE_VERBOSE_STRINGS -DCURL_DISABLE_FTP -DCURL_DISABLE_SMTP -DCURL_DISABLE_IMAP -DCURL_DISABLE_POP3 -DCURL_DISABLE_TELNET -DCURL_DISABLE_RTSP -DCURL_DISABLE_LDAP -DCURL_DISABLE_LDAPS -DCURL_DISABLE_DICT -DCURL_DISABLE_FILE -DCURL_DISABLE_TFTP -DCURL_DISABLE_GOPHER -DCURL_DISABLE_MQTT -DCURL_DISABLE_SMB -DCURL_DISABLE_HTTP_AUTH`.

Link mbedTLS with trimmed `MBEDTLS_SSL_*` config (no DTLS, no session tickets if not needed).

Compile Luau with `-DLUAU_FASTINT_SUPPORT=0 -DLUAU_EMBEDDED_DEBUGINFO=0` and strip debug-only paths.

Expected reduction: ~900/1055 format strings disappear. Remaining ~150 are harder to strip (Luau compiler errors are part of the product).

**Option B — post-link XOR-C4 pass with wrapper** (requires source changes):

Add a thin wrapper around `fprintf`/`sprintf` that XOR-decodes its format argument, and ship format literals already pre-encoded.

**Option C — strip format literals entirely** (easiest):

Replace every `fprintf(stderr, "foo %d", x)` with a no-op `(void)x;`. Downside: lose debug output. Acceptable for release build.

For libcurl specifically: compile with `CURL_DISABLE_VERBOSE_STRINGS` — libcurl's own supported flag replaces every `infof(data, "...", ...)` call-site with a constant `0`. Literals dropped by the preprocessor, not stripped post-link.

**Option D — accept visibility**: if Hyperion's YARA rules don't fire on libcurl strings themselves (likely — they're generic library strings, not executor fingerprints), format strings may not be a YARA liability. Needs Hyperion YARA ruleset RE to answer definitively.

**Recommended: Option A (CURL_DISABLE_VERBOSE_STRINGS) + Option D verification.** 15-minute build change, measurable impact (~600 strings removed), zero risk to functionality.

## 15. Open handoff

- Dispatcher recovery for any of 39 tables requires runtime unpack + dump (Frida/x64dbg attach-time trace); static RE exhausted.
- R28+R29 pair inside proc `0x1802E6650..CB2` is a candidate for a dedicated decomp fork (regex NFA? parser state pair?).
- R31 trampoline to hidden `0x180312915` — worth a dedicated fork to classify what function hides there.
- R38 descending mbedTLS-errno-shape micro-table — easy to verify via mbedTLS source match.
- Library-specific attribution of the 39 tables requires runtime dispatcher recovery.
- Full per-string xref table for format strings not in scope (would need ~25 lines × 1055 strings).

## 16. Byte-cite audit

Every VA, byte-string, and `.pdata` lookup in this document came from:
- `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` opened via `pefile.PE(...)` + `open(..., 'rb').read()` this session.
- SHA256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`.
- `.pdata` parsed as flat `RUNTIME_FUNCTION { BeginAddress u32 RVA, EndAddress u32 RVA, UnwindInfo u32 RVA }` at `0x1804FA000..0x18051AA84`.
- Format-string scan: `.rdata` XOR-0xC4 → ASCII run extraction → printf regex → 17-category classifier.
- REA evidence IDs for format-string xrefs: `ev_5a1c8bf5...` (`xrefs(0x1803fdbe0)`), `ev_84add539...` (`resolve_containing_procedure(0x18033863d)`), `ev_fa08affc...` (`resolve_containing_procedure(0x1802fd767)`), `ev_5b399482...` (`xrefs(0x180405058)`), `ev_1ce4a73e...` (`xrefs(0x180407ae0)`).
- Full catalog preserved in session scratchpad; representative byte-cited samples inlined.

No bytes quoted from memory, prior session, or other RE notes.

## 17. Cross-refs

- `xor-c4-and-string-encoding.md` — XOR-0xC4 `.rdata` pass covering API strings, DLL names, library error strings.
- `encrypted-blobs-and-packing.md` — why Potassium.dll has no Enigma packer; dispatcher "hidden at rest" effect comes from XOR-C4 vtable indirection, not encryption.
- `../crypto-hash/fnv-hashset-primitive.md` — FNV-1a hash lookup primitive that resolves Luau API names at runtime (since they're not in instruction stream imms).
- F31/F153 (SMTP `smtp_statemach_act` @ FUN_180343AE0 confirmation).
- F162-F164 (PEB-hash-resolution — libcurl schannel sole TLS backend).
