---
scope: F17 jump table candidates
status: complete
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes)
method: static scan of .text and .rdata, byte-cited via pefile + raw PE file reads this session
non-overlap: Fork F16 covers vtables (pointer-to-disparate-functions). This file covers jump tables (pointer-to-within-one-function, from switch dispatch).
---

# F17 — Jump table candidates (switch dispatch)

## 0. TL;DR

- **`.rdata` holds ZERO jump tables.** The whole section is XOR-0xC4-obfuscated IMPORT name table / metadata; pointer-shaped hits = 0 under all three MSVC x64 patterns tested.
- **`.text` holds 51 jump-table-shaped tables** (threshold ≥4 consecutive 4-byte table-relative offsets whose targets land in `.text`). Classic MSVC `switch` tables embedded in the code section, often immediately after the function body that ends with `ret; pad`.
- **0 dispatch sites found via `lea reg,[rip+disp32]`** targeting any of those tables. **And 0 rip-rel disp32 of ANY instruction width** (tested 4–9 byte windows) points at the top-10 tables. ⇒ the code that reads these tables is Enigma-packed at rest — only the DATA remains readable.
- Top 3 candidates:
  1. `VA 0x1800D6C64` — **118 entries**, target spread `0x2BE` (tight; one function body). Very dense switch dispatcher.
  2. `VA 0x1800E141C` — **69 entries**, target spread `0x374`.
  3. `VA 0x180162B40` — **51 entries**, target spread `0x12EE`.

## 1. Section bounds (byte-cite via pefile)

```
ImageBase  0x180000000
.text      VA 0x180001000-0x1803EAC41  vsize=0x3E9C41  raw 0x400-0x3EA200
.rdata     VA 0x1803EB000-0x1804DD748  vsize=0xF2748   raw 0x3EA200-0x4DCA00
.data      VA 0x1804DE000-0x1804F90E8  vsize=0x1B0E8   raw 0x4DCA00-0x4E8400
.pdata     VA 0x1804FA000-0x18051AA84  vsize=0x20A84   raw 0x4E8400-0x509000
.rsrc      VA 0x18051B000-0x18051B0F8  vsize=0xF8      raw 0x509000-0x509200
.reloc     VA 0x18051C000-0x180522338  vsize=0x6338    raw 0x509200-0x50F600
```

## 2. `.rdata` is NOT a jump-table container

First 256 bytes of `.rdata` (raw-file byte-cite from `C:\...\Potassium.dll` at raw offset `0x3EA200`):

```
1803EB000: 7a 75 89 c4 c4 c4 c4 c4   1a 75 89 c4 c4 c4 c4 c4
1803EB010: 2a 75 89 c4 c4 c4 c4 c4   c6 76 89 c4 c4 c4 c4 c4
1803EB020: 6a 75 89 c4 c4 c4 c4 c4   14 75 89 c4 c4 c4 c4 c4
1803EB030: f6 12 89 c4 c4 c4 c4 c4   e4 12 89 c4 c4 c4 c4 c4
1803EB040: c8 12 89 c4 c4 c4 c4 c4   38 11 89 c4 c4 c4 c4 c4
1803EB050: 7a 11 89 c4 c4 c4 c4 c4   12 11 89 c4 c4 c4 c4 c4
1803EB060: 2e 11 89 c4 c4 c4 c4 c4   80 12 89 c4 c4 c4 c4 c4
1803EB070: c4 c4 c4 c4 c4 c4 c4 c4   42 15 89 c4 c4 c4 c4 c4
1803EB080: a6 15 89 c4 c4 c4 c4 c4   5a 14 89 c4 c4 c4 c4 c4
...
```

Every qword is of the form `xx xx 89 c4 c4 c4 c4 c4` → high 5 bytes = `c4` (XOR-0xC4 obfuscation marker). Decoded qword (XOR 0xC4 per byte): `xx^C4 xx^C4 4D 00 00 00 00 00` — i.e., RVAs in the `0x004D_xxxx` range, which maps to the `.rdata` region itself (the hint/name table pointed to by IMPORT descriptors).

Consistent with Fork F1 / posture ground-truth §3: entire IMPORT descriptor metadata is XOR-0xC4'd on disk.

Scan results on `.rdata` (threshold ≥3 consecutive hits):

| Pattern | Hits |
|---|---|
| 8-byte VAs pointing into .text | **0** |
| 4-byte image-RVAs pointing into .text | **0** |
| 4-byte table-relative offsets (MSVC switch) | **1** (3 entries, spread `0x140020` — false positive) |

**Conclusion:** no switch tables, no vtables, no RVA tables in `.rdata` at rest.

## 3. `.text` contains the switch tables (51 of them)

Scanner: for every 4-byte offset `i` in `.text`, treat `dword[i]` as a signed 32-bit table-relative offset from VA `TEXT_VA_START + i`. Accept if the resulting target lands inside `[TEXT_VA_START, TEXT_VA_END)` AND the run of ≥4 consecutive such entries also lands in `.text`.

**51 runs matched at threshold ≥4.** Sort by entry count, top 20 below (all VAs byte-cited; "first N raw bytes" are from the raw PE file at `.text` raw offset `table_VA - 0x180001000 + 0x400`):

### Rank 1 — VA `0x1800D6C64` (118 entries, tight)

```
raw file offset: 0xD6064
first 32 bytes: e4 69 0d 00  a2 69 0d 00  f0 69 0d 00  56 6a 0d 00
                3e 6a 0d 00  f6 69 0d 00  ea 69 0d 00  c0 69 0d 00
first 8 target VAs: 0x1801AD648 0x1801AD606 0x1801AD654 0x1801AD6BA
                   0x1801AD6A2 0x1801AD65A 0x1801AD64E 0x1801AD624
target range:  0x1801AD606 - 0x1801AD8C4
target spread: 0x2BE bytes
```

**Classification: jump-table (tight) — a dense 118-way switch.** 118 cases dispatching into `0x2BE` bytes of target code = average ~6 bytes per case, consistent with a Luau opcode dispatcher or similar hot-path interpreter switch. Entries vary — not a repeated-default pattern.

32 bytes BEFORE the table (`0x1800D6C44..0x1800D6C64`):

```
02 00 00 c3 b8 52 02 00 00 c3 b8 53 02 00 00 c3
b8 75 02 00 00 c3 b8 76 02 00 00 c3 33 c0 c3 90
```

Decodes as a chain of `mov eax, imm32; ret` (returning constants `0x252`, `0x253`, `0x275`, `0x276`, `0x0`) ending in `xor eax,eax; ret; nop`. This is an unrelated function's tail → the table is placed in the padding after it.

### Rank 2 — VA `0x1800E141C` (69 entries, tight)

```
raw file offset: 0xE081C
first 32 bytes: f4 0f 0e 00  01 10 0e 00  0e 10 0e 00  1b 10 0e 00
                28 10 0e 00  35 10 0e 00  42 10 0e 00  4f 10 0e 00
first 8 target VAs: 0x1801C2410 0x1801C241D 0x1801C242A 0x1801C2437
                   0x1801C2444 0x1801C2451 0x1801C245E 0x1801C246B
target range:  0x1801C2410 - 0x1801C2784
target spread: 0x374 bytes
```

**Classification: jump-table (tight).** Targets stride ~13 bytes apart consistently — looks like a dispatch into an array of case-bodies of uniform size.

32 bytes before (`0x1800E13FC..0x1800E141C`):

```
48 8D 54 24 30             lea rdx, [rsp+0x30]
48 8D 0D 48 78 41 00       lea rcx, [rip+0x417848]
E8 23 93 01 00             call +0x19323
48 8D 05 3C 78 41 00       lea rax, [rip+0x41783C]
48 83 C4 50                add rsp, 0x50
5B                         pop rbx
C3                         ret
66 90                      nop
```

**Prior function's EPILOGUE, then the table.** No local `lea → mov → jmp` chain to this table — the dispatcher is somewhere else (and nowhere visible at rest).

### Rank 3 — VA `0x180162B40` (51 entries, wide)

```
raw file offset: 0x161F40
first 32 bytes: 27 18 16 00  66 18 16 00  9e 18 16 00  bf 18 16 00
                f1 18 16 00  15 19 16 00  39 19 16 00  5d 19 16 00
first 8 target VAs: 0x1802C4367 0x1802C43A6 0x1802C43DE 0x1802C43FF
                   0x1802C4431 0x1802C4455 0x1802C4479 0x1802C449D
target range:  0x1802C4367 - 0x1802C5655
target spread: 0x12EE bytes
```

**Classification: jump-table (wide) — a 51-way switch over ~4.7KB of target code.**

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

NaN/tagged-pointer discriminator pattern. Not this table's dispatcher — bytes before are part of a different function body.

### Ranks 4–10 — summary table

| Rank | Table VA | Entries | Target range | Spread | Class |
|---|---|---|---|---|---|
| 4 | `0x18011285C` | 37 | `0x180223F32`–`0x1802250A8` | `0x1176` | jump-table (wide) |
| 5 | `0x1800C6634` | 31 | `0x18018BE08`–`0x18018CC04` | `0xDFC` | jump-table (wide) |
| 6 | `0x1800EA524` | 31 | `0x1801D3F27`–`0x1801D4A09` | `0xAE2` | jump-table (wide) |
| 7 | `0x1800934AC` | 23 | `0x180125E67`–`0x180126939` | `0xAD2` | jump-table (wide) |
| 8 | `0x1800E0848` | 19 | — | — | jump-table (candidate) |
| 9 | `0x180162D34` | 16 | — | — | jump-table (candidate) |
| 10 | `0x18010E720` | 15 | — | — | jump-table (candidate) |

Full 51-table list: see `scratchpad/f17_dispatch_out.txt` in the parent agent's session.

### Likely-false-positive tables (spread > 0x40000)

Three "tables" showed very wide spread and should be treated as **false positives** (coincidental 4+ run of offsets that happen to decode into valid .text VAs, likely function-tail padding `c3 0f 1f 00` + mov-eax-imm sequences):

| Table VA | Entries | Spread | Reason |
|---|---|---|---|
| `0x1800935D8` | 41 | `0x15E13C` | First "entry" is `15 0f 1f 00` = `adc eax, imm32` of previous function |
| `0x180174760` | 38 | `0x7CF8E` | First entry `c3 0f 1f 00` = `ret + 3-byte nop pad`; remainder all identical `35 40 17 00` (filler) |
| `0x18012E58C` | 34 | `0xC3AB4` | Same `c3 0f 1f 00` leading pattern |

The pattern `C3 0F 1F 00` is `ret` + `nop [rax]` (3-byte nop) = canonical MSVC function-end padding; the scanner's threshold lets these slip in as "entry 0" when alignment happens to work. Discard.

## 4. Dispatch-site search: ALL negative at rest

### Round 1 — strict `lea reg, [rip+disp32]`

Scanned `.text` for every `48 8D` + modrm (REX.W lea with RIP-rel disp32) and `4C 8D` (same, R8–R15). Computed `insn_end_VA + disp32` for each and matched against the 51 candidate table VAs.

**Result: 0 matches.**

### Round 2 — any-instruction-width rip-rel disp32

Scanned `.text` for every 4-byte dword treated as a signed disp32 relative to each of (insn_len = 4..9). Target hit any top-10 table?

**Result: 0 matches for every top-10 table VA.** (`f17_xref.py` output.)

### Interpretation

MSVC x64 switch dispatch requires loading the table base via an instruction like `lea rax, [rel table]` or `lea r8, [rel table]`. If no rip-rel disp32 in all of `.text` points to these table VAs, then:

- The dispatcher is **Enigma-packed at rest.** When Potassium unpacks at runtime, the dispatcher's `lea` instruction is written into memory and references the table.
- The table VAs themselves are **plaintext at rest** because the data is read by the (encrypted) dispatcher after unpack — Enigma keeps constant pools visible to minimize working-set, while encrypting the hot dispatch code.

This is consistent with the Potassium posture profile: `.text` largely Enigma-packed (`3.8MB` at high entropy), with islands of readable MSVC-compiled helpers (DllMain thunk, cb-install trio, RTC prologues) scattered through it.

## 5. Scan statistics

```
.rdata (0xF2800 bytes):
  zeros                    : 1,106 bytes (0.07%)
  0xC4 obfuscation marker  : dominant; XOR-C4 of raw bytes gives IMPORT hint/name table
  pointer-shaped hits      : 0 under all three patterns tested

.text (0x3E9E00 bytes):
  zeros                    : 464,827 bytes (11.3%)
  jump-table-shaped runs   : 51 at threshold >=4 (table-relative)
                             217 at threshold >=4 (image-RVA style)
                             0 at threshold >=3 (8-byte VA tables)
  dispatchers matched      : 0 (lea rip-rel) / 0 (any insn width rip-rel)
```

The 217 image-RVA runs in `.text` are likely stray UNWIND_INFO fragments and function-table bleed, not switch tables — these sit adjacent to `.pdata`-style data islands which are themselves placed inside Enigma stubs (confirmed by Fork F1's section-layout work).

## 6. Scanner methodology (reproducible)

Three scanners, all byte-cite from the raw PE file (`Potassium.dll` opened `rb`):

1. **8-byte VA table scanner** — iterate `i` in 4-byte steps; if `qword[i]` ∈ `.text`, extend forward while entries remain in `.text`; require ≥3 (round 2) or ≥4 (round 1).
2. **4-byte image-RVA scanner** — same as (1) but entries = `uint32[i]` and target = `ImageBase + entry` ∈ `.text` RVA range `[0x1000, 0x1000 + vsize)`.
3. **4-byte table-relative scanner** (primary for MSVC) — entries = `int32[i]` (SIGNED); target = `(TEXT_VA_START + i) + entry` must ∈ `.text`.

Dispatcher scanner: for every byte offset in `.text`, read a 4-byte signed disp32; for each possible preceding instruction byte count `{0..5}` in front, compute `rip_after = text_offset_va + preceding_bytes + 4 + disp32`; match against the table VA list.

Classification rule: `spread < 0x400` → jump-table (tight), `< 0x4000` → jump-table (wide), `< 0x40000` → suspicious, `>= 0x40000` → likely-false-positive.

## 7. Open questions handed to other forks / later rounds

- **The 118-entry table at `0x1800D6C64` looks like a Luau VM opcode dispatcher.** If Fork F5 (strings) finds any Luau opcode name strings (e.g. `LOP_MOVE`, `LOP_LOADK`), cross-check whether their target code regions overlap with this table's target range `[0x1801AD606, 0x1801AD8C4]`.
- **Dispatcher recovery requires runtime unpack.** A future dynamic pass (attach-time dump of `.text` after Enigma unpacks) is needed to locate the `lea → mov → add → jmp` sequence that consumes each table.
- **The 51 tables' target regions `[0x180125E67..0x1802C5655]`** span a large chunk of `.text`. Comparing these target regions to the function-table (`.pdata` RUNTIME_FUNCTION) list (Fork F1 scope) will reveal which specific functions in `.text` host the switch bodies.

## 8. Byte-cite audit

Every VA and every hex-byte string in this document was produced by one of these reads this session:
- `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` opened with `pefile.PE(...)` for section bounds → script `scratchpad/f17_sections.py`.
- Same file opened with `open(..., "rb")` → scripts `scratchpad/f17_scan.py`, `f17_scan2.py`, `f17_dispatch.py`, `f17_xref.py`.
- Binary SHA-size: 10,548,736 bytes (matches posture ground-truth).
- No bytes quoted from memory, prior session, or other RE notes.
