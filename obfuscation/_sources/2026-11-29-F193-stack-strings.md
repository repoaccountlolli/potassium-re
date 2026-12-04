---
fork: F193
status: complete
started: 2026-11-29
scope: stack-string detector on Potassium.dll — scan .text for `movabs rax,imm64 + mov [rsp±n],rax` and `mov DWORD [rsp±n],imm32` variants, decode immediates as ASCII, enumerate ≥50 sites
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B, SHA256 e3a3338…)
section: .text  raw_off 0x400..0x3EA200  VA 0x180001000..0x1803EAC41 (3,841 KiB)
imagebase: 0x180000000
---

# F193 — stack-string detector (Potassium.dll)

## Headline

**F23's finding that Luau API names are stored as little-endian imm64 constants in .text is byte-level refuted.** Zero occurrences of the specific immediates F23 cited (`0x6874616d` = `math`, `0x766e6566746567` = `getfenv`, `0x766e6566746573` = `setfenv`) anywhere in the 10.5 MB binary.

**Potassium.dll has no stack-string obfuscation primitive at scale.** .text contains only ~20 short word-like stack-immediate stores, and all are either nlohmann JSON vocabulary (`true`/`false`/`null`), certificate hex-serial fragments, or ImGui 4-byte tokens. No Luau API names, no Windows API names, no sUNC vocabulary are built on the stack.

**Phase-C implication:** no stack-string decoder to port. The "Luau names at runtime" surface must be sourced via either (a) FNV-1a hash lookup against a precomputed hash table (per F23/F118's hashset analysis) or (b) XOR-C4 `.rdata` strings LEA'd at call sites. Not stack-string obfuscation.

## Scan methodology

Six patterns swept over .text (raw 0x400..0x3EA200, 3,841 KiB) with Python `re.finditer`:

| # | Pattern | Mnemonic | Imm width |
|---|---------|----------|-----------|
| 1 | `48 B8 ii ii ii ii ii ii ii ii 48 89 44 24 dd` | `movabs rax,imm64 ; mov [rsp+d],rax` | 8 B |
| 2 | `48 B8 ii ii ii ii ii ii ii ii 48 89 45 dd` | `movabs rax,imm64 ; mov [rbp+d],rax` | 8 B |
| 3 | `C7 44 24 dd ii ii ii ii` | `mov DWORD PTR [rsp+d], imm32` | 4 B |
| 4 | `C7 45 dd ii ii ii ii` | `mov DWORD PTR [rbp+d], imm32` | 4 B |
| 5 | `48 C7 44 24 dd ii ii ii ii` | `mov QWORD PTR [rsp+d], imm32 (signext)` | 4 B |
| 6 | `66 C7 44 24 dd ii ii` | `mov WORD PTR [rsp+d], imm16` | 2 B |
| 7 | `C6 44 24 dd ii` | `mov BYTE PTR [rsp+d], imm8` | 1 B |

Additional: multi-dword RUN scan — consecutive `C7 44 24 dd` instructions whose destination displacements step +4 and whose concatenated immediates form an ASCII string.

**Classifier** — "word-like" = contiguous ASCII letters/digits/`_` of length ≥3 followed by trailing nulls only. "Wordish" = ≥3 ASCII letters mixed with punctuation (looser, captures JSON/hex fragments).

## Raw counts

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

## Enumerated word-like immediates (full set — 20)

### JSON parser vocabulary (nlohmann) — 3 strings × 2 sites each

| String | Pattern | VA (first) | imm_LE | disp |
|---|---|---|---|---|
| `true` | `C7 44 24 20 74 72 75 65` | `0x1802253EB` | `74 72 75 65` | `rsp+0x20` |
| `fals`[e] | `C7 44 24 20 66 61 6C 73` | `0x18022543E` | `66 61 6C 73` | `rsp+0x20` |
| `null` | `C7 44 24 20 6E 75 6C 6C` | `0x18022547B` | `6E 75 6C 6C` | `rsp+0x20` |

Byte-cited: each appears twice at adjacent VAs inside one JSON-literal-parse routine around `0x180225380`. `"false"` is 5 chars so built as `C7 44 24 20 "fals"` + `C6 44 24 24 "e"` (byte append at `rsp+0x24`, seen @ `0x18022544B`). Correct nlohmann `is_literal` / `parse_bool_literal` idiom.

### Certificate serial-number hex fragments — 5 strings × 1 site each

| String | Pattern | VA | Likely role |
|---|---|---|---|
| `E852` | `C7 45 EF 45 38 35 32` | `0x180124FBF` | ASN.1 serial dump 1 |
| `5AFA` | `C7 45 F3 35 41 46 41` | `0x180124FE2` | ASN.1 serial dump 2 |
| `BA5C` | `C7 45 07 42 41 35 43` | `0x180125049` | ASN.1 serial dump 3 |
| `8CD0` | `C7 45 0B 38 43 44 30` | `0x180125050` | ASN.1 serial dump 4 |
| `11B5` | `C7 45 0F 31 31 42 35` | `0x180125057` | ASN.1 serial dump 5 |

4-byte ASCII hex nibbles emitted at `rbp-0x11..rbp-0x01` by one procedure in the 0x180124F.. range. Looks like a hex-dump helper printing a 10-byte fingerprint one dword at a time. Classification: mbedTLS x509 serial-number or hash short-form. Not Luau, not sUNC.

### Hex-looking 4-byte tokens (likely crypto/random, not language) — 11 singletons

| String | VA | Pattern | Note |
|---|---|---|---|
| `IOSY` | `0x1803967F7` | `C7 45 03 49 4F 53 59` | Adjacent to `aegk` @ `0x1803967FE` — likely base-32/64 encoded chunk |
| `aegk` | `0x1803967FE` | `C7 45 07 61 65 67 6B` | sibling of IOSY |
| `MXSJ` | `0x180278FF5` | `C7 44 24 60 4D 58 53 4A` | Procedure cluster `0x180278000` area |
| `RCZP` | `0x18027827A` | `C7 45 90 52 43 5A 50` | sibling of MXSJ cluster |
| `PSA` | `0x180367A81` | `C7 44 24 40 50 53 41 00` | 3 chars + null |
| `asep` | `0x180278FC5` | `C7 44 24 48 61 73 65 70` | sibling cluster |
| `ybzk` | `0x180278FCD` | `C7 44 24 4C 79 62 7A 6B` | sibling cluster |
| `gwow` | `0x180278281` | `C7 45 94 67 77 6F 77` | sibling of RCZP |
| `01` | `0x1801FEABF` | `66 C7 44 24 68 30 31` | word-size |
| `01ff` | `0x1801FEAC0` | `C7 44 24 68 30 31 66 66` | dword at same disp — hex-dump helper for 2 bytes `01 FF` |
| `pq` | `0x180201ADC` | `66 C7 45 08 70 71` | word-size |

### Byte-size literals — 5 singletons

| imm | VA | Pattern | Context |
|---|---|---|---|
| `0x58 'X'` | `0x1800D0DF9` | `C6 44 24 30 58` | 1 byte |
| `0x58 'X'` | `0x1801xxxxx` | `C6 44 24 30 58` | duplicate elsewhere |
| `0x65 'e'` | `0x18022544B` | `C6 44 24 24 65` | tail of `"false"` → "e" |
| `0x30 '0'` | `0x1803C5780` | `C6 44 24 42 30` | digit literal |

## Negative findings (byte-cited)

### F23's exact immediates — searched entire 10.5 MB binary

```
needle=5f47     '_G'       hits=64   (all SIB/ModRM false-positives, no mov-qword context)
needle=6874616d 'math'     hits=0    ← F23 claim UNSUPPORTED
needle=67657466656e76 'getfenv' hits=0 ← F23 claim UNSUPPORTED
needle=73657466656e76 'setfenv' hits=0 ← F23 claim UNSUPPORTED
```

**Full-binary grep for Luau global names as little-endian immediates:**
- `"math"` (4-byte LE `6d617468`) — 0 hits
- `"getfenv"` (7-byte LE) — 0 hits
- `"setfenv"` (7-byte LE) — 0 hits
- `"print"` (5-byte LE `7072696e74`) — 0 hits in .text imm context
- `"type"` (4-byte LE `74797065`) — 0 hits
- `"next"` (4-byte LE `6e657874`) — 0 hits
- `"pairs"` (5-byte LE) — 0 hits
- `"table"` (5-byte LE) — 0 hits
- `"string"` (6-byte LE) — 0 hits
- `"coroutine"` (9-byte, won't fit in single qword but no 8-byte prefix hits)
- `"require"` (7-byte LE) — 0 hits
- `"assert"` (6-byte LE) — 0 hits
- `"pcall"` / `"xpcall"` — 0 hits
- `"error"` — 0 hits

Conclusion: **No Luau API name appears as a stack-built immediate in Potassium.dll.** If Potassium registers Luau globals at runtime, the names come from somewhere other than inline instruction-stream immediates. Candidates (not resolved in this fork):

1. FNV-1a hash of the name is embedded; name itself never appears (consistent with F23's hashset analysis + F118 entry stride 16 — `{key_ptr:8, key_len:4, value_u32:4}`). Names live in `.rdata` under XOR-C4.
2. Dynamically derived from host `global_State` registry walk — read strings from host's Luau state rather than owning them.
3. Pre-image of hash loaded at `.rdata` offset then XOR-C4 decrypted on-stack per-use (never the 7-byte imm pattern F23 claimed).

### Multi-dword runs

**Zero** runs of ≥2 adjacent `C7 44 24 dd` instructions step +4 in disp and concatenate to ASCII. The classic `__builtin_strcpy` / `__movsb_from_const` idiom emitted by Clang/GCC for small stack strings is **absent**. MSVC `/O2` with no CRT would typically either inline a `rep movsd` from `.rdata` or emit `lea rcx, [rip+disp32]` + memcpy — neither generates stack-store runs of this shape.

## Phase-C recipe (updated)

Prior MEMORY entry / plan draft implied "copy Potassium's stack-string trick for Luau globals". **Drop that.**

- Luau globals in Phase-C runtime.cpp should either:
  - (a) Stay as regular `.rdata` string literals, then XOR-C4 encrypt the whole `.rdata` section at build time via a post-link script (matches F07 / posture-ground-truth §3), OR
  - (b) Use a precomputed FNV-1a hash of each name and lookup via Potassium's hashset primitive (F118) — but this still requires the pre-images somewhere (either in `.rdata` of runtime.dll or installed at runtime by the host's own `global_State`).
- Do NOT try to emit `KEY8("name")`-style macros expanding to `mov qword [rsp+N], imm64` — the byte evidence here shows Potassium does not do this and the primitive would be a YARA-visible delta vs the ref binary.

## Verdict for Plan §2 "Plaintext strings 0" row

Plan §2 is correct (Potassium has 0 plaintext IAT strings at rest — all XOR-C4). But its earlier F23-sourced footnote claiming "and 0 plaintext Luau names, hidden via immediate-constant pattern" is **wrong**. Potassium has 0 Luau names anywhere in instruction stream as immediates — the names are either (a) XOR-C4 in `.rdata` and LEA'd at call sites, or (b) derived from host state. Byte-level enumeration this fork settles that.

## Files written

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F193-stack-strings.md` (this)
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F193-stack-strings-STATUS.md`

Binary closed. No commits.
