# r3-05: decoder for the 57 KB head of the 0x180470000 blob (outer Potassium.exe)

Status: **decoder NOT found in outer.exe. Encoding NOT identified.** One new fact: inner `.text` contains a table-driven UTF-8 step that reads bytes inside the head window through image-base-relative displacements. Round-2 gap 10b missed that addressing form.

Tools: pefile 2024.8.26, capstone 5.0.7, Python 3.12 (`python -I`). No REA.
Scripts (scratch, not durable): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r3_05\` (`s1`..`s11`).

## 0. Targets (verified this session)

| | Outer | Inner |
|---|---|---|
| Path | `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe` | `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` |
| SHA256 prefix (sha256 of file bytes) | `f598bb94` | `e3a33383` |
| Size | 28,502,528 | 10,548,736 |
| ImageBase | `0x140000000` | `0x180000000` |
| Entry RVA | `0xE673A0` | `0x3D7190` |
| Imports | 28 DLLs / 517 names | 0 DLLs / 0 names (IAT built by loader; see gap 10b) |
| Overlay | none | `0x50F600`..end, len `0x500000`, **all zero bytes** (checked first 1 MB, 1048576 zeros) |

Sections, outer (pefile, s1): `.text` VA `0x1000` raw `0x400` (vsz `0xE9F2C7`); `.rdata` VA `0xEA1000`; `.data` VA `0x1A2E000`; `.pdata` VA `0x1A3A000` (71,455 RUNTIME_FUNCTION entries); `.rsrc` VA `0x1B0C000`; `.reloc` VA `0x1B28000`.

Sections, inner (s1): `.text` VA `0x1000`; `.rdata` VA `0x3EB000` raw `0x3EA200`; `.data` VA `0x4DE000`; `.pdata` VA `0x4FA000` (11,147 entries); `.rsrc` VA `0x51B000` (0xF8 bytes); `.reloc` VA `0x51C000`.

Head geometry (inner, s10): `head = [0x180470000, 0x18047E79C)`, length **`0xE79C` = 59,292 bytes** (57.9 KiB, not 57 KB). File offset of head start: `0x46F200` (`.rdata` raw). Tail start `0x18047E79C` = file offset `0x47E79C-0x3EB000+0x3EA200`, i.e. `0x46F200+0xE79C`.

## 1. Constant hits (s1, byte scan; no disassembly)

| Needle | Outer | Inner |
|---|---|---|
| qword `0x180470000` (VA head) | 0 | 0 |
| qword `0x18047E79C` (tail start) | 0 | 0 |
| qword `0x470000` (RVA head start) | 64 | 0 |
| qword `0x46F200` (file-offset / RVA anchor) | 0 | 0 |
| qword `0x46F000` | 0 | 0 |
| qword `0x47E79C` | 0 | 0 |
| qword `0x18046F200` | 0 | 0 |
| dword `0xE79C` (head length) | 0 | 0 |
| dword `0xFFFFE79C` | 0 | 0 |
| dword `0x470000` | 108 | 0 |
| dword `0x46F200` | 0 | 0 |
| dword `0x80470000` (low half of VA) | 1 (`0x19EDD82`) | 0 |
| dword `0x8047E79C` | 0 | 0 |
| head first 32 B `c14e45b6...` (verbatim) | 0 | hit at `0x46F200` only |
| tail marker `b0b6b1a1c4c4c4c4` | 0 | (tail, known) |

Outer qword/dword `0x470000` hits are in data (not code, see s5/s7). Not verified what they index; they are not the head (no head-length or head-VA constant accompanies them).

Non-RIP memory displacements (s7 `memdisp`), range `0x46F000..0x47F200`:
- Outer: **0 hits**.
- Inner: **5 hits**, all inside one function (see section 3).

Code immediates in range (s5, per-pdata-function sweep):
- Outer: **0** (no `0x470000`, `0x46F200`, `0x46F000`, `0xE79C`, `0x180470000` immediate).
- Inner: **0** immediates. RIP-relative operands resolving into `[0x47E79C..)` (the tail): 7, all to tail (`0x47E79C`, `0x47E7A4`). **Zero RIP-relative refs into the head body.** Same as gap 10b.

## 2. Cipher / codec fingerprints (s2, s5, s6)

### 2.1 Constant tables

| Fingerprint | Outer | Inner |
|---|---|---|
| `"expand 32-byte k"` (ChaCha) | 6 hits, first `0x1668200` | 0 |
| `"expand 16-byte k"` | 0 | 0 |
| AES S-box prefix `63 7C 77 7B F2 6B 6F C5` | 0 | 0 |
| AES inv S-box prefix `52 09 6A D5 30 36 A5 38` | 0 | 0 |
| Identity table 0x00..0xFF | 1 (`0x1704250`) | 0 |
| TEA delta `0x9E3779B9` (dword) | 14 | 23 |
| CRC32 table start `0x77073096` | 2 | 0 |
| SHA-256 IV `0x6A09E667` | 4 | 3 |
| Blowfish P0 `0x243F6A88` | 0 | 0 |
| FNV-64 basis | 281 | 150 |
| MD5 init A `0x67452301` | 1 | 8 |

Verdict on constants: **no ChaCha / AES S-box / RC4-identity (in inner) / Blowfish table pinned to the head or its neighbourhood.** The outer identity-256 table at `0x1704250` and the ChaCha strings are not tied to any head reference (no code reaches them in a head-related way; not analysed further).

### 2.2 AES-NI / PCLMUL

Byte-pattern (raw) and mnemonic (s5) counts agree.

- Outer: `aesenc` 119 + `vaesenc` 116, `aesenclast` 21 + `vaesenclast` 20, `aeskeygenassist` 23, `pclmulqdq` 68 + `vpclmulqdq` 224. Across ~13 functions, the biggest are:
  - `0x8F57ED` (135 AES insns, 0 direct callers found)
  - `0x8FF260` (118, caller `0x8E6906`)
  - `0x8FFAC0` (96, caller `0x8DED76`)
  - `0x8FE8A0` (70, 8 callers e.g. `0x8E0238`)
  - `0x900A80` (40, caller `0x8E06E6`)
  - `0x8FE000` (39, 8 callers in `0xE827A0`..`0xE83C91`)
  - `0x8F6050` (23, callers `0x8D0E7E`, `0x8D118E`, `0x8E5C8C`)
  - `0x929B40` (20, caller `0x929DB4`)
  These look like a Rust AES/GCM or key-schedule stack. Not proven to touch the inner image. Not identified by name.
- Inner: `aesenc` 4, `aesenclast` 4, `aesdec` 4, `aesdeclast` 4, `aeskeygenassist` 11, `pclmulqdq` 36. Functions `0x2FBD00` (18 insns, caller `0x2F3E8A`), `0x2FBA3D`, `0x2FB4B0`, `0x2FB610`, `0x394110` (caller `0x394B1F`), `0x394730` (10 callers, e.g. `0x39A447`), `0x2FB8A0` (caller `0x2F0C10`), `0x2FBC94`. None of these touches the head window (no RIP/disp/imm into `0x470000..0x47E79C` inside them).

**AES verdict**: AES-NI is present in both binaries in quantity. **No evidence links it to the head.** No AES S-box in memory, no 16-byte key candidate tied to head access. Not confirmed as the head cipher.

### 2.3 RC4 KSA

No `identity` 256-byte table in inner (0 hits). Outer has one identity table at `0x1704250` (not linked to a KSA loop; not checked). RC4 **not supported** by any evidence.

### 2.4 XOR-0xC4 (the tail's transform)

Instruction-level scan (s5, s6, s7):
- Outer code: **0** `xor` with imm8 `0xC4` (including sign-extended `-0x3C` / `0xFFFFFFC4` forms). **0** immediate `0xC4` in `mov/xor/and` except `mov r8d, 0x3C4` (not a byte key) and `mov ebp, 0xBE1800C4` (not a key).
- Inner code: **0** `xor` with imm8 `0xC4`. One `xor ebx, dword ptr [r8 + 0xC4]` at `0x2F7E76` (memory displacement, not a key).

So the XOR-C4 that decodes the tail is **not** an immediate-XOR in either binary's `.text` as linearly scanned via pdata. Either the key goes through a register/memory operand, or the XOR runs in a path the pdata sweep did not cover (138 inner functions and 83 outer functions had undecoded trailing bytes). **Not verified where the tail decode lives.** Outer has no XOR-C4 template loop (s6 found 122 byte-RMW back-edge loops in outer, all ADD/`mov [rbp+...], 0` or zero-check patterns, none with a constant `0xC4`).

## 3. Decoder candidate (inner): UTF-8 step reading head-end tables

Found by s7 `memdisp` (non-RIP memory displacement in head range) and confirmed by s8 disassembly.

Function: inner **RVA `0x97350`..`0x974DD`** (pdata entry; 131 insns). Prologue `push rbx ... push r15` at `0x97350`. Entry code:

```
0009735d: movzx r10d, byte ptr [rdx]
00097361: lea r13, [rip - 0x97368]        ; r13 = image base 0x180000000 (next-ip 0x97368 - 0x97368)
0009736b: mov eax, r10d
0009736e: shr rax, 3
00097375: movsx r11, byte ptr [rax + r13 + 0x47e750]   ; class table, head-end
...
000973e6: mov edx, r10d / and edx,0x3f / shl edx,0xc ...
000973f0: mov ecx, dword ptr [r13 + rbx*4 + 0x47e788]  ; table
00097408: mov ecx, dword ptr [r13 + rbx*4 + 0x47e738]  ; table
00097444: mov ecx, dword ptr [r13 + rbx*4 + 0x47e770]  ; table
0009744f: cmp edx, dword ptr [r13 + rbx*4 + 0x47e720]  ; table (surrogate/limit check)
00097426: mov dword ptr [r12], edx          ; output code point
00097482: xor r8d, 0x2a ; sar r8d, cl       ; ...
000974a0..: returns count of consumed bytes (1..4) or 0xFFFD replacement path
```

Reading of the code (from the bytes above, not from a reference):
- Reads 1..4 input bytes from `rdx` (bounded by `r8` = length, `cmp rdx, r8` / `jae` guards).
- Class lookup via `(byte >> 3)` into a 32-entry table at head-end; per-class dword tables at `0x47E720`, `0x47E738`, `0x47E770`, `0x47E788`, indexed by class value.
- Writes decoded value to `[r12]`; `shr eax,0xb; cmp eax,0x1b` is the UTF-16 surrogate test (`0xD800 >> 11 == 0x1B`); `mov dword ptr [r12], 0xFFFD` is the replacement-character path.
- This is a table-driven **UTF-8 code-point decoder** (Hoehrmann-style). Identified by instruction structure. **Not verified against a reference implementation** (no reference binary was opened for this).

Head-end tables (XOR-C4 decoded, read from inner file bytes at RVA `0x47E700..0x47E79B`, s9):

```
0x47E720: c4c4 84c4 ...        XOR-C4 -> 00 00 40 00 ...   (dword class/limit table)
0x47E750: c5c5c5c5 c5c5c5c5 c5c5c5c5 c5c5c5c5  -> 01 x16   (byte class table, indices 0..15)
0x47E760: c4c4c4c4 c4c4c4c4 c6c6c6c6 c4c0c7c7 -> 00 x8, 02 x4, 00, 04, 03, 03
0x47E770: c4c4c4c4 c4c4c4c2 c4c4c4c0 c4c4c4c6 -> 00 x7, 06, 04, 02
0x47E780: c4c4c4c4 c4c4c4c4 c4c4c4c4 c4c4c4bb
0x47E790: c4c4c4db c4c4c4cb c4c4c4c3 a1b1b6b0  (tail boundary; tail begins 0x47E79C)
```

So the **last 0x7C bytes of the head are XOR-C4 encoded lookup tables**, and the decoder reads them. The decoder was **not** shown to read the 57 KB body at `0x470000..0x47E71F`.

Callers of `0x97350`: **none found** by any of: direct `call rel32` (s9), RIP-relative `lea/mov` to it (s9), `imm` or `disp` equal to RVA `0x97350` (s11), `.rdata`/`.data` qword `0x180097350` or dword `0x97350` (s10). So it is reached by an indirect path (function-pointer table built at runtime, callback registration, or a path the pdata sweep missed). **Caller not verified.**

## 4. Head decode attempts (first 256 B)

Raw head bytes (`0x180470000`, s10):
```
c14e45b6a263e2e73b28c7c04673e4d94377e6c5e7c5a094d0ecc7c040953a36
a4c5a8a274d4ff3f3a35c5a1c5891d8aa59989dbdbeefdfdef1982c4c63b213b
```

XOR-C4 view (first 64 B, s10):
```
058a817266a72623ffec030482b7201d87b3220123016450142803048451fef2
60016c66b0103bfbfef10165014dd94e615d4d1f1f2a39392bdd460002ffe5ff
```

Tests on XOR-C4 view of the whole head (s10, s2 earlier):
- Valid UTF-8 prefix fraction: **0.0000169** (raw view: 0.0). The head is not UTF-8 text.
- Zero bytes per 4 KB: 72..246 in the XOR-C4 view (3.6%..6%). Strong non-uniformity; distinct byte values 225..256 per 4 KB block.
- 0xC4 per 4 KB raw: same counts (these are the zeros of the XOR-C4 view). 0xC4 density is about 6x uniform, so the head has real structure beyond a plain XOR-C4 layer.

Attempted decodes:
- XOR-C4 (done): gives the 64 B above. Not a recognisable container.
- UTF-8 decoder at `0x97350` (table-driven): **not run.** Emulating 131 instructions with table reads was not done in this session. Would need an emulator (unicorn not checked).
- AES (no key), ChaCha (no key), RC4 (no key): **not attempted**. No key in outer or inner was located (no head-referencing key material; AES tables not present).

Result: **no plaintext recovered for the first 256 B.** The only verified layer on the first bytes is XOR-C4.

## 5. Outer decoder: what was searched, what was not found

- No code in outer references RVA `0x470000` / `0x46F200` / `0x46F000` / `0xE79C` as an immediate or a non-RIP displacement (s5, s7). This rules out a base-plus-constant decode routine in outer that names the head directly.
- No XOR-C4 loop template in outer (s6, s7). The byte-RMW loops found (122) all have zero or ADD bodies.
- Outer does not contain a verbatim copy of the head (raw needle 0 hits) and no single-byte XOR copy of `"This program cannot be run"` other than its own DOS stub at `0x4E` (s7 xor-embed; key 0 only).
- Outer carries 10+ AES/GCM-shaped functions (section 2.2) with no link to the head.

So **outer.exe does not contain a decoder that addresses the head by constant.** Either the outer computes the address at runtime (section-table walk, a base read plus an opaque offset), or the decode runs inside the inner after its entry (in which case the inner function `0x97350` is the only in-binary reader found, and its caller is unknown).

## 6. Corrections to earlier notes

- Gap 10b ("no reader in Potassium.dll, 0 refs into head"): **incomplete.** Scanning only RIP-relative operands and immediates missed base-register-plus-displacement addressing. Inner `0x97350` reads `0x47E720..0x47E78B` via `[r13 + index*4 + disp]` with `r13 = image base`. **Refuted for the table tail; still holds for the 57 KB body.**
- Round-2 "tail bytes decode as `true\0\0\0\0`": still true (tail XOR-C4 strings, gap 10).
- `0xE79C` head length: exact value `59292` bytes, not 57 KB.

## 7. Verdict

- **Encoding identified? NO.** Not XOR-C4 alone, not ChaCha / AES-CTR / RC4 (no evidence), not a standard container (gap 10b).
- **Decoder found in outer? NO.** No constant or code reference to the head window in outer.
- **Decoder found in inner? PARTIAL.** A UTF-8 table decoder at inner RVA `0x97350` reads head-end tables (`0x47E720..`); caller not found; does not read the 57 KB body.
- **Next verifiable step:** find the indirect caller of `0x97350` (scan for `mov reg, imm64` or relocation-patched pointers to `0x180097350` in code; check `.reloc` DIR64 targets; trace the inner entry `0x3D7190` and the outer's `Potassium.exe` mapping code path for an indirect table). Separately, run `0x97350` under an emulator with the table bytes above to check the UTF-8 identification before further claims.
