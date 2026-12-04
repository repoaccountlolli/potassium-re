# gap09b: RobloxEncoder vftable found by shape, encode slot disassembled

Date: 2026-11-30
Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256 prefix `e3a333838daa64d2` (matches gap09 full hash `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`). Size 10,548,736 B.
Tools: pefile 2024.8.26, capstone 5.0.7. No REA. Read-only; nothing executed.
Image base `0x180000000`. File is unrelocated, so stored pointers are VAs.

## Result

| Item | Value | Source |
|---|---|---|
| RobloxEncoder vftable VA | `0x18048E078` (RVA `0x48E078`) | .rdata, XOR-C4 on disk; file off `0x48D278` |
| slot 0 (dtor) | `0x1802C9A90` | qword at `0x18048E078`, decoded |
| slot 1 (encode) | `0x1802C9AC0` | qword at `0x18048E080`, decoded |
| slot 2 | not a text pointer (`0x31425352`, ASCII `RSB1`) | `0x18048E088` |
| entry count | 2 | slot 2 breaks the run |
| Permutation mechanism | **multiplicative**: low byte of each instruction word `= op * 0xE3 (227) mod 256` | encode body, `imul ecx,r10d,0xE3` |
| Table | none in encode | encode body has no table read except the stream itself |
| Switch | none | no `cmp`/`je` ladder in encode |
| XOR constant | none | no `xor` with an immediate in encode |
| Inverse multiplier | `203` (`0xCB`) | `227*203 = 46081 = 0xB401`, low byte `0x01` (arithmetic) |

Uniqueness: among 189 shape candidates (below) exactly one has `imul ..., 0xE3` in slot 1, and exactly one has a `movzx` indexed by `*4` in slot 1. Both are the same function, `0x1802C9AC0`.

## Method

1. Section layout (pefile): `.text` `0x180001000..0x1803EAC41`, `.rdata` `0x1803EB000..0x1804DD748`, `.data` `0x1804DE000..0x1804F90E8`.
2. Density test per section, 8-aligned qwords:

| Section | qwords | plain qword in .text | qword ^ 0xC4C4C4C4C4C4C4C4 in .text |
|---|---|---|---|
| .rdata | 124,137 | **0** | **9,250** |
| .data | 13,853 | 336 | 0 |

3. Shape candidates: runs of 2 to 8 consecutive qwords that each fall in `.text`. Scanned `.data` plain and `.rdata` XOR-C4 decoded. Found 282 runs.
4. COL-shape filter: keep a run only if qword at `vtable-8` decodes into `.rdata` and its first dword decodes to `1` (x64 RTTI COL signature). 184 runs pass, all in `.rdata`. No `.data` run passes.
5. Encoder feature scan on slot 1 of each run (capstone, function extent from `.pdata`, or stop after `ret` followed by `int3`). Features: `movzx` from memory, `xor r/m8, imm8`, indirect jump table, `cmp reg, imm` count, `imul` with immediate. Ranked. Top: `0x18048E078` score 5. Next best: score 4.
6. Confirmation: direct disasm of slot 0 and slot 1, xref scan for `lea reg,[rip+disp]` into the vftable, and the COL cross-check below.

Caveat on step 4: the COL signature is a structural check on the vtable header. It was used as a filter, not as a TD lookup. The COL's type-descriptor pointer was read only after the candidate was chosen, as a cross-check (see below).

## .rdata is XOR-C4 encoded across the whole section

Measured, not inferred from one structure. Top high dwords of raw .rdata qwords (first 64 KB): `0xC4C4C4C5` (5,965 hits, decodes to `0x00000001`), `0xC4C4C4C4` (627, decodes to 0), `0x3B3B3B3B` (307, decodes to `0xFFFFFFFF`). Plain text pointers in .rdata: 0. This is a section-wide per-byte XOR with 0xC4, not only the COL/TD-RVA encoding recorded in gap09.

## RobloxEncoder vftable: raw and decoded

| VA | file off | raw qword (on disk) | decoded (raw ^ C4C4C4C4C4C4C4C4) | meaning |
|---|---|---|---|---|
| 0x18048E070 | 0x48D270 | `0xC4C4C4C5448D335C` | `0x18049F798` | COL pointer (vtable-8) |
| 0x18048E078 | 0x48D278 | `0xC4C4C4C544E85E54` | `0x1802C9A90` | slot 0: dtor |
| 0x18048E080 | 0x48D280 | `0xC4C4C4C544E85E04` | `0x1802C9AC0` | slot 1: encode |
| 0x18048E088 | 0x48D288 | `0xC4C4C4C4F5869796` | `0x31425352` | not a vptr; bytes `52 53 42 31` = `RSB1` |
| 0x18048E090 | 0x48D290 | `0xC4C4C4C5448D3CC4` | `0x18049F800` | COL pointer of the next vtable (BytecodeEncoder) |

Raw values were computed as decoded `^ 0xC4C4C4C4C4C4C4C4`; the decoded values were read from the file bytes this session.

## COL cross-check (after selection, not used to search)

COL at `0x18049F798` (`.rdata`, XOR-C4), decoded dwords:
`[0x1, 0x0, 0x0, 0x4E9820, 0x49F780, 0x49F798]`
- signature `1`, offset `0`, cdOffset `0`
- pTypeDescriptor RVA `0x4E9820` (VA `0x1804E9820`)
- pClassDescriptor RVA `0x49F780`
- pSelf RVA `0x49F798` (= the COL itself, self-consistent)

TD at `0x1804E9820` (`.data`, plain). Name at TD+0x10 = `0x1804E9830`, raw bytes read this session:

```
2e 3f 41 56 57 74 67 71 74 63 4a 73 68 74 69 6a 77 40 40 00
```

Letters shifted -5 mod 26 (case kept): `.?AV` + `RobloxEncoder` + `@@`. Decoded name: `.?AVRobloxEncoder@@`. No `Luau` namespace component in this TD.

This matches gap09's TD at `0x1804E9830`. The vftable found by shape is therefore the one whose COL points at the RobloxEncoder TD.

## Base vftable: Luau::BytecodeEncoder (V2)

V2 = `0x18048E098`. Its COL pointer is at `0x18048E090` (decoded `0x18049F800`). COL pTypeDescriptor RVA `0x4E9848` (VA `0x1804E9848`), name at `0x1804E9858`:

```
2e 3f 41 56 47 64 79 6a 68 74 69 6a 4a 73 68 74 69 6a 77 40 51 7a 66 7a
```

Shifted -5 on letters: `.?AV` + `BytecodeEncoder` + `@Luau` (the bytes continue past the 24 read). Decoded: `.?AVBytecodeEncoder@Luau@@` (trailing `@@` not read in this pass).

| Slot | VA | What |
|---|---|---|
| 0 | `0x1802C9A90` | same dtor as RobloxEncoder slot 0 (see below) |
| 1 | `0x1803D76A0` | 337-byte block of `jmp qword ptr [rip+...]` thunks, not analyzed |

The brief's "abstract base with 2-4 slots" holds: BytecodeEncoder has two slots, same dtor, thunk-block in slot 1.

## Slot 0: dtor, shared with the base (`0x1802C9A90`)

```
1802c9a90  40 53                 push rbx
1802c9a92  48 83 ec 20           sub rsp, 0x20
1802c9a96  48 8d 05 fb 45 1c 00  lea rax, [rip + 0x1c45fb]     ; -> 0x18048E098 (V2)
1802c9a9d  48 8b d9              mov rbx, rcx
1802c9aa0  48 89 01              mov qword ptr [rcx], rax      ; vptr = V2
1802c9aa3  f6 c2 01              test dl, 1
1802c9aa6  74 0a                 je 0x1802c9ab2
1802c9aa8  ba 08 00 00 00        mov edx, 8                    ; size 8 (vptr only)
1802c9aad  e8 ee c9 10 00        call 0x1803d64a0              ; free routine, not identified
1802c9ab2  48 8b c3              mov rax, rbx
1802c9ab5  48 83 c4 20           add rsp, 0x20
1802c9ab9  5b                    pop rbx
1802c9aba  c3                    ret
```

Observed: the dtor writes V2 (BytecodeEncoder), deletes size 8 when bit 0 of `dl` is set. It is a scalar-deleting dtor for an object with only a vptr. RobloxEncoder's slot 0 holds this same function; no second writer of V1 besides a ctor (see xrefs). Not resolved: why a derived vftable reuses the base dtor. Recorded as observed.

## Slot 1: encode (`0x1802C9AC0`), full disasm

Range `0x1802C9AC0..0x1802C9AFB`, 60 bytes, one `ret`, no internal calls except `call 0x180159ED0`.

```
1802c9ac0  4d 85 c0                test r8, r8
1802c9ac3  74 36                   je 0x1802c9afb
1802c9ac5  53                      push rbx
1802c9ac6  48 83 ec 20             sub rsp, 0x20
1802c9aca  48 8b da                mov rbx, rdx                ; rbx = data (uint32_t*)
1802c9acd  45 33 c9                xor r9d, r9d                ; i = 0
1802c9ad0  46 0f b6 14 8b          movzx r10d, byte ptr [rbx + r9*4]   ; op = low byte of data[i]
1802c9ad5  41 8b ca                mov ecx, r10d
1802c9ad8  45 8b d9                mov r11d, r9d               ; save i
1802c9adb  e8 f0 03 e9 ff         call 0x180159ed0            ; eax = length(op), see below
1802c9ae0  41 69 ca e3 00 00 00    imul ecx, r10d, 0xe3        ; ecx = op * 227
1802c9ae7  44 03 c8                add r9d, eax                ; i += length
1802c9aea  41 8b c1                mov eax, r9d
1802c9aed  42 88 0c 9b             mov byte ptr [rbx + r11*4], cl   ; data[old i] low byte = (op*227) & 0xff
1802c9af1  49 3b c0                cmp rax, r8
1802c9af4  72 da                   jb 0x1802c9ad0
1802c9af6  48 83 c4 20             add rsp, 0x20
1802c9afa  5b                      pop rbx
1802c9afb  c3                      ret
```

Raw bytes (file off `0x2C8EC0`):

```
4d 85 c0 74 36 53 48 83 ec 20 48 8b da 45 33 c9 46 0f b6 14 8b 41 8b ca 45 8b d9 e8 f0 03 e9 ff 41 69 ca e3 00 00 00 44 03 c8 41 8b c1 42 88 0c 9b 49 3b c0 72 da 48 83 c4 20 5b c3
```

Signature by register use: `rcx` (this) is never read, so the encoder is stateless. `rdx` = `uint32_t* data`. `r8` = `size_t count`, compared against the next index. Shape: `encode(uint32_t* data, size_t count)`. The brief's `encode(BytecodeBuilder&, uint8_t&)` is not what the bytes show.

Loop as read:

```
if (count == 0) return;
i = 0;
do {
    op   = (uint8_t)data[i];           // movzx r10d, byte [rbx + i*4]
    len  = getOpLength(op);            // call 0x180159ED0, eax
    data[i] = (data[i] & 0xFFFFFF00) | (uint8_t)(op * 0xE3);  // imul ecx,r10d,0xE3; mov [rbx+r11*4], cl
    i += len;
} while (i < count);
```

The upper 24 bits of each word are not written. Only the low byte is rewritten. The `imul` reads `r10d` (the saved op), so the helper's call does not change it; the helper's visible instructions touch only `ecx`, `eax`, `rax`, `rdx`.

Inverse (decode) multiplier: `203`. `227*203 = 46081 = 0xB401`, low byte `0x01`. Arithmetic, not verified against a decode routine in this binary.

## Length helper `0x180159ED0` (what `eax` is)

```
180159ed0  83 c1 f9        add ecx, -7
180159ed3  83 f9 57        cmp ecx, 0x57
180159ed6  77 24           ja 0x180159efc          ; default -> mov eax,1; ret
180159ed8  48 63 c1        movsxd rax, ecx
180159edb  48 8d 15 1e 61 ea ff   lea rdx, [rip - 0x159ee2]   ; rdx = 0x180000000 (image base)
180159ee2  0f b6 84 02 0c 9f 15 00   movzx eax, byte [rdx + rax + 0x159f0c]   ; index table
180159eea  8b 8c 82 04 9f 15 00     mov ecx, dword [rdx + rax*4 + 0x159f04]   ; offset table
180159ef1  48 03 ca        add rcx, rdx
180159ef4  ff e1           jmp rcx                 ; switch on op-7, 0x58 cases
180159ef6  b8 02 00 00 00  mov eax, 2
180159efb  c3              ret
180159efc  b8 01 00 00 00  mov eax, 1
180159f01  c3              ret
```

This is a 0x58-case switch over `op-7`. It returns `1` by default and `2` at least at `0x180159EF6`. Its full table was not decoded in this pass. It is a length lookup for the step `i += len`, not a permutation.

## Permutation verdict

- Table: **no**. Encode does not read a lookup table. The only memory reads are the instruction stream and the length helper.
- Switch: **no**. Encode has no per-opcode compare chain. The only switch is the length helper, which does not touch the opcode value.
- XOR constant: **no**. Encode has no `xor` with an immediate. The only `xor` in encode is `xor r9d,r9d` (zeroing the index). The length helper has no `xor` either.
- Mechanism: **multiplicative**, `op * 0xE3 (227) mod 256`, applied to the low byte of each opcode word. Inverse `203`.

Hex dump of a permutation table: **not applicable** (no table).

## Xrefs to the vftables

- V1 `0x18048E078`: one `lea` xref in `.text`, at `0x1802C9E02`. That is inside the function starting `0x1802C9DD0`. It writes V1 into a stack object at `[rbp+0x30]` (the `lea` at `0x1802C9E02`, `mov [rbp+0x30], rax` at `0x1802C9E09`). Later at `0x1802C9ED7` the same slot is overwritten with V2 and the base dtor is called. The call site of `encode` through `[obj+8]` was not traced in this pass.
- V2 `0x18048E098`: three `lea` xrefs: `0x1802C9A96` (dtor, see above), `0x1802C9ED7` (inside `0x1802C9DD0`), `0x1802C9F10` (`lea rax,[rip+...]; mov [rcx],rax; ret`, a BytecodeEncoder default-ctor shape).

## Candidate-filter numbers (for re-running)

- Runs of 2-8 `.text` qwords: 282. Passing COL-shape: 184 (all `.rdata`). `.data` plain runs passing COL-shape: 0.
- Ranking top-5 (score, slot-1 VA): 5 `0x1802C9AC0` (imul 0xE3, indexed movzx); 4 `0x18021E7C0` (movzx `[rdi+0x20]`); 4 `0x1802D1800` (movzx `[rbx]`); 4 `0x18021E9B0`; 4 `0x1801F95D0`.
- Only candidate with `imul ..., 0xe3` in slot 1: `0x1802C9AC0`.

## Notes for the brief

- The brief's `encode(BytecodeBuilder&, uint8_t&)` is not the shape in the bytes. The bytes show `encode(uint32_t* data, size_t count)`.
- The brief's "82-256 byte table" does not exist in encode. The mechanism is arithmetic.
- The brief's "XOR-C4 covered vftables" holds for the whole `.rdata` section, not only the COL.

## Open items (not done)

1. The helper `0x180159ED0` full target table (the `ret 1`/`ret 2` set) not decoded.
2. Call site of encode through the vptr not traced. Likely in `0x1802C9DD0`, not verified.
3. Function `0x1803D76A0` (base slot 1, 337 bytes of `jmp` thunks) not analyzed.
4. Dtor sharing: RobloxEncoder slot 0 is the BytecodeEncoder dtor. Why no separate derived dtor exists is not established.
5. `0x1803D64A0` (called by the dtor, `edx = 8`) not identified.
6. Trailing `@@` of the BytecodeEncoder TD name not read.

## Reproduce

Scripts in the session scratchpad (`vt_scan.py`, `vt_stats.py`, `vt_cand.py`, `vt_feat.py`, `vt_rank.py`, `vt_dump.py`). Run with `python -I <script> <absolute path to Potassium.dll>`. Each script only reads the file.
