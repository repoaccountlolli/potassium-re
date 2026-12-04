---
date: 2026-11-29
scope: F06 — syscall stub scan
binary: Potassium.dll (10,548,736 bytes, sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
image_base: 0x180000000
analyzer: Ghidra 12.1.4 via REA
conclusion: 0 real syscall stubs in .text (posture claim CONFIRMED)
---

# F06 — 0F 05 syscall stub scan

## Conclusion (one line)

**Potassium.dll contains 0 real x86-64 `syscall` instructions. Every `0F 05` byte pair in the image is operand bytes of another instruction, data in a jump table, or bytes inside .rdata (non-executable).** YARA rules keyed on in-`.text` `syscall` opcodes will not fire on this binary.

## Methodology

Scanned three byte patterns across the full `.text`, `.rdata`, and `.data` sections via `mcp__rea__search_bytes`:

1. **`0F 05`** — the raw x86-64 `syscall` opcode. Any real direct-syscall stub ends in these two bytes.
2. **`4C 8B D1 B8`** — the classic MSVC / Hell's Gate / sysenter stub prologue `mov r10, rcx; mov eax, imm32` that precedes `0F 05 C3`. Catches a stub even if its `0F 05` is split across a fetch boundary.
3. **`0F 05`** again in `.rdata` and `.data` for completeness (a stub in a non-standard section still runs if the page is `RX`).

For every hit, read 16 bytes before and 16 bytes after via `mcp__rea__read_bytes` and manually disassembled the surrounding window.

## Section ranges (from `binary_overview`)

| Section | Start VA | End VA | Length |
|---|---|---|---|
| `.text`  | 0x180001000 | 0x1803eae00 | 4,103,680 |
| `.rdata` | 0x1803eb000 | 0x1804dd800 | 993,280 |
| `.data`  | 0x1804de000 | 0x1804f90e8 | 110,824 |

## `0F 05` hits in .text — 8 total, ALL incidental

| # | VA | Procedure | 16 pre + hit + 14 post (bytes_hex) | Instruction containing the `0F 05` | Classification |
|---|---|---|---|---|---|
| 1 | 0x180216fe9 | FUN_18020b040 | `86 3e 05 00 00 66 90 49 8d 41 28 4c 3b c0 0f 84` **`0f 05`** `00 00 49 8d 41 61 4c 3b c0 0f 84 df 04 00` | rel32 operand of preceding `0F 84` (je rel32); disp = 0x0000050F | INCIDENTAL — jump displacement |
| 2 | 0x180279189 | FUN_1802776a0 | `07 00 00 0f 1f 40 00 4b 8d 04 01 48 3b c3 0f 86` **`0f 05`** `00 00 0f 1f 00 49 8d 41 42 4c 3b c0 0f 84` | rel32 operand of preceding `0F 86` (jbe rel32); disp = 0x0000050F | INCIDENTAL — jump displacement |
| 3 | 0x1803210eb | — (procedure: null) | `03 0f 0f 0f 0f 0f 0f 0f 0f 0f 0f 04 05 06 07 08` **`0f 05`** `0f 0f 0f 0f 09 0a 0b 0c 0d 0e 0f 0f 0c 0f` | Byte-indexed switch/jump table (ascending small values `03 … 04 05 06 07 08 … 09 0a 0b 0c 0d 0e` interleaved with `0F` filler). Ghidra reports no containing procedure. | INCIDENTAL — data (compiler jump table embedded in .text) |
| 4 | 0x180366aed | FUN_180366ab0 | `30 00 00 00 48 8d 4d 30 e8 96 a2 01 00 85 c0 74` **`0f 05`** `00 c3 ff ff 48 83 c4 60 41 5f 41 5c 5d c3` | `74 0F` is `je short +0x0F`; the next instruction begins at the `05`: `05 00 C3 FF FF` = `add eax, 0xFFFFC300`. The `0F 05` straddles the je's 8-bit displacement operand and the `add` opcode. | INCIDENTAL — misaligned across two instructions |
| 5 | 0x180368145 | FUN_1803680d0 | `c0 eb 0b 85 c0 0f 85 18 05 00 00 4d 85 e4 0f 85` **`0f 05`** `00 00 48 89 ac 24 98 00 00 00 48 8d 54 24` | rel32 operand of preceding `0F 85` (jne rel32); disp = 0x0000050F | INCIDENTAL — jump displacement |
| 6 | 0x1803b3ccf | FUN_1803b35c0 | `48 8b cb 4d 03 fe e8 d6 1b 01 00 4d 85 e4 0f 84` **`0f 05`** `00 00 48 8d 2d fe 67 07 00 41 0f b7 07 48` | rel32 operand of preceding `0F 84` (je rel32); disp = 0x0000050F | INCIDENTAL — jump displacement |
| 7 | 0x1803c13ef | FUN_1803c03e0 | `8b c7 e9 54 fc ff ff 48 8d 05 23 c0 06 00 41 b9` **`0f 05`** `00 00 48 89 44 24 28 4c 8d 05 d1 b9 06 00` | imm32 operand of preceding `41 B9` (`mov r9d, 0x0000050F`). r9d is the x64-Windows 4th-arg register, not the syscall-SSN register (which would be `B8 → eax`). Followed by `mov [rsp+0x28], rax; lea r8, [rip+...]` = a standard 4-arg function-call setup, not a syscall. | INCIDENTAL — function-call arg constant |
| 8 | 0x1803c9d4f | FUN_1803c9cc0 | `8d 05 2b 52 06 00 c7 44 24 28 00 94 ff ff 41 b9` **`0f 05`** `00 00 48 89 44 24 20 4c 8d 05 81 50 06 00` | Same shape as #7: `41 B9 0F 05 00 00` = `mov r9d, 0x50F`, followed by `mov [rsp+0x20], rax; lea r8, [rip+...]` — 4-arg call setup. | INCIDENTAL — function-call arg constant |

**Pattern recap:** six of the eight hits are the little-endian low-two-bytes of a 32-bit operand (either a `0F 8X` conditional-jump rel32, or a `mov r9d, imm32` immediate) that happens to carry the value `0x0000050F`. Hit #3 is a byte switch table. Hit #4 is a byte boundary straddle between a `je short` operand and an `add eax, imm32` opcode. None sit at an instruction boundary that decodes `0F 05` as a `syscall` opcode.

## `4C 8B D1 B8` hits in .text — 1 match, NOT a syscall stub

Only match: **0x1801a38f8**, inside FUN_1801a38f0 (8 bytes into the function body).

Bytes at the function entry 0x1801a38f0 (32 bytes):

```
44 8b 42 10      mov    r8d, [rdx+0x10]
4c 8d 4a 10      lea    r9,  [rdx+0x10]
4c 8b d1         mov    r10, rcx              ; ← pattern starts here (0x1801a38f8)
b8 01 00 00 00   mov    eax, 0x1              ; ← pattern extends through here
0f b6 49 05      movzx  ecx, byte [rcx+5]     ; ← NEXT OPCODE IS 0F B6 (movzx), NOT 0F 05 (syscall)
45 2b c1         sub    r8d, r9d
d3 e0            shl    eax, cl
4c 8b da         mov    r11, rdx
ff c8            dec    eax
4d 63 ...
```

The `mov r10, rcx; mov eax, 1` prologue is a coincidental two-instruction match of the Hell's-Gate shape. The next opcode `0F B6` is `movzx r32, r/m8`, not the `0F 05` syscall opcode. There is no `syscall; ret` tail anywhere in the vicinity. **Not a syscall stub.**

## `4C 8B D1 B8` hits in .rdata — 0 matches

## `0F 05` hits in .rdata — 3 matches, all in non-executable data

| VA | File offset | Bytes_hex ±N |
|---|---|---|
| 0x180419a05 | 4,295,685 | `7c d6 2f 5e 0d` **`0f 05`** `51 f1 18 51 d2 3a ed b4 c5 a0 f7 75 12 bc 7d 26 f2 f0 0a 4c 07 39 be af 7c` — high-entropy random-looking .rdata blob |
| 0x180438a73 | 4,422,771 | `e4 44 83 a8 c2` **`0f 05`** `e4 d5 8f 7f ee 8d 85 d4 85 41 f0 b6 bf cd 63 03 81 d1 e1 92 bb e8 8f 6f cf` — same high-entropy .rdata blob |
| 0x18046899a | 4,619,162 | `89 0f 98 0f 47` **`0f 05`** `0f 19 08 cb 08 8c 08 98 08 63 08 24 08 28 08 3c 09 cc 09 d8 09 e8 09 a5 09` — looks like a `0F XX` 16-bit-value table (every other byte is 0x0F or small) |

`.rdata` is mapped read-only non-executable (PE section characteristic `IMAGE_SCN_MEM_READ` only, no `IMAGE_SCN_MEM_EXECUTE`). A CPU cannot fetch these bytes as instructions; they are data. YARA rules that fingerprint the `syscall` opcode scan `.text` (or scan-with-section-filter): a .rdata match from a loose pattern could fire a sloppy rule but not the ones tuned to the Hell's-Gate / HalosGate / TartarusGate families.

## `0F 05` hits in .data — 0 matches

## What this confirms for the Potassium-copy pivot (Plan §2 row 1)

- Row claim "`0F 05 syscall stubs in .text = 0`" **holds, byte-cited**.
- Phase C's clone must emit a `.text` with zero `syscall` instructions at instruction boundaries.
- The 8 `0F 05` sequences inside operands and jump tables are fine — a scanner that disassembles before counting (as any serious YARA rule for syscall stubs does, via the `syscall` opcode combined with the `mov r10,rcx; mov eax, imm32; syscall; ret` byte shape) will skip them.
- The `4C 8B D1 B8` coincidence is likewise harmless because the real rule requires the `0F 05` continuation. If we ever ship a clone that emits `mov r10, rcx; mov eax, CONST; movzx ecx, ...` we must ensure no `0F 05` follows within a few bytes.

## Non-overlap note

This scope was syscall opcode specifically. The broader `.text` region map (Enigma-stub vs. readable-code boundaries, entropy spikes, overall section byte accounting) belongs to Fork F02's scope.

## Evidence chain

Every byte citation above resolves to a `read_bytes` or `search_bytes` call in this session's REA transcript (Ghidra 12.1.4, profile digest `64922283ade10fadf28df5d1689f74f28ec027c5180b774a9d26635c0e69c554`). Evidence IDs:
- segments: `ev_c2f6161ee4feb0471633a9e2d8b6ad42942c252731f0c6092fc43dc0520a3a95`
- .text `0F 05` search: `ev_b46755dc7800a5e41f1cd2edbab83d40a313d038b969bed3bf9a0907f7c084cb`
- .text `4C 8B D1 B8` search: `ev_82ec0b67286d96faaf27f9fc664b8546c6fcce780cd084dc52f6db80b2d4b64d`
- .rdata `0F 05` search: `ev_500da595eca76720f9c0352a93911dc7a88206253855114ba042ef053138068b`
- .data `0F 05` search: `ev_1282beaa7293984fb9961c3826edb5d972577349bfd7467d2c2ba60c5c94f791`
- .rdata `4C 8B D1 B8` search: `ev_3bdf7edbe1d9e0c415aaa1fd9abd05058893651275a0eb1aa7870194bd76bc96`
