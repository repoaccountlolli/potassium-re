# GAP-01: outer Potassium.exe XOR-0xC4 decode stub

Status: **UNVERIFIED — not findable at rest via fallback tooling.**

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 bytes, sha256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (matches prefix).

## Tooling

- REA (`mcp__rea__*`) abandoned. Its session bound to `Potassium.dll` (sha `e3a33383...`) instead of the EXE, and `open_binary` hung 1800 s on retry. Coordinator confirmed the same across outer-EXE forks. Retained REA evidence IDs: `ev_0262e251...`, `ev_ce172f20...`, `ev_d63acbf8...`.
- Fallback: python 3.12 + pefile 2024.8.26 (+ capstone 5.0.7 installed, not needed for this scan).
- Scan script: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\gap01\scan.py`

## Verified this session (pefile, EXE bytes)

- ImageBase `0x140000000`, entry RVA `0xe673a0`.
- `.text` VA `0x140001000`, vsize `0xe9f2c7`, raw `0x400`, rsize `0xe9f400`, chr `0x60000020`.
- `.rdata` VA `0x140ea1000`, vsize `0xb8c2c0`, raw `0xe9f800`.
- `.data` VA `0x141a2e000`, `.pdata` VA `0x141a3a000`, `.rsrc` VA `0x141b0c000`, `.reloc` VA `0x141b28000`.

## Byte-pattern scan results (whole file, mapped to VA)

| Pattern | Hits in `.text` |
|---|---|
| `34 C4` (xor al,0xC4) | 0 |
| `80 30 C4` (xor byte[rax],0xC4) | 0 |
| `80 31 C4` (xor byte[rcx],0xC4) | 0 |
| `80 F0 C4` (xor al,imm8) | 0 |
| `35 C4 00 00 00` (xor eax,0xC4) | 0 |
| `C4` x16 broadcast | 0 (any section) |
| `80 3x C4` family (any reg, modrm 0x30-0x37) | 0 in `.text`; 3 in `.rdata` at VA `0x140fdf79d`, `0x1411489e9`, `0x141174a49` (data, not code) |

## Required fields

- VA of XOR-C4 decode loop: **UNVERIFIED** (not found).
- 64 raw bytes at that VA: **UNVERIFIED**.
- Enclosing procedure VA: **UNVERIFIED**.
- Pseudo-code reconstruction: **UNVERIFIED**.
- String anchor (`src\injector.rs`): **UNVERIFIED** (not searched with fallback tooling; byte scan was the stop condition).

## Caveat

The scan is literal-immediate only. A decode loop that loads `0xC4` into a register and then does `xor [reg], reg8` would not match. Finding it needs either a `.text` disassembly walk with capstone (look for `xor` with a byte memory operand in a tight loop) or a different anchor (the 0xC4 key source). That was out of the 10-minute budget and is not done.
