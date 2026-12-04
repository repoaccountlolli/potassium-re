# Gap 01b: outer Potassium.exe XOR-C4 decode stub, capstone walk

Date: 2026-11-30
Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
SHA256: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (begins f598bb94, confirmed)
Size: 28,502,528 bytes (confirmed via `ls -la`)
Tooling: python -I, pefile 2024.8.26, capstone 5.0.7. REA not used.

## Result

**No XOR-C4 decode stub found.** The outer exe contains zero XOR instructions with an 0xC4 immediate, zero rip-relative XOR operands whose target byte is 0xC4, zero register-keyed XOR chains fed from a `mov reg, 0xC4`, and zero broadcast 0xC4 constants. Gap 01b is not closed by this walk. No winning VA exists, so the 64-byte winning window and Rust pseudocode are not produced.

The `src\injector.rs` anchor IS found. It is in the outer exe and has two Rust panic `Location` records and two code xrefs. The functions behind those xrefs contain no XOR-C4 site.

Prior-fork byte scan result is confirmed: literal `34 c4`, `80 /6 c4`, `83 /6 c4` patterns do not align to instruction starts.

## Method

Scripts are in the scratchpad (`C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\`): `xorc4_walk.py`, `walk7.py` (final sweep), `walk7.json` (machine output), `walk10.py`, `walk11.py`.

Sweep correction: the first pass used a single `md.disasm(code, base)` over the whole `.text`. capstone's generator stops at the first undecodable byte. That pass stopped at `0x140bcdc1d` (end `0x140bcdc24`) with `.text` ending at `0x140ea02c7`, so about 3 MB was never decoded. Any earlier "0 hits" from that pass covered only ~81% of `.text`. All results below come from the resync sweep:

- `.text` VA `0x140001000`, size `0xe9f2c7` (15,332,039 bytes). PE ImageBase `0x140000000`, entry RVA `0xe673a0`.
- The sweep runs per `.pdata` RUNTIME_FUNCTION range (71,455 entries, 14,562,227 bytes, 95.0% of `.text`) plus gap segments. On undecodable bytes it skips one byte and resumes. Resyncs: 1036.
- Result: 3,968,572 instructions, coverage 15,332,039 of 15,332,039 bytes.
- Enclosing function = `.pdata` `[BeginAddress, EndAddress)` (x64 SEH unwind table, exact boundaries, not a prologue heuristic).

Dataflow tracked: `mov/movabs reg, 0xC4|-0x3C` sets a register family (al/ax/eax/rax etc. unified). It is killed by any write to that family, cleared on `call`, and expires after 24 instructions. Consumers: any `xor/pxor/vpxor/vpxord/vpxorq/xorps/xorpd/vxorps/vxorpd` reading that family. SIMD propagation (`movd/movq/vpbroadcastb/pinsrb/...`) is tracked into `xmm/ymm` families.

## Full-sweep counts (walk7.py)

| Check | Result |
|---|---|
| xor-family instructions, all of `.text` | 65,168 |
| xor with imm `0xC4` or `-0x3C` (any operand form) | 0 |
| rip-relative xor whose target byte0 == 0xC4 | 0 |
| `mov reg, 0xC4` → xor dataflow hit | 0 |
| non-rip instructions with 0xC4-family operand | 118 (classified below, none is an XOR) |
| raw `34 c4` (xor al, imm8) | 12 hits, all inside other instructions' bytes |
| raw `83 /6 c4` (xor r/m32, imm8) | 1 hit, inside another instruction |
| raw `80 /6 c4` (xor r/m8, imm8) | 0 |
| raw 4x `0xC4` anywhere in the file | 0 |
| raw 8x `0xC4` anywhere in the file | 0 |
| sweep operands containing `c4c4` (non-rip) | 0 (the `c4c4` hits are branch targets) |

Every one of the 13 raw byte hits is classified `inside-other-insn` by the resync sweep (walk10.py). None is an instruction start.

Classification of the 118 non-rip 0xC4-family operands:

- `mov ax, 0xc4; ret` at `0x14083faff` and `0x140840661` (sweep windows confirm the `mov reg, imm; ret` constant-return table pattern: `0x14083faeb mov ax,0x3d; ret`, `0x14083faf0 mov ax,0xc01d; ret`, etc.). Not XOR.
- `mov dword ptr [rcx], 0xc4` at `0x140a98a0e` and `0x140a9cfbe`, inside the same `mov dword ptr [rcx], imm; ret` table pattern (`0x140a989f2 mov dword ptr [rcx],0x2d; ret`, ...). Not XOR.
- `add r11b, 0xc4` at `0x140a84014` and `add r10b, 0xc4` at `0x140a84020` (pdata func `0x140a83570`). Sits in an `inc/dec/jmp` fragment (`0x140a8400c inc r11b`, `0x140a84018 inc r10b`, `0x140a8402b dec r11b`, `0x140a84033 add r11b, 0x3c`). This is ADD, not XOR. Not verified as a decode stage.
- `add r10d, -0x3c` at `0x140a899e4` and `add r11d, -0x3c` at `0x140a899fc` (pdata func `0x140a897e0`). ADD, not XOR. Same inc/dec/jmp style.
- `cmp rax, -0x3c` at `0x140bad8b5`. Compare.
- `add al, 0xc4` (`0x140c4135d`), `or al, 0xc4` (`0x140c41381`), `mov al, 0xc4` (`0x140c4b40d`), `in/out/enter/sub` with 0xc4 (`0x140c4e6xx`–`0x140c4e9xx`). Decoded inside data bytes between pdata functions (verified by disassembling `0x140c4135d-0x20` onward: `00 c4`, `04 c4`, `02 c4` sequences). Not code.
- `mov/movzx/cmp` with `[reg + 0xc4]` displacements (struct offset 0xC4, many sites). Not an immediate operand.

## Injector anchors

Anchors found in the outer exe (file search for the byte strings; VA = ImageBase + RVA from `get_rva_from_offset`):

| Anchor | VA |
|---|---|
| `src\injector.rs` (string, 15 bytes) | `0x14157af14` |
| `src/injector.rs` (forward-slash variant) | not present |
| `src\decrypt.rs` / `src/decrypt.rs` | not present |
| `No Roblox client found` | `0x14157aee0` |
| `Injector not found` | `0x14157af40` |

Rust `core::panic::Location` records (24 bytes: `&str` ptr, len, line u32, col u32), found by scanning `.rdata` for the 8-byte pointer to the string VA. Raw bytes read directly:

- Record `0x14157af28`: ptr→`0x14157af14`, len=15, line=323, col=38.
- Record `0x14157afb8`: ptr→`0x14157af14`, len=15, line=189, col=60.

Code xrefs (every rip-relative reference to these VAs in the swept `.text`):

| Site | Mnemonic and operands | Target | Enclosing pdata function |
|---|---|---|---|
| `0x1403519df` | `movups xmm0, xmmword ptr [rip+0x12294fa]` | `No Roblox client found` (`0x14157aee0`) | `0x140351150`–`0x140351d45` (3,061 bytes) |
| `0x140351466` | `movups xmm0, xmmword ptr [rip+0x1229ad3]` | `Injector not found` (`0x14157af40`) | `0x140351150`–`0x140351d45` |
| `0x140351c86` | `lea rax, [rip+0x122929b]` | Location `0x14157af28` (line 323) | `0x140351150`–`0x140351d45` |
| `0x1403524f1` | `lea r9, [rip+0x1228ac0]` | Location `0x14157afb8` (line 189) | `0x140352340`–`0x140352540` (512 bytes) |

The two functions:

- `0x140351150` (3,061 bytes, 594 instructions). Prologue (byte-read): `push rbp; push r15; push r14; push r13; push r12; push rsi; push rdi; push rbx`. Contains 7 xor-family instructions: `xor eax,eax` (x4), `xor r12d,r12d` (x2), `xor al,1` (`0x140351c67`). No 0xC4.
- `0x140352340` (512 bytes, 134 instructions). Prologue: `push rbp; push rsi; push rdi; push rbx; sub rsp,0x98`. Contains 5 xor-family instructions, all zeroing (`xor edx,edx`, `xor ebx,ebx`, `xor ecx,ecx`). No 0xC4.

Window at Location #2 (byte-read, aligned):

```
0x1403524e8  pop      rbx
0x1403524e9  pop      rdi
0x1403524ea  pop      rsi
0x1403524eb  pop      rbp
0x1403524ec  ret
0x1403524ed  mov      byte ptr [rbp + 0xf], 0
0x1403524f1  lea      r9, [rip + 0x1228ac0]        4c8d0dc08a2201
0x1403524f8  mov      r8d, 0x8000                  41b800800000
0x1403524fe  xor      ecx, ecx                     31c9
0x140352500  call     0x140e9dc10                  e80bb7b400
0x140352505  ud2                                   0f0b
```

Window at Location #1 (byte-read, aligned):

```
0x140351c69  movzx    ecx, byte ptr [rip + 0x16dc429]  0fb60d29c46d01
0x140351c70  test     cl, cl                           84c9
0x140351c72  je       0x1403511f3                      0f847bf5ffff
0x140351c78  lea      rcx, [rip + 0x16dc419]           488d0d19c46d01
0x140351c7f  mov      qword ptr [rbp - 0x50], rcx      48894db0
0x140351c83  mov      byte ptr [rbp - 0x48], al        8845b8
0x140351c86  lea      rax, [rip + 0x122929b]           488d059b922201
0x140351c8d  mov      qword ptr [rsp + 0x20], rax      4889442420
0x140351c92  lea      rcx, [rip + 0x12298bf]           488d0dbf982201
0x140351c99  lea      r9, [rip + 0x12299a8]            4c8d0da8992201
0x140351ca0  lea      r8, [rbp - 0x50]                 4c8d45b0
0x140351ca4  mov      edx, 0x2b                        ba2b000000
```

These xref sites are consistent with Rust panic/`Location` use, but the callee at `0x140e9dc10` / the panic-path target is not verified here.

## Candidate ranking

No candidate exists. The ranked list is empty.

Closest non-XOR 0xC4 sites, for the record only:

1. `add r11b, 0xc4` `0x140a84014`, `add r10b, 0xc4` `0x140a84020` (func `0x140a83570`). ADD in an inc/dec/jmp fragment. Not XOR. Not verified.
2. `add r10d, -0x3c` `0x140a899e4`, `add r11d, -0x3c` `0x140a899fc` (func `0x140a897e0`). ADD in an inc/dec/jmp fragment. Not XOR. Not verified.

Neither is in the injector functions. Neither is near the `src\injector.rs` anchors by pdata distance (`0x140a83570` vs `0x140351150`: 7,545,888 bytes apart).

## Premise check

The master index (`2026-11-29-master-index.md` §0, §2.1) describes XOR-C4 on the inner `Potassium.dll`: PE32+ DLL, base `0x180000000`, 3,886 runs of ≥8 `0xC4` in `.rdata` (F07), IAT/IMPORT/LOAD_CONFIG XOR-C4'd at rest, and "manual-mapped by external loader (= outer Tauri `Potassium.exe`)". That description is of the DLL. The outer exe analysed here has base `0x140000000` and zero runs of `0xC4` in its entire file. So the outer exe does not carry the XOR-C4 data layer in the form the index describes.

Not verified: where the inner DLL bytes are stored inside the outer exe, and with what key or transform. Raw `MZ` count is 115 and raw `PE\0\0` count is 20 (counts only; not inspected). A single-byte XOR-0xC4 `MZ` scan gives 313 positions, which is consistent with random 2-byte noise, not a located header.

## Limits

- Dataflow misses memory-carried keys (a key byte stored in `.rdata`, a struct field, or a stack slot and loaded before the XOR). That is the main unexcluded class.
- Dataflow is intraprocedural (keys cleared on `call`). Keys passed through a call argument are not tracked.
- The pattern `add/or/sub` with 0xC4 is excluded from the XOR check by definition. Only the 118 operand classifications above were examined for those.
- The raw-byte checks cover only the three XOR-immediate encodings above. Other encodings (e.g. `xor r/m8, r8` with a key in a register loaded from memory) are covered only by the dataflow pass.

## Next step (not run)

Enumerate the 65,168 xor-family instructions in the resync sweep with a memory-destination operand (`xor [mem], reg8/16/32/64`, or `xor reg, [mem]` where the memory is non-rip). For each, walk backwards for a load from a fixed address or struct field, and check whether that location holds `0xC4` in `.rdata`/`.data`. Start from the functions that also contain a backward branch (loop body). This is a memory-keyed search, not an immediate-keyed one.

Separately: locate the inner DLL blob inside the outer exe (raw `PE\0\0` offsets, and high-entropy runs in `.rdata`, VA `0x140ea1000`–`0x1412d2c0`). That gives the decode target and the key source.

## Files

- Walk output: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\walk7.json`
- Final sweep script: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\walk7.py`
- Earlier partial-sweep output (superseded for counts): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\xorc4_walk.json`
