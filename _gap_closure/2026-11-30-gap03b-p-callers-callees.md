# GAP-03b: callers of FUN_180342380 / FUN_18034bb50 and P-passing callees

Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (10,548,736 B, SHA256 `e3a33383...2233`, verified this session via hashlib).
Tooling: pefile 2024.8.26 + capstone 5.0.7 only. No REA. Scripts in `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\` (`gap03b.py`, `gap03b_xor.py`, `gap03b_tbl.py`, `gap03b_wide.py`, `gap03b_ctx.py`, `gap03b_alias.py`).
Image base `0x180000000`. `.text` VA `0x180001000`, size `0x3e9c41`. Export directory: none (pefile). Entry RVA `0x3d7190`.

## Summary

- **Direct callers: 0.** No `call`/`jmp`/`jcc` with resolved target = either installer, no E8/E9 byte-level hit, no XOR-C4 encoded rel32 hit, no RIP-relative LEA/MOV resolving to either installer, no literal ABS8/RVA4 in `.text`/`.rdata`/`.data`. No indirect calls exist in the installers.
- **New: both installers are stored in XOR-C4 encoded function-pointer tables in `.rdata`.** Each installer appears in two copies (0xA0 apart). Two encoded RVA4 records for `FUN_18034bb50` also exist. Details in Part 1e.
- **No RIP-relative operand in the DLL references any of those table runs** (0 hits in `[0x180407000,0x18040a000)` and `[0x1804d1000,0x1804d1400)`). The consumer of the tables is therefore outside the in-image code this scan can see, or it is a runtime writer. **Caller VA: not found.**
- **P-passing callees: 10, not 7.** Gap 3 listed 7. Three were missed: `0x180318f90`, `0x18034c5a0`, `0x1803255a0`. All three are verified in Part 2.
- **P field table** merges Gap 3's 10 fields with new ones (listed in the unified table). Lower bound on P size is `0x1428`, unchanged from Gap 3. The new callee accesses do not raise it.

## Method notes and limits

- P tracking is linear per function (no branch merge). Caller-saved regs (rax, rcx, rdx, r8-r11) are dropped after each call. Callee-saved copies (`mov rbx, rcx`, `mov rsi, rcx`) are followed. Alias chains were spot-checked: `FUN_180342380` at `0x1803423b1 mov rsi, rcx`, `0x1803423e5 mov rdx, rsi` (so rdx = P at `0x1803423f9`). `0x1803255a0` at `0x1803255ae mov rbx, rcx`.
- Installer extents come from the disasm stop rule (ret/unconditional jmp with no later forward branch target). `FUN_180342380` ends at `0x180342573`; `FUN_18034bb50` ends at `0x18034c4e5`.
- Callee windows are the first 128 bytes as specified, **truncated after the first `ret`**. The truncation was needed: `0x18032fba0` returns at `0x18032fbcf`, and `0x18032fbd0` / `0x18032fbe0` are separate functions starting inside its 128-byte span. An earlier pass without truncation double-counted their accesses; that pass is discarded.
- Capstone linear sweep of `.text` can desync. The E8/E9 byte-level scan is the cross-check for direct-call claims (0 hits).
- XOR-C4 is the only encoding key tested (per-byte XOR `0xC4`, the key seen in gap01 notes). Other keys are **not tested**.

## Part 1 - callers

### 1a-1d. Direct, RIP-relative, literal, and slot xrefs (raw, unencoded)

Results from `gap03b_xor.py` and `gap03b.py`. All counts are 0 except the `.pdata` unwind entries:

| Check | FUN_180342380 | FUN_18034bb50 |
|---|---|---|
| call/jmp/jcc imm target = VA (linear sweep) | 0 | 0 |
| E8/E9 byte scan, rel32 resolves to VA | 0 (all of `.text`) | 0 |
| RIP-rel operand resolves to VA | 0 | 0 |
| imm64 / imm32 == VA or RVA | 0 | 0 |
| ABS8 literal in `.text`/`.rdata`/`.data` | 0 | 0 |
| RVA4 literal in `.text`/`.rdata`/`.data` | 0 | 0 |
| `.pdata` RVA4 (unwind begin entry) | `0x180511d30` | `0x180512360` |
| XOR-C4 encoded ABS8 | `.rdata` `0x180407888`, `0x180407928` | `.rdata` `0x180409708`, `0x1804097a8` |
| XOR-C4 encoded RVA4 | none | `.rdata` `0x1804d12e8`, `0x1804d12f8` |
| XOR-C4 encoded E8/E9 rel32 resolves to VA | 0 | 0 |
| RIP-rel xrefs to the encoded slots (+-0x200) | 0 | 0 |

The `.pdata` hits are the unwind begin-address records for the two functions. They do not indicate callers.

### 1e. XOR-C4 encoded function-pointer tables (new)

Encoding: each stored qword equals `value ^ 0xC4C4C4C4C4C4C4C4` (byte-wise XOR). A zero slot therefore stores `c4 c4 c4 c4 c4 c4 c4 c4`. Each row below is a raw enc qword read from `.rdata` and its decode, as printed by `gap03b_tbl.py` this session.

**Run A, copy 1.** Header-style pointer at `0x180407860` decodes to `0x180407738` (`.rdata`).

| Slot VA | enc qword | decoded | Note |
|---|---|---|---|
| 0x180407868 | c4c4c4c544f0e394 | 0x180342750 | `.text` |
| 0x180407870 | c4c4c4c544f0e414 | 0x1803420d0 | `.text` |
| 0x180407878 | c4c4c4c544f0e664 | 0x1803422a0 | `.text` |
| 0x180407888 | c4c4c4c544f0e744 | 0x180342380 | **FUN_180342380** |
| 0x180407890 | c4c4c4c544f0e2b4 | 0x180342670 | `.text` |
| 0x180407898 | c4c4c4c544f0e274 | 0x1803426b0 | `.text` |
| 0x1804078a0 | c4c4c4c544f72d14 | 0x18033e9d0 | `.text` |
| 0x1804078a8 | c4c4c4c544f72d14 | 0x18033e9d0 | `.text` |
| 0x1804078c0 | c4c4c4c544f0e144 | 0x180342580 | `.text` |

Slots `0x180407880`, `0x1804078b0`, `0x1804078b8`, `0x1804078c8`-`0x1804078e8` decode to zero.

**Run A, copy 2** (+0xA0). Header pointer at `0x180407900` decodes to `0x180407740`. Same layout: `0x180407928` = FUN_180342380, `0x180407908`-`0x180407960` mirror run A1 (`0x180342750`, `0x1803420d0`, `0x1803422a0`, `0x180342670`, `0x1803426b0`, `0x18033e9d0` x2, `0x180342580`).

**Run B, copy 1.** Header pointer at `0x1804096d0` decodes to `0x180409810` (`.rdata`).

| Slot VA | enc qword | decoded | Note |
|---|---|---|---|
| 0x1804096d8 | c4c4c4c544f07234 | 0x18034b6f0 | `.text` |
| 0x1804096e0 | c4c4c4c544f07ff4 | 0x18034bb30 | `.text` |
| 0x1804096f8 | c4c4c4c544f07cf4 | 0x18034b830 | `.text` |
| 0x180409700 | c4c4c4c544f07da4 | 0x18034b960 | `.text` |
| 0x180409708 | c4c4c4c544f07f94 | 0x18034bb50 | **FUN_18034bb50** |
| 0x180409710 | c4c4c4c544f00154 | 0x18034c590 | `.text` |
| 0x180409718 | c4c4c4c544f00154 | 0x18034c590 | `.text` |
| 0x180409730 | c4c4c4c544f001e4 | 0x18034c520 | `.text` |

**Run B, copy 2** (+0xA0). Header `0x180409770` decodes to `0x180409814`. Entries `0x180409778`-`0x1804097d0` mirror run B1; `0x1804097a8` = FUN_18034bb50.

**RVA4 run** (`enc ^ 0xC4C4C4C4`, 4-byte stride records, 16-byte period).

| VA | enc dword | decoded | Note |
|---|---|---|---|
| 0x1804d12e8 | c4f07f94 | 0x0034bb50 | FUN_18034bb50 entry |
| 0x1804d12ec | c4f07f06 | 0x0034bbc2 | FUN_18034bb50+0x72. Target of `je` at `0x18034bba1` and `jge` at `0x18034bbaa` (byte-verified) |
| 0x1804d12f0 | c489d678 | 0x004d12bc | `.rdata` RVA `0x4d12bc` |
| 0x1804d12f8 | c4f07f94 | 0x0034bb50 | FUN_18034bb50 entry (repeat) |
| 0x1804d12fc | c4f07f06 | 0x0034bbc2 | repeat |
| 0x1804d1300 | c489d678 | 0x004d12bc | repeat |

Other fields in the same run (`0x1804d12f4`=0x21, `0x1804d1304`=0x81401) are not interpreted here.

**Cross-checks on the encoded runs.**
- RIP-relative operands into `[0x180407000,0x18040a000)`: 0. Into `[0x1804d1000,0x1804d1400)`: 0 (`gap03b_wide.py`).
- Only the eight `.rdata` slots above and the RVA4 records hold these pointers. No other encoded occurrence of either VA was found with XOR-C4.

**Conclusion on callers.** The only in-image references to the installers are data copies in encoded tables. Nothing in the DLL loads those tables by RIP-relative address, and no direct or indirect call site was found. The consumer is therefore either code outside `Potassium.dll` (gap01 notes place the XOR-C4 decode stub in the outer `Potassium.exe`; not re-verified here) or a runtime writer that copies decoded pointers somewhere the static scan cannot see. **Caller VA: not verified.**

## Part 2 - P-passing callees

### Direct P-passing callees: 10 (Gap 3 listed 7)

| Callee | Called from (site) | P arg reg | In Gap 3? |
|---|---|---|---|
| 0x180361ba0 | FUN_180342380 @0x1803423f9 | rdx | yes |
| 0x180319360 | FUN_180342380 @0x180342516 | rcx | yes |
| 0x1803610b0 | FUN_180342380 @0x180342539 | rcx | yes |
| 0x18034c640 | FUN_18034bb50 @0x18034bd37 | rcx | yes |
| 0x18032fba0 | FUN_18034bb50 @0x18034be8b | rcx | yes |
| 0x18032fbe0 | FUN_18034bb50 @0x18034be37 | rcx | yes |
| 0x18032fbd0 | FUN_18034bb50 @0x18034c09b | rcx | yes |
| **0x180318f90** | FUN_18034bb50 @0x18034bbb3, @0x18034bfe3 | rcx | **no** |
| **0x18034c5a0** | FUN_18034bb50 @0x18034bcac, @0x18034bf1f, @0x18034c1a3, @0x18034c273, @0x18034c379, @0x18034c421 | rcx | **no** |
| **0x1803255a0** | FUN_18034bb50 @0x18034bcea, @0x18034bf54, @0x18034c1e2, @0x18034c2c3, @0x18034c39f, @0x18034c45d | rcx | **no** |

Entry check for the three new callees: `0x180318f90` pushes rdx/r8/r9 to shadow space and reads `[rcx+0xa22]` (rcx = P at entry). `0x18034c5a0` reads `[rcx+0x18]` at `0x18034c5b4`. `0x1803255a0` at `0x1803255ae` runs `mov rbx, rcx`, then `call 0x180313740` with rcx = rbx at `0x1803255d8`.

Installer call sites with no P argument (not callees of interest): `0x18031c380`, `0x180360b70`, `0x1803211d0`, `0x180361c40`, `0x180362540`, `0x180324980`, `0x1803d6420`, `0x18031fbd0`, `0x1803d76b8`, `0x180362a60`, `0x18031a7f0`.

Indirect calls in the installers: 0.

### P accesses in callees (truncated at first ret, 128 B max)

Per-callee tables are in the body below (section 2c). Highlights:
- `0x18032fba0` (ret at `0x18032fbcf`): R/W `+0xad4` (`0x18032fba0`, `0x18032fbbd`), W `+0xa90` (`0x18032fbc8`).
- `0x18032fbd0`: W `+0xa68` (`0x18032fbd0`). Separate function (ret at `0x18032fbd7`).
- `0x18032fbe0`: R/W `+0xad4` (`0x18032fbe0`, `0x18032fbfd`), W `+0xa60` (`0x18032fc08`). Its window ends at a ret before `0x18032fc24`. The `+0xc00`, `+0xc05`, `+0xa88`, `+0xab8`, `+0xb20` accesses seen in the untruncated pass come after that ret and are not attributed to this callee.
- `0x18034c640`: R `+0x18` (`0x18034c650`), ADDR `+0x18` (lea at `0x18034c654`, `0x18034c67e`).

## Unified P-struct field table (Gap 3 fields + new)

Gap 3 fields (`+0x18`, `+0x108`, `+0x190`, `+0x1401`, `+0x1420`, `+0x11f0`, `+0xa0e`, `+0xc8`, `+0xd8`, `+0x1240`) were re-read this session. The accesses spot-checked against the disasm (including `0x18034be17`, `0x18034c02b`, `0x18034bec8`, `0x180342496`) match the Gap 3 doc. New fields come from the callee windows: `+0x1c8`, `+0x13f3`, `+0xa22`, `+0x1338`, `+0x1e8`, `+0x980`, `+0x98c`, `+0xa60`, `+0xa68`, `+0xa90`, `+0xad4`.

Key layout facts for the struct, all byte-cited:
- `+0x18` gS pointer (R, all installer and callee contexts above).
- `+0x190` pointer to Struct190 (R in installer; `mov r12, [rcx+0x190]` at `0x18034bb83`). Struct190 layout is not in scope here.
- `+0x108` accumulator, `+0xc8`/`+0xd8` cursor pair, `+0x1401` byte flag, `+0x11f0` signed qword, `+0x1420` qword write target. All as Gap 3.
- `+0xa22`, `+0x13f3`, `+0x1c8`, `+0x1338`, `+0x980`, `+0x98c`, `+0x1e8`: read by the callees only.
- `+0xa60`, `+0xa68`, `+0xa90`, `+0xad4`: written or RW by the `0x18032fxxx` callees.

Full table is in the body (section "Unified P table"). Highest accessed byte in the scanned windows is `+0x1427`, so the lower bound on P size is `0x1428`. Gap 3's bound was the same, and the new callees do not raise it.

## Next steps

1. Find the consumer of the encoded tables outside the DLL. Scan the outer `Potassium.exe` for XOR-C4 encoded occurrences of the two installer VAs and the runtime-decoded table base. Do this in the outer exe, not in this DLL.
2. Decide whether the encoded RVA4 record (`0x1804d12e8`, 16-byte period, with the `0x18034bbc2` label) is a dispatch record. Not verified.
3. Run the same callee trace with the full first-ret function body (not 128 B) for the 10 callees, to extend the P table beyond the 128-byte window.

The P-callee and P-field results above come from linear tracking, so treat any single-offset claim as verified only at the VA cited.

---

SHA256 (hashlib, this session): `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`; file size 10548736
ImageBase 0x180000000; .text VA 0x180001000 size 0x3e9c41

## Part 1 - callers of the two installers

### 1a. Direct branch sites (call/jmp/jcc with imm target resolved by capstone)

| Target | Site VA | Insn |
|---|---|---|
| - | none | - |

Byte-level cross-check (every E8/E9 byte in .text, rel32 resolved): 0 hits.

### 1b. RIP-relative memory operands and immediates resolving to the installer VA

| Site VA | Kind | Target | Insn |
|---|---|---|---|
| - | none | - | - |

### 1c. Literal ABS8 / RVA4 byte hits in .text, .rdata, .data, plus .pdata info

| Section | Kind | Hit VA | Installer |
|---|---|---|---|
| .pdata | RVA4 | count 2 | (unwind entries, info only) |
| .pdata | RVA4 | 0x180511d30 | FUN_180342380 |
| .pdata | RVA4 | 0x180512360 | FUN_18034bb50 |

#### 1c-text: 64-byte disasm at .text literal hits


### 1d. Xrefs to data slots holding the installer VA

| Slot section | Kind | Slot VA | Xref site | Insn |
|---|---|---|---|---|

## Part 2 - P-passing callees

P tracking is linear per function (no branch merge). Caller-saved regs (rax, rcx, rdx, r8-r11) are dropped after each call. Entry P = rcx for both installers.

### 2a. All call sites inside the installers

| Installer | Site | Insn | Target | P-arg regs at call |
|---|---|---|---|---|
| FUN_180342380 | 0x1803423b9 | call 0x18031c380 | 0x18031c380 | - |
| FUN_180342380 | 0x1803423f9 | call 0x180361ba0 | 0x180361ba0 | rdx |
| FUN_180342380 | 0x180342405 | call 0x180360b70 | 0x180360b70 | - |
| FUN_180342380 | 0x18034245c | call 0x1803211d0 | 0x1803211d0 | - |
| FUN_180342380 | 0x180342471 | call 0x180361c40 | 0x180361c40 | - |
| FUN_180342380 | 0x1803424b3 | call 0x180362540 | 0x180362540 | - |
| FUN_180342380 | 0x1803424de | call 0x180324980 | 0x180324980 | - |
| FUN_180342380 | 0x180342516 | call 0x180319360 | 0x180319360 | rcx |
| FUN_180342380 | 0x180342539 | call 0x1803610b0 | 0x1803610b0 | rcx |
| FUN_180342380 | 0x180342556 | call 0x1803d6420 | 0x1803d6420 | - |
| FUN_18034bb50 | 0x18034bbb3 | call 0x180318f90 | 0x180318f90 | rcx |
| FUN_18034bb50 | 0x18034bc38 | call 0x18031c380 | 0x18031c380 | - |
| FUN_18034bb50 | 0x18034bc8e | call 0x18031fbd0 | 0x18031fbd0 | - |
| FUN_18034bb50 | 0x18034bcac | call 0x18034c5a0 | 0x18034c5a0 | rcx |
| FUN_18034bb50 | 0x18034bcc4 | call 0x1803d76b8 | 0x1803d76b8 | - |
| FUN_18034bb50 | 0x18034bcea | call 0x1803255a0 | 0x1803255a0 | rcx |
| FUN_18034bb50 | 0x18034bd37 | call 0x18034c640 | 0x18034c640 | rcx |
| FUN_18034bb50 | 0x18034bdc8 | call 0x18031c380 | 0x18031c380 | - |
| FUN_18034bb50 | 0x18034be37 | call 0x18032fbe0 | 0x18032fbe0 | rcx |
| FUN_18034bb50 | 0x18034be8b | call 0x18032fba0 | 0x18032fba0 | rcx |
| FUN_18034bb50 | 0x18034bf1f | call 0x18034c5a0 | 0x18034c5a0 | rcx |
| FUN_18034bb50 | 0x18034bf54 | call 0x1803255a0 | 0x1803255a0 | rcx |
| FUN_18034bb50 | 0x18034bfa8 | call 0x180362a60 | 0x180362a60 | - |
| FUN_18034bb50 | 0x18034bfb5 | call 0x180362a60 | 0x180362a60 | - |
| FUN_18034bb50 | 0x18034bfe3 | call 0x180318f90 | 0x180318f90 | rcx |
| FUN_18034bb50 | 0x18034c00c | call 0x18031a7f0 | 0x18031a7f0 | - |
| FUN_18034bb50 | 0x18034c078 | call 0x180362a60 | 0x180362a60 | - |
| FUN_18034bb50 | 0x18034c09b | call 0x18032fbd0 | 0x18032fbd0 | rcx |
| FUN_18034bb50 | 0x18034c1a3 | call 0x18034c5a0 | 0x18034c5a0 | rcx |
| FUN_18034bb50 | 0x18034c1bb | call 0x1803d76b8 | 0x1803d76b8 | - |
| FUN_18034bb50 | 0x18034c1e2 | call 0x1803255a0 | 0x1803255a0 | rcx |
| FUN_18034bb50 | 0x18034c273 | call 0x18034c5a0 | 0x18034c5a0 | rcx |
| FUN_18034bb50 | 0x18034c2c3 | call 0x1803255a0 | 0x1803255a0 | rcx |
| FUN_18034bb50 | 0x18034c379 | call 0x18034c5a0 | 0x18034c5a0 | rcx |
| FUN_18034bb50 | 0x18034c39f | call 0x1803255a0 | 0x1803255a0 | rcx |
| FUN_18034bb50 | 0x18034c421 | call 0x18034c5a0 | 0x18034c5a0 | rcx |
| FUN_18034bb50 | 0x18034c45d | call 0x1803255a0 | 0x1803255a0 | rcx |
| FUN_18034bb50 | 0x18034c4d0 | call 0x1803d6420 | 0x1803d6420 | - |

Installer extents: FUN_180342380 0x180342380..0x180342573 (126 insns); FUN_18034bb50 0x18034bb50..0x18034c4e5 (523 insns)

### 2b. P-passing direct callees

| Callee VA | Called from | Site | P arg reg | Insns in 128B window |
|---|---|---|---|---|
| 0x180318f90 | FUN_18034bb50 | 0x18034bbb3 (call 0x180318f90) | rcx | 27 |
| 0x180318f90 | FUN_18034bb50 | 0x18034bfe3 (call 0x180318f90) | rcx | 27 |
| 0x180319360 | FUN_180342380 | 0x180342516 (call 0x180319360) | rcx | 24 |
| 0x1803255a0 | FUN_18034bb50 | 0x18034bcea (call 0x1803255a0) | rcx | 29 |
| 0x1803255a0 | FUN_18034bb50 | 0x18034bf54 (call 0x1803255a0) | rcx | 29 |
| 0x1803255a0 | FUN_18034bb50 | 0x18034c1e2 (call 0x1803255a0) | rcx | 29 |
| 0x1803255a0 | FUN_18034bb50 | 0x18034c2c3 (call 0x1803255a0) | rcx | 29 |
| 0x1803255a0 | FUN_18034bb50 | 0x18034c39f (call 0x1803255a0) | rcx | 29 |
| 0x1803255a0 | FUN_18034bb50 | 0x18034c45d (call 0x1803255a0) | rcx | 29 |
| 0x18032fba0 | FUN_18034bb50 | 0x18034be8b (call 0x18032fba0) | rcx | 12 |
| 0x18032fbd0 | FUN_18034bb50 | 0x18034c09b (call 0x18032fbd0) | rcx | 2 |
| 0x18032fbe0 | FUN_18034bb50 | 0x18034be37 (call 0x18032fbe0) | rcx | 12 |
| 0x18034c5a0 | FUN_18034bb50 | 0x18034bcac (call 0x18034c5a0) | rcx | 31 |
| 0x18034c5a0 | FUN_18034bb50 | 0x18034bf1f (call 0x18034c5a0) | rcx | 31 |
| 0x18034c5a0 | FUN_18034bb50 | 0x18034c1a3 (call 0x18034c5a0) | rcx | 31 |
| 0x18034c5a0 | FUN_18034bb50 | 0x18034c273 (call 0x18034c5a0) | rcx | 31 |
| 0x18034c5a0 | FUN_18034bb50 | 0x18034c379 (call 0x18034c5a0) | rcx | 31 |
| 0x18034c5a0 | FUN_18034bb50 | 0x18034c421 (call 0x18034c5a0) | rcx | 31 |
| 0x18034c640 | FUN_18034bb50 | 0x18034bd37 (call 0x18034c640) | rcx | 33 |
| 0x1803610b0 | FUN_180342380 | 0x180342539 (call 0x1803610b0) | rcx | 36 |
| 0x180361ba0 | FUN_180342380 | 0x1803423f9 (call 0x180361ba0) | rdx | 32 |

Unique direct P-passing callees: 10. Indirect calls in installers: 0.

### 2c. P-field accesses per callee (first 128 bytes only)

#### callee 0x180318f90 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0xa22 | R | 1 | 0x180318fba | cmp byte ptr [rcx + 0xa22], 0 |
| +0x1c8 | R | 8 | 0x180318fc6 | cmp qword ptr [rcx + 0x1c8], 0 |
| +0x1c8 | R | 8 | 0x180318fea | mov rdx, qword ptr [rbx + 0x1c8] |
| +0x13f3 | R | 1 | 0x180318ff9 | cmp byte ptr [rbx + 0x13f3], 0 |

#### callee 0x180319360 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0xa22 | R | 1 | 0x180319378 | cmp byte ptr [rcx + 0xa22], 0 |
| +0x1338 | R | 8 | 0x180319381 | mov rax, qword ptr [rcx + 0x1338] |

#### callee 0x1803255a0 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0x18 | R | 8 | 0x1803255aa | mov rax, qword ptr [rcx + 0x18] |

#### callee 0x18032fba0 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0xad4 | R | 4 | 0x18032fba0 | mov r8d, dword ptr [rcx + 0xad4] |
| +0xad4 | W | 4 | 0x18032fbbd | mov dword ptr [rcx + 0xad4], r8d |
| +0xa90 | W | 8 | 0x18032fbc8 | mov qword ptr [rcx + 0xa90], rdx |

#### callee 0x18032fbd0 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0xa68 | W | 8 | 0x18032fbd0 | mov qword ptr [rcx + 0xa68], rdx |

#### callee 0x18032fbe0 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0xad4 | R | 4 | 0x18032fbe0 | mov r8d, dword ptr [rcx + 0xad4] |
| +0xad4 | W | 4 | 0x18032fbfd | mov dword ptr [rcx + 0xad4], r8d |
| +0xa60 | W | 8 | 0x18032fc08 | mov qword ptr [rcx + 0xa60], rdx |

#### callee 0x18034c5a0 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0x18 | R | 8 | 0x18034c5b4 | mov rdi, qword ptr [rcx + 0x18] |
| +0x190 | R | 8 | 0x18034c5bb | mov rsi, qword ptr [rcx + 0x190] |

#### callee 0x18034c640 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0x18 | R | 8 | 0x18034c650 | mov rbx, qword ptr [rcx + 0x18] |
| +0x18 | ADDR | 8 | 0x18034c654 | lea rdi, [rcx + 0x18] |
| +0x18 | ADDR | 8 | 0x18034c67e | lea rdi, [rcx + 0x18] |

#### callee 0x1803610b0 (P in rcx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0x18 | R | 8 | 0x1803610ce | mov rax, qword ptr [rcx + 0x18] |
| +0x98c | R | 4 | 0x1803610e7 | mov eax, dword ptr [rcx + 0x98c] |
| +0x980 | R | 4 | 0x18036112e | cmp dword ptr [rbx + 0x980], esi |

#### callee 0x180361ba0 (P in rdx)

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0x1e8 | R | 4 | 0x180361ba0 | mov r10d, dword ptr [rdx + 0x1e8] |

### 2d. Installer P-field accesses

#### FUN_180342380

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0x18 | R | 8 | 0x1803423a7 | mov rdi, qword ptr [rcx + 0x18] |
| +0x1240 | R | 8 | 0x180342496 | mov rcx, qword ptr [rsi + 0x1240] |
| +0x18 | R | 8 | 0x18034249d | mov rbx, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x1803424e7 | mov rbx, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x180342528 | mov rbx, qword ptr [rsi + 0x18] |

#### FUN_18034bb50

| Off | Acc | Size | VA | Insn |
|---|---|---|---|---|
| +0x18 | R | 8 | 0x18034bb79 | mov r15, qword ptr [rcx + 0x18] |
| +0x190 | R | 8 | 0x18034bb83 | mov r12, qword ptr [rcx + 0x190] |
| +0x1401 | R | 1 | 0x18034bb9a | cmp byte ptr [rcx + 0x1401], r8b |
| +0x11f0 | R | 8 | 0x18034bba3 | cmp qword ptr [rcx + 0x11f0], r8 |
| +0x18 | R | 8 | 0x18034bc93 | mov rbx, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x18034bcc9 | mov rbx, qword ptr [rsi + 0x18] |
| +0x190 | R | 8 | 0x18034bd22 | mov rax, qword ptr [rsi + 0x190] |
| +0x108 | W | 8 | 0x18034be17 | mov qword ptr [rsi + 0x108], rax |
| +0x1401 | R | 1 | 0x18034be1e | cmp byte ptr [rsi + 0x1401], al |
| +0x11f0 | R | 8 | 0x18034be26 | mov rdx, qword ptr [rsi + 0x11f0] |
| +0xc8 | W | 8 | 0x18034be30 | mov qword ptr [rsi + 0xc8], rdx |
| +0xc8 | W | 8 | 0x18034be60 | mov qword ptr [rsi + 0xc8], rdx |
| +0xa0e | R | 1 | 0x18034be90 | cmp byte ptr [rsi + 0xa0e], 0 |
| +0x1420 | W | 8 | 0x18034bec8 | mov qword ptr [rsi + 0x1420], rdx |
| +0x18 | R | 8 | 0x18034bf06 | mov rbx, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x18034bf44 | mov rbx, qword ptr [rsi + 0x18] |
| +0x108 | RW | 8 | 0x18034c02b | add qword ptr [rsi + 0x108], r14 |
| +0xd8 | R | 8 | 0x18034c07d | mov rdx, qword ptr [rsi + 0xd8] |
| +0x108 | RW | 8 | 0x18034c087 | add qword ptr [rsi + 0x108], rcx |
| +0xd8 | W | 8 | 0x18034c094 | mov qword ptr [rsi + 0xd8], rdx |
| +0xc8 | R | 8 | 0x18034c0a0 | mov rax, qword ptr [rsi + 0xc8] |
| +0xd8 | R | 8 | 0x18034c0aa | cmp qword ptr [rsi + 0xd8], rax |
| +0x190 | R | 8 | 0x18034c0ef | mov rax, qword ptr [rsi + 0x190] |
| +0x1401 | R | 1 | 0x18034c123 | cmp byte ptr [rsi + 0x1401], 0 |
| +0x18 | R | 8 | 0x18034c18e | mov rbx, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x18034c1c0 | mov rbx, qword ptr [rsi + 0x18] |
| +0x108 | R | 8 | 0x18034c216 | mov rdx, qword ptr [rsi + 0x108] |
| +0x190 | R | 8 | 0x18034c220 | mov rax, qword ptr [rsi + 0x190] |
| +0x18 | R | 8 | 0x18034c229 | mov rbx, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x18034c2b3 | mov rdi, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x18034c2fa | mov rax, qword ptr [rsi + 0x18] |
| +0x190 | R | 8 | 0x18034c301 | mov rcx, qword ptr [rsi + 0x190] |
| +0xc8 | R | 8 | 0x18034c308 | mov rbx, qword ptr [rsi + 0xc8] |
| +0xd8 | R | 8 | 0x18034c30f | sub rbx, qword ptr [rsi + 0xd8] |
| +0x108 | R | 8 | 0x18034c322 | mov r8, qword ptr [rsi + 0x108] |
| +0x18 | R | 8 | 0x18034c37e | mov rdi, qword ptr [rsi + 0x18] |
| +0x190 | R | 8 | 0x18034c3ee | mov rax, qword ptr [rsi + 0x190] |
| +0x18 | R | 8 | 0x18034c3f7 | mov rbx, qword ptr [rsi + 0x18] |
| +0x18 | R | 8 | 0x18034c44d | mov rbx, qword ptr [rsi + 0x18] |
| +0x190 | R | 8 | 0x18034c495 | mov rax, qword ptr [rsi + 0x190] |

## Unified P table (installers + callee 128B windows)

| Off | Size(s) | Accesses (who @ VA acc) |
|---|---|---|
| +0x18 | 8 | FUN_180342380 @0x1803423a7 R; FUN_180342380 @0x18034249d R; FUN_180342380 @0x1803424e7 R; FUN_180342380 @0x180342528 R; FUN_18034bb50 @0x18034bb79 R; FUN_18034bb50 @0x18034bc93 R; FUN_18034bb50 @0x18034bcc9 R; FUN_18034bb50 @0x18034bf06 R; FUN_18034bb50 @0x18034bf44 R; FUN_18034bb50 @0x18034c18e R; FUN_18034bb50 @0x18034c1c0 R; FUN_18034bb50 @0x18034c229 R; FUN_18034bb50 @0x18034c2b3 R; FUN_18034bb50 @0x18034c2fa R; FUN_18034bb50 @0x18034c37e R; FUN_18034bb50 @0x18034c3f7 R; FUN_18034bb50 @0x18034c44d R; callee 0x1803610b0 @0x1803610ce R; callee 0x18034c5a0 @0x18034c5b4 R; callee 0x1803255a0 @0x1803255aa R; callee 0x18034c640 @0x18034c650 R; callee 0x18034c640 @0x18034c654 ADDR; callee 0x18034c640 @0x18034c67e ADDR |
| +0xc8 | 8 | FUN_18034bb50 @0x18034be30 W; FUN_18034bb50 @0x18034be60 W; FUN_18034bb50 @0x18034c0a0 R; FUN_18034bb50 @0x18034c308 R |
| +0xd8 | 8 | FUN_18034bb50 @0x18034c07d R; FUN_18034bb50 @0x18034c094 W; FUN_18034bb50 @0x18034c0aa R; FUN_18034bb50 @0x18034c30f R |
| +0x108 | 8 | FUN_18034bb50 @0x18034be17 W; FUN_18034bb50 @0x18034c02b RW; FUN_18034bb50 @0x18034c087 RW; FUN_18034bb50 @0x18034c216 R; FUN_18034bb50 @0x18034c322 R |
| +0x190 | 8 | FUN_18034bb50 @0x18034bb83 R; FUN_18034bb50 @0x18034bd22 R; FUN_18034bb50 @0x18034c0ef R; FUN_18034bb50 @0x18034c220 R; FUN_18034bb50 @0x18034c301 R; FUN_18034bb50 @0x18034c3ee R; FUN_18034bb50 @0x18034c495 R; callee 0x18034c5a0 @0x18034c5bb R |
| +0x1c8 | 8 | callee 0x180318f90 @0x180318fc6 R; callee 0x180318f90 @0x180318fea R |
| +0x1e8 | 4 | callee 0x180361ba0 @0x180361ba0 R |
| +0x980 | 4 | callee 0x1803610b0 @0x18036112e R |
| +0x98c | 4 | callee 0x1803610b0 @0x1803610e7 R |
| +0xa0e | 1 | FUN_18034bb50 @0x18034be90 R |
| +0xa22 | 1 | callee 0x180319360 @0x180319378 R; callee 0x180318f90 @0x180318fba R |
| +0xa60 | 8 | callee 0x18032fbe0 @0x18032fc08 W |
| +0xa68 | 8 | callee 0x18032fbd0 @0x18032fbd0 W |
| +0xa90 | 8 | callee 0x18032fba0 @0x18032fbc8 W |
| +0xad4 | 4 | callee 0x18032fbe0 @0x18032fbe0 R; callee 0x18032fbe0 @0x18032fbfd W; callee 0x18032fba0 @0x18032fba0 R; callee 0x18032fba0 @0x18032fbbd W |
| +0x11f0 | 8 | FUN_18034bb50 @0x18034bba3 R; FUN_18034bb50 @0x18034be26 R |
| +0x1240 | 8 | FUN_180342380 @0x180342496 R |
| +0x1338 | 8 | callee 0x180319360 @0x180319381 R |
| +0x13f3 | 1 | callee 0x180318f90 @0x180318ff9 R |
| +0x1401 | 1 | FUN_18034bb50 @0x18034bb9a R; FUN_18034bb50 @0x18034be1e R; FUN_18034bb50 @0x18034c123 R |
| +0x1420 | 8 | FUN_18034bb50 @0x18034bec8 W |

Highest accessed P byte: +0x1427; lower bound on P size: 0x1428 (scanned windows only).
