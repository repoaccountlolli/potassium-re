# R5-07: Decompiler.exe v14 failure, static pass

Date: 2026-12-01. Static only. Nothing executed. Tools: pefile 2024.8.26, capstone 5.0.7, python 3.12. No REA.
Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Decompiler.exe`, 2,788,352 bytes, SHA prefix `eb9cdc23`, ImageBase `0x140000000`.
Upstream reference opened this session: `C:\Users\dasti\Desktop\CorvusExec\refs\luau-master\Common\include\Luau\Bytecode.h` (lines 36-66, 538-561).
Companion data: `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r5-07-appendix-stage-disasm-dispatch.txt` (128 B disasm per stage, both jump tables, LOP name list, full panic-site map from 1066 Location xrefs).

---

## 0. Verdict

1. **The failing VA for a v14 input is not located.** Static reading cannot pin a runtime failure without a v14 chunk. What static reading can do is list every fail-stop VA reachable from the deserializer and lifter, with the exact compare that guards each one. Section 6 gives them.
2. **v14 is not rejected at any gate.** The version gate, types-version check, and constant-tag check all accept what upstream Luau v14 emits. The byte-cited bounds match upstream constants exactly (section 2).
3. **R4-9 misread the constant-tag check.** R4-9 says tags are accepted up to `0x10`. The bytes say the tag is `byte [rax]` compared with `cmp rcx,0xB` at `0x14003F446`. Tags above `0x0B` panic. Section 3.
4. **The only v14 opcode added over v13 is FASTPCALL (upstream opcode 89).** Upstream Bytecode.h line 60 says "Version 14: Adds FASTPCALL." In the lifter, FASTPCALL dispatches to the shared no-op thunk `0x140062CB5`, which is the same thunk NOP uses. It does not panic on that path (section 5.2).
5. **Therefore the v14 failure, if real, is not in the opcode name set or the gate.** It is in one of: (a) the FASTPCALL record shape in the function/proto parser (not read), (b) a lifter default block reached by a record tag/index pair whose assignment is not yet read, or (c) a stage after the lifter (SSA, restructure, AST) that was not scanned this pass.

---

## 1. Pipeline entry VAs (stage order from R4-9, entries verified as pdata function starts)

Full 128-byte disassembly for each entry is in the appendix. Every VA below is a pdata function start (checked in code, no INTERIOR flags).

| # | Stage | Entry VA | fn size | Role (source file from Location xrefs) |
|---|---|---|---|---|
| 1 | Decompile entry | 0x140008B30 | see appendix | flag byte; calls driver |
| 2 | Driver | 0x14001F0B0 | see appendix | "Decompilation failed" at 0x14001F165 |
| 3 | Dispatcher | 0x140003D50 | see appendix | Result niche test; calls deserializer and lifter |
| 3b | Deserializer entry | 0x14003EBA0 | see appendix | returns Result |
| 3c | Bytecode version gate | 0x140035500 | see appendix | `deserializer/bytecode.rs` |
| 4 | Chunk parse | 0x140118730 | see appendix | `deserializer/chunk.rs` |
| 5 | Function/proto parse | 0x14011A820 | 2564 B | `deserializer/function.rs` |
| 6 | Constant parse | 0x14003F400 | see appendix | `deserializer/constant.rs` |
| 7 | Lib driver | 0x14007B570 | see appendix | "Unknown Source of Error" |
| 8 | Lifter entry | 0x140072E00 | see appendix | `lifter.rs` |
| 9 | Lifter body (opcode dispatch) | 0x140062840 | 39596 B | `lifter.rs` |
| 10 | SSA construct | 0x140086830, 0x14008EAB0, 0x140154000 | see appendix | `cfg/src/ssa/construct.rs` |
| 11 | SSA structuring | 0x1400954C0, 0x140095AE0, 0x1400978C0 | see appendix | `cfg/src/ssa/structuring.rs` |
| 12 | SSA inline / destruct / function | 0x1400A29A0, 0x1400AEEC0, 0x1400B4920 | see appendix | `cfg/src/ssa/inline.rs`, `destruct.rs`, `function.rs` |
| 13 | Restructure | 0x1400C1AE0, 0x1400C9940, 0x1400CBAD0, 0x14016C550, 0x140177740 | see appendix | `restructure/src/*` |
| 14 | AST locals / globals | 0x14007E170, 0x1400DAB40, 0x1400E45D0, 0x1400816E0 | see appendix | `ast/src/*` |
| 15 | Formatter (Rust source emit) | 0x1401076C0, 0x140107B80, 0x14010C300 | see appendix | `ast/src/formatter.rs` |

R4-9 section 2 listed these stages with file names. The Location xref scan (section 7) confirms the file for each stage that has a panic site. Stages 10-15 are not confirmed to contain v14-relevant panic sites in this pass; the scan lists them (for example `ssa/inline.rs` 95 sites, `ssa/destruct.rs` 90, `ssa/structuring.rs` 83, `restructure/loop.rs` 70), but no v14-specific condition was read in them.

---

## 2. Version gates: upstream bounds vs Decompiler bytes

| Check | Decompiler bytes (VA: instruction) | Accepts | Upstream (Bytecode.h) | Match |
|---|---|---|---|---|
| Bytecode version | 0x140035540 `lea eax,[rcx-4]`; 0x140035543 `cmp al,0xb`; 0x140035545 `jae 0x140035698` | 4..14 | line 538 MIN=3, line 539 MAX=14 | MAX matches. Decompiler rejects 3 (MIN is 4). v14 accepted. |
| Panic on bad version | site 0x1400356B2, `bytecode.rs:26:18`, message "Unsupported bytecode version: " at 0x1401FD3C8 | n/a | n/a | n/a |
| Types version | 0x140118760 `cmp byte [rbp+0x240],4`; 0x140118772 `movzx r10d,byte [rdx]`; 0x140118776 `cmp r10b,3`; 0x14011877A `ja 0x1401197E9` | 0..3 (read when version >= 4) | line 541-543 TYPE_MIN=1, TYPE_MAX=3 | match. Panic site 0x1401197F0, `chunk.rs:23:13`, "unsupported types version" at 0x14020FAFE. |
| Varint branch | 0x140118CAB `cmp byte [rbp+0x240],0xB`; 0x140118CB2 `jbe 0x1401190B4`; versions >= 12 fall to 0x140118CB8 | >=12 varint path | version history (Bytecode.h lines 36-66): v12 adds per-proto size in bytes | consistent with v12 feature; v14 takes this path |

**Not verified:** any v14-specific field inside the chunk parser (no branch on version other than the 4, 0xB/0xC splits above was found in the chunk function), and the upvalue-count field size (proto parser `0x14011A820` was not read past its stack-version reference).

**Not found:** no `TypeInfo`, `LBC_TYPE`, or `typesversion` string in `.rdata`. The type-info chunk is parsed with no named string. The only type string is "unsupported types version".

---

## 3. Constant tags: correction to R4-9

Byte evidence, constant parser 0x14003F400:

```
0x14003F431 mov rax, r8              ; rax = data pointer
0x14003F437 test r9, r9              ; r9 = remaining byte count (not the tag)
0x14003F43A je 0x14003F477
0x14003F43C movzx ecx, byte [rax]    ; ecx = tag byte
0x14003F442 cmp rcx, 0xb
0x14003F446 ja 0x1400403F9           ; tag > 0x0B -> panic block
0x14003F44C lea r8, [r9 - 1]         ; consume 1 tag byte
0x14003F450 lea rdx, [rax + 1]
0x14003F454 lea r10, [rip+0x1befc5] ; jump table base 0x1401FE420
0x14003F45B movsxd rcx, [r10+rcx*4] ; dispatch on tag, 12 entries
```

Panic block: `0x1400403F9 lea rax,[rbp+0x3F]`; `0x1400403FD mov [rbp],rax`; then the fall-through into `0x140040401`, which sets up the Location and calls at **0x14004041D** `call 0x1401E4DA0`. The Location is `luau-lifter\src\deserializer\constant.rs:128:18` (struct at `0x1401FDEC8`, pieces at `0x1401FDE98`).

**Supported tag range: 0x00..0x0B inclusive (12 kinds).** Jump table at 0x1401FE420, 12 entries, all distinct targets:
`0:0x14003F464 1:0x14003F5E7 2:0x14003F550 3:0x14003F577 4:0x14003F4EF 5:0x14003F61A 6:0x14003F668 7:0x14003F5C8 8:0x14003F6E7 9:0x14003F51A 10:0x14003F6BD 11:0x14003F4C1`.

Upstream Bytecode.h lines 547-561: `LBC_CONSTANT_NIL=0 ... LBC_CONSTANT_VECTORD=11, LBC_CONSTANT__COUNT=12`. **Exact match.** A v14 constant tag above 0x0B would already be invalid upstream.

The compares `cmp r9,0xC` (0x14003F8FE) and `cmp r9,0x10` (0x14003FCB3) are on `r9`, the remaining byte count, not the tag. The `0x14003FD5A` block referenced by R4-9 is not a panic: it does `add r9,-0x11`, writes a 0x8000000000000007-tagged object and jumps back to 0x14003F49D. R4-9 section 4.1 item 4 is wrong on this point and is corrected here.

---

## 4. Chunk and function panic sites that remain

| Site VA | Location | Condition (bytes) | Message |
|---|---|---|---|
| 0x1400356B2 | bytecode.rs:26:18 | gate fails (`jae 0x140035698`) | "Unsupported bytecode version: " |
| 0x1401197F0 | chunk.rs:23:13 | types byte > 3 (`ja 0x1401197E9`) | "unsupported types version" |
| 0x140040413 | constant.rs:128:18 | tag > 0x0B (`ja 0x1400403F9`) | none (panic on unknown tag) |
| 0x14011B1DA | function.rs:233:17 | `cmp byte [rdx],0` at 0x14011AEDE then `jne 0x14011B1D3` (flag byte non-zero) | "we have debug info" |

Panic site at 0x14011B1DA: the branch `jne 0x14011B1D3` at 0x14011AEE1 is taken when the byte at `[rdx]` is non-zero. The meaning of that byte (a debug-info flag in the proto header) is not confirmed from source. The upstream version history (Bytecode.h lines 36-66) does not mention a debug-info flag. **Candidate, not confirmed.** If v14 debug-info layout differs, this is a v14-only fail-stop. Needs a v14 sample to test.

---

## 5. Lifter opcode dispatch

### 5.1 Record layout (lifter body 0x140062840)

Records are 12 bytes (`0x1400629C8 lea rax,[rbx+0xC]`). Two switches on record fields:

- **Tag 0 path:** `0x140062C70 movzx eax,byte [rbx+4]; cmp rax,0x59; ja 0x14006BAB1`; `0x140062CB3 jmp rax`. Table base 0x140203AC8, 90 entries (indices 0..89).
- **Tag 1 path:** `0x140062A07 lea eax,[r15-4]; cmp eax,0x4C; ja 0x14006B878`; `0x140062A37 jmp rax`. Table base 0x140203994, 77 entries. `r15 = byte [rbx+2]`.
- Other tag values go to `0x140062990` (not read this pass).

### 5.2 Tag 0 table: index -> LOP name -> target

Names are the Decompiler's own LOP table (section 6). Target classes:

- **DEFAULT -> 0x14006BAE2** (panic, Location `lifter.rs:748:26`, call at 0x14006BAE2). Reached by `ja` at 0x140062C78 for indices > 89, and by table entries for 34 indices below 90. The table default indices are: 1 BREAK, 4 LOADN, 5 LOADK, 12 GETIMPORT, 19 NEWCLOSURE, 23 JUMP, 24 JUMPBACK, 25 JUMPIF, 26 JUMPIFNOT, 27 JUMPIFEQ, 28 JUMPIFLE, 29 JUMPIFLT, 30 JUMPIFNOTEQ, 31 JUMPIFNOTLE, 32 JUMPIFNOTLT, 54 DUPTABLE, 56 FORNPREP, 57 FORNLOOP, 58 FORGLOOP, 59 FORGPREP_INEXT, 61 FORGPREP_NEXT, 62 NATIVECALL, 64 DUPCLOSURE, 66 LOADKX, 67 JUMPX, 69 COVERAGE, 70 CAPTURE, 76 FORGPREP, 77 JUMPXEQKNIL, 78 JUMPXEQKB, 79 JUMPXEQKN, 80 JUMPXEQKS, 86 NEWCLASSMEMBER, 88 CMPPROTO.
- **NOP / FASTPCALL thunk** `0x140062CB5` (`mov r13,[rbp+0x678]; jmp 0x1400629A6`): index 0 (NOP) and index 89 (FASTPCALL). Index 89 is the v14 addition.
- **handler**: the other 56 indices.

**Reading of the default set:** the default set contains JUMP, FORNLOOP, CAPTURE and NEWCLOSURE. The decompiler does decompile closures and loops, so those opcodes must arrive on a record that is not tag 0. The default set is therefore not by itself a failure list. It is the list of (tag 0, index) pairs that the lifter does not handle here. Whether a real chunk can produce tag 0 with index 88 (CMPPROTO) or 86 (NEWCLASSMEMBER) depends on how the deserializer assigns record tags. **That assignment was not read.**

### 5.3 Tag 1 table: default and handler

Default -> 0x14006B8A9 (panic, `lifter.rs:1310:26`, call at 0x14006B8A9). Default indices (51): 2-7, 9-14, 16-18, 29-49, 51, 56, 58, 59, 61-71. Handler: 26 indices. The tag 1 index is `[rbx+2]-4`, so the mapping to LOP names is unknown. Full table in the appendix.

### 5.4 Panic sites in the lifter body (fn 0x140062840)

All Location xrefs inside 0x140062840..0x14006C2EC (from `locs.tsv`):

- `lifter.rs:263`, `285`, `290`, `327`, `338`, `498`, `517`-`527`, `535`, `542`, `574`, `583`, `611`, `627`, `642`, `748`, `773`, `1125`-`1134`, `1165`-`1166`, `1208`-`1215`, `1247`-`1259`, `1264`-`1272`, `1284`-`1296`, `1310`, `1324`, `1335`, `1377` (about 60 sites; `1377:39` repeats many times, once per opcode arm).

Assert strings in `.rdata` near the lifter body: "assertion failed: a == namecall_base" (0x140203000), "assertion failed: operands.len() >= 2" (0x140202F38), "assertion failed: matches!(iter.next().unwrap().1, Instruction::BC..." (0x1402030A0), "assertion failed: matches!(self.function_list[self.function.id].instructions[loop_index], ..." (0x140203390), "internal error: entered unreachable code" (0x140202F78), "count overflowed usize" (0x14020386E).

### 5.5 FASTPCALL (v14) is not a lifter failure

- Upstream: Bytecode.h line 60, "Version 14: Adds FASTPCALL." Upstream enum index 89 (Bytecode.h enum LuauOpcode, `LOP_FASTPCALL`).
- Decompiler tag 0 index 89 -> 0x140062CB5 -> `jmp 0x1400629A6` (loop head). Same thunk as NOP. No panic on this path.
- The FASTPCALL record shape in the deserializer was not read. That is the remaining v14-specific risk.

---

## 6. Fail-stop VAs reachable by a v14 chunk (static candidates, ranked by specificity)

| Rank | VA | Guard (bytes) | Reached when | Specific to v14? |
|---|---|---|---|---|
| A | 0x1400403F9 -> panic call at 0x14004041D | `cmp rcx,0xb; ja` at 0x14003F442..0x14003F446 | constant tag byte > 0x0B | No. Upstream COUNT=12 also rejects it. A valid v14 chunk does not trip it. |
| B | 0x14006BAE2 (lifter.rs:748:26) | `ja 0x14006BAB1` at 0x140062C78 (index > 89), or table default | tag 0 record with index in default set, including CMPPROTO (88), NEWCLASSMEMBER (86), CAPTURE (70) | Partly. CMPPROTO is v11, not v14. Reachability depends on record tag assignment (unread). |
| C | 0x14006B8A9 (lifter.rs:1310:26) | `ja 0x14006B878` at 0x140062A07 (`lea eax,[r15-4]; cmp eax,0x4C`) | tag 1 record with r15-4 > 0x4C or default index | Unknown. Index-to-opcode mapping for tag 1 not established. |
| D | 0x14011B1DA (function.rs:233:17, "we have debug info") | `jne 0x14011B1D3` at 0x14011AEE1, taken when `[rdx] != 0` at 0x14011AEDE | proto header debug-info byte non-zero | Candidate. Needs a v14 sample. |
| E | 0x140040413 (constant.rs:128:18) | same as A | same as A | No. |

**No candidate is confirmed for v14 without a v14 input.** Rank B and rank D are the only ones where a v14-only layout change could plausibly reach them. Rank A is the same check upstream uses.

---

## 7. Method and reproducibility

- `.pdata`: 9,379 function bounds in Decompiler `.text`. Used for function starts (`func_of`).
- Location map: scanned `.rdata` for path strings ending `.rs` containing `\` or `/src/` (202 found). Found 817 Location structs (ptr, len, line, col) whose ptr resolves to a path string. Scanned `.text` for `[rip ± disp]` references: 1066 Location xref sites. Output: `locs.tsv` (in scratchpad `r5-07\`) and the appendix.
- LOP table: decoded from `.rdata` at 0x14020FB88 (packed names, 1019 bytes). 91 names, indices 0..89 identical to upstream `LuauOpcode` 0..89, index 90 = `LOP__COUNT`. Upstream `NEWCLASS`, `CONSTRUCT`, `FINCONSTRUCT` (v100 WIP, enum 90-92) are absent.
- Jump tables: decoded at 0x140203AC8 (tag 0, 90 entries) and 0x140203994 (tag 1, 77 entries) from the table base operand of each `lea rip` before the `jmp rax`.
- Pipeline disassembly: capstone over pdata function, 128 bytes per stage entry.

**Not done:** REA not used (per instruction). No debugger. No v14 sample. Lifter stages 10-15 were not read beyond Location xrefs.

---

## 8. What would need to change to accept v14

Nothing at the gate, types byte, or constant tags. Those already match upstream v14 exactly (sections 2, 3). The opcode name table already contains FASTPCALL (index 89) and the lifter already routes it to the no-op thunk.

Changes or checks, in order of expected value:

1. Read the deserializer's record-tag assignment for each LOP (which LOP gets tag 0 vs tag 1, and what index it stores). Without this, rank B and rank C cannot be decided.
2. Read the FASTPCALL record shape in the function/proto parser (`0x14011A820`) and compare its operand layout with the upstream FASTPCALL encoding comment in `Bytecode.h` (not read this pass).
3. Read the proto header layout for v14 (upvalue-count width, the debug-info byte, and the v12 per-proto size prefix). Rank D depends on this.
4. Only then scan the SSA, restructure, and AST stages for v14-only conditions.

---

## 9. Dynamic plan to pin the first hit (for a debugger, no run done here)

Set breakpoints on these VAs, feed one v14 chunk, record the first one hit:

- `0x14003F446` (constant tag compare; tag byte at `[rax]`).
- `0x14006BAE2` (lifter tag 0 unreachable), `0x14006B8A9` (lifter tag 1 unreachable).
- `0x140062C78` (tag 0 range check, `ja`), `0x140062A07` (tag 1 range check, `ja`).
- `0x14011AEE1` (debug-info check) and `0x14011B1DA` (its panic).
- `0x1400356B2` (version gate panic), `0x1401197F0` (types panic).
- `0x14004041D` (constant panic call).

The first breakpoint hit identifies the failing VA for that input. The breakpoint list is the same for any v14 sample; only the input changes.

---

## 10. Corrections to R4-9 (2026-12-01-r4-09-decompiler-lifter.md)

| R4-9 claim | Correction |
|---|---|
| "Constant tags accepted up to 0x10" (section 4.1.4) | Tags 0..0x0B only. The compare on r9 is a byte-count check, not the tag. |
| "Tags >0x10 leave the parser at 0x14003FD5A" | 0x14003FD5A is not a panic. It is a fall-through branch (`add r9,-0x11`, jumps to 0x14003F49D). The panic for unknown tags is 0x140040413 via 0x1400403F9 when tag > 0x0B. |
| "Tags 0xD..0x10 are handled at 0x14003FCB3" | 0x14003FCB3 is a byte-count branch, not a tag branch. |
| "Failing VA not located" | Still not located. Section 6 lists the candidates. |

Everything else in R4-9 that this pass re-read (gate 4..14, types <=3, the >=12 varint branch, the stage entry list, the constant panic site) holds. The port 56535 finding was not re-checked.

---

## 11. Appendix file

`C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r5-07-appendix-stage-disasm-dispatch.txt` (2420 lines):
- Section 1: 128 B disassembly for 31 stage entries (1054 lines).
- Section 2: tag 0 dispatch table, 90 rows.
- Section 3: tag 1 dispatch table, 77 rows.
- Section 4: LOP name table, 91 rows, index 0..90.
- Section 5: panic-site map, 1066 rows (`site_va`, `func_va`, `file`, `line`, `col`, `loc_va`).
