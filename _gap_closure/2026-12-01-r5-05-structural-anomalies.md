# R5-05: structural anomalies in Potassium.dll `.rdata` (decoded view)

Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256 `e3a33383...` (full `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`), 10,548,736 bytes. Machine 0x8664, ImageBase 0x180000000, SizeOfImage 0x523000, AddressOfEntryPoint RVA 0x3D7190.

Method: `python -I` 3.12, pefile 2024.8.26, capstone 5.0.7. No REA. Decode = XOR 0xC4 over the `.rdata` raw region (min(VirtualSize, SizeOfRawData)); `.text`, `.data`, `.pdata` read raw. Every number below was read from the decoded image or from the file bytes in this session. Scripts: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r5\` (`step*.py`).

Input corrections:
- The task gives the 3705-slot table as "VA 0x3EC030..0x3F9A98". The table is RVA `0x3EC030`, VA `0x1803EC030`. Its end is RVA `0x3F33F8` (3705 x 8 = 0x73C8 bytes). `0x3F9A98` is not the end.
- `0x3EC028` is zero, as the prefix claim says. It is a section sentinel (see 1.3), not a vtable prefix.

## Verdicts

| # | Anomaly | Verdict | Status |
|---|---|---|---|
| 1 | 3705-slot table, RVA `0x3EC030` | MSVC C++ dynamic-initializer array: `.CRT$XCL` (4 slots) + `.CRT$XCU` (3701 slots), consumed by imported `_initterm`. Not a CFG table, not a switch table, not a Rust vtable, not an unwind table. 3339 of 3705 entries are `GetModuleHandleA(NULL)` thunks. | Verified (bytes, import names, section records) |
| 2 | 107 no-COL text-pointer runs | None is a C++ vtable installed by a constructor (103 of 107 have no `lea` xref at all; the other 4 are checked in 2.2; calibration: 320 of 325 COL runs have an install-style `lea`). Classes: 1 CRT array, 1 guard-slot run, 32 C structs with a name-string prefix, 10 small-int-prefixed arrays, 7 unidentified rdata-prefixed, 3 lea-as-argument, 2 dword-pair headers, 2 degenerate (identical entries; `0x481888` is the indexed call table of 2.2), 49 zero-prefixed arrays with no install xref. Rust-shape test: 0 of 107. | Verified per run. The 49 zero-prefixed and 7 rdata-prefixed are not identified further |
| 3 | COL vs TD gap (364 / 278 COL vs 463 TD) | Not a count mismatch to close. COLs are per vtable, TDs are per class. Distinct TDs referenced by COLs: 277 (`.?A` names) + 5 (`.?F` names, outside the 463). 186 `.?A` TDs have no COL: 177 are base-class-only (BaseClassDescriptor records, each pointed to from a BaseClassArray), 8 are code-only (`lea` only), 1 is an orphan. Typeid/catch was tested and refuted as the source. | Verified counts and record shapes. The reason bases have no COL is not verified |
| 4 | Load config CFG fields | `GuardCFFunctionTable` = 0, `GuardCFFunctionCount` = 0. `GuardFlags` = 0x100 (`IMAGE_GUARD_CF_INSTRUMENTED` only, `FUNCTION_TABLE_PRESENT` 0x400 clear). The CFG hypothesis for the 3705 table is refuted. | Verified (winnt.h 10.0.26100.0, line 21640-21642) |

## 0. Decoded header facts

Sections (decoded image, RVA / VirtualSize / raw offset / raw size / characteristics):

| Section | VA | VSize | Raw ptr | Raw size | Chars |
|---|---|---|---|---|---|
| .text | 0x1000 | 0x3E9C41 | 0x400 | 0x3E9E00 | 0x60000020 |
| .rdata | 0x3EB000 | 0xF2748 | 0x3EA200 | 0xF2800 | 0x40000040 |
| .data | 0x4DE000 | 0x1B0E8 | 0x4DCA00 | 0xBA00 | 0xC0000040 |
| .pdata | 0x4FA000 | 0x20A84 | 0x4E8400 | 0x20C00 | 0x40000040 |
| .rsrc | 0x51B000 | 0xF8 | 0x509000 | 0x200 | 0x40000040 |
| .reloc | 0x51C000 | 0x6338 | 0x509200 | 0x6400 | 0x42000040 |

DataDirectory: Export 0; Import 0x4D982C/0x21C; Exception 0x4FA000/0x20A84; BaseReloc 0x51C000/0x6338; Debug 0x48EAC0/0x38; TLS 0x48EB00/0x28; LoadConfig 0x48E980/0x140; IAT 0x3EB000/0xFF0 (ends 0x3EBFF0); Bound/Delay/CLR 0.

Import directory after decode: 26 DLLs, 484 IAT-keyed names. Two names used below:
- IAT RVA `0x3EB3B0` = `KERNEL32.dll!GetModuleHandleA`.
- IAT RVA `0x3EBD50` = `api-ms-win-crt-runtime-l1-1-0.dll!_initterm`; `0x3EBD28` = `..._initterm_e`.

### 0.1 Load config (RVA 0x48E980, size 0x140, decoded)

| Field | Value | Note |
|---|---|---|
| SecurityCookie | VA 0x1804DECC0 | RVA 0x4DECC0, in `.data` |
| GuardCFCheckFunctionPointer | VA 0x1803EBFF0 | RVA 0x3EBFF0 (first slot after IAT) |
| GuardCFDispatchFunctionPointer | VA 0x1803EC000 | RVA 0x3EC000 |
| **GuardCFFunctionTable** | **0x0** | no CFG function table |
| **GuardCFFunctionCount** | **0** | |
| **GuardFlags** | **0x100** | `IMAGE_GUARD_CF_INSTRUMENTED`. `FUNCTION_TABLE_PRESENT` (0x400) is clear, so the zero table fields are consistent |
| GuardXFGCheckFunctionPointer | VA 0x1803EBFF8 | RVA 0x3EBFF8 |
| GuardXFGDispatchFunctionPointer | VA 0x1803EC008 | RVA 0x3EC008 |
| GuardXFGTableDispatchFunctionPointer | VA 0x1803EC010 | RVA 0x3EC010 |
| CastGuardOsDeterminedFailureMode | VA 0x1803EC018 | RVA 0x3EC018 |
| GuardMemcpyFunctionPointer | VA 0x1803EC020 | RVA 0x3EC020 |
| VolatileMetadataPointer | VA 0x18049F824 | RVA 0x49F824 |
| SEHandlerTable / SEHandlerCount / GuardLongJumpTargetTable / GuardEHContinuationTable | 0 | |

Decoded values of the guard slots (the pointed-to RVA is what the loader would call through):
`0x3EBFF0` -> RVA 0x94820; `0x3EBFF8` -> RVA 0x94820; `0x3EC000` -> RVA 0x3D81F0; `0x3EC008` -> RVA 0x3D8210; `0x3EC010` -> RVA 0x3D8210; `0x3EC018` -> 0; `0x3EC020` -> RVA 0x3D76B8.

The `.00cfg` section record (see 1.2) gives this run its size: RVA 0x3EBFF0, size 0x38 (7 slots, through 0x3EC028).

## 1. 3705-slot table at RVA 0x3EC030

### 1.1 Shape and bounds

- Range: RVA `[0x3EC030, 0x3F33F8)`, 3705 qwords. All inside `.rdata`.
- Every qword is `VA -> .text`: low range RVA `0x1000`..`0x92780`. High dword = 1 for all 3705.
- 3705 distinct targets. 3698 of 3704 adjacent pairs ascend. Most adjacent deltas are 0x10 (3342 of 3704).
- 258 of 3705 targets are `.pdata` function begins. The rest have no `.pdata` row.
- Not a switch jump table: see the xref sweep in 1.4.

### 1.2 Section-record table that names the range (decoded `.rdata` RVA 0x49FC7C)

Records are `RVA dword, size dword, 8-byte name` (the `.00cfg` record is 16 bytes, the others are 20 with a 4-byte pad):

| Name | RVA | size (bytes) | Slots |
|---|---|---|---|
| `.00cfg` | 0x3EBFF0 | 0x38 | 7 (guard slots) |
| `.CRT$XCA` | 0x3EC028 | 0x08 | 1 (begin sentinel, value 0) |
| `.CRT$XCL` | 0x3EC030 | 0x20 | 4 |
| `.CRT$XCU` | 0x3EC050 | 0x73A8 | 3701 |
| `.CRT$XCZ` | 0x3F33F8 | 0x08 | 1 (end sentinel, value 0) |
| `.CRT$XIA` | 0x3F3400 | 0x08 | 1 (value 0) |
| `.CRT$XIZ` | 0x3F3408 | 0x08 | 1 (value 0) |

So the 3705-slot run is `.CRT$XCL` + `.CRT$XCU`. This is the MSVC C++ dynamic-initializer list. The MSVC names are `__xc_a`..`__xc_z`.

### 1.3 Consumer: CRT startup, DllMain path

Code in `.text`, decoded:

- `0x3D6EFD  lea rdx, [0x3F3408]` (XIZ), `0x3D6F04  lea rcx, [0x3F3400]` (XIA); `0x3D6F0B  call 0x3D7766`. `0x3D7766` is `jmp qword [0x3EBD28]` = `_initterm_e`. This is the C-initializer pass.
- `0x3D6F1D  lea rdx, [0x3F33F8]` (XCZ), `0x3D6F24  lea rcx, [0x3EC028]` (XCA); `0x3D6F2B  call 0x3D7760`. `0x3D7760` is `jmp qword [0x3EBD50]` = `_initterm`. This walks `[0x3EC028, 0x3F33F8)`: 3706 slots, the leading zero (XCA sentinel) plus the 3705-slot table.
- Enclosing function: RVA `0x3D6EA0`, pdata range `[0x3D6EA0, 0x3D6FA5)`. It is the DllMain CRT attach path. Entry `0x3D7190` branches on `edx == 1` to `call 0x3D74E0` (verified bytes). The call chain from entry to `0x3D6EA0` is not traced here.

`_initterm` itself is imported. Its loop is not in this image, so the walk and the call semantics are not read from bytes here. Only the arguments and the imported name are verified.

### 1.4 Xref sweep (what references the table)

- `.text` linear sweep (capstone, resync on invalid bytes): 1,035,639 decoded instructions over RVA `0x1000`..`0x3EAC41`, full coverage.
- Rip-relative operands into `[0x3EC028, 0x3F3410)`: only the four sentinel `lea`s in 1.3, all in `0x3D6E..0x3D6F`.
- Rip-relative operands into `[0x3EC030, 0x3F33F8)` (table body): 0 code references.
- Immediate operands equal to the table VA or RVA: 0. (Five `and`/`test` hits on `0x3F0000` are mask constants, not references.)
- `.rdata`/`.data` dword values equal to any table RVA: 16 hits in `.rdata`. Two are the `.CRT$XCL`/`.CRT$XCU` record fields in 1.2 (RVA `0x49FCA0` = `0x3EC030`, `0x49FCB4` = `0x3EC050`). The other 14 were not checked individually. No `.data` hits.
- Conclusion: the only consumer is `_initterm`, reached through the sentinels.

### 1.5 Contents: 3339 GetModuleHandleA thunks

Entry classification (capstone, first 3 instructions, each entry's indirect slot resolved through the import directory):

| Form | Count | Target slot |
|---|---|---|
| `xor ecx, ecx` ; `jmp qword ptr [rip+X]` | 3273 | `0x3EB3B0` = KERNEL32!GetModuleHandleA |
| `sub rsp, 0x28` ; `xor ecx, ecx` ; `call qword ptr [rip+X]` | 66 | `0x3EB3B0` = KERNEL32!GetModuleHandleA |
| `sub rsp, 0x28` (non-thunk body) | 124 | none |
| `mov ...` (e.g. `mov rax,[rip+X]; mov [rip+Y],rax; ret`) | 183 | none |
| `lea ...` | 36 | none |
| `push ...` | 21 | none |
| `jmp ...` | 2 | none |

- 3339 of 3705 (90.1%) are `GetModuleHandleA(NULL)` thunks; all use the same IAT slot.
- 366 are real initializer bodies, varied.
- Example real initializer, entry 0 (`.CRT$XCL` begin, RVA 0x92480): `sub rsp,0x28; lea rdx,[..]; lea rcx,[..]; call 0x94900`.
- Example thunk, entry 17 (RVA 0x10E0): `xor ecx,ecx; jmp qword ptr [rip+0x3EA2C7]` (slot 0x3EB3B0).

Static reading: the `_initterm` walk would call 3339 `GetModuleHandleA(NULL)` stubs at attach, if the attach path reaches `0x3D6EA0`. Not executed.

### 1.6 Hypothesis verdicts (from the task list)

- **A, CFG function table**: refuted. `GuardCFFunctionTable` = 0, `GuardCFFunctionCount` = 0, `GuardFlags` lacks `FUNCTION_TABLE_PRESENT`. The table holds code pointers as qwords, not RVA dwords, and is not referenced by the load config.
- **B, switch jump table**: refuted. 0 code references into the table body (1.4). Entries are whole-function entries with prologues or thunks, not case labels.
- **C, Rust trait vtable**: refuted. The binary is MSVC-shaped (COL/TD records, CRT imports). Drop/size/align prefix shape does not occur (0 of 107 no-COL runs). The table is an initializer list with no vtable prefix.
- **D, unwind/exception table**: refuted. Unwind rows live in `.pdata` at `0x4FA000`. Only 258 of 3705 targets are `.pdata` begins, and `.pdata` holds 0 dword values in the table window `[0x3EC028, 0x3F3420)`.

## 2. The 107 no-COL text-pointer runs

### 2.1 Method

- `.rdata` 8-aligned qwords. Runs of two or more consecutive `VA -> .text` qwords: 432 runs, 9171 slots (reproduces R4).
- COL test (R4 rule): prefix qword = VA; dword at COL+0 == 1 and dword at COL+20 == COL RVA. Result: 325 COL-prefixed, 107 not.
- Vtable-install test: a `lea reg,[rip+run_start]` anywhere in `.text`. Result: 320 of 325 COL runs have one. 0 of 103 no-COL runs have one. The 4 no-COL runs with a `lea` xref are checked below.
- Rust test: `[drop(.text), size(int), align(pow2 int)]` before the run. 0 of 107.

### 2.2 The 4 no-COL runs with `lea` xrefs

- `0x40B9E0` (3 slots, 6 `lea` sites), `0x40D140` (3 slots, 1), `0x40D160` (3 slots, 1): the `lea` targets are passed to a call as argument (`lea rcx,[..]` ; `call`), not stored into an object. Not vtable installs.
- `0x481888` (2 slots, both `0x180094820`, the guard-check function): indexed call table. The loop at `0x155549` (`lea rbp,[rip+0x32C338]`, `movsxd rax,[rbx]`, `call [rbp+rax*8]`) and the one at `0x1558A1` use it. Verified bytes.

### 2.3 Classified list

Classes: "C struct: name-string prefix" = the qword before the run is a pointer to a NUL-terminated printable string (32 runs; e.g. `binary`, `base64`, `quoted-printable`). "zero-prefixed fn-ptr array, no install xref" is a label for what is not shown to be anything else, not a verdict of a vtable.

(Table of 107 rows, see the appended table below.)

## 3. COL vs TD gap

### 3.1 Counts (decoded `.rdata` COLs, `.data` TDs)

| Quantity | Value |
|---|---|
| COLs, relaxed (sig=1, pSelf==own) | 364 |
| COLs, strict (also offset=0, cdOffset=0) | 278 |
| TD names `.?A[A-Z]...` NUL-terminated in `.data` (TD = name - 0x10) | 463 (raw `.?A[A-Z]` hits: 463) |
| Distinct `.?A` TDs referenced by a relaxed COL | 277 |
| Distinct `.?A` TDs referenced by a strict COL | 273 |
| Relaxed COLs pointing at `.?F`-named TDs (not in the 463) | 6 COLs -> 5 TDs |
| `.?F[A-Z]` name hits in `.data` (other 11 not classified) | 16 |
| `.?A` TDs with no relaxed COL | 186 = 463 - 277 |

So the "99 TDs without COL" figure in the task is not the right count. COL count and TD count are not expected to match: one class (TD) can have several vtables (COLs), and one COL names one class. The correct gap is 186 TDs with no COL.

### 3.2 Classification of the 186

| Class | Count | Evidence |
|---|---|---|
| base-class only: referenced by BaseClassDescriptor records | 177 | 224 dword sites in `.rdata` have the layout `TD, numContainedBases, mdisp, pdisp, vdisp, attributes` (shape test only). For all 224, the 4-byte record RVA also occurs in `.rdata` (pattern search, not walked as a BaseClassArray). Example: record at RVA `0x48EEF8`: `[0x4E1390][4][0][-1][0][0x40]` |
| code-only: `lea` in `.text`, no `.rdata` dword | 8 | Next-call tally over all `lea` sites of the 186 TDs (first call within 48 bytes): `__RTDynamicCast` via import stub 4, virtual call `[rax+8]` 7, local function 4, register call 1, no call found 4. No `__RTtypeid` |
| orphan: no rdata dword, no rip-relative code ref | 1 | `0x4E0588` |

Catch and throw are refuted as the source: 0 no-COL TDs match the `CatchableType` shape or the `HandlerType` shape at any dword site. Typeid-only is not supported: only 8 code-only TDs, and their callees are not `__RTtypeid`.

Interpretation (not verified): base classes in a derived class's inheritance chain appear only in BaseClassArrays. The COL of the derived class names the derived TD, so the base TD has no COL. That fits MSVC emitting a COL only for a vtable it emits, but the reason no base vtable is emitted is not checked.

### 3.3 The 5 COL -> `.?F` TDs

Six relaxed COLs point at five TDs whose name starts `.?F` (name at TD+16, verified). Examples: COL `0x48EBC0` -> TD `0x4E1290` (name `.?FABfqpjw@GdyjVzjzj`); COL `0x491718` -> TD `0x4E0668` (`.?FAgfi_bjfp_uyw@xyi`). The names look obfuscated (letter-shifted, as in R2 notes; not decoded here).

### 3.4 Full list of the 186 no-COL `.?A` TDs

See the appended table.

## 4. Caveats

- The 3705-slot consumer is verified only as an imported `_initterm` call with the range arguments. The `_initterm` loop body and the attach-path caller chain are not read.
- The `GetModuleHandleA(NULL)` count is static. Not run.
- BCD shape: 4 fields checked for layout consistency and the BaseClassArray pointer for all 224 sites. The meaning of `attributes` bits is not checked.
- Zero-prefixed no-COL runs: 52 = 49 unidentified + guard run `0x3EBFF0` + CRT run `0x3EC030` + degenerate run `0x481840`. The 49 are not identified further.
- 5 COL-prefixed runs have no install `lea` (320 of 325). Not checked.
- Obfuscated TD names (`.?F` and the `.?A` ones with letter shifts) are kept raw.

### 2.4 Table: the 107 no-COL runs

| # | run start (RVA) | slots | prefix qword | class |
|---|---|---|---|---|
| 1 | 0x3ebff0 | 5 | 0x0 | CFG/XFG guard pointer slots (.00cfg, size 0x38) |
| 2 | 0x3ec030 | 3705 | 0x0 | CRT .CRT$XCL/.CRT$XCU initializer array (3705) |
| 3 | 0x3fe6a8 | 2 | 0x18048901c | C struct: name-string prefix |
| 4 | 0x3fe6c0 | 2 | 0x1803fe9d0 | C struct: name-string prefix |
| 5 | 0x3fe6d8 | 2 | 0x1803fe9d8 | C struct: name-string prefix |
| 6 | 0x3fe6f0 | 2 | 0x1803fe9e0 | C struct: name-string prefix |
| 7 | 0x3fe708 | 2 | 0x1803fe9e8 | C struct: name-string prefix |
| 8 | 0x3fe978 | 10 | 0x1803fea68 | rdata-prefixed, non-string (unidentified) |
| 9 | 0x3ff248 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 10 | 0x3ff298 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 11 | 0x400630 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 12 | 0x400660 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 13 | 0x400688 | 10 | 0x180400804 | C struct: name-string prefix |
| 14 | 0x4006e8 | 10 | 0x180400810 | C struct: name-string prefix |
| 15 | 0x400748 | 10 | 0x180400820 | C struct: name-string prefix |
| 16 | 0x4007a8 | 10 | 0x180400828 | C struct: name-string prefix |
| 17 | 0x401c38 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 18 | 0x401c68 | 3 | 0x180401d20 | C struct: name-string prefix |
| 19 | 0x401c98 | 3 | 0x18047fa30 | rdata-prefixed, non-string (unidentified) |
| 20 | 0x401cf8 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 21 | 0x402478 | 10 | 0x180402610 | C struct: name-string prefix |
| 22 | 0x4024d8 | 3 | 0x18047fe80 | C struct: name-string prefix |
| 23 | 0x402538 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 24 | 0x402578 | 3 | 0x18047f8a0 | C struct: name-string prefix |
| 25 | 0x4025d8 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 26 | 0x404990 | 6 | 0x70 | small-int prefix (tag/count) + fn-ptr array |
| 27 | 0x4049c8 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 28 | 0x404a10 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 29 | 0x405f30 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 30 | 0x406688 | 3 | 0x180406720 | C struct: name-string prefix |
| 31 | 0x4066a8 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 32 | 0x406c88 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 33 | 0x406d48 | 4 | 0x180406d30 | C struct: name-string prefix |
| 34 | 0x406d88 | 3 | 0x180406d30 | C struct: name-string prefix |
| 35 | 0x406da8 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 36 | 0x406e28 | 3 | 0x180406d38 | rdata-prefixed, non-string (unidentified) |
| 37 | 0x406e48 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 38 | 0x407388 | 4 | 0x180407620 | C struct: name-string prefix |
| 39 | 0x4074e8 | 3 | 0x180407368 | C struct: name-string prefix |
| 40 | 0x407508 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 41 | 0x407540 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 42 | 0x407588 | 3 | 0x180407370 | C struct: name-string prefix |
| 43 | 0x4075a8 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 44 | 0x4075e0 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 45 | 0x407758 | 4 | 0x180407738 | C struct: name-string prefix |
| 46 | 0x407808 | 10 | 0x180407a08 | C struct: name-string prefix |
| 47 | 0x407868 | 3 | 0x180407738 | C struct: name-string prefix |
| 48 | 0x407888 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 49 | 0x407908 | 3 | 0x180407740 | C struct: name-string prefix |
| 50 | 0x407928 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 51 | 0x407e78 | 10 | 0x180402b0c | C struct: name-string prefix |
| 52 | 0x407f18 | 10 | 0x1804080c4 | C struct: name-string prefix |
| 53 | 0x409028 | 3 | 0x1803ffe84 | C struct: name-string prefix |
| 54 | 0x4091a8 | 3 | 0x180409198 | rdata-prefixed, non-string (unidentified) |
| 55 | 0x409200 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 56 | 0x4096d8 | 2 | 0x180409810 | C struct: name-string prefix |
| 57 | 0x4096f8 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 58 | 0x409778 | 2 | 0x180409814 | rdata-prefixed, non-string (unidentified) |
| 59 | 0x409798 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 60 | 0x4098e8 | 3 | 0x1804098d4 | rdata-prefixed, non-string (unidentified) |
| 61 | 0x409c50 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 62 | 0x40b110 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 63 | 0x40b138 | 10 | 0x18047f930 | C struct: name-string prefix |
| 64 | 0x40b9e0 | 3 | 0x5c36 | lea-as-argument only (not vtable install) |
| 65 | 0x40d140 | 3 | 0x6d | lea-as-argument only (not vtable install) |
| 66 | 0x40d160 | 3 | 0x1000000010 | lea-as-argument only (not vtable install) |
| 67 | 0x41c6d0 | 10 | 0x180485f48 | C struct: name-string prefix |
| 68 | 0x41c730 | 4 | 0x1804063ac | C struct: name-string prefix |
| 69 | 0x41c760 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 70 | 0x41c790 | 2 | 0x18041c8a0 | C struct: name-string prefix |
| 71 | 0x41c7c0 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 72 | 0x41c7f0 | 4 | 0x1803f716c | rdata-prefixed, non-string (unidentified) |
| 73 | 0x41c820 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 74 | 0x41c850 | 2 | 0x18041c8a8 | C struct: name-string prefix |
| 75 | 0x41c868 | 2 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 76 | 0x41c880 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 77 | 0x421548 | 5 | 0x2 | small-int prefix (tag/count) + fn-ptr array |
| 78 | 0x421580 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 79 | 0x4216d0 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 80 | 0x421750 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 81 | 0x4217e0 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 82 | 0x421868 | 3 | 0x5 | small-int prefix (tag/count) + fn-ptr array |
| 83 | 0x4218a0 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 84 | 0x4219c0 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 85 | 0x421a50 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 86 | 0x421ad8 | 3 | 0x6 | small-int prefix (tag/count) + fn-ptr array |
| 87 | 0x421b10 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 88 | 0x421c30 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 89 | 0x421cc0 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 90 | 0x421d48 | 2 | 0x3 | small-int prefix (tag/count) + fn-ptr array |
| 91 | 0x421d80 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 92 | 0x421dc8 | 2 | 0x3 | small-int prefix (tag/count) + fn-ptr array |
| 93 | 0x421e00 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 94 | 0x421e48 | 2 | 0x4 | small-int prefix (tag/count) + fn-ptr array |
| 95 | 0x421e80 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 96 | 0x421ef8 | 5 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 97 | 0x421f70 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 98 | 0x421fe0 | 4 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 99 | 0x440a20 | 30 | 0x2400000013 | dword-pair header (data words) |
| 100 | 0x440b28 | 3 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 101 | 0x440b60 | 12 | 0x0 | zero-prefixed fn-ptr array, no install xref |
| 102 | 0x443538 | 3 | 0x4 | small-int prefix (tag/count) + fn-ptr array |
| 103 | 0x443830 | 2 | 0x1 | small-int prefix (tag/count) + fn-ptr array |
| 104 | 0x443af8 | 2 | 0x5 | small-int prefix (tag/count) + fn-ptr array |
| 105 | 0x4448d0 | 2 | 0x9200000790 | dword-pair header (data words) |
| 106 | 0x481840 | 2 | 0x0 | degenerate: all entries identical |
| 107 | 0x481888 | 2 | 0x101020203030303 | degenerate: all entries identical |

### 3.5 Table: the 186 no-COL `.?A` TDs

| # | TD RVA | class | evidence | name (raw, obfuscated names kept as-is) |
|---|---|---|---|---|
| 1 | 0x4e0160 | code-only (lea to TD) | 2 lea site(s); next call: call:0x1f8360 | `.?AV?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@` |
| 2 | 0x4e0390 | code-only (lea to TD) | 1 lea site(s); next call: call:qword ptr [rax + 8] | `.?AVGdyjFwwfdUfwfrjyjw@HwduytUU@@` |
| 3 | 0x4e03d0 | code-only (lea to TD) | 2 lea site(s); next call: call:0x1f8360, call:qword ptr [rax + 8] | `.?AW4BlockPaddingScheme@BlockPaddingSchemeDef@CryptoPP@@` |
| 4 | 0x4e0588 | orphan (no refs found) | 0 rdata dword, 0 code rip-rel | `.?AV?$htqqfyj_gdsfrj@I@xyi@@` |
| 5 | 0x4e05c0 | code-only (lea to TD) | 1 lea site(s); next call: none | `.?AV<qfrgif_6>@?6??rfpjHfshjqqfyntsWjvzjxyBnymYnrjtzy@nc@@DF?FA?$kzshynts@$$F1F_SCE@xyi@@MFJFZ?$fytrnh@_S@9@@E@` |
| 6 | 0x4e0690 | code-only (lea to TD) | 1 lea site(s); next call: none | `.?AV<qfrgif_6>@?1??wzs@BjgXthpjy@nc@@VJFFCCE@` |
| 7 | 0x4e0b50 | code-only (lea to TD) | 7 lea site(s); next call: call:0x1f80c0, call:qword ptr [rax + 8], call:r10 | `.?AVHtsxyGdyjFwwfdUfwfrjyjw@HwduytUU@@` |
| 8 | 0x4e0c50 | code-only (lea to TD) | 1 lea site(s); next call: none | `.?AV<qfrgif_9>@?6???W<qfrgif_6>@?6??whtsxtqjnsuzy@@DFMUJFZqzf_Xyfyj@@@E@VJGF@CE@` |
| 9 | 0x4e0dc0 | code-only (lea to TD) | 1 lea site(s); next call: none | `.?AV<qfrgif_1>@?6???W<qfrgif_73>@?6??wjvzjxy@@DFMUJFZqzf_Xyfyj@@@E@VJGF@CE@` |
| 10 | 0x4e1390 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$Gzkkjwqjxx@AGzkkjwjiYwfsxktwrfynts@HwduytUU@@@HwduytUU@@` |
| 11 | 0x4e16b0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FgxywfhyWnsl@ANsyjljw@HwduytUU@@@HwduytUU@@` |
| 12 | 0x4e1700 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FgxywfhyLwtzu@ANsyjljw@HwduytUU@@@HwduytUU@@` |
| 13 | 0x4e17d8 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AUNsnynfqnejNsyjljw@HwduytUU@@` |
| 14 | 0x4e1810 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FgxywfhyJzhqnijfsItrfns@ANsyjljw@HwduytUU@@@HwduytUU@@` |
| 15 | 0x4e1960 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HzxytrXnlsfqUwtuflfynts@AXnsp@HwduytUU@@@HwduytUU@@` |
| 16 | 0x4e19b0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HzxytrKqzxmUwtuflfynts@AXnsp@HwduytUU@@@HwduytUU@@` |
| 17 | 0x4e1b50 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FzytXnlsfqnsl@AGzkkjwjiYwfsxktwrfynts@HwduytUU@@@HwduytUU@@` |
| 18 | 0x4e1c98 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV_Kfhjy_gfxj@xyi@@` |
| 19 | 0x4e1cc0 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AU_Hwy_sjb_ijqjyj@xyi@@` |
| 20 | 0x4e1d40 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVkfhjy@qthfqj@xyi@@` |
| 21 | 0x4e1f08 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$_Kzsh_gfxj@_S$$A@xyi@@` |
| 22 | 0x4e1f38 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV_Wjk_htzsy_gfxj@xyi@@` |
| 23 | 0x4e20b8 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVntx_gfxj@xyi@@` |
| 24 | 0x4e20e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$gfxnh_ntxywjfr@IZ?$hmfw_ywfnyx@I@xyi@@@xyi@@` |
| 25 | 0x4e2128 | base-class only (BaseClassDescriptor, BCA-referenced) | 3 BCD site(s) | `.?AV?$_Ntxg@M@xyi@@` |
| 26 | 0x4e2150 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$gfxnh_xywjfrgzk@IZ?$hmfw_ywfnyx@I@xyi@@@xyi@@` |
| 27 | 0x4e21a0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$gfxnh_nxywjfr@IZ?$hmfw_ywfnyx@I@xyi@@@xyi@@` |
| 28 | 0x4e21e8 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AV?$gfxnh_ntx@IZ?$hmfw_ywfnyx@I@xyi@@@xyi@@` |
| 29 | 0x4e2230 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AV?$gfxnh_txywjfr@IZ?$hmfw_ywfnyx@I@xyi@@@xyi@@` |
| 30 | 0x4e2460 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$_Kzsh_gfxj@C$$A@xyi@@` |
| 31 | 0x4e24b8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AUhyduj_gfxj@xyi@@` |
| 32 | 0x4e24e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AU_Hyduj_htsxyfsyx_gfxj@xyi@@` |
| 33 | 0x4e25b0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$_Kzsh_gfxj@CFJGA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@_P_SB9RjxxfljPnsi@BjgXthpjyYwfsxutwy@nc@@@xyi@@` |
| 34 | 0x4e2650 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$_Kzsh_gfxj@CLFJGA?$gfxnh_xywnsl@IZ?$hmfw_ywfnyx@I@xyi@@A?$fqqthfytw@I@7@@xyi@@_P_S@xyi@@` |
| 35 | 0x4e2790 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$_Kzsh_gfxj@CFJGA?$zsnvzj_uyw@ZBjgXthpjyRjxxflj@nc@@Z?$ijkfzqy_ijqjyj@ZBjgXthpjyRjxxflj@nc@@@xyi@@@xyi@@@xyi@@` |
| 36 | 0x4e2818 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVFxyYduj@Qzfz@@` |
| 37 | 0x4e2b68 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVFxyYdujUfhp@Qzfz@@` |
| 38 | 0x4e2ca8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVFxyJcuw@Qzfz@@` |
| 39 | 0x4e2f28 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVFxyXyfy@Qzfz@@` |
| 40 | 0x4e37e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVerror_category@std@@` |
| 41 | 0x4e3880 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmBnymXyfynhYwfsxktwr@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@$5HF@AXMF701@7@$5HF@$55@HwduytUU@@` |
| 42 | 0x4e3968 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVHnumjwRtijGfxj@HwduytUU@@` |
| 43 | 0x4e3998 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVGfxj@Wnosifjq@HwduytUU@@` |
| 44 | 0x4e39c8 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVUzgqnhPjdFqltwnymr@HwduytUU@@` |
| 45 | 0x4e3a00 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVGqthpYwfsxktwrfynts@HwduytUU@@` |
| 46 | 0x4e3a38 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$Gzkkjwqjxx@AKnqyjw@HwduytUU@@@HwduytUU@@` |
| 47 | 0x4e3a80 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FzytXnlsfqnsl@A?$NsuzyWjojhynsl@AGzkkjwjiYwfsxktwrfynts@HwduytUU@@@HwduytUU@@@HwduytUU@@` |
| 48 | 0x4e3b28 | base-class only (BaseClassDescriptor, BCA-referenced) | 3 BCD site(s) | `.?AVXywjfrYwfsxktwrfynts@HwduytUU@@` |
| 49 | 0x4e3b60 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NsuzyWjojhynsl@AKnqyjw@HwduytUU@@@HwduytUU@@` |
| 50 | 0x4e3ba8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVXnruqjPjdnslNsyjwkfhj@HwduytUU@@` |
| 51 | 0x4e3be0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVYwfuittwKzshyntsGtzsix@HwduytUU@@` |
| 52 | 0x4e3c18 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVFxdrrjywnhFqltwnymr@HwduytUU@@` |
| 53 | 0x4e3c80 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVHYW_RtijUtqnhd@HwduytUU@@` |
| 54 | 0x4e3cb0 | base-class only (BaseClassDescriptor, BCA-referenced) | 6 BCD site(s) | `.?AVFqltwnymr@HwduytUU@@` |
| 55 | 0x4e3ce0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVUP_HwduytXdxyjr@HwduytUU@@` |
| 56 | 0x4e3d60 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVGzkkjwjiYwfsxktwrfynts@HwduytUU@@` |
| 57 | 0x4e3d98 | base-class only (BaseClassDescriptor, BCA-referenced) | 3 BCD site(s) | `.?AVUzgqnhPjd@HwduytUU@@` |
| 58 | 0x4e3dd0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgxywfhyUtqnhd@HwduytUU@@AHYW_RtijUtqnhd@7@@HwduytUU@@@HwduytUU@@` |
| 59 | 0x4e3e70 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@AYK_JshwduytwGfxj@HwduytUU@@A?$YK_JX@ZWXF@HwduytUU@@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7@@7@M@7@@HwduytUU@@` |
| 60 | 0x4e3fb0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF701@7@@HwduytUU@@` |
| 61 | 0x4e4060 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVUP_JshwduyntsRjxxfljJshtinslRjymti@HwduytUU@@` |
| 62 | 0x4e40a8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVWfsitrnejiYwfuittwKzshynts@HwduytUU@@` |
| 63 | 0x4e40e8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVRfxpLjsjwfynslKzshynts@HwduytUU@@` |
| 64 | 0x4e4120 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$Zskqzxmfgqj@AKnqyjw@HwduytUU@@@HwduytUU@@` |
| 65 | 0x4e4240 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVXdrrjywnhHnumjw@HwduytUU@@` |
| 66 | 0x4e42d8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVLHR_Gfxj@HwduytUU@@` |
| 67 | 0x4e4300 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AUJshwduyntsXyfsifwi@HwduytUU@@` |
| 68 | 0x4e4340 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmGfxj@NAMfxmYwfsxktwrfynts@HwduytUU@@@HwduytUU@@` |
| 69 | 0x4e4398 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVXnsp@HwduytUU@@` |
| 70 | 0x4e43c0 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AUWnosifjq_Nskt@HwduytUU@@` |
| 71 | 0x4e43f0 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AUFiinynajHnumjwFgxywfhyUtqnhd@HwduytUU@@` |
| 72 | 0x4e4460 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AV?$KncjiGqthpXnej@$5GF@@HwduytUU@@` |
| 73 | 0x4e44d0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$YK_TgojhyNruq@AYK_JshwduytwGfxj@HwduytUU@@Z?$YK_HwduytXhmjrjTuyntsx@A?$YK_JX@ZWXF@HwduytUU@@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7@@7@M@HwduytUU@@ZWXF@7@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7@@7@@7@AWXFKzshynts@7@@HwduytUU@@` |
| 74 | 0x4e45d0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVXytwj@HwduytUU@@` |
| 75 | 0x4e4630 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$YK_HwduytXdxyjrGfxj@AUP_Jshwduytw@HwduytUU@@A?$YK_Gfxj@AWfsitrnejiYwfuittwKzshynts@HwduytUU@@AUP_JshwduyntsRjxxfljJshtinslRjymti@7@@7@@HwduytUU@@` |
| 76 | 0x4e46e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@` |
| 77 | 0x4e4760 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$YbtGfxjx@AGqthpHnumjw@HwduytUU@@ZWnosifjq_Nskt@7@@HwduytUU@@` |
| 78 | 0x4e47b8 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVMfxmYwfsxktwrfynts@HwduytUU@@` |
| 79 | 0x4e47f0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVYK_JshwduytwGfxj@HwduytUU@@` |
| 80 | 0x4e4820 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVKnqyjw@HwduytUU@@` |
| 81 | 0x4e4990 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@A?$YbtGfxjx@AGqthpHnumjw@HwduytUU@@ZWnosifjq_Nskt@7@@HwduytUU@@A67@@HwduytUU@@` |
| 82 | 0x4e4a10 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@A?$GqthpHnumjwKnsfq@$5F@AJsh@Wnosifjq@HwduytUU@@@HwduytUU@@AJsh@Wnosifjq@7@@HwduytUU@@` |
| 83 | 0x4e4a90 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NsuzyWjojhynsl@AGzkkjwjiYwfsxktwrfynts@HwduytUU@@@HwduytUU@@` |
| 84 | 0x4e4ae8 | base-class only (BaseClassDescriptor, BCA-referenced) | 4 BCD site(s) | `.?AVHwduytRfyjwnfq@HwduytUU@@` |
| 85 | 0x4e4b18 | base-class only (BaseClassDescriptor, BCA-referenced) | 3 BCD site(s) | `.?AVWfsitrSzrgjwLjsjwfytw@HwduytUU@@` |
| 86 | 0x4e4b50 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$UP_KncjiQjslymHwduytXdxyjrNruq@AUP_Jshwduytw@HwduytUU@@@HwduytUU@@` |
| 87 | 0x4e4bb0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AU?$tzyuzy_fifuyjw_uwtythtq@I@ijyfnq@oxts_fgn_a8_67_5@sqtmrfss@@` |
| 88 | 0x4e4c08 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVGqthpHnumjw@HwduytUU@@` |
| 89 | 0x4e4c38 | base-class only (BaseClassDescriptor, BCA-referenced) | 6 BCD site(s) | `.?AVHqtsfgqj@HwduytUU@@` |
| 90 | 0x4e4d68 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVFzymjsynhfyjiXdrrjywnhHnumjw@HwduytUU@@` |
| 91 | 0x4e4f68 | base-class only (BaseClassDescriptor, BCA-referenced) | 3 BCD site(s) | `.?AVJruyd@HwduytUU@@` |
| 92 | 0x4e4f90 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVStyHtudfgqj@HwduytUU@@` |
| 93 | 0x4e4fc0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVTFJU_Gfxj@HwduytUU@@` |
| 94 | 0x4e4ff0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVFzymjsynhfyjiXdrrjywnhHnumjwGfxj@HwduytUU@@` |
| 95 | 0x4e5030 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgxywfhyUtqnhd@HwduytUU@@AHYW_RtijUtqnhd@7@@HwduytUU@@` |
| 96 | 0x4e50b0 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AV?$YK_Gfxj@AWfsitrnejiYwfuittwKzshynts@HwduytUU@@AUP_JshwduyntsRjxxfljJshtinslRjymti@7@@HwduytUU@@` |
| 97 | 0x4e5158 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVUP_Jshwduytw@HwduytUU@@` |
| 98 | 0x4e5188 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVJsh@Wnosifjq@HwduytUU@@` |
| 99 | 0x4e51f0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@AXMF701@HwduytUU@@A?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF701@7@@7@@HwduytUU@@` |
| 100 | 0x4e5310 | base-class only (BaseClassDescriptor, BCA-referenced) | 3 BCD site(s) | `.?AV?$AfwnfgqjPjdQjslym@$5GF@$5GF@$5HF@$52$58$5F@@HwduytUU@@` |
| 101 | 0x4e54a0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$GqthpHnumjwNruq@ZWnosifjq_Nskt@HwduytUU@@AGqthpHnumjw@7@@HwduytUU@@` |
| 102 | 0x4e5500 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVBfnyfgqj@HwduytUU@@` |
| 103 | 0x4e55a8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVXtzwhj@HwduytUU@@` |
| 104 | 0x4e5600 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$Gzkkjwqjxx@AXnsp@HwduytUU@@@HwduytUU@@` |
| 105 | 0x4e56e8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVYwfuittwKzshynts@HwduytUU@@` |
| 106 | 0x4e57c0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@A?$YbtGfxjx@AGqthpHnumjw@HwduytUU@@ZWnosifjq_Nskt@7@@HwduytUU@@A67@@HwduytUU@@A67@@HwduytUU@@` |
| 107 | 0x4e5860 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVFXS6Tgojhy@HwduytUU@@` |
| 108 | 0x4e5890 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RtijUtqnhdHtrrtsYjruqfyj@ZFiinynajHnumjwFgxywfhyUtqnhd@HwduytUU@@@HwduytUU@@` |
| 109 | 0x4e5930 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AV?$FXS6HwduytRfyjwnfq@AUzgqnhPjd@HwduytUU@@@HwduytUU@@` |
| 110 | 0x4e59d0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$YK_TgojhyNruqGfxj@AYK_JshwduytwGfxj@HwduytUU@@Z?$YK_HwduytXhmjrjTuyntsx@A?$YK_JX@ZWXF@HwduytUU@@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7@@7@M@HwduytUU@@ZWXF@7@A?$TFJU@AXMF701@HwduytUU@@AU6818_RLK6@7@@7@@7@AWXFKzshynts@7@@HwduytUU@@` |
| 111 | 0x4e5b70 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVRjxxfljFzymjsynhfyntsHtij@HwduytUU@@` |
| 112 | 0x4e5bb0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@AXMF839@HwduytUU@@A?$FqltwnymrNruq@A?$NyjwfyjiMfxm@_PZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5NF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF839@7@@7@@HwduytUU@@` |
| 113 | 0x4e5c80 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$NyjwfyjiMfxm@_PZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5NF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF839@7@@HwduytUU@@` |
| 114 | 0x4e5d30 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmBnymXyfynhYwfsxktwr@_PZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5NF@$5JF@AXMF839@7@$5IF@$55@HwduytUU@@` |
| 115 | 0x4e5dd0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxm@_PZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5NF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@` |
| 116 | 0x4e5eb0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmGfxj@_PAMfxmYwfsxktwrfynts@HwduytUU@@@HwduytUU@@` |
| 117 | 0x4e5fa0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$_Kzsh_gfxj@MUJFZqzf_Xyfyj@@UJFM@xyi@@` |
| 118 | 0x4e5fe0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_779@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF8_779@HwduytUU@@@7@@HwduytUU@@` |
| 119 | 0x4e6090 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HKG_JshwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfhyUtqnhd@HwduytUU@@AHKG_RtijUtqnhd@7@@HwduytUU@@@HwduytUU@@` |
| 120 | 0x4e6128 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVHGH_Ijhwduynts@HwduytUU@@` |
| 121 | 0x4e6160 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF779@HwduytUU@@@7@@HwduytUU@@` |
| 122 | 0x4e61e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF701@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF701@HwduytUU@@@7@@HwduytUU@@` |
| 123 | 0x4e6290 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF701@HwduytUU@@@7@@HwduytUU@@` |
| 124 | 0x4e6300 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_701@HwduytUU@@@7@@HwduytUU@@` |
| 125 | 0x4e6380 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@AXMF779@HwduytUU@@A?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF779@7@@7@@HwduytUU@@` |
| 126 | 0x4e6450 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@AXMF067@HwduytUU@@A?$FqltwnymrNruq@A?$NyjwfyjiMfxm@_PZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5NF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF067@7@@7@@HwduytUU@@` |
| 127 | 0x4e6520 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF6@HwduytUU@@@7@@HwduytUU@@` |
| 128 | 0x4e6590 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_067@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF8_067@HwduytUU@@@7@@HwduytUU@@` |
| 129 | 0x4e6640 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVGqthpTwnjsyjiHnumjwRtijGfxj@HwduytUU@@` |
| 130 | 0x4e66e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_701@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF8_701@HwduytUU@@@7@@HwduytUU@@` |
| 131 | 0x4e6800 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_067@HwduytUU@@@7@@HwduytUU@@` |
| 132 | 0x4e6878 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVTKG_RtijUtqnhd@HwduytUU@@` |
| 133 | 0x4e68a8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVHGH_Jshwduynts@HwduytUU@@` |
| 134 | 0x4e69d0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmBnymXyfynhYwfsxktwr@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$5F@@HwduytUU@@$5JF@$5GF@ARI0@Bjfp6@7@$5F@$5F@@HwduytUU@@` |
| 135 | 0x4e6a68 | base-class only (BaseClassDescriptor, BCA-referenced) | 3 BCD site(s) | `.?AUGqthpUfiinslXhmjrjIjk@HwduytUU@@` |
| 136 | 0x4e6ad0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FiinynajHnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgxywfhyUtqnhd@HwduytUU@@ATKG_RtijUtqnhd@7@@HwduytUU@@@HwduytUU@@` |
| 137 | 0x4e6bd0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@ARI0@Bjfp6@HwduytUU@@A?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$5F@@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@ARI0@Bjfp6@7@@8@@HwduytUU@@` |
| 138 | 0x4e6ce0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF067@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF067@HwduytUU@@@7@@HwduytUU@@` |
| 139 | 0x4e6d90 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HKG_IjhwduyntsYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfhyUtqnhd@HwduytUU@@AHKG_RtijUtqnhd@7@@HwduytUU@@@HwduytUU@@` |
| 140 | 0x4e6e30 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF6@7@@HwduytUU@@` |
| 141 | 0x4e6ee0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@ARI0@Bjfp6@HwduytUU@@@7@@HwduytUU@@` |
| 142 | 0x4e6f60 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FgxywfhyUtqnhdMtqijw@ZFiinynajHnumjwFgxywfhyUtqnhd@HwduytUU@@ATKG_RtijUtqnhd@7@@HwduytUU@@` |
| 143 | 0x4e7018 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AVHKG_HnumjwFgxywfhyUtqnhd@HwduytUU@@` |
| 144 | 0x4e7050 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$5F@@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@ARI0@Bjfp6@7@@HwduytUU@@` |
| 145 | 0x4e7160 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF839@HwduytUU@@@7@@HwduytUU@@` |
| 146 | 0x4e71d0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF701@HwduytUU@@@7@@HwduytUU@@` |
| 147 | 0x4e7288 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVJHG_TsjBfd@HwduytUU@@` |
| 148 | 0x4e7430 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_779@HwduytUU@@@7@@HwduytUU@@` |
| 149 | 0x4e74b0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmBnymXyfynhYwfsxktwr@_PZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5NF@$5JF@AXMF067@7@$5JF@$55@HwduytUU@@` |
| 150 | 0x4e7548 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XMF8_Knsfq@$5GR@@HwduytUU@@` |
| 151 | 0x4e7580 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XMF8_Knsfq@$5JF@@HwduytUU@@` |
| 152 | 0x4e75c0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_067@HwduytUU@@@7@@HwduytUU@@` |
| 153 | 0x4e7630 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@ARI0@Bjfp6@HwduytUU@@@7@@HwduytUU@@` |
| 154 | 0x4e76e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF839@HwduytUU@@@7@@HwduytUU@@` |
| 155 | 0x4e7760 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_839@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF8_839@HwduytUU@@@7@@HwduytUU@@` |
| 156 | 0x4e7810 | base-class only (BaseClassDescriptor, BCA-referenced) | 2 BCD site(s) | `.?AV?$AfwnfgqjPjdQjslym@$5GF@$5F@$5MUUUUUUU@$55$58$5F@@HwduytUU@@` |
| 157 | 0x4e78b0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF779@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF779@HwduytUU@@@7@@HwduytUU@@` |
| 158 | 0x4e79b8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XMF8_Knsfq@$5IF@@HwduytUU@@` |
| 159 | 0x4e79f0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@AXMF6@HwduytUU@@A?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF6@7@@7@@HwduytUU@@` |
| 160 | 0x4e7ac0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF779@HwduytUU@@@7@@HwduytUU@@` |
| 161 | 0x4e7b30 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF6@HwduytUU@@@7@@HwduytUU@@` |
| 162 | 0x4e7ba0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_839@HwduytUU@@@7@@HwduytUU@@` |
| 163 | 0x4e7d60 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_779@HwduytUU@@@7@@HwduytUU@@` |
| 164 | 0x4e7dd0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF067@HwduytUU@@@7@@HwduytUU@@` |
| 165 | 0x4e7e48 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XMF8_Knsfq@$5HF@@HwduytUU@@` |
| 166 | 0x4e7e80 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVIjh@Wnosifjq@HwduytUU@@` |
| 167 | 0x4e7ee0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$5F@@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@` |
| 168 | 0x4e7fd0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfhyUtqnhd@HwduytUU@@AHKG_RtijUtqnhd@7@@HwduytUU@@` |
| 169 | 0x4e8190 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVHKG_RtijUtqnhd@HwduytUU@@` |
| 170 | 0x4e82d8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVMRFH_Gfxj@HwduytUU@@` |
| 171 | 0x4e8310 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF6@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF6@HwduytUU@@@7@@HwduytUU@@` |
| 172 | 0x4e83e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF067@HwduytUU@@@7@@HwduytUU@@` |
| 173 | 0x4e8450 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HqtsfgqjNruq@A?$GqthpHnumjwKnsfq@$55AIjh@Wnosifjq@HwduytUU@@@HwduytUU@@AIjh@Wnosifjq@7@@HwduytUU@@` |
| 174 | 0x4e85e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RjxxfljFzymjsynhfyntsHtijNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_839@HwduytUU@@@7@@HwduytUU@@` |
| 175 | 0x4e86e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmBnymXyfynhYwfsxktwr@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@$5GJ@AXMF6@7@$5F@$5F@@HwduytUU@@` |
| 176 | 0x4e8770 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@ARI0@Bjfp6@HwduytUU@@@7@@HwduytUU@@A?$MRFH@ARI0@Bjfp6@HwduytUU@@@7@@HwduytUU@@` |
| 177 | 0x4e8820 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$HKG_HnumjwYjruqfyj@A?$FgxywfhyUtqnhdMtqijw@AHKG_HnumjwFgxywfhyUtqnhd@HwduytUU@@AHKG_RtijUtqnhd@7@@HwduytUU@@@HwduytUU@@` |
| 178 | 0x4e88b0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$NyjwfyjiMfxm@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF779@7@@HwduytUU@@` |
| 179 | 0x4e8980 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$RtijUtqnhdHtrrtsYjruqfyj@AHKG_HnumjwFgxywfhyUtqnhd@HwduytUU@@@HwduytUU@@` |
| 180 | 0x4e89e0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$NyjwfyjiMfxmBnymXyfynhYwfsxktwr@NZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5JF@$5HF@AXMF779@7@$5GR@$55@HwduytUU@@` |
| 181 | 0x4e8a80 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$NyjwfyjiMfxm@_PZ?$JszrYtYduj@B9GdyjTwijw@HwduytUU@@$55@HwduytUU@@$5NF@AMfxmYwfsxktwrfynts@7@@HwduytUU@@AXMF067@7@@HwduytUU@@` |
| 182 | 0x4e8b28 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVHGH_RtijGfxj@HwduytUU@@` |
| 183 | 0x4e8b80 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF8_701@HwduytUU@@@7@@HwduytUU@@` |
| 184 | 0x4e8bf0 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AV?$FqltwnymrNruq@A?$XnruqjPjdnslNsyjwkfhjNruq@AMRFH_Gfxj@HwduytUU@@A?$MRFH@AXMF839@HwduytUU@@@7@@HwduytUU@@A?$MRFH@AXMF839@HwduytUU@@@7@@HwduytUU@@` |
| 185 | 0x4e8d78 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVGfxjYduj@IwfbnslFUN@@` |
| 186 | 0x4e8fc8 | base-class only (BaseClassDescriptor, BCA-referenced) | 1 BCD site(s) | `.?AVGfxjYduj@NrrjinfyjIwfbnslFUN@@` |
