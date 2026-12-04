# r3-04: outer Potassium.exe Luau cb-install search

Date: 2026-12-01. Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 B, SHA256 prefix `f598bb94` (verified this session). PE64, ImageBase `0x140000000`, entry `0xE673A0`, linker timestamp 1795045627.
Tools: pefile 2024.8.26, capstone 5.0.7. No REA.
Scripts (scratch, not in tree): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r304\` (`scan.py`, `xref.py`, `deep.py`, `t3.py`, `t4.py`, `t5.py`, `t6.py`, output `scan1.json`).

## 0. Verdict

- **No Luau cb-install in outer Potassium.exe.** The two fn-ptr stores at the cb offsets (`+0x6F8`, `+0x6B8`) are in Rust-side functions, and their targets do not match a `lua_State*` callback ABI.
- **Outer EXE is not an own-VM.** No Luau interpreter dispatcher, no Luau VM error-string xrefs, no `LOP_`/`luaV_`/`luaD_` names. The large switch-dispatch functions are Rust (tokio / MCP / tauri strings verified).
- **Hypothesis 2 (cb-install lives in outer EXE): REFUTED** for this file on disk.
- Hypotheses 1 and 3 (runtime-computed offsets; Potassium's offsets differ from CorvusExec's) are still open. The Luau VM, if present, is likely in a runtime-decrypted payload (gap01 XOR-C4), which this on-disk image cannot show. That last part is not verified.

## 1. Image layout (verified)

| Section | VA | VirtSize | RawOff | RawSize | Chars |
|---|---|---|---|---|---|
| .text | 0x001000 | 0xE9F2C7 | 0x000400 | 0xE9F400 | 0x60000020 |
| .rdata | 0xEA1000 | 0xB8C2C0 | 0xE9F800 | 0xB8C400 | 0x40000040 |
| .data | 0x1A2E000 | 0x0B470 | 0x1A2BC00 | 0x08C00 | 0xC0000040 |
| .pdata | 0x1A3A000 | 0x0D1574 | 0x1A34800 | 0x0D1600 | 0x40000040 |
| .rsrc | 0x1B0C000 | 0x01BAE0 | 0x1B05E00 | 0x01BC00 | 0x40000040 |
| .reloc | 0x1B28000 | 0x00CFE4 | 0x1B21A00 | 0x00D000 | 0x42000040 |

imports: 28 DLLs. Function starts from `.pdata`: 71,455.

## 2. Method

1. Linear disasm of all of `.text`: 3,185,469 instructions, 190 s.
2. Track `lea reg, [rip+disp]` targets into `.text`. Invalidate on any write to the register. Clear on `ret`/`call`/`jmp`.
3. Flag every `mov qword ptr [base+disp], reg` with `disp` in `[0x100, 0x1000]` whose source register currently holds a `.text` lea target.
4. Map each hit to its `.pdata` enclosing function.

Limits: only direct `lea`-to-`.text` sources are counted. Pointers loaded from `.rdata` vtables, `mov reg,[rip]`, and `.data` sources are not counted. Register tracking is per straight-line run. Treat the histogram as a floor, not a census.

## 3. Function-pointer slot-write histogram (`.text`, disp 0x100..0x1000)

- Total `mov qword [base+disp], reg` stores in that range: **38,471**.
- Stores whose source is a `.text` function pointer (via lea): **616**, across **146** distinct displacements, inside **161** functions.

Top displacements by fn-ptr store count:

| disp | fn-ptr stores | disp | fn-ptr stores |
|---|---|---|---|
| 0x310 | 61 | 0x630 | 14 |
| 0x890 | 28 | 0xC58 | 12 |
| 0x178 | 25 | 0x148 | 12 |
| 0x118 | 23 | 0x258 | 11 |
| 0x128 | 19 | 0x268 | 11 |
| 0x168 | 17 | 0xED0 | 11 |
| 0x108 | 15 | 0x198 | 11 |
| 0x158 | 15 | 0x2B8 | 10 |
| 0x138 | 15 | 0x1E8 | 10 |
| 0x1A8 | 14 | 0x1C0 | 10 |

Cb-candidate offsets (all qword stores / fn-ptr-sourced):

| disp | all qword stores | fn-ptr stores |
|---|---|---|
| 0x680 | 45 | 0 |
| 0x688 | 25 | 0 |
| 0x690 | 29 | 1 |
| 0x6A0 | 44 | 0 |
| 0x6A8 | 34 | **0** |
| 0x6B8 | 38 | 1 |
| 0x6F8 | 48 | 1 |
| 0x700 | 59 | 0 |
| 0x708 | 54 | 0 |

No unusual slot offset clusters that would suggest a Potassium-specific Luau struct. The 0x310 hotspot (61) lives in a single Rust initializer (see section 6).

Note: this histogram counts only `[base+disp]` with the displacement in the scanned range. Stores with the base reg set by a prior `add` (computed slot offset) are invisible to it. That is hypothesis 1 territory and is not resolved here.

## 4. Luau string anchors (`.rdata`)

Luau-keyword hits exist but are **not** VM evidence:

- `LuauSolverRecursionLimit`, `LuauSolverConstraintLimit`, `LuauTypeInferIterationLimit`, `LuauTarjanChildLimit`, `LuauConstraintGeneratorRecursionLimit`, `LuauCheckRecursionLimit`, `LuauTypeInferRecursionLimit`, `LuauDirectFieldGet`, `LuauBackedgeHeapCheck`, `LuauGcTraceUdata`, `LuauExportValueTypecheck`, `LuauExportValueSyntax`, `LuauRemovePrimitiveTypeConstraintAndSubtypingUnification`, `LuauAlsoInstantiateInferredArguments`. These are Luau **analysis / typechecker FFlag** names. Their xrefs sit in a C++ region around `0x140BB7xxx`–`0x140BC7xxx` (for example `0x140BBC890`, `0x140BBC700`). This is a typechecker linked into the EXE, not a VM.
- `--#METADATA#{"CREATABLE_INSTANCES": ...}` and `declare Instance: {...}` (`0x14149C810`, `0x1415691D5`): Roblox API type-definition blobs for the analyzer. Xrefs from `0x14025CDC0` (fn). Data, not code.
- Tauri commands `luau_diagnostics`, `luau_complete`, `compile_moonscript` (from gap-list E): the Luau C++ component serves IDE diagnostics and completion.
- `attempt to compare two %s values` (`0x14160B178`), `attempt to compare %s with %s`, `attempt to index %s with '%s'` (`0x1416303F0`), `attempt to call missing method '%s' of %s` (`0x141630478`), `attempt to index vector with '%s'`. These are **Luau VM** runtime error formats, and they have **zero** `lea`-rip xrefs in `.text`. The same VAs have zero absolute-pointer hits in the file (8-byte LE search).
- `bytecode`/`Bytecode`: only UI/type-definition contexts (0x1415691D5, 0x14162D408/0x14162D448 with no code xrefs).
- `luau` lowercase (`luau_print`, `luau_ice`, `luau_autocomplete_ice`, `luau_blocked_type`, `luau_force_constraint_solving_incomplete`): FFlag/UI-string names, no VM use.
- `environment` (15 hits), `userdata` (3): generic, including `no calling environment` (0x141604CE0, xref from fn 0x140BC7140) and `AccessError#comparing environment keys failed` (0x1417308F0 from fn 0x140B9A480). Both are Rust/host-side error strings.
- No `lua_*` / `luaL_*` API symbols (only UI-style `lua_keywords`, `lua_string`, `lua_exception`, `lua_code`, `lua_line`, `lua_text`, `lua_debug` in Monaco/JS text).

## 5. Own-VM vs host-hijack verdict

**Verdict: no own Luau VM in outer Potassium.exe.** Evidence, each item verified this session:

1. **No Luau VM computed-goto dispatch.** Byte pattern `FF 24 [SIB]` (`jmp qword [reg*8+disp]`) occurs at 3 sites in all of `.text`, in 3 functions (0x1408BC300, 0x1408C1880, 0x140D38EBA). A Luau VM with computed-goto dispatch would show a dense table jump there.
2. **Table-switch candidates are Rust.** The largest `jmp reg` / `movsxd`-table functions were checked for `.rdata` string refs:
   - 0x1403101B0 (25,089 B, 25 jmp-reg, 53 string refs): `fail to close sink`, `` `Ready` polled after completion[rust] ``, `new event`.
   - 0x140318D00 (24,843 B, 24 jmp-reg, 52 string refs): `new event`.
   - 0x1402D5180 (21,197 B, 16 jmp-reg, 24 string refs): `get initialize request`, `send initialize response`, `closed standalone SSE stream` (MCP protocol).
   - 0x1402A46E0 (18,467 B, 9 jmp-reg, 21 string refs): `Mcp-Session-Id`, `Bad Request: Session ID is required`, `Not Found: Session not found`.
   - 0x140471660 (56,525 B, 78 string refs): `tauri_runtime_wry`, crates.io path (`[crates]\index.crates.io-...\tau...`).
   - 0x140E4D602 (17,385 B, 63 jmp-reg, 0 string refs): unlabelled; not inspected further.
   All names are Rust (tokio / tower / hyper / tauri / rmcp). This is not a Lua interpreter.
3. **Zero code xrefs to the Luau VM error-format literals** (section 4). The literal `attempt to compare two %s values` is referenced from the VM's ordering-error path in every Luau build that includes the VM. Its absence is strong evidence the VM is not compiled into this image.
4. **No Lua API symbols**, no `luaD_`/`luaV_`/`luaC_` identifiers, no `global_State`/`CallInfo` struct names.
5. **C++ Luau footprint is analysis-only** (typechecker, FFlags, type-definition metadata, and Tauri IPC `luau_diagnostics`/`luau_complete`).

Caveat: point 3 rests on exact-start `lea` matching. Tail-merged or computed string references were not searched exhaustively. Absolute-address refs were checked for the four VAs only. Not verified: the full set of string refs to other Luau error literals.

## 6. Store sites and enclosing procedures

### Site A: `+0x6F8` fn-ptr install

- Store: `0x14005F80A` `mov qword ptr [rbp + 0x6f8], rax`, with `rax` = `lea rax, [rip + 0xadcb76]` at `0x14005F803` → target **`0x140B3C380`**.
- Neighbouring stores in the same block: `[rbp+0x6e0]` = `lea rax,[rbp+0xb78]`; `[rbp+0x6e8]` = `lea rax,[rip-0x1d575]` (fn ptr → `0x140042280`); `[rbp+0x6f0]` = `rdi`. Pattern is an object/field initializer, not a `lua_State` callback table.
- Enclosing function: **`0x14005F330`** (size 1928 B, ends `0x14005FAB8`). Strings referenced: `Potassium`, `[internal exception] blocking task ran twice`, `a Display implementation returned an error unexpectedly`. Rust/Potassium host object.
- Direct callers of enclosing fn: `0x1406C4207` inside fn `0x1406C41C0` (n=1). Not traced further.
- Target **`0x140B3C380`** (size 129 B): `push rsi; sub rsp,0x60; mov rsi,rdx; movzx eax, word ptr [rcx]; call 0x140B3BF70; ...`. Reads a 16-bit value through `rcx`, builds a formatted object at stack `[rsp+0x30..0x40]`, takes a second arg in `rdx`. **Not a `lua_State*` callback.** No direct callers in `.text` (reached via fn-ptr only). Rejected.

### Site B: `+0x6B8` fn-ptr install

- Store: `0x14007FB26` `mov qword ptr [rbp + 0x6b8], rax`, with `rax` = `lea rax,[rip+0x96bdea]` at `0x14007FB1F` → target **`0x1409EB910`**.
- Adjacent: `mov qword ptr [rbp+0x6b0], rbx` at `0x14007FB18` (a context word one slot before the fn ptr, the fat-pointer shape `(ctx, fn)`).
- Enclosing function: **`0x14007F5D0`** (size 2785 B, ends `0x1400800B1`). Strings: `main`, `failed to spawn thread`, `could not reach the webview to disable its browse...`, `#state() called before manage()`, `alloc::sync::Arc<std::sync::poison::mutex::Mutex<...>>`. Tauri `main` / app-setup, Rust.
- Direct callers of enclosing fn: none found by `E8` rel32 scan. Likely reached via function table or other indirect path. Not traced.
- Target **`0x1409EB910`** (size 1636 B): `sub rsp,0x78; mov rax,[rcx]; ... movsxd rax,[r8+rax*4]; add rax,r8; jmp rax` (a switch on the first qword of `rcx`, 10 cases). **233 direct callers** in `.text` (`0x1400011B7`, `0x14003A9B1`, `0x14003ACCB`, ...). This is a generic Rust/C++ tag dispatcher used as a helper across the binary. Not a per-script callback. Rejected.

### Non-site: `+0x6A8`, `+0x6A0`, `+0x700`, `+0x708`

No `.text` fn-ptr source at these displacements (0 fn-ptr stores each, although 34/44/59/54 total qword stores exist). Not a cb-install.

## 7. Real cb-install VA(s)

**None found.** No function in outer Potassium.exe writes a `.text` function pointer into `[reg+0x6A8]` or `[reg+0x6B8]`+`[reg+0x6F8]` as a Luau interrupt/preresume triangle. The two fn-ptr sites that hit these displacements (`0x14005F80A`, `0x14007FB26`) are rejected in section 6 on target ABI and enclosing context.

## 8. Hypothesis status after this fork

1. Runtime-computed slot offset: **open**. Not resolved by a literal-displacement sweep; a base+index or `add`-computed slot store would be invisible here. Needs a dynamic trace or a dump of the decrypted payload.
2. Luau cb-install in outer Potassium.exe: **refuted** for the on-disk image (this report).
3. Potassium's Luau offsets differ from CorvusExec's `0x6A8`/`0x6F8`: **open**. No Potassium Luau cb offset is established by this fork; the outer EXE does not carry a VM to establish one from.

Remaining route: the Luau VM is most likely in the XOR-C4 / runtime-decrypted payload that the outer EXE loads (gap01 / gap01b). Decode that payload (or dump the host-side VM at runtime) and repeat the store-site sweep there. Not done here.

## 9. Confidence and caveats

- Disasm, section layout, string xrefs, and target bodies above are read this session. Byte-level claims are from capstone output, not hand-decoded.
- The histogram is a floor (section 2). Stores through computed bases are not counted.
- "No own-VM" rests on five independent signals (section 5). The strongest are the zero xrefs to the VM error literals and the Rust naming of the large dispatch functions. Not verified: exhaustive search for tail-merged or absolute-address refs to the Luau error literals.
- Function `0x14005F330`, `0x14007F5D0` callers not fully traced. The enclosing chain above is therefore partial: parent for A is `0x1406C41C0`; parent for B is not found.
