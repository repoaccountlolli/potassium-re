# R3-07 — MoonScript dispatch chain in outer Potassium.exe

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
SHA256 prefix `f598bb944f5b8317`, 28,502,528 bytes, ImageBase `0x140000000`.
Tools: pefile 2024.8.26, capstone 5.0.7, numpy. No REA. Every address below was read from the binary this session.

## 0. Address convention

All addresses are **RVA** (ImageBase `0x140000000` subtracted). Sweep E wrote some as absolute VAs and some as RVAs:
- `0x1406d3e0` (sweep E, absolute) = RVA `0x6d3e0`.
- `0x158382f` (sweep E) is RVA only. As absolute it would be `0x140158382f`, outside the image's sections as written.
- File offset for `.rdata`: `fileoff = RVA - 0xea1000 + 0xe9f800`. `.text`: `fileoff = RVA - 0x1000 + 0x400`.

Sections: `.text` RVA `0x1000..0xea02c7`, `.rdata` `0xea1000..0x1a2d2c0`, `.pdata` `0x1a3a000`.

## 1. Headline findings (byte-cited)

| # | Finding | Evidence |
|---|---|---|
| F1 | `compile_moonscript` name pool string at RVA `0x148ac80` (18 bytes, no NUL). | `.rdata` bytes at `0x148ac80` = `compile_moonscript` |
| F2 | Second copy in arg/field pool at RVA `0x15f8063`: `compile_moonscript` `engine` `source` `download_b...` concatenated, no separators. | `.rdata` bytes at `0x15f8063` |
| F3 | Invoke dispatcher = proc `[0x6d3e0, 0x718d1)` (pdata, size `0x44f1`). Name compare is **length-switch + SSE compare**, not a hash. | prologue `0x6d3e0`; `0x6d428 lea r8,[rip+0x14229e1]` = jump table base `0x148fe10`; `0x6d42f movsxd`, `0x6d436 jmp rcx` |
| F4 | `compile_moonscript` arm = len-18 bucket, second compare block at `0x6d98e..0x6d9b7`. First block at `0x6d96a` is `set_multi_instance`. | `0x6d962 movzx ecx,word[rax+0x10]`; `0x6d99a pcmpeqb xmm0,[rip]->0x148ac80`; `0x6d9a2 pcmpeqb xmm1,[rip]->0x148ac90` (`pt`); `0x6d9b7 jne 0x6e54e` (miss) |
| F5 | Arm body: copies ctx (0x208 + 0x190 bytes, plus fields at `+0x398`, `+0x3a8`), then `call 0x37ff0`, then `jmp 0x718bb` (common epilogue). | `0x6d9bd..0x6da4f`; `0x6da4a call 0x37ff0` |
| F6 | Handler `0x37ff0` (pdata `[0x37ff0,0x3809c)`, 0xac bytes) = Tauri IPC job trampoline. It calls `0xbded0` with a `core::panic::Location`-style struct at RVA `0x1489a50` = **`tauri-2.11.2\src\ipc\mod.rs:375:5`**. | `0x38074 call 0xbded0`; `rva 0x1489a50` decodes to file `[crates]\index.crates.io-...\tauri-2.11.2\src\ipc\mod.rs`, line 375, col 5 |
| F7 | After `0xbded0` returns object `rax`: CAS `[rax]` `0xcc -> 0x84` (`0xac1df0`), then vtable call slot `+0x20` (`0xac0250`). The concrete command body is that vtable slot. **Not resolved** (see §6). | `0xac1df0: mov edx,0x84; mov eax,0xcc; lock cmpxchg [rcx],rdx`; `0xac0250: mov rax,[rcx+0x10]; jmp [rax+0x20]` |
| F8 | The MoonScript runtime is **embedded upstream MoonScript as Lua source text**, not Rust. Region RVA `0x1584000..0x15a8dc0` (len `0x24dc0` = 151,488 bytes), CRLF. Preceded by `lastModified` and `moonscript.base` metadata at `0x1583fe6..0x1583fff`. Entry: `to_lua(text)` -> `parse.string` -> `compile.tree` -> Lua 5.1 source. | `ms_lua_region` extraction; `to_lua = function` at RVA `0x1584569` |
| F9 | Sweep E range `0x158382f..0x15a7dc7` is **wrong at the start**. `0x158382f` is inside a Tauri/Rust binary table, not Lua. Lua text begins at `0x1584000`. | §3.1 hexdump |
| F10 | `safe_module` = strict-import guard (`setmetatable` with `__index` that raises `Attempted to import non-existent ...`). Not a sandbox, not a whitelist, not an AST transform. | RVA `0x15863f1` `safe_module = function(name, tbl)`; body in §5 |
| F11 | Rust-side engine type: `potassium_tauri_lib::moonscript::Engine` (type-name string at RVA `0x148dcf1`). Engine lazy-init proc `[0x62220,0x62498)`; error string `MoonScript engine failed to initialize` at RVA `0x148bd48`, referenced at `0x623b2`. | `0x62220 mov rax,[rdx]; movabs rcx,0x8000000000000000; mov [rdx],rcx` = once-cell style init sentinel |
| F12 | `compile_moonscript` is **not a `.moon`-file command**. Round-1 Extra2 ("0 `.moon` files in workspace, so dead") does not follow: the arm takes source text (`engine`, `source` field names in the pool, F2). | F2 + F4 |
| F13 | FNV-1a test: `fnv1a32("compile_moonscript") = 0x65259901` (not `0x81DD87D6`). `fnv1a64 = 0x3d1db40166727601`. Zero hits in the file for either. **The `0x81DD87D6` hash in the task brief is refuted.** | §4 |
| F14 | No static caller chain reaches the Lua text or the Engine init (see §7). | xref index §7 |

**Verdict (short):** compile_moonscript is a **registered, wired** invoke arm (exists in the dispatcher, reaches the Tauri IPC job path). The MoonScript Lua compiler is **shipped in the binary** (151 KB). Whether the webview ever calls the arm is **not proven** here. So: live-capable code, reachability from the UI unverified.

## 2. Xref method

1. pefile: parse sections + `.pdata` (71,455 procedures) with `fast_load`.
2. Capstone disassembly of every `.pdata` procedure in `.text` (21.7 s). Recorded every `[rip + disp]` operand and every direct `call`/`jmp` with target. Output: `scratchpad\xrefs.pkl` (65,842 rip refs; 305,480 direct branches).
3. Cross-check: numpy scan of raw `.text` for `disp32` = `target - (pos+4+k)` for `k in 0..7`. Gave the same 2 candidates for `0x148ac80`, which matched the pdata index.

Helper scripts: `scratchpad\s1_sections.py` .. `s7_allxref.py`, `s4_dis.py`, `s5_proc.py`, `s6_pdata.py`. `scratchpad` = `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad`.

## 3. MoonScript runtime overview

### 3.1 Start address `0x158382f`

`rva2bytes(0x158382f, 1024)` decodes to a binary table: repeating `\xe2\xfe` pointer-like pairs, then Tauri strings (`WindowEffectState`, `contentBackground`, `[crates]\index.crates.io-...`), then `there should be an error`. Not Lua. Sweep E's start address is a table in the middle of the `.rdata` mixed region.

Mixed region `0x1582000..0x1583fe0`: pointer pairs (ptr,len) for Tauri enum strings, `[crates]` panic-location records, and `safe_module` tokens interleaved with some Lua text. Real Lua starts at:

- `0x1583ff2`: `moonscript.base` (metadata name, NUL-terminated at `0x1583fff`), then
- `0x1584000`: `local compile = require("moonscript.compile")` (CRLF).

### 3.2 Lua region contents

Region `0x1584000..0x15a8dc0`, 151,488 bytes, CRLF. Modules (all `require("...")` names present in the text):

- Core: `moonscript.base` (loader, `to_lua`, `loadstring`, `loadfile`, `dofile`, `moon_loader`, `create_moonpath`, `insert_loader`), `moonscript.compile` (+ `.statement`, `.value`), `moonscript.parse` (+ `.env`, `.literals`, `.util`), `moonscript_parser` (lpeg-based grammar), `moonscript.transform` (+ `.accumulator`, `.class`, `.comprehension`, `.destructure`, `.names`, `.statement`, `.statements`, `.transformer`, `.value`), `moonscript.util`, `moonscript.types`, `moonscript.data`, `moonscript.dump`, `moonscript.errors`, `moonscript.line_tables`.
- Top-level package table: `NAME = "moonscript"`, plus `NAME = "new"`.
- Keyword counts in region: `lpeg` 29, `safe_module` 8, `loadstring` 10, `to_lua` 5, `parse.string` 1, `compile.tree` 1, `lua.loadstring` 1, `setfenv` 8, `getfenv` 8, `debug.` 6, `io.open` 3, `moonpath` 11. `string.dump` 0, `luau` 0, `package.preload` 0.

Compile path (from `moonscript.base`):

```lua
to_lua = function(text, options)
  ...
  local tree, err = parse.string(text)
  ...
  local code, ltable, pos = compile.tree(tree, options)
  ...
  return code, ltable
end

loadstring = function(...)
  local options, str, chunk_name, mode, env = get_options(...)
  chunk_name = chunk_name or "=(moonscript.loadstring)"
  local code, ltable_or_err = to_lua(str, options)
  ...
  return (lua.loadstring or lua.load)(code, chunk_name, unpack({ mode, env }))
end
```

Output of MoonScript compile = **Lua 5.1 source text** + line table. Load step = host `lua.loadstring` (or `lua.load`) on that text. The `setfenv`/`getfenv` shims use `debug.getupvalue`/`debug.upvaluejoin` as fallbacks.

### 3.3 Exports observed

`moonscript.util` returns `{ moon, mtype, pos_to_line_col, pos_to_line, get_closest_line, get_line, trim, split, dump, debug_posmap, getfenv, setfenv, get_options, unpack, safe_module }`.

## 4. Hash check

```
fnv1a32("compile_moonscript") = 0x65259901
fnv1a64("compile_moonscript") = 0x3d1db40166727601
occurrences in Potassium.exe: 0 (both)
```

The brief's `0x81DD87D6` is not FNV-1a-32 of this name. The arm dispatch uses length bucket + memcmp, so no hash constant is expected. Refuted.

## 5. `safe_module` behavior

Definition, `moonscript.util` (RVA `0x15863f1`):

```lua
local safe_module
safe_module = function(name, tbl)
  return setmetatable(tbl, {
    __index = function(self, key)
      return error("Attempted to import non-existent `" .. tostring(key) .. "` from " .. tostring(name))
    end
  })
end
```

Behavior: any read of a missing key on the returned table raises an error naming the key and module. **Strict-import guard only.** It does not restrict which globals are visible, does not sandbox `_ENV`, and does not transform code. Call form `safe_module("...", {...})` appears once in the Lua region: `moonscript.parse.literals` (RVA `0x1597cb5`). Other occurrences are local aliases.

## 6. Compile body (the one unresolved link)

Chain, all verified:

```
0x6d3e0  dispatcher (len switch, len 18 bucket @ 0x6d95e)
  -> 0x6d9bd..0x6da4a  arm copies ctx, call 0x37ff0
0x37ff0  handler (0xac bytes)
  -> copies 0x2d8 bytes to rsp+0x1b0, copies 0x168 bytes to rsp+0x28
  -> call 0xbded0 (rcx = rsp+0x28, rdx = Location tauri-2.11.2 ipc/mod.rs:375:5)
0xbded0  tauri IPC job builder (0xbe097 end, 0xee0 frame)
  -> reads global [0x1a31a20] (runtime/app state, 3 refs)
  -> 18 direct call sites incl. 0xac4d40, 0x3ecca0, 0xacfe40, 0xac6d80, 0xacfb00, 0xac73c0
  -> returns job object in rax
0x37ff0  -> call 0xac1df0 (CAS 0xcc->0x84), then 0xac0250 (vtable slot +0x20)
```

The vtable that holds the compile body is built inside `0xbded0`'s callees. No `.rdata` pointer to any candidate was found. **UNVERIFIED** which proc is the compile body. The Lua side, however, is `to_lua`/`loadstring` (§3.2), and the Rust side reaches it through `potassium_tauri_lib::moonscript::Engine` (§7).

## 7. Callers and dispatch registration

### 7.1 Dispatcher `0x6d3e0`

- Direct callers: `0x8174e` only, inside wrapper `0x81730` (`lea rsi,[rsp+0x20]; memcpy 0x3b0 bytes; mov rdx,rsi; call 0x6d3e0`).
- Wrapper `0x81730` direct callers: **none**.
- Pointer refs into `.rdata`: `0x148dac8` and `0x148dad0` hold `0x14006d3e0`; slot `0x148dac0` holds `0x140081730`; slot `0x148dad8` holds `0x140088350`. Block layout around `0x148dab0`: `[0, 1, 0x81730, 0x6d3e0, 0x6d3e0, 0x88350, 8, 8, 0x80970, 0xcd480, "WEBVIEW2..."]`.
- Code refs into that block: `0xcab9d lea rcx,[rip]->0x148db00`, `0xcac61 lea r9,[rip]->0x148dad8`, `0xcacb0 lea r9,[rip]->0x148dad8`, all inside proc `0xc9ea0` (7,544 bytes). No `lea` to `0x148dac0` found.
- **Registration path from table to `0x81730` is UNVERIFIED.** Proc `0xc9ea0` is the likely table owner; not decoded further.

### 7.2 Dispatcher name arms (length-bucket compare)

Jump table `0x148fe10`, index `len-5`. Length buckets (`0x148fe10 + rel`):

| len | bucket | | len | bucket |
|---|---|---|---|---|
| 5 | 0x6d438 | | 14 | 0x6dfca |
| 6 | 0x6da54 | | 15 | 0x6e52a |
| 7 | 0x6e54e (miss) | | 16 | 0x6e45c |
| 8 | 0x6e54e (miss) | | 17 | 0x6d597 |
| 9 | 0x6d76f | | 18 | 0x6d95e |
| 10 | 0x6e223 | | 19 | 0x6d68d |
| 11 | 0x6e305 | | 20 | 0x6e54e (miss) |
| 12 | 0x6d86d | | 21 | 0x6d50f |
| 13 | 0x6dc5b | | 22 | 0x6e0a8 |

SSE compare blocks found by pcmpeqb pairing: **10 blocks**. Exact names read from the constants:

- len 18 `@0x6d96a`: `set_multi_instan` + `ce` = `set_multi_instance` (arm 1, `je 0x6eb9b`)
- len 18 `@0x6d99a`: `compile_moonscri` + `pt` = `compile_moonscript` (arm 2, **this is the one**)
- len 17 `@0x6d5a3`: `download_binarie` + `s` = `download_binaries`
- len 17 `@0x6d5d3`: `set_always_on_to` + `p` = `set_always_on_top`
- len 16 `@0x6e460`: `check_for_update` and `luau_diagnostics` (adjacent arms)
- len 19 `@0x6d696`, `@0x6d6c3`, `@0x6d6f0`, len 21 `@0x6d518`, len 22 `@0x6e0b1`: names are Tauri commands (integration_*, scripts_create_*); constants were read misaligned in this pass, so the exact strings are **not** pinned here.

Registration count for `compile_moonscript` inside this dispatcher: **1** (block `@0x6d99a`). Total arm count: **10 SSE blocks observed; non-SSE compares may add more (not counted; UNVERIFIED total)**.

Tauri invoke vs MCP: the dispatcher names overlap the Tauri command list from sweep E (18 names). The handler path ends in `tauri-2.11.2 ipc`, so the arm is the **Tauri invoke** path.

### 7.3 Engine (Rust)

- `0x62220..0x62498`: lazy-init for the engine cell. Writes sentinel `0x8000000000000000` to `[rdx]` (once-cell style), then `neg rcx; jo 0x623f9`. Failure path builds `MoonScript engine failed to initialize` (`movups` of string at `0x623b2`).
- Direct callers of `0x62220`: `0x6c2ae0` (inside `[0x6c2ae0,0x6c2bc8)`) at `0x6c2b2b`.
- Caller of `0x6c2ae0`: `0x755d5b` inside `0x755cf0`.
- `0x755cf0`: **no direct callers, no rip refs, no `.rdata`/`.data` pointer** found. Reached indirectly (unresolved).
- Type name string `potassium_tauri_lib::moonscript::Engine>>>` at RVA `0x148dcf1` (no code ref found).

### 7.4 Callers of the Lua runtime

- RIP refs into the Lua region `0x1584000..0x15a8dc0`: none that land on Lua text. The `lea` hits in `.text` into `0x1582000..0x15a7dd0` land on Tauri strings or the binary table (§3.1).
- Data pointers into Lua text (qword absolute, `.rdata`+`.data`): 10 hits, all = RVA `0x15a8dbc` (region tail, 4 bytes before the end). None point into the Lua start (`0x1584000..`). The 49 earlier hits in `0x1582000..0x15a7dc8` scan were pointers into the binary table, not Lua text.
- Dword RVA refs into `0x158..0x15a` range: 58 hits in `.rdata`, not decoded (possible relative-offset tables; UNVERIFIED).

**Callers of MoonScript runtime: none statically resolved.** The only resolved path is `0x62220` (Engine init), which is itself indirect.

## 8. Verdict

- **Registered:** yes. `compile_moonscript` has one compare arm in the Tauri invoke dispatcher `0x6d3e0`, bucket `0x6d95e`, block `0x6d99a`.
- **Wired to Tauri IPC job path:** yes, handler `0x37ff0` -> `0xbded0` (tauri-2.11.2 ipc:375:5) -> vtable slot +0x20. Compile body not resolved.
- **Runtime shipped:** yes, upstream MoonScript Lua source, 151,488 bytes at RVA `0x1584000`.
- **Live vs dead:** not proven. The arm and the runtime are both present, so the code is not dead. Reachability from the webview requires a runtime trace (`invoke("compile_moonscript", ...)`) or a frontend asset check. Static grep: `compile_moonscript` appears only twice in the file (`0x148ac80` and `0x15f8063`), and so do `check_for_update` and `luau_diagnostics`, so frontend JS is not plaintext-embedded and the string count cannot decide reachability.
- **Output format:** Lua 5.1 source text (`to_lua`). Not Luau bytecode from the MoonScript side. Whether Potassium passes it to `luau_compile` is **UNVERIFIED** (compile body unresolved).
- **Decompiler.exe claim:** prior notes (license-update F244, decompiler.md) said compile_moonscript shells out to `Decompiler.exe`. This trace found no process-spawn call in the arm (`0x6d9bd..0x6da4f`) or handler (`0x37ff0`); the path is in-process Rust. F303's refutation holds for this arm.

## 9. Open items (not verified)

1. Vtable behind `0xbded0`'s returned object (slot `+0x20`). Need dynamic trace or deeper decode of `0xac4d40`, `0x3ecca0`, `0xacfe40`.
2. Table `0x148dac0` owner: proc `0xc9ea0` or a caller that indexes it with a base pointer.
3. Caller of `0x755cf0`.
4. Full dispatcher arm count (non-SSE compares may add arms).
5. Whether the output of `to_lua` goes to `luau_compile` or to the host `loadstring`.

## 10. Corrections to earlier notes

- Sweep E `MoonScript runtime @ 0x158382f..0x15a7dc7`: start is a binary table. Real Lua region is `0x1584000..0x15a8dc0`.
- Task-brief FNV-1a `0x81DD87D6`: refuted, computed `0x65259901`.
- Round-1 Extra2 "0 `.moon` files => dead": no basis. The command takes source text.
- decompiler.md F244 "compile_moonscript shells out to Decompiler.exe": not supported by this trace (see §8).
