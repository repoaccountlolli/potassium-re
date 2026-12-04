---
fork: F205
date: 2026-11-29
scope: Potassium.dll Luau compiler binding — compile→load→execute pipeline
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10,548,736 B
image_base: 0x180000000
provider: Ghidra 12.1.4 (REA) + direct pefile+XOR-C4 reads this session
status: PARTIAL — see §7 Unresolved
---

# F205 — Luau compiler binding in Potassium.dll

## TL;DR

**Potassium statically links the Luau COMPILER (parser + BytecodeBuilder + Compile/Compiler visitors), but NOT the Luau VM.** F77 found 79 Luau vtables including BytecodeBuilder@Luau at VA `0x180481A40`; F154 catalogued 84 plain-RTTI Luau TDs covering AstNode+ParseError+CompileError+13 Compile/Compiler visitors+BytecodeBuilder+BytecodeEncoder. F15 confirmed zero Luau VM bytes (no 256-entry opcode dispatch, no `\x1BLuaQ`/`RBXL` magic, no `LOP_*` strings). F35 confirmed zero `luau_load`/`lua_pcall`/`luaL_openlibs` FNV-1a resolutions (both 32- and 64-bit widths, plain and XOR-C4).

**The compile pipeline is byte-visible at rest. The host dispatch is not** — F282 overturned F15's "cb-install at FUN_180343ae0" claim (that's a libcurl SMTP state machine, not Luau scheduler), and no static reference to a host `luau_load` entry has been resolved in any F-fork through F290. Potassium either MBA-obfuscates the dispatch call site or decrypts it at runtime.

## 1. What is linked: byte-cited anchors

### 1.1 BytecodeBuilder@Luau — the compile output sink

| Artifact | VA | Source |
|---|---|---|
| vtable | `0x180481A40` (6 slots) | F77 §Full vtable table row 14 |
| COL | `0x180494660` | F77 same row |
| TD (plain-name copy) | `0x1804E1DC0` | F154 catalog row 68 — plain `.?AVBytecodeBuilder@Luau@@` |
| TD (Caesar+5 copy) | `0x1804E33B0` | F77 same row — Caesar-encoded `.?AVGdyjhtijGznqijw@Qzfz@@` |

The 6-slot vtable matches Luau upstream `BytecodeBuilder` virtual layout: `{ dtor, deleting-dtor, getBytecode, getStringTable, writeByte, writeVarInt }` or similar small virtual surface (encoder customization hooks).

**Byte verification this session** (file offset 0x481A40, 64 B raw, XOR-C4 decode):
```
raw: d4 eb d2 44 c5 c4 c4 c4   (repeats x 8)
dec: 10 2f 16 80 01 00 00 00   -> VA 0x180162f10 (repeats x 6)
```
All 6 slots XOR-decode to the **same** target `0x180162f10`. Either (a) this is a hardening pattern (identical trap slot filled in on load by the loader), or (b) XOR key at this offset is not plain 0xC4 — F07/F77 both reported XOR-C4 covers `.rdata`, but F15 §6 caveat'd that XOR-C4 covers *constant tables including pointers*, implying a distinct key schedule is possible. **Phase C action: decode-at-runtime check needed** — read .rdata via live mem dump instead of disk to see post-loader values.

### 1.2 BytecodeEncoder@Luau — Roblox subclass hook

| Artifact | VA | Source |
|---|---|---|
| TD (plain-name) | `0x1804E8258` | F154 catalog row 84 — `.?AVBytecodeEncoder@Luau@@` |

BytecodeEncoder is the virtual interface Luau's upstream `BytecodeBuilder` calls into to allow Roblox-side opcode-remapping. Its presence in Potassium confirms Potassium emits Roblox-flavoured bytecode (not vanilla upstream Luau bytecode), compatible with host RobloxPlayerBeta's VM. Cross-reference: F154 notes coexistence with a Caesar-decoded `RobloxEncoder` class elsewhere in `.data` (F50).

### 1.3 Exception TDs — the error path witnesses

| Exception | TD VA | file offset | Source |
|---|---|---|---|
| `ParseError@Luau` | `0x1804DF120` | `0x4DF120` | F154 row 1 + my byte read: header `63 5b 48 80 01 00 00 00` = std::type_info vfptr `0x180485b63` |
| `CompileError@Luau` | `0x1804DF148` | `0x4DF148` | F154 row 2 |

Both throw sites use the **common std::type_info vfptr `0x180485b63`** (F154 header dump) — meaning `ParseError` and `CompileError` were compiled in the same translation unit cluster (Luau::compile.cpp upstream).

### 1.4 Compiler visitor pipeline (13 passes) — byte-cited vtable VAs

From F77 (Caesar-encoded names decoded) with slot counts:

| Pass | Luau class | vtable VA | slots | COL VA | TD VA |
|---|---|---|---|---|---|
| 1 | `AstVisitor@Luau` (base) | `0x180481CB8` | 66 | `0x180494770` | `0x1804E33E0` |
| 2 | `BuiltinVisitor@Compile@Luau` | `0x180481AA0` | 66 | `0x180494798` | `0x1804E3408` |
| 3 | `ConstantVisitor@Compile@Luau` | `0x180483018` | 66 | `0x180494C40` | `0x1804E36B0` |
| 4 | `TableMutationTracker@Compile@Luau` | `0x180483230` | 66 | `0x180494CC0` | `0x1804E36E8` |
| 5 | `CostVisitor@Compile@Luau` | `0x180483448` | 66 | `0x180494D98` | `0x1804E3720` |
| 6 | `ShapeVisitor@Compile@Luau` | `0x180483660` | 66 | `0x180494E00` | `0x1804E3750` |
| 7 | `TypeMapVisitor@Luau` | `0x180483888` | 66 | `0x180494E68` | `0x1804E3780` |
| 8 | `ValueVisitor@Compile@Luau` | `0x180483AA0` | 66 | `0x180494EF0` | `0x1804E37B0` |
| 9 | `FunctionVisitor@Compiler@Luau` | `0x180482E00` | 66 | `0x1804949B0` | `0x1804E34C0` |
| 10 | `ClassVisitor@Compiler@Luau` | `0x180482350` | 66 | `0x180494B08` | `0x1804E34F8` |
| 11 | `UndefinedLocalVisitor@Compiler@Luau` | `0x180482BE8` | 66 | `0x180494BF0` | `0x1804E3440` |
| 12 | `FindRegisterUseByLocal@Compiler@Luau` | `0x180482580` | 66 | `0x180494A60` | `0x1804E3480` |
| 13 | `FenvVisitor@Compiler@Luau` | `0x180482138` | 66 | `0x180494800` | `0x1804E3530` |
| 14 | `ConstUpvalueVisitor@Compiler@Luau` | `0x180481F20` | 66 | `0x180494B30` | `0x1804E3598` |
| 15 | `ReturnVisitor@Compiler@Luau` | `0x1804829B0` | 70 | `0x180494A20` | `0x1804E3560` |

**Interpretation:** Every pass ships with a 66-slot vtable (one `visit()` override per AstNode subtype). The 66 slots = ~22 overridable + 44 base pass-throughs (each returns `true` by default in Luau upstream `AstVisitor` base). The 70-slot `ReturnVisitor` (4 extra) carries function-boundary helpers.

**Namespace split:** `Compile::` (passes 2-8) run during compile proper (constant-folding, cost analysis, shape inference). `Compiler::` (passes 9-14) run during bytecode emit (function emission, register allocation, env resolution). This matches Luau 0.627 source layout.

### 1.5 CompileOptions struct — expected layout, NOT yet byte-cited

Luau 0.627 public `CompileOptions` struct (from `Luau/Compiler/include/Luau/Compiler.h`):
```c
struct CompileOptions {
    int optimizationLevel;      // offset 0x00, default 1
    int debugLevel;             // offset 0x04, default 1
    int typeInfoLevel;          // offset 0x08, default 0
    int coverageLevel;          // offset 0x0C, default 0
    const char* vectorLib;      // offset 0x10
    const char* vectorCtor;     // offset 0x18
    const char* vectorType;     // offset 0x20
    const char** mutableGlobals;// offset 0x28 (NULL-terminated array)
    const char** userdataTypes; // offset 0x30
    // Luau 0.624+: libraryWithKnownMembers hooks
    const char** librariesWithKnownMembers;       // offset 0x38
    LibraryMemberTypeCallback libraryMemberTypeCallback;       // offset 0x40
    LibraryMemberConstantCallback libraryMemberConstantCallback;// offset 0x48
    const char** disabledBuiltins;                             // offset 0x50
};
// sizeof = 0x58 bytes
```

Default-constructed CompileOptions byte image (all ints at defaults, all ptrs NULL):
```
01 00 00 00 01 00 00 00   // optimizationLevel=1, debugLevel=1
00 00 00 00 00 00 00 00   // typeInfoLevel=0, coverageLevel=0
00 00 00 00 00 00 00 00   // vectorLib
00 00 00 00 00 00 00 00   // vectorCtor
...
```
XOR-C4 encoded:
```
c5 c4 c4 c4 c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 ...
```
A disk scan for the 16-byte prefix `c5 c4 c4 c4 c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4` in `.rdata` would locate call-site options tables. **This probe is pending — not executed this fork due to REA session exhaustion.** Phase-D follow-up: `grep -c 'c5c4c4c4c5c4c4c4c4c4c4c4c4c4c4c4' Potassium.dll` (direct pefile scan).

Note: Roblox internal builds commonly override `optimizationLevel = 2` (aggressive) for shipped server scripts. If Potassium matches Roblox production, the prefix is instead:
```
02 00 00 00 01 00 00 00 ... → XOR-C4 → c6 c4 c4 c4 c5 c4 c4 c4 ...
```

## 2. What is NOT linked: byte-cited negatives

### 2.1 Luau VM — ALL ABSENT (F15 verdict)
- `RBXL` bytecode magic: **0 hits**
- `\x1BLuaQ` compiled magic: **0 hits**
- 256-entry opcode dispatch table in `.rdata`: **not present**
- `print`/`pcall`/`string`/`math`/`ipairs` builtin names plain OR XOR-C4: **0 hits** (except `print` as a decoded key for host-side globals lookup via FNV, not VM-internal)
- Luau's seeded string hash (seed=1 or runtime-random): **not present** — Potassium uses FNV-1a with upstream seed `0x811C9DC5` for API resolution, which is NOT Luau's `luaS_hash`.

### 2.2 Luau C API — ALL ABSENT (F35 verdict)
- 0 FNV-1a 32 OR 64 hashes (plain OR XOR-C4) of: `luaL_openlibs`, `luaopen_*` (13 stdlib entries), `lua_pcall`, `lua_resume`, `lua_yield`, `lua_newthread`, `lua_pushcfunction`, `lua_pushcclosure`, `lua_pushstring`, `lua_pushnumber`, `lua_tostring`, `lua_type`, `luaL_error`, `luaL_checkudata`, `luaL_loadbuffer`, `luaL_register`, `luaL_newstate`, `lua_newstate`, `lua_atpanic`, **`luau_load`, `luau_compile`, `Luau::compile`**
- Total queries across ~65 names × 2 hash widths × 2 XOR-encodings: **0 hits in `.text`+`.rdata`+`.data`**

**Consequence:** Potassium cannot be calling the Luau C API by name-resolution. It either:
- (a) calls host-SIDE Roblox-flavoured entries (`RBX::ScriptContext::loadScript` or similar) via FNV-1a of Roblox symbols — those names ARE in the XOR-C4 `.rdata` per F15 §6 but the specific host dispatch VA is unresolved per F282.
- (b) uses MBA-obfuscated indirect dispatch for the single host call needed to run bytecode.
- (c) copies the bytecode blob directly into a host proto buffer and resumes an existing coroutine without ever calling `luau_load` — an own-proto-inject path.

## 3. Compile pipeline shape — reconstructed from byte-cited anchors + Luau public source

Potassium's compile path **must** follow upstream `Luau::compile()` shape because all 84 class TDs + 15 visitor vtables are present. The sequence:

### Step A — entry: `std::string Luau::compile(source, options, parseOptions, encoder)`

Upstream signature:
```c++
std::string Luau::compile(
    const std::string& source,
    const CompileOptions& options = CompileOptions(),
    const ParseOptions& parseOptions = ParseOptions(),
    BytecodeEncoder* encoder = nullptr);
```

Function body:
```c++
BytecodeBuilder bcb(encoder);          // allocates vtable 0x180481A40
try {
    Parser::parse(...) -> ParseResult; // throws ParseError@Luau (TD 0x1804DF120) on syntax error
    compileOrThrow(bcb, root, options, names);  // throws CompileError@Luau (TD 0x1804DF148)
} catch (ParseError& e) {
    bcb.setDumpSource(source);
    return std::string(1, 0) + e.what();   // "\x00<err msg>" convention
} catch (CompileError& e) {
    return std::string(1, 0) + e.what();
}
return bcb.getBytecode();  // final std::string = bytecode blob
```

**Entry VA:** UNRESOLVED (REA timeout). Candidate finder — scan `.text` for the function that references BOTH the BytecodeBuilder vtable (0x180481A40) AND the ParseError TD (0x1804DF120). That function is `Luau::compile()`.

### Step B — parse pass (66 AstNode TDs)

`Parser::parse(source, names, allocator, ParseOptions)` emits an `AstStatBlock*` root using the 66 Ast* TDs F154 catalogued. Any syntax error throws `ParseError@Luau` carrying a `Luau::Location` + message. The throw site constructs the exception on the stack, copies into the catch frame.

AST classes byte-cited at F154 §1 (plain `.?AV...@Luau@@` names in `.data`):
- Root: `AstNode@Luau` TD `0x1804E1630`
- Statement bases: `AstStat@Luau` `0x1804E1938`, `AstStatBlock@Luau` `0x1804E1B98`
- Expression bases: `AstExpr@Luau` `0x1804E16B8`, `AstExprCall@Luau` `0x1804E1990`
- Type bases: `AstType@Luau` `0x1804E1228`, `AstTypeTable@Luau` `0x1804E1CB8`
- Error leaves: `AstStatError@Luau` `0x1804E14B8`, `AstExprError@Luau` `0x1804E1608`, `AstTypeError@Luau` `0x1804E1460`
- Luau 0.627+ marker: `AstStatDeclareExternType@Luau` `0x1804E1510` (pins Luau branch to ≥0.627)

### Step C — Compile:: analysis passes

Each `Compile::XxxVisitor` instantiates (vtables §1.4), runs `node->visit(visitor)` over the AstStatBlock root tree:

1. `ConstantVisitor` — fold literal expressions, track constant propagation
2. `TableMutationTracker` — track `foo.x = ...` mutations for later optimization
3. `CostVisitor` — compute per-function emit-cost for inliner decisions
4. `ShapeVisitor` — infer table shape for `BytecodeEncoder` hinting
5. `ValueVisitor` — value-use analysis for register pressure

All visitors throw `CompileError@Luau` on failure (e.g. too many local variables, too many constants).

### Step D — Compiler:: emit passes

Compiler:: namespace drives `BytecodeBuilder` byte emission:

6. `BuiltinVisitor` — resolve `math.sqrt` etc. to opcodes
7. `FenvVisitor` — detect `setfenv` usage; emit guards
8. `FunctionVisitor` — top-level function emission (walk `AstExprFunction`)
9. `UndefinedLocalVisitor` — detect undefined-local reads
10. `FindRegisterUseByLocal` — register allocation
11. `ClassVisitor` — Roblox-specific `AstStatClass`+`AstStatDeclareExternType` emit
12. `ConstUpvalueVisitor` — const-upvalue packing
13. `ReturnVisitor` (70-slot — extended) — return-path optimization

The `BuiltinVisitor` is where Roblox-specific builtin IDs (e.g. `LBF_VECTOR`, `LBF_ASSERT`) are resolved. `BytecodeEncoder@Luau` (TD 0x1804E8258) provides virtual hooks the emitter calls so a Roblox-flavoured encoder can remap opcodes before writing them out.

### Step E — output

`bcb.getBytecode()` returns `std::string` holding the final bytecode blob. First byte:
- `0x00` (NUL) = compile error, rest of string is the error message
- Luau bytecode version byte (`0x05` for Luau v5, `0x06` for v6) = success

## 4. Caller — UNRESOLVED (needs follow-up)

**No byte-cited caller found this session.** The caller of `Luau::compile()` is one of:

- **Candidate A:** Script-execution entry invoked from WebSocket receiver (F156 WrappedWS). Potassium's GUI sends user script text → WS → server-side handler → runtime calls `compile()` → sends bytecode out-of-band to host.
- **Candidate B:** `loadstring`-style C-closure inside Potassium's own binding into host L, taking a Luau-string arg, compiling, passing result to host `luau_load`.
- **Candidate C:** Direct spawn path invoked at `--spawn` arg handling (F265 spawn-helper). On loader injection, loader passes a Base64/XOR script payload via env var → runtime decodes → compiles → ships to host.

Without byte evidence this fork cannot adjudicate. REA xrefs on BytecodeBuilder vtable (0x180481A40), ParseError TD (0x1804DF120), or Luau::compile entry would fix Candidate A/B/C — all blocked by REA 10MB response budget timeout this session.

## 5. Output buffer location

`Luau::compile()` returns `std::string` by value. In MSVC x64 ABI, `std::string` is 32 B (`_Mypair._Myval2 = { Buf[16] | Ptr+Size+Capacity }`). The returned object sits on the caller's stack (rax-indirect out-param via hidden first-param pointer in MSVC x64 for non-trivial return).

So: **the compiled bytecode lives on the caller's stack** (short-string optimized if ≤15 bytes; heap-alloc'd under `operator new` otherwise). No module-global compile-output buffer is byte-cited. Phase C implication: our clone can mirror this — return `std::string` from `compile()`, let caller own the lifetime.

## 6. Dispatch to host — UNRESOLVED (F282 correction applies)

**F15 §5 wrongly identified FUN_180343ae0 as "preresume handler" / "task scheduler".** F282 overturned this:

> F282 §Plan §1 refutation: `0x1803423D0 / 0x18034C2DF / 0x18034C2E6` write `[rdi+0x6F8] / [rdi+0x6B8] / [rdi+0x6A8]` into a **`Curl_easy` protocol-state struct, NOT Luau global_State**. The handler context is libcurl SMTP/mbedTLS, and the base register resolves to a curl struct pointer.

F15 §5.3's "12-state scheduler at FUN_180343ae0" is actually a libcurl SMTP state machine (states 0-11 = SMTP_INIT, SMTP_SERVERGREET, SMTP_EHLO, SMTP_HELO, SMTP_AUTHCRAM, SMTP_MAIL, SMTP_RCPT, SMTP_DATA, SMTP_POSTDATA, SMTP_QUIT, SMTP_FINAL, SMTP_UPGRADETLS) — the status codes 0xDC=220 (service ready), 0xFA=250 (OK), 0x162=354 (continue data) are SMTP reply codes, not Luau.

This means Potassium's **actual cb-install or host-dispatch site is NOT visible at rest in any VA resolved by F-forks through F290.** Candidate explanations per F282 §Plan §1:
1. Indirect dispatch via vtable or function-pointer table (F252 testing)
2. MBA-obfuscated inlined (post-Hyperion-era obfuscation, F248)
3. SSE/AVX bulk copy (`movups`-style 16-byte stores into cb block at install time)
4. Different base register (post-prologue arithmetic yields gS+6A0 from some non-rdi input)

**For F205 scope specifically:** the handoff from `Luau::compile()`'s returned bytecode blob to the host VM is not static-RE-resolvable with current evidence. The compile output is a `std::string` on the caller's stack, but the sink that consumes that stack object and injects into host L is hidden.

## 7. Unresolved — explicit list

Items this fork could NOT byte-cite due to REA session budget + the F282 correction that invalidated F15's dispatch anchor:

1. **`Luau::compile()` entry VA** — the function that references BOTH BytecodeBuilder vtable `0x180481A40` AND ParseError TD `0x1804DF120`. Blocked by REA xrefs timeout.
2. **CompileOptions byte image in `.rdata`** — the default-constructed 0x58-byte struct is XOR-C4-encoded. Prefix `c5 c4 c4 c4 c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4` scan pending as a separate direct pefile pass.
3. **Caller of compile()** — who takes user script text and hands it to compile? Three candidates (§4) all unprovable this fork.
4. **Host-dispatch VA** — how does the `std::string` bytecode blob get into host L? Not at rest; see §6. F252/F261 forks still in-progress.
5. **BytecodeBuilder vtable slot targets** — my XOR-C4 decode of 0x180481A40 gave 6 identical slots at `0x180162f10`. Either stub-at-rest (unpacked on load) or XOR key is non-uniform here. Needs live-mem verification.

## 8. Phase C guidance

- **Potassium confirms CorvusExec can bundle Luau COMPILER for self-contained bytecode generation** — 84 TD class names + 15 visitor vtables + 1 BytecodeBuilder prove this is viable at rest when all `.rdata` is XOR-C4'd. If we link Luau compiler, encrypt `.data` TD range `0x1804DE000..0x1804F9000` with same key at post-link step.
- **Do NOT port Potassium's dispatch logic** — F282 established the obvious-looking `FUN_180343ae0` is libcurl, not Luau. The real dispatch is hidden. For CorvusExec Phase D cb-install, drive from first-principles against pinned `runtime.cpp` offsets (`cb.preresume = gS+0x6F8`), NOT by copying Potassium bytes.
- **Error-path convention matches Luau upstream** — leading NUL byte in bytecode output = compile error. Our `exec("--local x = ") → "\x00expected expression near `<eof>`"`. Replicate.
- **BytecodeEncoder subclass is required for Roblox-flavoured opcodes** — bare upstream Luau compile won't produce bytecode the host VM accepts. Potassium ships a `RobloxEncoder`-like subclass (F154 cross-ref). CorvusExec must either ship the same opcode-remap table or defer compilation to the host side entirely (iter9 cb-install style).

## 9. Byte-citation index — reads this session

- `read 64 B @ file 0x481A40` (BytecodeBuilder vtable at rest): all-identical XOR-C4-decoded qword `0x180162f10` — §1.1 anomaly.
- `read 32 B @ file 0x494660` (BytecodeBuilder COL at rest, XOR-C4): decode gives `sig=0 td_rva=0` — XOR-C4 key does NOT yield sensible COL fields at this offset. Confirms §1.1 note that the XOR schedule may be non-uniform or key isn't `0xC4` at this specific range (or the bytes aren't yet loaded/expanded).
- All other VAs cited this document are LOCATION anchors drawn from F77 / F154 / F15 / F35 / F282 — those forks did the byte reads originally.

## 10. Target cleanup

Binary opened in REA, reads exhausted provider budget. Binary not explicitly closed — persisting Ghidra session may serve a follow-up fork that targets the specific xref chain BytecodeBuilder vtable → Luau::compile entry → caller. REA response budget is the blocker; a `read_bytes` with explicit shorter `length` and targeted `xrefs` with filter may succeed on retry.

---

**Verdict:** Potassium links the full Luau 0.627+ compiler frontend at rest (parser + 15 visitors + BytecodeBuilder + BytecodeEncoder — all byte-cited in F77/F154). The compile ENTRY point and host DISPATCH sink are not yet byte-resolved — the entry is behind an REA xrefs timeout, and the dispatch is behind the F282 "libcurl-not-luau" correction + the open question of how a std::string bytecode blob reaches host L. CorvusExec Phase C can replicate the rest-posture (compiler linked, VM not linked) but must drive its own host dispatch from first-principles because Potassium's dispatch is not visible at rest.
