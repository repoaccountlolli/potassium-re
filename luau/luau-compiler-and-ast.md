---
scope: Luau compiler frontend (Parser + 15 visitor passes + BytecodeBuilder/Encoder) + AST catalog + version pin
binary: Potassium.dll (sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
merges: F154 AST catalog, F184 BytecodeBuilder anchor, F185 bytecode decode, F186 source-to-bytecode pipeline, F187 visitor pattern walk, F205 compiler binding
---

# Luau compiler + AST

Potassium **statically links the Luau COMPILER but NOT the Luau VM**. 84 plain-RTTI AST classes + 15 visitor-pass vtables + BytecodeBuilder + BytecodeEncoder are visible at rest. All VM-side symbols (`luau_load`, `lua_pcall`, opcode tables, `OP_*`, `RBXL`/`\x1BLuaQ` magic) are absent at rest.

## 1. Headline

| Claim | Value | Evidence |
|---|---|---|
| Compiler linked at rest | yes (84 AST classes + 15 visitors + BytecodeBuilder) | F154 §1, F187 §2, F205 §1 |
| VM linked at rest | **no** (0 opcode table, 0 VM bytes, 0 `luau_*` FNV hashes) | F15 negative sweep, F35 FNV-1a 0-hit sweep |
| Luau version band | **0.670+**, most likely 0.700–0.760 | F185 §2.1 `AstStatDeclareExternType@Luau` floor |
| Luau branch | **Roblox fork** (not upstream) | F185 §2.1 `AstExprConstantInteger@Luau` |
| `BytecodeBuilder` sizeof | **0x348 (840 B)** | F184 §3 dtor `operator delete(this, 0x348)` |
| Opcode permutation | runtime-populated by `RobloxEncoder` subclass | F185 §2.3 TD at `0x1804E9830` + VM-ABI match |
| Entry `Luau::compile` VA | **not located at rest** — REA timeout | F184 §5a, F205 §7 |

## 2. AST catalog (84 Luau-namespace RTTI classes, F154)

All 84 are PLAIN `.?AV<name>@Luau@@` strings in `.data` (NOT Caesar-encoded). TypeDescriptor header at `name_VA − 0x10`. Two distinct `std::type_info` vfptrs: `0x180485b63` for exceptions, `0x180435b78` for AST (separate translation-unit emission by MSVC).

### 2.1 Exception types (2)
| name_VA | Class |
|---|---|
| `0x1804DF120` | `ParseError@Luau` |
| `0x1804DF148` | `CompileError@Luau` |

### 2.2 AST base + nodes (66 nodes, F154 §1 full table)

`AstNode@Luau` @ `0x1804E1630` is the root. Family prefixes:
- `AstStat*@Luau` — 22 statement nodes (If, While, For, ForIn, Repeat, Return, Break, Continue, Local, Assign, CompoundAssign, Function, LocalFunction, Block, Expr, TypeAlias, TypeFunction, Class, DeclareGlobal, DeclareFunction, DeclareExternType, Error)
- `AstExpr*@Luau` — 18 expression nodes (ConstantNumber, ConstantInteger, ConstantBool, ConstantNil, ConstantString, Local, Global, Varargs, Call, IndexName, IndexExpr, Function, Table, Unary, Binary, TypeAssertion, Group, InterpString, Instantiate, IfElse, Error)
- `AstType*@Luau` — 14 type nodes (Reference, Function, Table, Typeof, Union, Intersection, Singleton{Bool,String}, Optional, Group, Error, PackVariadic, PackGeneric, PackExplicit)
- Generic/attr (3): `AstGenericType`, `AstGenericTypePack`, `AstAttr`

### 2.3 Compiler/Compile visitors (13 subclasses + 1 base)
| name_VA | Class | Role |
|---|---|---|
| `0x1804E1DF0` | `AstVisitor@Luau` | base — 66 slots |
| `0x1804E1E18` | `BuiltinVisitor@Compile@Luau` | resolve `math.sqrt` → opcode |
| `0x1804E1E50` | `UndefinedLocalVisitor@Compiler@Luau` | undefined-local detect |
| `0x1804E1E90` | `FindRegisterUseByLocal@Compiler@Luau` | reg alloc |
| `0x1804E1ED0` | `FunctionVisitor@Compiler@Luau` | function emit |
| `0x1804E1F08` | `ClassVisitor@Compiler@Luau` | class-decl pass |
| `0x1804E1F40` | `FenvVisitor@Compiler@Luau` | `getfenv`/`setfenv` detect |
| `0x1804E1F70` | `ReturnVisitor@Compiler@Luau` | return-path opt (70 slots) |
| `0x1804E1FA8` | `ConstUpvalueVisitor@Compiler@Luau` | const-upvalue packing |
| `0x1804E20C0` | `ConstantVisitor@Compile@Luau` | constant fold |
| `0x1804E20F8` | `TableMutationTracker@Compile@Luau` | mutation track |
| `0x1804E2130` | `CostVisitor@Compile@Luau` | inliner cost model |
| `0x1804E2160` | `ShapeVisitor@Compile@Luau` | table-shape infer |
| `0x1804E2190` | `TypeMapVisitor@Luau` | type inference (heaviest) |
| `0x1804E21C0` | `ValueVisitor@Compile@Luau` | value prop |

Namespace split: `@Compiler@Luau` = `luau/Compiler/src/Compiler.cpp` upstream (bytecode-emission passes). `@Compile@Luau` = `luau/Compiler/src/Compile*.cpp` (analysis/optimization passes). `@Luau` plain = shared infra (AstVisitor base + TypeMapVisitor that lives in both compile and analyze TUs). Both prefixes coexist — upstream Luau has never fully consolidated them.

### 2.4 BytecodeBuilder + BytecodeEncoder (3)
| name_VA | Class |
|---|---|
| `0x1804E1DC0` | `BytecodeBuilder@Luau` (vtable `0x180481A40`, 6 slots) |
| `0x1804E9858` | `BytecodeEncoder@Luau` (abstract base, 1 virtual `encodeOp`) |
| `0x1804E9830` | **`RobloxEncoder`** (Potassium's BytecodeEncoder subclass — 40 B before BytecodeEncoder's TD, adjacent linker emission = direct base) |

## 3. BytecodeBuilder structural pin (F184)

### 3.1 Vtable at `0x180481A40` — 6 slots, 48 B, XOR-C4 encoded

```
offset  raw-byte-c4         xor-c4 decoded     VA
+0x00   a4 67 d1 44 c5 c4 c4 c4   60 a3 15 80 01 00 00 00   0x18015A360  dtor
+0x08   e4 8c cd 44 c5 c4 c4 c4   20 48 09 80 01 00 00 00   0x180094820  slot 1
+0x10   e4 8c cd 44 c5 c4 c4 c4   20 48 09 80 01 00 00 00   0x180094820  slot 2 (= 1, ICF-folded)
+0x18   f4 1c d1 44 c5 c4 c4 c4   30 d8 15 80 01 00 00 00   0x18015D830  slot 3
+0x20   94 1c d1 44 c5 c4 c4 c4   50 d8 15 80 01 00 00 00   0x18015D850  slot 4
+0x28   44 1c d1 44 c5 c4 c4 c4   80 d8 15 80 01 00 00 00   0x18015D880  slot 5
```

Reflects upstream Luau `BytecodeBuilder` virtual surface: dtor + ~5 encoder-customization hooks.

F205 §1.1 observed a different at-rest read showing all 6 slots identical — that read fell outside the `.rdata` XOR-C4 range (post-section-boundary pad bytes) and is not the vtable itself. F184's byte-exact 48-B read inside the live vtable is authoritative.

### 3.2 sizeof(BytecodeBuilder) = 0x348 (840 B)

Scalar-deleting dtor at `0x18015A360`:
```c
undefined8 FUN_18015a360(undefined8 param_1, ulonglong param_2) {
  FUN_18015a3a0();                         // inner dtor
  if ((param_2 & 1) != 0)
    thunk_FUN_1803d76fa(param_1, 0x348);   // operator delete(this, 0x348)
  return param_1;
}
```

The `0x348` passed to `operator delete` is compile-time `sizeof(BytecodeBuilder)`. 840 B sits in upstream Luau's 700–900 B band on MSVC x64 (no custom padding, no inlined buffers).

Phase C corollary: ABI-identical compile requires matching MSVC toolchain + STL version (VS2022 17.14 per Potassium's Rich header). Different `std::vector` SBO policy or `DenseHashMap` layout rebuilds the whole chain.

## 4. Visitor dispatch (F187)

### 4.1 Every visitor vtable has 66 slots (ReturnVisitor 70)

AstVisitor hierarchy has a single slot layout — subclasses override, never extend. 66 slots = ~22 overridable AST-kind `visit()` + ~44 base pass-throughs (each returns `true` by default).

| Visitor | Overrides / 66 | Overridden slots |
|---|---|---|
| `BuiltinVisitor@Compile` | 2 | `[0]`, `[51]` |
| `UndefinedLocalVisitor@Compiler` | 3 | `[0]`, `[48]`, `[54]` |
| `FunctionVisitor@Compiler` | 3 | `[0]`, `[22]`, `[48]` |
| `ClassVisitor@Compiler` | 3 | `[0]`, `[19]`, `[48]` |
| `FenvVisitor@Compiler` | 2 | `[0]`, `[53]` |
| `ReturnVisitor@Compiler` | 3 | `[0]`, `[32]`, `[61]` |
| `ConstUpvalueVisitor@Compiler` | 3 | `[0]`, `[48]`, `[54]` |
| `Visitor@resolveAssignConflicts` | 2 | `[0]`, `[54]` |
| **`CostVisitor@Compile`** | **13** | `[0]`, `[26..30]`, `[33..38]`, `[61]` |
| **`ShapeVisitor@Compile`** | **5** | `[0]`, `[25]`, `[27]`, `[29]`, `[30]` |
| **`TypeMapVisitor`** | **23** | `[0]`, `[24]`, `[28..30]`, `[35]`, `[37..38]`, `[42..46]`, `[48..51]`, `[54..58]`, `[60]` |
| **`ValueVisitor@Compile`** | **11** | `[0]`, `[24..27]`, `[30]`, `[37..38]`, `[43]`, `[48]`, `[54]` |

Scaffold vs heavy split: 1-3 overrides = scoped check; 5-23 overrides = real multi-node optimization pass. `TypeMapVisitor` is the heaviest.

### 4.2 AstVisitor base vtable @ `0x180481CB8` — 7 unique default-stub thunks

59 of 66 base slots point at one of 7 stubs. The 7 bodies (all in `.text`, not XOR-encoded):

```asm
0x180162EF0:  48 8b 01  48 ff a0 08 02 00 00    ; jmp [rax+0x208]  — vtbl[65] cascade
0x180162F00:  48 8b 01  48 ff a0 e8 01 00 00    ; jmp [rax+0x1E8]  — vtbl[61]
0x180162F10:  48 8b 01  48 ff a0 38 01 00 00    ; jmp [rax+0x138]  — vtbl[39]
0x180162F20:  32 c0 c3                            ; xor al,al; ret  — "return false" leaf
0x180162F30:  48 8b 01  48 ff a0 80 00 00 00    ; jmp [rax+0x80]   — vtbl[16]
0x180162F40:  48 8b 01  48 ff 60 20              ; jmp [rax+0x20]  — vtbl[4]
0x180162F50:  40 53 48 83 ec 20 48 8d 05 5b ed 31 00 48 8b d9  ; AstVisitor dtor (installs vtbl ptr)
```

Call shape `mov rax,[rcx]; jmp [rax+disp]` = tailcall through own vtable to a parent-class visit. Implements Luau's `virtual bool visit(AstExprXxx*) { return visit(static_cast<AstExpr*>(x)); }` upcast cascade.

### 4.3 ICF folding — `0x180162F20` ("return false") shared across visitors

Explicit override targets of this stub: `FunctionVisitor[22]`, `ReturnVisitor[61]`, `ConstUpvalueVisitor[48]`. Linker ICF (Identical Code Folding) collapsed all three "skip this subtree" patterns to one body.

## 5. Luau version pin (F184 §4 + F185 §2.1)

### 5.1 Lower bound: Luau 0.670+ (hard floor)

`AstStatDeclareExternType@Luau` (@ `0x1804E1510`) — Luau renamed `AstStatDeclareClass → AstStatDeclareExternType` in Oct 2025 (~0.670). Any binary with this class ≥ 0.670.

Other version markers:
| Class | Upstream intro | Bound |
|---|---|---|
| `AstStatDeclareExternType` | ~0.647–0.670 | **floor** |
| `AstStatTypeFunction` | 0.627 (user-defined type fns) | ≥0.627 |
| `ShapeVisitor@Compile` | 0.627 (table-shape predict) | ≥0.627 |
| `TypeMapVisitor` | 0.627 (typed bytecode) | ≥0.627 |
| `TableMutationTracker` | 0.604 | ≥0.604 |
| `CostVisitor` | 0.592 (inlining cost) | ≥0.592 |
| `AstGenericType` + `AstGenericTypePack` | 0.584+ (generic types) | ≥0.584 |
| `AstExprInterpString` | 0.582 (string interp) | ≥0.582 |

### 5.2 Upper bound: pinned to host Roblox `2c6fd5e09aaf4cfa-0.748`

Binary timestamp `0x6AF4F379` = 2026-11-11 (build date). Potassium engineered against host build `0.748` (per `00 CURRENT STATE.md`). Luau version most likely **0.700–0.760**, matching the host VM's ABI (`cb.interrupt=+0x6A8`, `cb.preresume=+0x6F8`).

### 5.3 Roblox fork, not upstream

`AstExprConstantInteger@Luau` is not upstream Luau — it's Roblox's integer-literal AST extension (Roblox tracks `number` and `integer` separately for perf). Potassium uses the Roblox-fork compiler.

### 5.4 `AstStatClass@Luau` co-present with `AstStatDeclareExternType`

Both class syntaxes supported — transition window where compiler accepts both.

### 5.5 Mixed `Compile@` / `Compiler@` namespaces

`@Compiler@Luau@@` — ReturnVisitor, BuiltinVisitor, ConstUpvalueVisitor, FenvVisitor, ClassVisitor, FindRegisterUseByLocal, UndefinedLocalVisitor, FunctionVisitor.
`@Compile@Luau@@` (no `r`) — ConstantVisitor, TableMutationTracker, CostVisitor, ShapeVisitor, ValueVisitor.
Not a version signal in itself; upstream uses both prefixes at different points. Phase-C clone must NOT normalize the namespace — breaks RTTI layout.

## 6. RTTI dispatch chain — mixed obfuscation (F154 + F187)

| Element | Encoding in Potassium |
|---|---|
| TypeDescriptor name `.?AV<name>@Luau@@` | **Plain ASCII** |
| TypeDescriptor header (type_info vfptr, spare) | Plain |
| RTTICompleteObjectLocator (COL) bytes | **XOR-C4** |
| Vtable slot pointers (even in `.rdata`) | **XOR-C4** |
| Vtable targets in `.text` | Plain (code never XOR'd) |

6 of 84 Luau classes have findable COLs via XOR-C4 RVA scan (`AstTypeError`, `AstExprFunction`, `AstStatAssign`, `AstStat`, `BuiltinVisitor@Compile`, `ShapeVisitor@Compile`). The remaining 78 emit TD names for `typeid`-compare dispatch but omit COLs — Luau internally never calls `dynamic_cast`, so this saves `.rdata` and makes `dynamic_cast` fail gracefully.

Sample COL decode (AstTypeError @ file 0x48E348, XOR-C4):
```
raw: c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 94 d0 8a c4 b4 35 8c c4 8c 35 8c c4 c4 c4 c4 c4 c4 c4 c4 c4
dec: 01 00 00 00 00 00 00 00 00 00 00 00 50 14 4e 00 70 f1 48 00 48 f1 48 00 00 00 00 00 00 00 00 00
  +0x00 signature=0x1 (COL64)
  +0x04 offset=0
  +0x08 cdOffset=0
  +0x0C td_rva=0x4E1450 → VA 0x1804E1450 = AstTypeError@Luau ✓
  +0x10 cd_rva=0x48F170 = ClassHierarchyDescriptor VA 0x18048F170
  +0x14 self_rva=0x48F148 (self-ref)
```

## 7. Source → bytecode pipeline (F186 + F205)

### 7.1 Public entry: `Luau::compile`

Upstream signature:
```cpp
std::string Luau::compile(
    const std::string& source,
    const CompileOptions& options = {},
    const ParseOptions& parseOptions = {},
    BytecodeEncoder* encoder = nullptr);
```

Body:
```cpp
BytecodeBuilder bcb(encoder);   // allocates vtable 0x180481A40, 840 B
try {
    Parser::parse(...) → ParseResult;      // throws ParseError@Luau on syntax err
    compileOrThrow(bcb, root, options, names);  // throws CompileError@Luau
} catch (ParseError& e) { return "\x00" + e.what(); }
catch (CompileError& e) { return "\x00" + e.what(); }
return bcb.getBytecode();   // std::string = bytecode blob
```

Error convention: leading NUL byte = compile error, rest is message. Success: first byte = Luau bytecode version (`LBC_VERSION_TARGET`, likely 6 for Luau 0.700+).

### 7.2 Entry VA — unresolved at rest

The function that references BOTH `BytecodeBuilder` vtable `0x180481A40` AND `ParseError` TD `0x1804DF120` IS `Luau::compile`. REA xrefs timed out this session. Reproduction recipe:

```
1. search_bytes pattern `48 8D 05` across .text (LEA rel32)
2. For each hit, decode disp32 LE, compute target = hit + 7 + disp32
3. Filter hits where target == 0x180481A40
4. For each such hit, resolve_containing_procedure → owner VA
5. Owner with largest body + ALSO referencing 0x1804DF120 = Luau::compile
```

### 7.3 Caller of `Luau::compile` — unresolved

Three candidates:
- (A) WebSocket receiver (F156 WrappedWS) — GUI sends script text → WS → compile → response
- (B) `loadstring`-style C-closure bound into host L
- (C) `--spawn` payload decoded from launcher arg env var

None byte-cited this session.

### 7.4 CompileOptions struct (Luau 0.627+, size 0x58 B)

```c
struct CompileOptions {
    int optimizationLevel;      // +0x00, default 1
    int debugLevel;             // +0x04, default 1
    int typeInfoLevel;          // +0x08, default 0
    int coverageLevel;          // +0x0C, default 0
    const char* vectorLib;      // +0x10
    const char* vectorCtor;     // +0x18
    const char* vectorType;     // +0x20
    const char** mutableGlobals;// +0x28
    const char** userdataTypes; // +0x30
    const char** librariesWithKnownMembers;      // +0x38 (Luau 0.624+)
    void* libraryMemberTypeCallback;             // +0x40
    void* libraryMemberConstantCallback;         // +0x48
    const char** disabledBuiltins;               // +0x50
};
```

Default-constructed XOR-C4 prefix = `c5 c4 c4 c4 c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 ...`. A scan in `.rdata` for this 16-B pattern locates call-site CompileOptions tables (deferred; pending direct pefile pass).

## 8. Bytecode format (F185)

### 8.1 Opcode table — NOT at rest

Byte-level search for `RobloxEncoder` TD RVA pattern `30 98 4E 00` across all 5,375,288 B of the image: **zero matches** (`search_bytes complete: true, next_cursor: null`). Zero COL references the RobloxEncoder TD. The vtable, `encodeOp` body, and 256-byte opcode permutation table live inside the loader-decrypted region, not disk.

Same negative for:
- `LBC_VERSION_TARGET` numeric constant — not readable at rest
- `LBC_TYPE_VERSION_TARGET` — not readable at rest
- Opcode mnemonics (`OP_NOP`, `OP_CALL`, etc.) — zero plaintext hits
- XOR-C4 fallback — zero hits for "bytecode" / "Luau" / "chunk version" / "getfenv" plaintexts XOR'd with 0xC4

Potassium's Luau grammar strings use neither plaintext nor the metadata-XOR-C4 key. They are behind the packer's second encryption layer.

### 8.2 Runtime opcode remap requirement

`RobloxEncoder` exists specifically because Roblox host VMs run a **permuted** opcode set — bytecode compiled externally and loaded via `luau_load` must match the host's current permutation or dispatch jumps to wrong opcodes. Potassium's encoder reads the host's dispatch table at runtime and populates its 256-byte remap table dynamically.

To byte-cite this table at runtime (Phase B capture, not RE at rest):
1. Attach rizin/windbg to live Potassium-injected RobloxPlayerBeta at t+10s (post-unpack, pre-first-script-run)
2. Dump decrypted `.m0text`-equivalent region
3. Resolve `RobloxEncoder::encodeOp` entry by RTTI scan of now-decrypted region
4. Read the 256-byte lookup table pointed to by the override

Mock-first → single live arm → `RE/<date>-potassium-opcode-remap-runtime.md`. Blocked currently by 48h Minidump gate.

## 9. VM-side absence (F15 + F35 negative sweep)

Potassium does NOT link the Luau VM:

| Signal | Plain | XOR-C4 | FNV-1a 32 | FNV-1a 64 |
|---|---|---|---|---|
| `RBXL` bytecode magic | 0 | 0 | — | — |
| `\x1BLuaQ` compiled magic | 0 | 0 | — | — |
| 256-entry opcode dispatch table | not present | — | — | — |
| `print` / `pcall` / `string` / `math` / `ipairs` builtin names | 0 | 0 | — | — |
| `luau_load` / `luau_compile` / `Luau::compile` | 0 | 0 | 0 | 0 |
| `lua_pcall` / `lua_resume` / `lua_yield` / `lua_newthread` | 0 | 0 | 0 | 0 |
| `lua_pushcfunction` / `lua_pushcclosure` / `lua_pushstring` / `lua_pushnumber` | 0 | 0 | 0 | 0 |
| `lua_tostring` / `lua_type` / `luaL_error` / `luaL_checkudata` / `luaL_loadbuffer` | 0 | 0 | 0 | 0 |
| `luaL_openlibs` / `luaopen_*` (13 stdlib entries) / `luaL_newstate` | 0 | 0 | 0 | 0 |
| `lua_newstate` / `lua_atpanic` / `luaL_register` | 0 | 0 | 0 | 0 |
| Luau seeded string hash seed=1 | not present | — | — | — |

Potassium's FNV-1a uses upstream seed `0x811C9DC5` (matches CRC/hash RE in F79), which is NOT Luau's `luaS_hash` seed — the seed is used to resolve host API names, not Luau internals.

**Consequence:** Potassium does not call the Luau C API. It must either:
- (a) call host-side Roblox-flavoured entries (`RBX::ScriptContext::loadScript` or similar) via FNV-1a of Roblox symbols, OR
- (b) use MBA-obfuscated indirect dispatch for the single host call, OR
- (c) copy the bytecode blob directly into a host proto buffer and resume an existing coroutine without calling `luau_load` — own-proto-inject path.

The exact dispatch sink is not static-RE-resolvable at rest (see `callback-slots-and-hooks.md` §3, §5 — the plan §1 "cb-install VAs" turned out to be libcurl/mbedTLS protocol-struct writes, not Luau).

## 10. Build-chain cross-check (/GS ON, MSVC 14.51)

Multiple visitor-override prologues start with `48 89 5c 24 ... 48 8b 05 XX XX XX XX 48 33 c4` — `mov rbx,[rsp+N]; mov rax,[rip+disp]; xor rax,rsp` — the MSVC `__security_check_cookie` entry sequence. Confirms /GS ON (sixth independent byte-cite after F13/F28/F52/F62/F71/F166/F179). Plan §2 "/GS-" claim retracted.

## 11. Phase-C implications

### 11.1 Compiler-embed is viable at rest when `.data` is XOR-C4'd

Potassium ships 84 plain-named TDs + 15 visitor vtables at rest and relies on post-link obfuscation (XOR-C4 covers RTTI name range `0x1804DE000..0x1804F9000`) to kill the plaintext fingerprint. CorvusExec can do the same: link Luau compiler, run post-link rewriter that XOR-C4's the RTTI name range + every vtable slot pointer + every COL.

### 11.2 Vtable obfuscation is mandatory

**Vtable slot pointers themselves are XOR-C4** in `.rdata`. Post-link pass must cover every indirection table — not just IMPORT descriptors / RTTI headers / strings.

Toolchain: either (a) custom build-time binary rewriter after `link.exe` + before PE signing, or (b) runtime decoding in DllMain. Potassium has no TLS and minimal entry, so (a) at rest is likely.

### 11.3 BytecodeEncoder subclass is required for Roblox-flavoured opcodes

Bare upstream Luau compile won't produce bytecode the host VM accepts. Option (A): ship an opcode-remap table populated at runtime from host's dispatch table. Option (B): defer compilation to the host side entirely (iter9 cb-install style). Current direction (Decisions/2026-11-27 hide-don't-fight) is (B).

### 11.4 Default-stub cascade is small — synthesizable

The AstVisitor base needs only 7 unique stubs to serve all 59 default slots. For a minimal runtime that wants to *appear* to implement the full AST hierarchy: synthesize 7 tiny stubs, point all 59 remaining slots at them. ~90 B of `.text`.

### 11.5 LBC_VERSION_TARGET default = 6, fall back to 5

For CorvusExec's bundled Luau: `LBC_VERSION_TARGET = 6` (current upstream, Oct 2025+). If host rejects with "invalid bytecode", downgrade to 5 and retry. Host-accept range is maintained by Roblox — see `luau_load` version check in host `.text`.

### 11.6 ABI-match is strict

MSVC toolchain + STL version must match Potassium's VS2022 17.14 to keep `BytecodeBuilder = 0x348 B`. Different STL layout rebuilds the chain.

## 12. Correction trail

| Plan § / prior fork | Original claim | Correction | By |
|---|---|---|---|
| F77 "78 AST classes Caesar-encoded" | 78, Caesar+5 encoded | **84 classes, plain ASCII in `.data`** — Caesar+5 only on 10 Potassium-own classes (ForceDefaultCursor, OnTeleport, etc.) | F154 §7 |
| F15 §5 "FUN_180343ae0 = preresume handler / 12-state scheduler" | Luau cb-install + scheduler | **libcurl SMTP state machine** (states 0-11 = SMTP_INIT..SMTP_FINAL; status codes 220/250/354 = SMTP reply codes) | F282 + confirmed in `callback-slots-and-hooks.md` §3.5 |
| Plan §2 "/GS-" | GS stack-cookie disabled | **GS ON** (`__security_check_cookie` prologue cited 6× independently) | F13/F28/F52/F62/F71/F166/F179/F187 |
| F205 §1.1 "all 6 vtable slots identical" | XOR-C4 schedule varies | **F184 §2 byte-exact 48-B read** shows 5 unique targets at 0x180481A40 — F205's read fell outside the live vtable | F184 §2 |

## 13. Source files (archived in `_sources/`)

- F154 Luau AST class catalog (17 KB)
- F184 BytecodeBuilder anchor + version pin (12 KB)
- F185 Luau bytecode decode (6 KB)
- F186 source → bytecode pipeline (5 KB)
- F187 AST visitor pattern walk (18 KB)
- F205 Luau compiler binding (15 KB)
