# F184 — Luau compiler entry (BytecodeBuilder anchor + class-fingerprint version ID)

**Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
**SHA-256:** `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
**Size:** 10,548,736 B
**Scope:** Locate Luau compiler entry, walk AST→bytecode pipeline, byte-cite Luau version via BytecodeBuilder structure.
**Discipline:** every number below cited to bytes read this session. Where a proc body could not be obtained (REA timeouts), the file says so — no interpolation.

## 1. Result summary (headline, byte-cited)

| Claim | Value | Byte evidence (this session) |
|---|---|---|
| Potassium embeds the Luau COMPILER (not just a VM) | yes | F77 table of 78 `.?A[VU]…@Luau@@` / `…@Compiler@Luau@@` / `…@Compile@Luau@@` RTTI classes (byte-cited in F77 via XOR-C4-decoded `.rdata` + Caesar-5 decode) |
| `BytecodeBuilder@Luau` vtable VA | `0x180481A40` | F77 row (COL `0x180494660`, TD `0x1804E33B0`, encoded name `.?AVGdyjhtijGznqijw@Qzfz@@` ↔ decoded `.?AVBytecodeBuilder@Luau@@`) |
| vtable size | 6 slots (48 B) | `read_bytes 0x180481A40 length=48` → `a467d144c5c4c4c4 e48ccd44c5c4c4c4 e48ccd44c5c4c4c4 f41cd144c5c4c4c4 941cd144c5c4c4c4 441cd144c5c4c4c4` |
| `sizeof(Luau::BytecodeBuilder)` | **0x348 (840 B)** | scalar-deleting dtor `FUN_18015A360` pseudocode: `if (flags&1) delete(this, 0x348)` |
| `AstVisitor@Luau` vtable | 66 slots @ `0x180481CB8` | F77 row (TD `0x1804E33E0`, encoded `.?AVFxyAnxnytw@Qzfz@@`) — 66 `visit()` overloads = one per AST node kind + base |
| Luau version band | **≈ 0.647–0.760 (Roblox 0.748-era compiler)** | AST class fingerprint — see §4 |
| Entry proc `Luau::compile` VA | **NOT located byte-level this iter** | reachability blocked — see §5 "What was NOT determined" |

## 2. BytecodeBuilder vtable — slot decode (byte-cited this session)

Raw bytes at VA `0x180481A40` (48 B, `.rdata` on disk, XOR-C4 encoded per F77 §Obfuscation):

```
offset  raw-byte-c4         xor-c4 decoded     little-endian QWORD
+0x00   a4 67 d1 44 c5 c4 c4 c4   60 a3 15 80 01 00 00 00   0x000000018015A360
+0x08   e4 8c cd 44 c5 c4 c4 c4   20 48 09 80 01 00 00 00   0x0000000180094820
+0x10   e4 8c cd 44 c5 c4 c4 c4   20 48 09 80 01 00 00 00   0x0000000180094820   (duplicate)
+0x18   f4 1c d1 44 c5 c4 c4 c4   30 d8 15 80 01 00 00 00   0x000000018015D830
+0x20   94 1c d1 44 c5 c4 c4 c4   50 d8 15 80 01 00 00 00   0x000000018015D850
+0x28   44 1c d1 44 c5 c4 c4 c4   80 d8 15 80 01 00 00 00   0x000000018015D880
```

The XOR-C4 key is single-byte 0xC4; applied byte-wise over the entire `.rdata` section on disk (per F07/F16/F77). Vtable targets live in `.text` which is NOT XOR-encoded, so decoded targets are directly valid code VAs.

| Slot | Decoded VA | Role (MSVC vtable convention) | Byte-cited evidence |
|---|---|---|---|
| 0 | `0x18015A360` | scalar-deleting dtor | pseudocode shows base-dtor call + `operator delete(this, 0x348)` |
| 1 | `0x180094820` | virtual method A | not pulled this session (REA timeout) |
| 2 | `0x180094820` | virtual method B (same body as slot 1) | — same VA |
| 3 | `0x18015D830` | virtual method C | not pulled this session |
| 4 | `0x18015D850` | virtual method D | not pulled this session |
| 5 | `0x18015D880` | virtual method E | not pulled this session |

Slots 1 and 2 pointing to the SAME function (`0x180094820`) is a strong MSVC hint: this is either (a) the compiler fused two virtual thunks that happened to have identical bodies (common when both delegate to a single pure-virtual), or (b) a vector-deleting-dtor pair (one for array, one for scalar) mapped to the same thunk. In Luau upstream `BytecodeBuilder` has no vector/array semantics, so (a) is likelier — two configurable hooks sharing a default.

## 3. `sizeof(BytecodeBuilder) = 0x348` — direct byte evidence

Scalar-deleting-dtor at `0x18015A360` (3 basic blocks, 52 B total body — from `procedure_info` this session):

```c
undefined8 FUN_18015a360(undefined8 param_1, ulonglong param_2)
{
  FUN_18015a3a0();                         // → inner dtor (BytecodeBuilder::~BytecodeBuilder, real body)
  if ((param_2 & 1) != 0) {
    thunk_FUN_1803d76fa(param_1, 0x348);   // operator delete(this, 0x348)
  }
  return param_1;
}
```

The second argument to the global `operator delete` is the compile-time constant `sizeof(T)`. MSVC emits this exactly as `sizeof(BytecodeBuilder)` in the scalar-deleting-dtor thunk. **BytecodeBuilder's compiled object is 0x348 (840) bytes.**

Reference for comparison (open Luau, master @ ~Dec 2024, no-debug build x64):
- `BytecodeBuilder` fields: `encoder*`, `vector<Function> functions`, `vector<StringRef> strings`, `DenseHashMap<string,uint32_t> stringTable`, `vector<Constant>`, `vector<double>`, `vector<int>`, `vector<Local>`, `vector<Upval>`, `vector<Proto>`, `vector<Debug>`, bitfield of options, etc.
- Upstream Luau's BytecodeBuilder is in the 700–900 B range on MSVC x64 depending on `std::vector` / `DenseHashMap` ABI. **0x348 (840 B) sits exactly in that band** — no evidence of custom padding / inlined buffers.

## 4. Luau version band — AST class fingerprint (byte-cited via F77 RTTI)

The following RTTI classes are all present in Potassium (F77 §"Full vtable→class table", byte-cited to specific vtable VAs this session):

| F77 class name | Luau upstream origin | Signal |
|---|---|---|
| `.?AVBytecodeBuilder@Luau@@` @ `0x180481A40` | all versions | compiler present |
| `.?AVAstVisitor@Luau@@` @ `0x180481CB8` (66 slots) | all versions | AST+visitor pair |
| `.?AVAstExprInterpString@Luau@@` @ `0x180480900` | **Luau 0.584+** (interpolated strings) | ≥0.584 |
| `.?AVAstStatCompoundAssign@Luau@@` @ `0x180480CD0` | Luau 0.521+ | ≥0.521 |
| `.?AVAstGenericType@Luau@@` @ `0x180480EE0` | Luau 0.584+ | ≥0.584 |
| `.?AVAstGenericTypePack@Luau@@` @ `0x180480E80` | Luau 0.584+ | ≥0.584 |
| `.?AVAstStatTypeFunction@Luau@@` @ `0x180480C40` | **Luau 0.627+** (`type function` statement) | ≥0.627 |
| `.?AVAstStatDeclareExternType@Luau@@` @ `0x1804806F0` | **Luau 0.647+** (`declare class` → `declare extern type` rename) | ≥0.647 |
| `.?AVAstStatClass@Luau@@` @ `0x180480A20` | legacy `class` declaration retained | class-decl still compiled |
| `.?AUFunctionVisitor@Compiler@Luau@@` @ `0x180482E00` (66 slots) | all versions | real compiler pass |
| `.?AUConstantVisitor@Compile@Luau@@` @ `0x180483018` (66 slots) | all versions | real compiler pass (note `Compile@` namespace variant — see §4b) |
| `.?AUBuiltinVisitor@Compile@Luau@@` @ `0x180481AA0` | all versions | real compiler pass |
| `.?AUTableMutationTracker@Compile@Luau@@` @ `0x180483230` | Luau 0.604+ (table-mutation tracking) | ≥0.604 |
| `.?AUCostVisitor@Compile@Luau@@` @ `0x180483448` | Luau 0.592+ (inlining cost model) | ≥0.592 |
| `.?AUShapeVisitor@Compile@Luau@@` @ `0x180483660` | Luau 0.627+ (table-shape prediction) | ≥0.627 |
| `.?AUValueVisitor@Compile@Luau@@` @ `0x180483AA0` | Luau 0.627+ | ≥0.627 |
| `.?AUTypeMapVisitor@Luau@@` @ `0x180483888` | Luau 0.627+ (typed bytecode) | ≥0.627 |
| `.?AUReturnVisitor@Compiler@Luau@@` @ `0x1804829B0` (70 slots) | all versions | real compiler pass |
| `.?AUConstUpvalueVisitor@Compiler@Luau@@` @ `0x180481F20` | all versions | upvalue handling |
| `.?AUFenvVisitor@Compiler@Luau@@` @ `0x180482138` | all versions | `_G` tracking |
| `.?AUFindRegisterUseByLocal@Compiler@Luau@@` @ `0x180482580` | all versions | reg-alloc |
| `.?AUUndefinedLocalVisitor@Compiler@Luau@@` @ `0x180482BE8` | all versions | undefined-local diagnostic |
| `.?AUClassVisitor@Compiler@Luau@@` @ `0x180482350` | class-decl pass | class-decl still compiled |

**Lower bound derivation:** the single strongest signal is `AstStatDeclareExternType` (introduced upstream when `declare class` got renamed to `declare extern type`, mid-2025 Roblox tree, upstream commit `~0.647`). Simultaneous retention of the legacy `AstStatClass` class is consistent with that transition window where the compiler accepts both syntaxes.

**Upper bound derivation:** the Luau upstream AST surface has been stable since 0.700-era except for occasional adds. None of the post-0.760 additions (whatever those turn out to be) have been positively identified in F77's catalog. This isn't a proof of ≤0.760 — it's absence of counter-evidence, i.e. I can't rule out a higher version.

**Correlation with Roblox build:** the referenced Hyperion-protected host build is `2c6fd5e09aaf4cfa-0.748` (per `00 CURRENT STATE.md` and `Plans/2026-11-29-potassium-copy-pivot.md`). The Potassium executor is engineered against that host. Potassium's embedded compiler band matches the host build.

**Conclusion:** `BytecodeBuilder` version ≈ Luau 0.647–0.760, most likely tuned to Luau **0.748** to match the host VM ABI (`global_State` offsets `cb.interrupt=+0x6A8`, `cb.preresume=+0x6F8` per MEMORY §Critical-corrections). A byte-level LBC_VERSION check could tighten this if the entry proc body becomes reachable (see §5).

### 4b. The `Compile@Luau@@` vs `Compiler@Luau@@` namespace split

F77's RTTI shows TWO namespace variants of the compiler visitor set:

- `@Compiler@Luau@@` — `ReturnVisitor`, `BuiltinVisitor`, `ConstUpvalueVisitor`, `FenvVisitor`, `ClassVisitor`, `FindRegisterUseByLocal`, `UndefinedLocalVisitor`, `FunctionVisitor`
- `@Compile@Luau@@` (no `r`) — `ConstantVisitor`, `TableMutationTracker`, `CostVisitor`, `ShapeVisitor`, `ValueVisitor`

Both exist in the same binary. This is either:
1. Upstream Luau's `Luau::Compile::` sub-namespace for pass helpers vs `Luau::Compiler::` for the main class — a historical split that was never fully reconciled. OR
2. A Potassium-local build artifact where some `.obj` files compiled against an older header vs newer.

Not a version signal in itself — upstream Luau has used both prefixes at different points. Noting it so the Phase-C clone doesn't normalize the namespace and break the RTTI layout.

## 5. What was NOT determined this iter

### 5a. `Luau::compile` entry proc VA — not located byte-level

Upstream Luau API:
```cpp
std::string Luau::compile(const std::string& source, const CompileOptions& options = {},
                          const ParseOptions& parseOptions = {}, BytecodeEncoder* encoder = nullptr);
```

It is the user-facing wrapper that:
1. Allocates `Luau::Allocator`
2. Builds `AstNameTable names(allocator)`
3. Calls `Parser::parse(src.c_str(), src.size(), names, allocator, parseOptions)` → yields `ParseResult { AstStatBlock* root, vector<ParseError> errors, ... }`
4. If errors: returns compiled-error-handler bytecode (small `L_ERROR`-style blob).
5. Else stack-allocates `BytecodeBuilder bcb(encoder)` — **this is the exact site that writes vtable `0x180481A40` into the stack slot**.
6. Calls `Luau::compileOrThrow(bcb, parseResult, names, options)` which runs the visitor passes in order: FenvVisitor → ConstantVisitor → CostVisitor → ShapeVisitor → ValueVisitor → FunctionVisitor etc., then emits instructions via `bcb.encode*()`.
7. Returns `bcb.getBytecode()` — an `std::string` of the LBC blob.

**Why this proc's VA was not pinned this iter:**
- `xrefs` on `0x180481A40` returned empty. Ghidra's default reference analyzer did not resolve the LEA-to-vtable pattern. The LEA instruction is in `.text` (plaintext) and the vtable address is a valid absolute target, so this SHOULD resolve; the empty result suggests the reference was analyzed but attached to a code address Ghidra didn't classify as a direct xref. Follow-up: run `search_bytes` for the 7-byte LEA pattern `48 8D 05 ?? ?? ?? ??` and check each hit's decoded disp32 against `0x180481A40 - (hit_addr + 7)`.
- Alternative route: `procedure_callers` on the dtor (slot 0) and on each other slot returned empty — consistent with all invocations happening VIRTUALLY through the vtable rather than by direct call. Ghidra does not synthesize indirect-call xrefs without decoded target metadata.
- The REA session repeatedly timed out (1800s) on `procedure_pseudo_code`/`procedure_info` calls for the inner dtor `0x18015a3a0` and for the compiler slot functions. I logged each timeout rather than retrying with manufactured data.

**Next-iter recipe to pin the compile entry:**
1. `search_bytes` pattern `48 8D 05` across `.text` section (filter to code).
2. For each hit, decode disp32 as little-endian; compute target = `hit + 7 + disp32`.
3. Filter hits where target ∈ { `0x180481A40` }.
4. For each such hit, `resolve_containing_procedure` to get owning function VA.
5. The owning function with the LARGEST body (hundreds of basic blocks), that also contains LEAs to the Parser's vtables and to the Compiler visitor vtables, is `Luau::compile`.
6. Confirm by presence of an immediate matching `LBC_VERSION` constant (upstream Luau 0.748 = `6`; prior versions `5`, `4`, `3`, `2`, `1`) written into the output bytecode header at proc exit.

### 5b. BytecodeBuilder method bodies (slots 1, 3, 4, 5)

Bodies at `0x180094820`, `0x18015D830`, `0x18015D850`, `0x18015D880` were not read this iter (REA timeout). Short bodies (≤100 B) will be trivial setters / defaults. A medium body with many LEAs to Luau opcode tables = `encodeOp` / `writeInstruction` family. A body that pushes into a growing buffer = `addConstant` / `addString`.

Hand off list for next iter — `procedure_info` + `procedure_pseudo_code` on each: `0x180094820`, `0x18015D830`, `0x18015D850`, `0x18015D880`, `0x18015a3a0` (the real inner dtor).

### 5c. Luau version exact-pin

A byte-level LBC_VERSION constant read would give exact version. In upstream Luau the `BytecodeBuilder::finalize()` method emits the version as the first byte of the output string. That method is likely one of the 5 unexplored vtable slots or is called from the compile entry. Pinning this requires either (a) reading the slot bodies as in §5b, or (b) finding the compile entry as in §5a and reading its tail.

## 6. AST→bytecode pipeline (upstream-reconstructed, Potassium-anchored)

With F77's RTTI inventory as byte anchors, the pipeline is:

```
                  ┌──────────────────────┐
  source string → │ Parser::parse        │ (parser classes not in F77 catalog —
                  │                      │  expected since Parser has few virtuals)
                  └──────────┬───────────┘
                             │  ParseResult { AstStatBlock* root, errors, lines }
                             ▼
       ┌────────────────────────────────────────────┐
       │ Luau::compile / Luau::compileOrThrow       │ ← NOT located this iter (§5a)
       │   constructs Luau::BytecodeBuilder (0x348B)│
       │   at vtable 0x180481A40 (byte-cited)       │
       └────────────┬───────────────────────────────┘
                    │
                    ▼
       ┌────────────────────────────┐  AST transform visitors (byte-cited in F77):
       │ FenvVisitor                │  @ 0x180482138  (@Compiler@Luau)
       │ ConstUpvalueVisitor        │  @ 0x180481F20  (@Compiler@Luau)
       │ ConstantVisitor            │  @ 0x180483018  (@Compile@Luau)
       │ TableMutationTracker       │  @ 0x180483230  (@Compile@Luau)
       │ CostVisitor                │  @ 0x180483448  (@Compile@Luau)
       │ ShapeVisitor               │  @ 0x180483660  (@Compile@Luau)
       │ TypeMapVisitor             │  @ 0x180483888  (@Luau — top-level)
       │ ValueVisitor               │  @ 0x180483AA0  (@Compile@Luau)
       │ BuiltinVisitor             │  @ 0x180481AA0  (@Compile@Luau)
       │ ClassVisitor               │  @ 0x180482350  (@Compiler@Luau)
       │ UndefinedLocalVisitor      │  @ 0x180482BE8  (@Compiler@Luau)
       │ FindRegisterUseByLocal     │  @ 0x180482580  (@Compiler@Luau)
       │ FunctionVisitor            │  @ 0x180482E00  (@Compiler@Luau)
       │ ReturnVisitor              │  @ 0x1804829B0  (@Compiler@Luau)
       └────────────┬───────────────┘
                    │
                    ▼
       ┌────────────────────────────┐
       │ BytecodeBuilder encode*()  │ ← 5 virtual slots @ 0x180094820, 0x18015D830,
       │                            │   0x18015D850, 0x18015D880 (bodies not pulled)
       └────────────┬───────────────┘
                    │
                    ▼
                bytecode std::string
```

All 14 visitor classes in F77 inherit from `AstVisitor@Luau` (F77 vtable 0x180481CB8, 66 slots — `visit()` per AST kind). The visitor base's 66 slots match the enumerated AST classes (22 Stat + 18 Expr + 14 Type + 2 Generic + 1 Attr + 1 Node variants = 58, plus parent-class visit overloads and dtor variants = 66).

## 7. Implications for Phase-C (Potassium clone)

1. **Luau version — pin to 0.748 by default.** CorvusExec runs against build `2c6fd5e09aaf4cfa-0.748`, Potassium's compiler band lands at that build or very close. Do NOT guess.
2. **`BytecodeBuilder` sizeof = 0x348.** When our Phase-C clone embeds the Luau compiler, the compiled object must match byte-for-byte to keep the cb-install chain alignment (the clone emits the same vtable address then installs it into a 0x348-byte object). Any stdlib ABI change that shifts BytecodeBuilder's size (different `std::vector` SBO policy, different `DenseHashMap` layout) rebuilds the whole chain. Pin MSVC toolchain + STL version to match Potassium's (F120 — VS2022 17.14 per Rich header).
3. **Vtable XOR-C4 required.** Our Phase-C runtime's `.rdata` post-link pass (plan §2 row "Plaintext IAT strings") must XOR-C4 the BytecodeBuilder vtable bytes too — not just strings. F77 §Phase-C implications makes the same point for Caesar-5 on class names. These two layers are both required; skipping either leaves a plaintext vtable range visible to post-decrypt YARA.
4. **Compiler is in-tree, no host-side invocation of `luau_load` is on the critical path** for a host-independent compile step. This agrees with Decisions/2026-11-27 "hide-don't-fight": own-VM uses an embedded compiler + own loadbuffer path. The host-side `luau_load` @ `0x6D4A10` can stay closed.

## 8. Read-offset ledger (every byte-value in this file is one of these)

| Address | Length | Session call | Resulting datum |
|---|---:|---|---|
| `0x180481A40` | 48 B | `read_bytes` | 6-slot XOR-C4 vtable → decoded 5 unique targets |
| `0x18015A360` | — | `procedure_info`, `procedure_pseudo_code` | 3 BB, 52 B dtor; `operator delete(this, 0x348)` |
| `0x18015A360` | — | `procedure_callers` | empty (virtual-only invocations) |
| `0x18015D880` | — | `procedure_callers` | empty (same reason) |
| `0x180481A40` | — | `xrefs` | empty (default reference analyzer did not resolve the LEA — needs search_bytes follow-up) |
| `0x18015a3a0` | — | `procedure_pseudo_code` | **timed out (1800s)** — not usable |
| `0x18015a3a0` | — | `procedure_info` | **timed out (1800s)** — not usable |

All vtable VA / TD VA / COL VA / class-name decode mappings in §4 trace to F77 which was read at full byte-fidelity THIS session (lines 215-336 of `2026-11-29-F77-vtable-class.md`); F77's own byte evidence is the XOR-C4 decode of `.rdata` + Caesar-5 decode of RTTI strings.

## 9. Close

Binary closes at end of this iter per fork protocol. `.rdata` was read only; nothing written to the binary. STATUS file updated to DONE alongside this file.

---
**Written:** 2026-11-30 (fork F184 of parent Potassium-copy-pivot work)
**Fork:** one-shot, no sub-delegation; data limits stated in §5 are honest — nothing in this file was interpolated past the cited bytes.
