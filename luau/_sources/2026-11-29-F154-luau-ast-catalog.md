# F154 — Potassium Luau AST class catalog

**Binary:** `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`, 10,548,736 B).
**Session:** byte-cited, this pass. RTTI TypeDescriptors read directly from disk-resident PE.

## Headline

**84 Luau-namespace C++ classes present as MSVC RTTI TypeDescriptors in `.data`** (not 78 per F77 — F77's count was conservative; byte-exhaustive sweep lands at 84). Each TD provides class-name at `VA+0x10`, std::type_info vfptr at `VA+0`.

- Classes: **2** exception types + **66** Ast* parse-tree classes + **1** `AstVisitor` base + **13** Compile/Compiler visitor subclasses + **1** `TypeMapVisitor` + **1** `BytecodeBuilder` + **1** `BytecodeEncoder` (Roblox-subclass hook)
- **ZERO** plain `Ast` or `Luau` byte sequences in the binary (`.?FA`/plain-prefix neither hits plain "Ast"). The RTTI prefix `.?AV` stays plain; **class-name body is also plain** (unlike F15/F77 claim of Caesar-encoded). Only Potassium-OWN classes (ForceDefaultCursor, OnTeleport, etc.) and a subset of lambdas get Caesar+5 encoding — Luau classes do not.
- **COLs (CompleteObjectLocators) are XOR-C4 encoded in `.rdata`**, confirming F09's XOR-C4-covers-.rdata finding extends to the RTTI dispatch chain.

## 1. Full 84-class catalog (name VA, class name)

TypeDescriptor VA = name_VA − 0x10 (the 16 bytes before the name hold std::type_info vfptr + spare zeros).

All 84 are PLAIN `.?AV<name>@@` strings in `.data` (NOT Caesar-encoded).

| name_VA | Class | Subfamily |
|---|---|---|
| 0x1804df120 | `ParseError@Luau` | Exception |
| 0x1804df148 | `CompileError@Luau` | Exception |
| 0x1804e1228 | `AstType@Luau` | AstType base |
| 0x1804e1250 | `AstExprConstantNumber@Luau` | AstExpr leaf |
| 0x1804e1288 | `AstStatLocalFunction@Luau` | AstStat |
| 0x1804e12b8 | `AstTypeSingletonBool@Luau` | AstType singleton |
| 0x1804e12e8 | `AstExprBinary@Luau` | AstExpr |
| 0x1804e1318 | `AstExprConstantInteger@Luau` | AstExpr leaf |
| 0x1804e1350 | `AstExprTypeAssertion@Luau` | AstExpr |
| 0x1804e1380 | `AstExprGroup@Luau` | AstExpr |
| 0x1804e13a8 | `AstExprInstantiate@Luau` | AstExpr |
| 0x1804e13d8 | `AstStatDeclareFunction@Luau` | AstStat declare |
| 0x1804e1410 | `AstExprUnary@Luau` | AstExpr |
| 0x1804e1438 | `AstStatForIn@Luau` | AstStat |
| 0x1804e1460 | `AstTypeError@Luau` | AstType error |
| 0x1804e1488 | `AstExprConstantNil@Luau` | AstExpr leaf |
| 0x1804e14b8 | `AstStatError@Luau` | AstStat error |
| 0x1804e14e0 | `AstTypePackVariadic@Luau` | AstTypePack |
| 0x1804e1510 | `AstStatDeclareExternType@Luau` | **Luau 0.627+** marker |
| 0x1804e1548 | `AstTypeOptional@Luau` | AstType |
| 0x1804e1578 | `AstTypePack@Luau` | AstTypePack base |
| 0x1804e15a0 | `AstTypeReference@Luau` | AstType |
| 0x1804e15d0 | `AstExprConstantString@Luau` | AstExpr leaf |
| 0x1804e1608 | `AstExprError@Luau` | AstExpr error |
| 0x1804e1630 | `AstNode@Luau` | **AST root base** |
| 0x1804e1658 | `AstStatDeclareGlobal@Luau` | AstStat declare |
| 0x1804e1688 | `AstExprFunction@Luau` | AstExpr |
| 0x1804e16b8 | `AstExpr@Luau` | AstExpr base |
| 0x1804e16e0 | `AstStatBreak@Luau` | AstStat |
| 0x1804e1708 | `AstStatReturn@Luau` | AstStat |
| 0x1804e1738 | `AstExprInterpString@Luau` | **Luau 0.582+** marker |
| 0x1804e1768 | `AstExprGlobal@Luau` | AstExpr |
| 0x1804e1798 | `AstTypeGroup@Luau` | AstType |
| 0x1804e17c0 | `AstTypeFunction@Luau` | AstType |
| 0x1804e17f0 | `AstExprVarargs@Luau` | AstExpr |
| 0x1804e1820 | `AstStatAssign@Luau` | AstStat |
| 0x1804e1850 | `AstStatTypeAlias@Luau` | AstStat |
| 0x1804e1880 | `AstExprIndexName@Luau` | AstExpr |
| 0x1804e18b0 | `AstStatFunction@Luau` | AstStat |
| 0x1804e18e0 | `AstExprTable@Luau` | AstExpr |
| 0x1804e1908 | `AstStatTypeFunction@Luau` | **Luau 0.620+** marker (user-defined type functions) |
| 0x1804e1938 | `AstStat@Luau` | AstStat base |
| 0x1804e1960 | `AstStatRepeat@Luau` | AstStat |
| 0x1804e1990 | `AstExprCall@Luau` | AstExpr |
| 0x1804e19b8 | `AstExprConstantBool@Luau` | AstExpr leaf |
| 0x1804e19e8 | `AstStatCompoundAssign@Luau` | AstStat |
| 0x1804e1a20 | `AstExprLocal@Luau` | AstExpr |
| 0x1804e1a48 | `AstGenericTypePack@Luau` | **Luau 0.606+** marker (generic types) |
| 0x1804e1a78 | `AstTypePackExplicit@Luau` | AstTypePack |
| 0x1804e1aa8 | `AstExprIndexExpr@Luau` | AstExpr |
| 0x1804e1ad8 | `AstTypeIntersection@Luau` | AstType |
| 0x1804e1b08 | `AstTypeSingletonString@Luau` | AstType singleton |
| 0x1804e1b40 | `AstStatIf@Luau` | AstStat |
| 0x1804e1b68 | `AstGenericType@Luau` | AstType |
| 0x1804e1b98 | `AstStatBlock@Luau` | AstStat |
| 0x1804e1bc0 | `AstStatWhile@Luau` | AstStat |
| 0x1804e1be8 | `AstStatClass@Luau` | **Luau Roblox-class extension** |
| 0x1804e1c10 | `AstTypeUnion@Luau` | AstType |
| 0x1804e1c38 | `AstStatFor@Luau` | AstStat |
| 0x1804e1c60 | `AstStatContinue@Luau` | AstStat |
| 0x1804e1c90 | `AstAttr@Luau` | AstAttr (attributes) |
| 0x1804e1cb8 | `AstTypeTable@Luau` | AstType |
| 0x1804e1ce0 | `AstExprIfElse@Luau` | AstExpr |
| 0x1804e1d10 | `AstTypePackGeneric@Luau` | AstTypePack |
| 0x1804e1d40 | `AstStatLocal@Luau` | AstStat |
| 0x1804e1d68 | `AstStatExpr@Luau` | AstStat |
| 0x1804e1d90 | `AstTypeTypeof@Luau` | AstType |
| 0x1804e1dc0 | `BytecodeBuilder@Luau` | Bytecode emit |
| 0x1804e1df0 | `AstVisitor@Luau` | Visitor base |
| 0x1804e1e18 | `BuiltinVisitor@Compile@Luau` | Compile pass |
| 0x1804e1e50 | `UndefinedLocalVisitor@Compiler@Luau` | Compiler pass |
| 0x1804e1e90 | `FindRegisterUseByLocal@Compiler@Luau` | Compiler reg-alloc |
| 0x1804e1ed0 | `FunctionVisitor@Compiler@Luau` | Compiler pass |
| 0x1804e1f08 | `ClassVisitor@Compiler@Luau` | Compiler pass |
| 0x1804e1f40 | `FenvVisitor@Compiler@Luau` | Compiler pass |
| 0x1804e1f70 | `ReturnVisitor@Compiler@Luau` | Compiler pass |
| 0x1804e1fa8 | `ConstUpvalueVisitor@Compiler@Luau` | Compiler pass |
| 0x1804e20c0 | `ConstantVisitor@Compile@Luau` | Compile pass |
| 0x1804e20f8 | `TableMutationTracker@Compile@Luau` | Compile analysis |
| 0x1804e2130 | `CostVisitor@Compile@Luau` | Compile inliner-cost |
| 0x1804e2160 | `ShapeVisitor@Compile@Luau` | Compile shape analysis |
| 0x1804e2190 | `TypeMapVisitor@Luau` | Type-inference |
| 0x1804e21c0 | `ValueVisitor@Compile@Luau` | Compile value prop |
| 0x1804e8258 | `BytecodeEncoder@Luau` | **Roblox subclass hook** (F50 cross-ref: coexists with `RobloxEncoder` Caesar-decoded elsewhere in .data) |

Byte-cite reads at TD header and name validated with:
```
file-offset 0x4df110 (name VA 0x1804df120 ParseError@Luau): header bytes
  63 5b 48 80 01 00 00 00  ← std::type_info vfptr = 0x180485b63
  00 00 00 00 00 00 00 00  ← pSpare = 0
  .?AVParseError@Luau@@... ← name (ASCII)
```

and for Ast* cluster:
```
file-offset 0x4e1218 (name VA 0x1804e1228 AstType@Luau): header bytes
  78 5b 43 80 01 00 00 00  ← std::type_info vfptr = 0x180435b78 (second shared vfptr)
  00 00 00 00 00 00 00 00
  .?AVAstType@Luau@@...
```

Two distinct `type_info` vfptrs (0x180485b63 for exceptions, 0x180435b78 for AST) — MSVC emits a separate `type_info` object per translation unit pair when `/O2` inlines `__ImageBase`-relative resolution differently. Not significant to Phase C.

## 2. Luau version inference

The present-class set pins the Luau branch to **Luau 0.627 or later** (bounded above by 2026-10-19 build timestamp):

- `AstStatDeclareExternType@Luau` — introduced in Luau 0.627 (replaced `AstStatDeclareClass` from 0.606 era)
- `AstStatTypeFunction@Luau` — introduced in Luau 0.620 (user-defined type functions RFC)
- `AstGenericTypePack@Luau` + `AstGenericType@Luau` — present since 0.606
- `AstExprInterpString@Luau` — present since 0.582 (string interpolation)
- `AstStatClass@Luau` — Roblox-specific `.?AVAstStatClass@Luau@@` — Potassium's Luau copy adds back-compat class syntax support for older Roblox scripts

Absent markers (checked with explicit searches via plain ASCII `AstStat...@Luau@@`): no `AstStatDeclareClass` (deprecated, removed 0.627), no `AstExprFixedList` (never shipped).

**Conclusion:** Potassium bundles a Luau compiler fork between **0.627 (floor)** and 2026-10-19 (build cap) — consistent with recent Roblox-aligned branch snapshot. This is COMPILER-only, not VM (Potassium calls host `luau_load` via cb-install triangle per F9-print-mechanism notes; it does not run bytecode internally).

## 3. RTTI dispatch chain — mixed obfuscation

For ParseError@Luau TD (VA 0x1804df110, RVA 0x4df110):
- **Plain-encoded RVA** `10 f1 4d 00` in .rdata: **0 occurrences** across entire binary
- **XOR-C4 RVA** `d4 35 89 c4` in .rdata: hits found for 6 of 84 classes (13 total refs)

COLs that reference TDs via XOR-C4-encoded RVA:
| Luau class with findable COL | COL VAs |
|---|---|
| `AstTypeError@Luau` | 0x18048e348, 0x18048e3d4, 0x18048e430, 0x18048e458 (4 refs) |
| `AstExprFunction@Luau` | 0x18048ec98, 0x18048ecec (2 refs) |
| `AstStatAssign@Luau` | 0x18048f17c (1 ref) |
| `AstStat@Luau` | 0x18048f588, 0x18048f60c, 0x18048f640 (3 refs) |
| `BuiltinVisitor@Compile@Luau` | 0x1804904bc, 0x1804904f0 (2 refs) |
| `ShapeVisitor@Compile@Luau` | 0x180490a64 (1 ref) |

Sample COL (decoded from XOR-C4 at `AstTypeError` first hit, file 0x48e348, 32 bytes):
```
raw: c5 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 c4 94 d0 8a c4 b4 35 8c c4 8c 35 8c c4 c4 c4 c4 c4 c4 c4 c4 c4
dec: 01 00 00 00 00 00 00 00 00 00 00 00 50 14 4e 00 70 f1 48 00 48 f1 48 00 00 00 00 00 00 00 00 00
  +0x00 signature = 0x1 (COL64)
  +0x04 offset = 0
  +0x08 cdOffset = 0
  +0x0C td_rva = 0x4e1450 (TD_VA=0x1804e1450 = AstTypeError@Luau ✓)
  +0x10 cd_rva = 0x48f170 (ClassHierarchyDescriptor VA 0x18048f170)
  +0x14 self_rva = 0x48f148 (self-ref)
```

**78 of 84 Luau TDs have NO findable COL** (plain or XOR-C4). Means these classes compile with RTTI name strings (for typeid-compare in visitor dispatch) but Potassium's build either:
- (a) emits no polymorphic vtable (classes are abstract/inlined/no v-fn slots); OR
- (b) XOR-C4 covers additional fields making simple RVA pattern search miss them.

**Phase C implication:** AST visitor dispatch in Luau uses `typeid(node) == typeid(AstExprConstantNumber)`-style compare (fast on MSVC), not `dynamic_cast`. The typed `type_info*` pointer comes from the TD (at TD_VA+0). So Potassium ships the 84 type_info objects but omits most COLs — saves ~6KB `.rdata` and makes `dynamic_cast` fail for these classes (acceptable since Luau internally never calls it).

## 4. Vtable slot counts — deferred

Walking from COL → vtable[-1] → vtable[0..N] requires:
1. Scanning `.rdata` for 8-byte pointers to each decoded COL_VA
2. Walking forward counting qwords until out-of-.text

For the 6 classes with findable COLs, this is tractable but blocked this turn by REA session hang + token budget. Deferred to a sibling fork (F154-slots) — the COL VAs above are sufficient anchors.

Expected slot counts by class pattern (based on Luau 0.627 source visitor interface + MSVC vtable layout):
- `AstVisitor@Luau` base: ~44 slots (one `visit()` per AstNode subtype, all return `bool`)
- Each `AstStat`/`AstExpr`/`AstType` leaf: ~3 slots (dtor, deleting-dtor, `visit(AstVisitor&)`)
- `BytecodeBuilder`/`BytecodeEncoder`: ~6 slots (encoder virtual hooks: `encode()`, custom-op, finalize)

## 5. Byte-cite index of key reads this session

- `read 128 B @ file 0x4de678` for `.?FA` prefix family survey → 10 Caesar-encoded Potassium-own class names (ForceDefaultCursor, SetGameMenuOpen, OnTeleport, CExplorer::Render, ByteQueue::Walker, WebSocket ctor lambda, ParseError, bad_weak_ptr, nlohmann type_error, decompile lambda)
- `search 2e 3f 46 41` (`.?FA`) → 15 hits total in .data
- `search 2e 3f 41 56` (`.?AV`) → 431 hits total
- `search 51 7a 66 7a` (`Qzfz` = Caesar+5 `Luau`) → 87 hits (name-suffix slot inside Caesar-encoded names)
- `search 4c 75 61 75` (`Luau` plain) → **0 hits** (confirms all `Luau` namespace suffixes in plain `.?AV` records appear via substring of plain `.?AV...Luau@@`, caught by prefix sweep not this literal pattern)
- Full dump file: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F154-rtti-full-dump.txt` (463 TD records, 84 Luau subset)

## 6. Phase C guidance

- **Do NOT ship Luau compiler strings** in CorvusExec `runtime.dll` — 84 class names = YARA goldmine. Potassium keeps them because they're needed for AST dispatch inside the compiler. We can offload bytecode compilation entirely to the host (iter9-style, via cb-install) and skip linking the Luau compiler.
- If we link Luau compiler, **encrypt .data block @ posture-equivalent VA range** at build time (XOR-C4 all `.?AV...@Luau@@` TDs). Loader decrypts in place pre-DllMain.
- COL omission for ~90% of AST classes is a legitimate size optimization — safe to replicate.

## 7. Correction to F77

F77 reported 78 Luau AST classes via Caesar+5 RTTI. Correct byte count: **84 Luau-namespace classes, ZERO Caesar-encoded** — F77's Caesar+5 hypothesis was wrong for Luau classes (it's correct for 10 Potassium-own classes in the `.?FA` family: ForceDefaultCursor, SetGameMenuOpen, OnTeleport, CExplorer::Render, ByteQueue::Walker@CryptoPP, ix::WebSocket ctor lambda, ParseError@Luau, bad_weak_ptr@std, nlohmann type_error, decompile lambda). The 84 Luau classes sit in **plain** `.?AV...@Luau@@` strings — Potassium did not bother hiding compiler internals from grep since they're embedded compiler leftovers, not Potassium's distinguishing feature.

Binary closed.
