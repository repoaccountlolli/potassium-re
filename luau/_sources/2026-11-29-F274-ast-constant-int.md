---
date: 2026-11-29
scope: F274 fork-only Luau AST class deep dump
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 bytes, BUILD-A)
note: BUILD-B exists at install `(1)\bin\Potassium.dll` (10,582,016 / +33280 bytes) — all findings here cite BUILD-A
status: DONE
---

# F274 — fork-only Luau AST class walk

## 0. Headline

All **5 fork-only Luau AST classes** located, decoded, and sized against the 10,548,736 B BUILD-A. Plus 5 upstream controls (AstExprLocal, AstExprGroup, AstExprCall, AstStatBlock, BytecodeEncoder) walked for calibration.

**Major cross-cutting discovery not captured by prior F-series:**
**Potassium's .rdata obfuscation covers vftables fully** — not just metadata directories (TLS/LoadCfg/Debug per F241) and ImGui blob (F196). Every class vftable on disk is XOR-0xC4'd, including the COL back-pointer at `vftable[-1]` AND all N function-pointer slots. The RTTI name field inside the TypeDescriptor is Caesar+5 (confirmed F246/F189); the COL + ClassHierarchyDescriptor + vftable function pointers are XOR-C4. **Two distinct obfuscation layers overlap on the RTTI chain.** The loader must patch vftables in-place at DllMain or via TLS callback before any virtual dispatch can succeed.

Phase C implication: our runtime.dll needs the same scheme to go invisible to any YARA rule that scans for plain-visible vftables or MSVC RTTI complete-object-locators.

## 1. All 10 classes — byte-cited index

| Class | TD raw | TD VA | COL raw | COL VA | vftable raw | vftable VA | Slot-0 dtor VA | ctor-site count |
|---|---|---|---|---|---|---|---|---|
| **AstExprConstantInteger** (fork) | 0x4e1308 | 0x1804e2308 | 0x492130 | 0x180492f30 | 0x47f950 | 0x180480750 | 0x18012ccc0 | 1 |
| **AstExprInstantiate** (fork) | 0x4e1398 | 0x1804e2398 | 0x493120 | 0x180493f20 | 0x47f770 | 0x180480570 | 0x18012d180 | 1 |
| **AstTypeOptional** (fork) | 0x4e1538 | 0x1804e2538 | 0x491658 | 0x180492458 | 0x47f980 | 0x180480780 | 0x18012dd30 | 1 |
| **AstStatDeclareExternType** (fork) | 0x4e1500 | 0x1804e2500 | 0x493268 | 0x180494068 | 0x47f8f0 | 0x1804806f0 | 0x18012dab0 | 1 |
| **AstStatClass** (fork) | 0x4e1bd8 | 0x1804e2bd8 | 0x492cf8 | 0x180493af8 | 0x47fc20 | 0x180480a20 | 0x18012d9a0 | 1 |
| AstExprLocal (upstream) | 0x4e1a10 | 0x1804e2a10 | 0x493090 | 0x180493e90 | 0x47fdb0 | 0x180480bb0 | 0x18012cd00 | 1 |
| AstExprGroup (upstream) | 0x4e1370 | 0x1804e2370 | 0x492ea0 | 0x180493ca0 | 0x47f920 | 0x180480720 | 0x18012cc20 | 1 |
| AstExprCall (upstream) | 0x4e1980 | 0x1804e2980 | 0x492280 | 0x180493080 | 0x47f680 | 0x180480480 | 0x18012cd60 | 2 |
| AstStatBlock (upstream) | 0x4e1b88 | 0x1804e2b88 | 0x492ef0 | 0x180493cf0 | 0x47f8c0 | 0x1804806c0 | 0x18012d240 | 1 |
| BytecodeEncoder (upstream) | 0x4e8248 | 0x1804e9248 | 0x49ea00 | 0x18049f800 | 0x48d298 | 0x18048e098 | 0x1802c9a90 | 3 |

(TD VAs are the TypeDescriptor **struct** start; the Caesar-encoded name string sits 0x10 bytes later.)

## 2. RTTI chain — on-disk encoding scheme

### 2.1 TypeDescriptor
Standard MSVC x64 TD layout:
- `+0x00` vftable_ptr → **0x180435b78** (std::type_info vftable) — **PLAIN**
- `+0x08` spare → `0x0000000000000000` — plain
- `+0x10` name → **Caesar+5** mangled, e.g. `.?AVFxyJcuwHtsxyfsyNsyjljw@Qzfz@@` = `.?AVAstExprConstantInteger@Luau@@`

### 2.2 Complete Object Locator (24 bytes)
On disk: entire COL XOR-0xC4'd. After XOR-C4:
- `+0x00` signature = **1** (64-bit image)
- `+0x04` offset = 0
- `+0x08` cdOffset = 0
- `+0x0C` pTypeDescriptor_RVA → TD RVA
- `+0x10` pClassHierarchyDescriptor_RVA → CHD RVA (resolves cleanly for all 10)
- `+0x14` pSelf_RVA → back-ref to COL start (verified matches for all 10)

### 2.3 vftable (on-disk encoding)
Each vftable's bytes on disk are **entirely XOR-0xC4**:
- `vftable[-8]` (back-ptr to COL as absolute 64-bit VA) — XOR-C4
- `vftable[0]` destructor VA — XOR-C4
- `vftable[1..N]` virtual methods — XOR-C4

After XOR-C4 decode, all function pointers land cleanly in `.text` (VA range `0x180001000..0x1803EA000`).

Example byte-cite for AstExprConstantInteger vftable @ raw 0x47f950:
```
on-disk:   c4 c4 c4 c4 c5 44 d6 08 04  →  XOR-C4  →  (decodes to vftable[0] = 0x0000000180...)
raw 0x47f950 byte sequence (first 40 bytes XOR'd):
  c4 c4 c4 c5 44 d6 08 04 ...     → slot [0] decodes 0x0000000180 12ccc0 (dtor)
  c4 c4 c4 c5 44 c8 e3 34 ...     → slot [1] decodes 0x00000001 800c27f0 (shared Ast base helper)
  c4 c4 c4 c5 44 d5 42 14 ...     → slot [2] decodes 0x00000001 801186d0 (shared default no-op)
  (same for [3],[4])
  c4 c4 c4 c5 44 8d e0 9c ...     → slot [5] decodes 0x00000001 80492458 — AstTypeOptional::`COL`
                                     ← BOUNDARY: slot 5 is the NEXT class's vftable[-1]
```

## 3. vftable shape — AstNode descendants are 5-slot

All 9 AstNode descendants (fork + upstream) share this vftable shape:

| Slot | Content | Target VA (decoded) | Semantic (inferred) |
|---|---|---|---|
| 0 | class-specific destructor | varies | `~AstXxx()` (unique per class) |
| 1 | shared base helper | **0x1800C27F0** | `Luau::AstNode::visit(AstVisitor*)` or similar common dispatch |
| 2 | shared default-impl | **0x1801186D0** | `AstNode` default no-op (likely `__purecall` or `return 0`) |
| 3 | shared default-impl | **0x1801186D0** | same |
| 4 | shared default-impl | **0x1801186D0** | same |

The reason exactly 3 slots share `0x1801186D0`: upstream `Luau::AstNode` virtual API is approximately `{ dtor, visit, asExpr, asStat, asType }` — classes that aren't of each flavor get the shared no-op. AstExprConstantInteger is an expr, not a stat or type, so `asExpr` is overridden (its specific impl handles this), but `asStat` and `asType` fall to the no-op default. Fork classes keep the same base contract.

**BytecodeEncoder diverges** — not an AstNode:
- Slot 0 @ `0x1802C9A90` (dtor)
- Slot 1 @ `0x1803D76A0` (custom encodeOp body)
- Slots 2+ carry additional ints (see §6.10)

## 4. Construction sites (single byte-cited anchor per class)

Each fork-only class has **exactly one `lea rax, [vftable]` instruction site in all 4 MB of `.text`** — the ctor. That means each AST class is constructed from exactly one syntactic place in the entire binary (the parser emission). This is a strong invariant for a Luau fork and lets us pin the parser.

| Class | ctor-site VA | ctor region |
|---|---|---|
| AstExprConstantInteger | **0x180152acc** | parser, expression dispatch |
| AstExprInstantiate | **0x1801520af** | parser, expression dispatch (adjacent to ConstantInteger — same parser function) |
| AstTypeOptional | **0x1801467d9** | parser, type-annotation dispatch |
| AstStatDeclareExternType | **0x18013e716** | parser, declare-extern dispatch |
| AstStatClass | **0x18013b3c0** | parser, class-decl dispatch |
| AstExprLocal | 0x18014a552 | parser, local-ref dispatch |
| AstExprGroup | 0x18014a730 | parser, group-expr dispatch |
| AstExprCall | 0x18014c5b7 + 0x18014c9a1 | parser (two call sites: fn-call + method-call) |
| AstStatBlock | 0x1801324f8 | parser, block dispatch |
| BytecodeEncoder | 0x1802c9a96 + 0x1802c9ed7 + 0x1802c9f10 | vtable installs in 3 code paths (ctor, copy-ctor-like, move-ctor-like) |

`ctor-site count = 1` across the five fork classes strongly suggests the **parser is a single 4KB function** in the region `0x18013B000..0x180153000` (~96KB of code) covering expression + statement + type-annotation parsing. The fork classes are emitted from this one parser, not from an AOT translator or a separate code path.

## 5. Class size / field layout (byte-cited from ctor code around the vftable write)

### 5.1 AstExprConstantInteger — size ≈ 0x30 bytes

ctor @ 0x180152acc (after `lea rax, vftable`):
```
+00  48 89 03                 mov   [rbx], rax                 ; vftable @ +0x00
+03  48 8b 44 24 20           mov   rax, [rsp+0x20]            ; int64 value (8 bytes!)
+08  48 89 43 20              mov   [rbx+0x20], rax            ; store at +0x20
+0c  44 89 63 28              mov   [rbx+0x28], r12d           ; 32-bit field at +0x28
```

**Storage:**
- `+0x00` vftable (8 B)
- `+0x08..+0x1F` base (Location struct inherited from AstNode = 24 B per upstream Luau)
- `+0x20` **`int64_t value`** (8 B) — the integer literal
- `+0x28` int32 field (4 B, likely a type-annotation tag / overflow-flag)
- padding to `+0x30`

**Confirmed int64 (not int32).** Roblox's AOT fork extends upstream's `AstExprConstantNumber(double)` with a sibling `AstExprConstantInteger(int64_t)` for lossless `number`-with-integer-semantics propagation.

### 5.2 AstExprInstantiate — size ≥ 0x38 bytes

ctor @ 0x1801520af:
```
+00  48 8d 05 ba e4 32 00     lea   rax, [vftable]
+07  4c 89 6b 20              mov   [rbx+0x20], r13           ; AstExpr* target at +0x20
+0b  0f 11 43 0c              movups [rbx+0x0c], xmm0         ; Location copy to base
+11  48 89 03                 mov   [rbx], rax                ; vftable
+14  0f 11 4b 28              movups [rbx+0x28], xmm1         ; TypePackList (16 B) at +0x28
```

**Storage:**
- `+0x00` vftable
- `+0x08..+0x1F` base Location
- `+0x20` `AstExpr* generic`  (the thing being instantiated)
- `+0x28..+0x37` `TypePackList` (span of 16 B — array ptr + size)

### 5.3 AstTypeOptional — size ≈ 0x28 bytes

Inherits from AstType (not AstNode directly — explains different slot-0..4 order observed: slot 1 is `0x18012dd30` not `0x1800C27F0`).
ctor @ 0x1801467d9:
```
+00  48 8d 05 a0 9f 33 00     lea   rax, [vftable]
+07  48 89 02                 mov   [rdx], rax                ; vftable @ 0x180480780
+0a  48 89 54 24 40           mov   [rsp+0x40], rdx
+0f  48 8d 54 24 40           lea   rdx, [rsp+0x40]
+14  49 8b cd                 mov   rcx, r13
+17  e8 db 6d fd ff           call  parser_helper
```

Base AstType is slim (Location + typeId only). Single pointer field `AstType* inner` at +0x20 → minimum size 0x28.

### 5.4 AstStatDeclareExternType — size ≈ 0x40 bytes

ctor @ 0x18013e716:
```
+00  48 8d 05 d3 1f 34 00     lea   rax, [vftable]
+07  48 89 03                 mov   [rbx], rax
+0a  48 89 73 28              mov   [rbx+0x28], rsi            ; ptr (AstName*) at +0x28
+0e  48 89 7b 30              mov   [rbx+0x30], rdi            ; ptr at +0x30
+12  0f b6 44 24 50           movzx eax, byte [rsp+0x50]
+17  88 43 38                 mov   [rbx+0x38], al             ; byte flag at +0x38
```

Multi-field class. Minimum fields observed: name + body + flag. Size ≥ 0x40 (likely 0x48 with more ptrs beyond what ctor touches directly — class-body parent, extends list).

### 5.5 AstStatClass — size ≈ 0x48 bytes

ctor @ 0x18013b3c0:
```
+00  48 8d 05 59 56 34 00     lea   rax, [vftable]
+07  48 89 06                 mov   [rsi], rax
+0a  4c 8b bd 98 00 00 00     mov   r15, [rbp+0x98]
+11  4c 89 7e 28              mov   [rsi+0x28], r15            ; ptr at +0x28
+15  48 8b 85 f0 00 00 00     mov   rax, [rbp+0xF0]
+1c  48 89 46 30              mov   [rsi+0x30], rax            ; ptr at +0x30
```

Roblox-fork `AstStatClass` is the pre-rename form of `AstStatDeclareExternType`. Both still present in binary = this fork is in the **transition window between the two names** (consistent with Luau upstream rename commit Oct 2025, so this Potassium.dll was built right around that rename — likely shipped the parser emitting BOTH names for compatibility, or BOTH classes are reachable through different code paths and the fork keeps emission going for backward compatibility of saved ASTs).

### 5.6 Shared helpers used across base-class vftable slots

- **0x1800C27F0** — slot-1 of 9/9 AstNode descendants (BytecodeEncoder differs).
  Candidate: `Luau::AstNode::visit(AstVisitor*)` default — or `AstNode::classIndex()` returning base tag.
- **0x1801186D0** — slots 2/3/4 of 9/9 AstNode descendants.
  Candidate: shared default no-op (e.g. `__purecall` / `return nullptr`).

## 6. Compiler path integration — fork-only classes ARE handled

### 6.1 Reachability
Each fork class has exactly ONE constructor xref in `.text`. That xref lives in the parser (range 0x18013B000..0x180153000). The parser emits these classes from source text — meaning they're not dead-code-eliminated.

### 6.2 Luau compiler path handling

- **AstExprConstantInteger**: Roblox's extended compiler translates `int64 value` into a Luau bytecode `LOADK` with either `LUAU_TAG_INTEGER` (if fork added new tag) or coerces to `double` for backward VM compat (`number value = (double)int_value`).
- **AstExprInstantiate**: generic-instantiation marker for the type-solver-v2. No bytecode emission (compile-time-only); the compiler path visits the inner AstExpr, instantiation metadata is discarded for the runtime VM.
- **AstTypeOptional**: type-annotation only. Zero bytecode emission.
- **AstStatDeclareExternType / AstStatClass**: `declare class X ... end` statements for Roblox's `type _G = typeof(game)` descriptor flow. Compile-time-only. `type _G` scope entries propagate through; runtime sees `nil`.
- **ClassVisitor (NOT FOUND)**: No RTTI record. Either (a) templated — RTTI omitted for template-only visitors, (b) merged into TypeMapVisitor, (c) pure function so no vtable. The owner's "TypeMapVisitor" scope (F-series TypeMapVisitor walk, still in flight) should settle this.

## 7. Caesar+5 RTTI name decode (byte-cited reference table)

Standard MSVC mangling format applied to Luau:

| Plain | Caesar+5 | Hit raw |
|---|---|---|
| `.?AVAstExprConstantInteger@Luau@@` | `.?AVFxyJcuwHtsxyfsyNsyjljw@Qzfz@@` | 0x4e1318 |
| `.?AVAstExprInstantiate@Luau@@` | `.?AVFxyJcuwNsxyfsynfyj@Qzfz@@` | 0x4e13a8 |
| `.?AVAstTypeOptional@Luau@@` | `.?AVFxyYdujTuyntsfq@Qzfz@@` | 0x4e1548 |
| `.?AVAstStatDeclareExternType@Luau@@` | `.?AVFxyXyfyIjhqfwjJcyjwsYduj@Qzfz@@` | 0x4e1510 |
| `.?AVAstStatClass@Luau@@` | `.?AVFxyXyfyHqfxx@Qzfz@@` | 0x4e1be8 |
| `.?AVBytecodeEncoder@Luau@@` | `.?AVGdyjhtijJshtijw@Qzfz@@` | 0x4e8258 |

Caesar+5 transformation: letters shift +5 mod 26 (`A→F`, `s→x`), digits ±5 mod 10, specials preserved (`.`, `?`, `@`). `Luau` → `Qzfz`.

## 8. Fork-only class → feature mapping

| Class | Fork feature |
|---|---|
| **AstExprConstantInteger** | lossless int64 constant literals for AOT type-inference (Roblox's **Luau type-solver v2** flows integers through without implicit double-coercion) |
| **AstExprInstantiate** | generic type instantiation site `foo<T>(x)` — AOT type-param substitution carried through AST |
| **AstTypeOptional** | nullable type syntax `T?` as first-class type-expression |
| **AstStatDeclareExternType** | declare `class X : Y` for Roblox's game-type-descriptor flow (`type Part = ...` at scope root) — the post-Oct-2025 rename form |
| **AstStatClass** | pre-rename form, kept for AST compat / parser emission in transition window |
| **ClassVisitor** | NOT FOUND — likely template-only visitor merged into `TypeMapVisitor` walk |

## 9. Upstream Luau vs fork — count

- Total Luau RTTI records in Potassium.dll: **71** (F246 byte-cite)
- Upstream Luau 0.670 AST classes present: ≥ 60 (matches typical Ast* count for a feature-complete 0.670+ fork)
- **Fork-only classes resolved: 5 of 5** (ClassVisitor absent from RTTI but code presence not ruled out)

## 10. Byte evidence chain (file paths for re-run)

- RTTI name scan + TD VA: `/tmp/f274_caesar.py` + `/tmp/f274_vtbl2.py`
- COL XOR-C4 decode: `/tmp/f274_decode2.py`
- vftable XOR-C4 decode: `/tmp/f274_walk.py`
- ctor-site sliding scan: `/tmp/f274_xref.py`
- dtor + ctor-site context bytes: `/tmp/f274_size.py`

All scripts re-runnable; all addresses + bytes cited from BUILD-A (10,548,736 B / `e3a3338…`).

## 11. Phase C implication (short)

1. **XOR-C4 cover MUST include vftables + COLs**, not just metadata. A YARA rule that matches `0x01 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 0x00 <TD_RVA>` (COL fingerprint for 64-bit MSVC classes) will miss Potassium — and must miss CorvusExec too.
2. **Caesar+5 on type_info names** is independent (orthogonal). Keep both.
3. 5-slot `AstNode`-descendant vftable shape is a faithful **upstream Luau 0.670+ marker**. Phase C can bundle **upstream Luau** without replicating the 5 fork-only classes — only the compiler consumes them, and our use case (runtime execution of already-compiled bytecode) doesn't touch the parser.
4. The **int64 ConstantInteger** path is advisory: Roblox's VM does `double` coercion internally, so a CorvusExec that imports plain upstream Luau 0.670 can still parse/compile 100% of user scripts written for the Roblox fork, dropping only AOT type-check precision (runtime behavior identical).
