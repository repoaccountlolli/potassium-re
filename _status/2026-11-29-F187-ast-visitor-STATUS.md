---
date: 2026-11-29
fork: F187
topic: Luau AST visitor pattern walk
status: COMPLETE
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
size: 10548736
---

# STATUS

COMPLETE. 13/13 Luau visitor vtables resolved. Override density mapped per visitor. Default-stub infrastructure (7 unique thunks in `AstVisitor` base) dumped. Deliverable: `2026-11-29-F187-ast-visitor.md`.

## Headline findings

1. **Vtable slots are XOR-C4'd** (Phase C must XOR-C4 its own vtable .rdata post-link — previously known only for IMPORT descriptors, OFT thunks, COL headers, LoadConfig/TLS/Debug/UNWIND dirs, strings, pointer tables).
2. **13 Luau visitor classes** present (not 1-2 as F71 hinted via ConstantVisitor alone). Compiler-side: 8 scaffold visitors (1-3 overrides, mostly dtor + default-return-true inherit). Compile-side: 4 heavy optimization passes (`CostVisitor` 13 ov, `TypeMapVisitor` 23 ov, `ValueVisitor` 11 ov, `ShapeVisitor` 5 ov).
3. **7 default-stub thunks** in `AstVisitor` base at `0x180162EF0..0x180162F50` — 6 are 10-byte `mov rax,[rcx]; jmp [rax+disp]` delegating thunks forming the Luau upcast cascade (concrete-type visit() defaults → parent-type visit()), plus one `xor al,al; ret` (return false) and one non-trivial body (root `visit(AstNode*)` returning true).
4. **Luau compiler fully embedded** — all four Compile/ passes (`CostVisitor`, `ShapeVisitor`, `TypeMapVisitor`, `ValueVisitor`) are present with real override bodies. Potassium ships the entire Luau compiler, not a thin loader.

## Open gaps (deferred)

- Per-slot deep decomp (16-32 bytes per override x 73 total overrides = 2.3KB of assembly) — token budget constraint, basic 16-byte prologues captured.
- Slot-index → AstStat/AstExpr subclass mapping not confirmed byte-for-byte. Inferred from override density clusters (slots 24-38 = AstExpr range; slots 48-61 = AstStat/AstType range). Needs Luau AST header cross-reference to finalize.
- Vtable size of base `AstVisitor` = **66 slots** (`[0]..[65]`), matching ~15 AstExpr + ~20 AstStat + ~10 AstType + dtor. No vtable exceeds this.

## Byte-cites summary

- All 13 TypeDescriptor VAs: F191 side-car JSON (4168 lines), name body Caesar+5 decoded.
- All 13 COL VAs + VTBL VAs: `.rdata` XOR-C4 decode (RVA byte-tuples cited inline in final).
- All 73 override targets + first 16 bytes: `.text` direct read via pefile.
- 7 default-stub bodies (0x180162EF0-0x180162F50): `.text` direct read.
