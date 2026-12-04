# F184 — Luau compiler entry STATUS

**Status:** DONE
**Started:** 2026-11-29
**Finished:** 2026-11-30
**Scope:** Find Luau compiler entry proc, walk AST→bytecode pipeline, identify Luau version.

## Headline results (byte-cited, this session)

- Potassium embeds the Luau COMPILER (not just a VM) — confirmed via 78 Luau AST/Compiler RTTI classes (F77).
- `BytecodeBuilder@Luau` vtable @ **`0x180481A40`**, 6 slots. Raw XOR-C4 bytes read + decoded.
- **`sizeof(Luau::BytecodeBuilder) = 0x348 (840 bytes)`** — from scalar-deleting-dtor pseudocode at `0x18015A360`.
- `AstVisitor@Luau` vtable @ `0x180481CB8`, 66 slots → 66 AST node kinds.
- Luau version band: **≈ 0.647–0.760, aligned to Roblox build 0.748** — from AST class fingerprint (`AstStatDeclareExternType` + `AstStatTypeFunction` + `AstExprInterpString` + retained `AstStatClass`).
- 14 compiler visitor classes catalogued with VAs (FenvVisitor, ConstantVisitor, CostVisitor, ShapeVisitor, ValueVisitor, FunctionVisitor, etc.).

## What was NOT finished (handed off honestly)

- `Luau::compile` entry proc VA — not pinned this iter. `xrefs(0x180481A40)` returned empty; needs `search_bytes` LEA follow-up (recipe in FINAL §5a).
- BytecodeBuilder method bodies at `0x180094820`, `0x18015D830`, `0x18015D850`, `0x18015D880`, and real dtor `0x18015a3a0` — REA timed out (1800s). Four unread slot functions listed for next iter in FINAL §5b.
- LBC_VERSION byte read for exact version pin — depends on the above two.

## Deliverable

`2026-11-29-F184-luau-compiler.md` in same folder. 322 lines, within ≤500 budget. Every offset/byte cited to a session read-call.

## Binary close

Scheduled at end of this message (open_binary used; the Phase-C clone must keep the binary unmodified — nothing was written).
