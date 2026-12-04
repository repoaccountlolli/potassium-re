---
date: 2026-11-29
fork: F186
status: COMPLETE
---

F186 complete. Deliverable at `2026-11-29-F186-source-to-bytecode.md`.

**Headline:** Luau linked (byte-cite: `Luau::CompileError` RTTI @ `0x1804e0748`). Compile in Potassium's own embedded Luau compiler, EXECUTE in HOST's Luau VM via cb.preresume@gS+0x6F8 (real site TBD by F143). Classic executor pattern.

**Blind spot:** Only CompileError has RTTI emitted — Compiler/Parser/Lexer/BytecodeBuilder/AstNode use direct calls + unique_ptr, no throws/typeid, so RTTI-elided. This REDUCES posture visibility (1 Luau RTTI entry total). F77's "78 Luau AST classes" claim needs re-verification — this session's `Qzfz@@` search found only 1 hit.

**Gaps:** Luau::compile entry VA, bytecode version (3/4/5/6), loadstring UNC entry — all require F143's cb-install anchor first.

Binary closed. No commits.
