---
fork: F248
scope: MBA obfuscation scope walk on Potassium.dll .text
status: COMPLETE
date: 2026-11-30
---

**Verdict**: NO MBA obfuscation in Potassium.dll .text. F159's prose label corrected.

Max 64KB entropy 6.55 (vs Hyperion `.byfron` 6.77 per MEMORY #14). Zero imul+rot+xor triple-intersection anywhere. Two rolror clusters at 0x1802e1000 + 0x180391000 are CryptoPP SHA/AES rounds. Low-entropy zone 0x180001000..0x180091000 is F22's 240KB dispatcher hub + stack-string loaders.

Phase C: no MBA pass required, no SMT solver, no VM recovery. XOR-C4 `.rdata` + Caesar+5 RTTI + plain MSVC .text is sufficient to match Potassium's posture.

Full report: `2026-11-29-F248-mba-scope.md`.
