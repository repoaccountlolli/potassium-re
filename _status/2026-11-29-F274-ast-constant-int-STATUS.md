---
date: 2026-11-29
scope: F274 fork-only Luau AST class deep dump
status: DONE
---

# STATUS: COMPLETE

Deliverable: `2026-11-29-F274-ast-constant-int.md`

- 5/5 fork-only classes located + sized + vftables decoded
- 5 upstream controls walked for calibration
- **Major cross-cutting discovery**: Potassium XOR-C4's the entire vftable on disk (COL + function ptrs) in addition to the Caesar+5 RTTI name obfuscation — two orthogonal layers
- All byte-cited to BUILD-A (10,548,736 B / e3a3338…). BUILD-B (10,582,016) noted as not walked here.
- Zero live binary opens via REA (REA saturated by 60+ parallel forks); analysis via direct Python against PE on disk + pefile-equivalent manual parse.
