---
date: 2026-11-29
scope: F298 Caesar+5 encoding scope rule — inferred from byte-cite across 4 RTTI clusters × 2 builds
status: DONE
---

# STATUS: DONE

See `2026-11-29-F298-caesar-rule.md` for full report.

**One-line verdict**: Caesar+5 encoding scope is **"everything except 6 CRT-mandated exception bases"**, with a dual type_info vtable scheme (16 TDs fully-encoded prefix+content, 463 TDs plain-prefix content-encoded).

**Key numbers (build A/B byte-cited this session)**:
- Build A: 479 TDs = 16 enc-prefix (vtable `0x180485b63`) + 463 plain-prefix (vtable `0x180435b78`)
- Build B: 478 TDs = 16 enc-prefix (vtable `0x18048cb43`) + 462 plain-prefix (vtable `0x18043cb58`)
- Both builds: **6 fully-plain TDs** (CRT mandates): `bad_alloc`, `exception`, `bad_cast`, `system_error`, `filesystem_error`, `bad_array_new_length` — all `@std@@` or `@filesystem@std@@`
- Dual-vtable VAs shift by exactly 0x6FE0 between builds (rebuild layout drift)

Python scripts in scratchpad: `f298_caesar_rule.py`, `f298_pass2.py`. No commits.
