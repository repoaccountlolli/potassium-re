---
fork: F12
status: complete
finished: 2026-11-29
output: 2026-11-29-F12-readable-procedure-inventory.md
---

# F12 done

Final numbers:
- REA list_procedures: 7,514 (sample size 200 → 100% default `FUN_<va>` names)
- PE .pdata RUNTIME_FUNCTION: 11,147 raw / 5,961 coalesced
- Top-1 largest (coalesced): 248,834 bytes @ `0x18001A840` — unpack/dispatcher hub
- Imports at rest: 0 (XOR-C4 obfuscated — matches posture §3)
- Exports: 0 (matches posture §3)
- 0 named procedures (no PDB, no exports, no demangled labels)
