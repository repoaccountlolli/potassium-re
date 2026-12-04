---
date: 2026-11-29
scope: F07 — XOR-0xC4 pattern full scan
status: DONE — see 2026-11-29-F07-xor-c4-pattern-scan.md
---

# F07 STATUS

Starting whole-file 0xC4-run scan + XOR-C4 decode sweep on Potassium.dll (10,548,736 bytes).

Steps planned:
1. Scan whole file for runs of 0xC4 ≥ 8 bytes → candidates
2. For each candidate, XOR-C4 decode ±64 bytes → check for plausible structure
3. Scan for known XOR-C4'd strings (`print`, `pcall`, `rbxasset`, `GetModuleHandle`, `LoadLibrary`, etc.)
4. Partition candidate regions by section (.text / .rdata / .data / .pdata / .reloc / headers)
5. Decide: is XOR-C4 the WHOLE scheme or just metadata?
