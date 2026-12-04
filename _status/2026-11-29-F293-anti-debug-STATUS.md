---
task: F293 anti-debug / anti-VM / anti-sandbox surface
status: IN PROGRESS
started: 2026-11-30
---

Sweeping both Potassium.dll + Potassium.exe for anti-debug/anti-VM/anti-sandbox primitives.

Steps:
1. Locate binaries (DLL + outer EXE) across both install paths.
2. String grep: plain + UTF-16 + XOR-C4 + Caesar+5 for canonical anti-debug API names + VM vendor strings.
3. FNV-1a hash grep: resolve-at-runtime API hashes.
4. Byte-pattern search: PEB field reads (`gs:[0x60]`/`fs:[0x30]`), RDTSC (`0F 31`), CPUID (`0F A2`), Dr0-Dr7 register reads.
5. Classify each hit: ACTIVE / PASSIVE / DEAD. Phase C recommendation.
