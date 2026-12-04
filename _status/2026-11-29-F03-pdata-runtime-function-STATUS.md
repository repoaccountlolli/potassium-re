DONE 2026-11-29

Fork F03 — .pdata RUNTIME_FUNCTION table enumeration.
Deliverable: 2026-11-29-F03-pdata-runtime-function.md (11,253 lines — one row per entry as directed).

Key findings:
- **11,147 RUNTIME_FUNCTION entries**, all targeting `.text` (RVA 0x1000-0x3EAC41).
- `.pdata` section: RVA 0x4FA000, VSize 0x20A84 = 133,764 bytes = 11,147 × 12 (clean).
- **0 prologue-stripped entries** — all function first-8-bytes are intact MSVC prologues at rest (`40 53 48 83 ec 20`, `40 57 48 83 ec 20`, `48 83 ec 28`...). Enigma did NOT strip prologue bytes.
- **Material: UNWIND_INFO bodies are XOR-0xC4 obfuscated** (same key as LoadConfig/TLS/Debug dirs). Every sampled unwind header decodes to Version=1 valid MSVC after XOR-C4. Phase-C post-link pass must XOR-C4 UNWIND_INFO bodies in addition to the 3 metadata dirs.
- Size distribution: min 1B, median 92B, max 248,834B (likely the Enigma dispatcher — 243KB function).
- Entry-level JSON dump at `2026-11-29-F03-entries.json` for aggregation.

No code changes, no commits.
