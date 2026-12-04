---
status: DONE
date: 2026-11-29
---

F303 — adjudicate Decompiler.exe luau-lifter vs MoonScript.

**Verdict**: F225 correct, F244 mis-attributed.

- Decompiler.exe (2,788,352 B, SHA256 `EB9CDC23…`, identical across both builds) = Rust **luau-lifter** + cpp-httplib POST /decompile. Zero MoonScript content (plain ASCII + XOR-0xC4 + UTF-16LE all zero).
- 15 `luau-lifter\src` path leaks, full `LOP_*` opcode table embedded, cargo deps `petgraph`/`indexmap`/`fixedbitset`/`rayon-core` visible, build-host `C:\Users\Admin\.cargo\...` leak.
- 101 `httplib` RTTI hits + `--cpp-httplib-multipart-data-` + single `/decompile` route.
- MoonScript strings (`MoonScript engine failed to initialize` + 114×`moonscript` + 2×`compile_moonscript` + 4×`.moon`) live in **outer Potassium.exe (28.5MB Tauri)**, not Decompiler.exe. F244 mis-ascribed.

**Side note**: build A `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\` has no outer Potassium.exe — only DLL + Decompiler + 3 user-folder shortcuts. Build B `(1)\` has the full Tauri launcher outer.

Phase C: skip Decompiler.exe sidecar for MVP (cargo add luau-lifter later if wanted); skip MoonScript entirely (not sUNC-mandatory).

Final: `2026-11-29-F303-decompiler-adj.md`.
