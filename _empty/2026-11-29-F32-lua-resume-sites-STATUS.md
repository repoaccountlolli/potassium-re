# F32 STATUS — DONE

Completed 2026-11-29. Deliverable at `2026-11-29-F32-lua-resume-sites.md`.

**Headline**: 0 call sites for `lua_resume` / `lua_newthread` across every encoding (FNV32 plain, FNV32 XOR-C4, FNV64 plain, XOR-C4 raw string, Ghidra string inventory). 10 queries, 10 zeros, byte-cited. Architectural: Potassium hooks INTO host's resume cycle via cb.preresume at gS+0x6F8; never initiates resume itself.
