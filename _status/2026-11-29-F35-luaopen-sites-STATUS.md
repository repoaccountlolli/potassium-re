---
fork: F35
scope: luaL_openlibs / luaopen_* call sites in Potassium.dll
status: COMPLETE
---

**COMPLETE** — `2026-11-29-F35-luaopen-sites.md` written.

Headline: **0 hits** for `luaL_openlibs` + 12 `luaopen_*` + ~50-name Luau C API control group, across every encoding (FNV32/FNV64 × plain/XOR-C4 × .text/.rdata/.data) AND XOR-C4 decoded substring grep for `luaopen_`, `luaL_`, `lua_pcall`, `lua_resume`, etc.

Confirms F15: Potassium does not embed Luau, rides host L through cb-install triangle. Phase C needs zero Luau build dependency.
