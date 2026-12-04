---
date: 2026-11-29
scope: F220
status: DONE-PARTIAL
---

# F220 — Luau sandbox escape primitives walk

**Status:** DONE-PARTIAL. REA session died mid-walk after parallel-request burst (provider_timeout → MCP response budget → 1800s idle). Deliverable shipped with what was reachable + explicit "unresolved" list for a follow-up fork.

**Deliverable:** `2026-11-29-F220-sandbox-escape.md`

**Key findings:**
1. **Invisibility re-confirmed** — `getfenv`/`getrawmetatable`/`hookfunction`/`newcclosure`/`getupvalue` and their Caesar-encoded variants ALL return 0 hits in Ghidra-defined string inventory. Matches F199's 180-pattern result.
2. **Dispatch model (two candidates):**
   - A: pure FNV-1a hash dispatch via `lua_rawseti(L, env, fnv1a(name))` + `lua_pushcclosure(L, FN, NULL, 0)` — plaintext never appears in binary
   - B: packed+XOR blob decrypted on DllMain to heap, published via `lua_setfield`, freed before scan window
3. **Phase F implication:** CorvusExec's archived runtime.cpp carried 84/86 UNC names as plain `const char*` — perfect YARA target. Phase C must adopt hashed dispatch from day one.

**Unresolved (needs REA restart + sequential walk):**
- Specific VAs for each lua_CFunction body
- `lua_pushcclosure` / `lua_setfield` / `lua_rawseti` call-site enumeration
- 8 Potassium-own UNC lambda functor `_Func_base` body VAs (via vtable Slot[0])

**Fork one-shot — stopping.**
