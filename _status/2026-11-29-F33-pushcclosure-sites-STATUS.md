# F33 — lua_pushcclosure sites — DONE

Completed 2026-11-29. Deliverable: `2026-11-29-F33-pushcclosure-sites.md`.

**Verdict**: Luau C-fn registration in Potassium is **NOT** via FNV-1a or xxHash32 of standard Luau API names. All 35 candidate API hashes returned 0/0 (plain/XOR-C4).

**Luau C-fn surface found**: 
- **16 vtable-style tables × 66 or 70 entries = 916 Luau C-fn entries** (Instance class method/constructor dispatch tables) — all end at common fallback `0x018011D9C0` (`mov al,1; ret`).
- **6 library-style tables × 5-8 entries = 41 entries** (small stdlib packs).
- **Total ≈ 957 Luau C-fns**, all registered via **vtable-install pattern** (`lea rax, [table]; mov [rcx], rax; ret`), **NOT** `lua_pushcclosure`-by-name.

**sUNC globals (getgenv, writefile, hookfunction …) NOT in any pointer table found this fork.** Registration likely happens in loader.exe, not runtime.dll. Consistent with F11 (IAT resolver external) + F14 (zero sUNC vocabulary) + F13 (4.4% static reach).

**Phase C implication**: ship ~85 sUNC C-fn bodies in runtime.dll, expose their VAs in a small .rdata pointer table (XOR-C4'd, like Potassium). Loader walks table + calls host `luaL_register` / `lua_pushcclosure` with these addrs. Instance class vtables (916 methods) OUT OF SCOPE for sUNC clone.

Follow-up forks flagged: F34 (sUNC primitive fn-ptr table), F35 (loader.exe init RE), F36 (__index metamethod signature scan).
