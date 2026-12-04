# F36 — lua_getglobal / lua_setglobal patterns — STATUS

**COMPLETE** 2026-11-29 fork F36.

TL;DR:
- 37 Luau C-API names (`lua_*`, `luaL_*`) have ZERO hits in Potassium.dll — plain, XOR-C4, UTF-16, FNV-1a 32, FNV-1a 64.
- Luau stdlib globals ARE in `.rdata` as XOR-C4 8-byte-aligned slots at `0x18047F520..0x18047F5B8`:
  - `string` @ `0x18047F528`, `vector` @ `0x18047F530`, `print` @ `0x18047F59C`, `lower` @ `0x18047F5A4`, `upper` @ `0x18047F5AC`
  - `type` @ `0x180481418` (different subtable), `table` @ `0x180481A20` (different subtable)
- `"print"` has EXACTLY ONE xref in `.text`: `lea r8, [rip+0x123C3A]` @ VA `0x18035B95B`, inside `FUN_18035B7B0` (858 bytes, .pdata entry 8534).
- Site is **Luau identifier dispatcher** (7-byte byte-compare loop, sets `byte [rbx+0x103]=1` on match), NOT `lua_getglobal(L, "print")`.
- Phase E recommendation: use strategy-2 `luau_load` bytecode path; do not try to byte-mimic Potassium's print dispatcher.

Deliverable: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F36-globals.md` (~280 lines).
