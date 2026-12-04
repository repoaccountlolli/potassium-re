# F39 STATUS — Luau error / luaD_throw / xpcall paths

STARTED 2026-11-29 (fork F39)

Steps:
1. Open Potassium.dll in REA
2. Search .rdata for XOR-0xC4'd error strings ("attempt to", "bad argument", "invalid value", "stack overflow", "'%s'", etc.)
3. Search .rdata for XOR-0xC4'd Luau error-API vocab (`error`, `xpcall`, `pcall`, `assert`, `luaL_error`)
4. FNV-1a 32-bit hashes of error names (seed 0x811C9DC5, prime 0x01000193) — scan .text for immediates
5. Identify error-propagation entry point (luaD_throw equivalent = _CxxThrowException / RaiseException / siglongjmp)
6. Catalog vocabulary + byte-cite each hit
