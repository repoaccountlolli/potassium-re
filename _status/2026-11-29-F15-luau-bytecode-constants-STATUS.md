---
status: COMPLETE
started: 2026-11-29
fork: F15
scope: Luau bytecode constants + VM fingerprints
---

# F15 STATUS — DONE

Deliverable: `2026-11-29-F15-luau-bytecode-constants.md` (same directory).

Headline: **Potassium does NOT embed a Luau VM.** It rides host RobloxPlayerBeta.dll Luau through cb-install at gS+0x6F8 preresume. Hash primitives present (FNV-1a 32/64, xxHash32/64) are for internal tables + API-name resolution, not Luau hashing.

Key byte-cited findings:
1. 0 hits on `RBXL` / `\x1BLuaQ` across all 5.3 MB
2. 0 defined strings matching `luau|Luau|lua_|LUA_T|LOP_|print|pcall`
3. All four hash families fully verified (prime constants + canonical loop bodies at `0x1801ab8c0` xxHash64 and `0x1801307b0` FNV-1a)
4. Preresume handler `FUN_180343ae0` = 12-state scheduler (NOT 256-entry opcode interp)
5. XOR-0xC4 obfuscation extends to pointer tables, not just strings — decoded status-LUT at `0x180407790` + env-prefix `"AUTH="` at `0x1804071DC`

See deliverable §8 for Phase-C implications.
