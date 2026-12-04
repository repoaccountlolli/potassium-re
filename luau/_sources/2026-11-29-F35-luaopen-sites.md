---
fork: F35
scope: luaL_openlibs / luaopen_* call sites in Potassium.dll
status: COMPLETE
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll (10,548,736 B)
---

# F35 — `luaL_openlibs` / `luaopen_*` call-site search

## TL;DR

**Potassium opens zero Luau standard libraries at rest.** No `luaL_openlibs` call, no `luaopen_*` call, no lua_* / luau_* FNV-1a hash of any kind in `.text`, `.rdata`, or `.data` — plain *or* XOR-0xC4'd, FNV-1a 32 *or* FNV-1a 64.

Confirms Fork F15's verdict: Potassium does not embed Luau. It rides **host** `RobloxPlayerBeta.dll` Luau via the cb-install triangle, which means the host L already has every stdlib open. Our clone does not need `#include <lua.h>`, `lua_*` imports, or a Luau build dependency to match this posture.

## Method

1. Compute FNV-1a 32-bit (basis `0x811C9DC5`, prime `0x01000193` — Fork E confirmed Potassium's resolver scheme) of every candidate name.
2. Also compute FNV-1a 64-bit (basis `0xCBF29CE484222325`, prime `0x100000001B3` — Fork F15 found 64-bit basis at `0x180100A94` cluster).
3. Byte-search every encoding (plain LE, XOR-0xC4 LE) of both hash widths plus raw ASCII and UTF-16LE strings (plain + XOR-C4) across `.text`, `.rdata`, `.data`.

## FNV-1a 32-bit targets

| name | fnv1a32 | LE bytes | XOR-C4 LE |
|---|---|---|---|
| `luaL_openlibs` | `0xCDE25A14` | `14 5A E2 CD` | `D0 9E 26 09` |
| `luaopen_base` | `0xE71A147B` | `7B 14 1A E7` | `BF D0 DE 23` |
| `luaopen_string` | `0x8E1E7607` | `07 76 1E 8E` | `C3 B2 DA 4A` |
| `luaopen_math` | `0xE5E6E59C` | `9C E5 E6 E5` | `58 21 22 21` |
| `luaopen_os` | `0xE06C0FD8` | `D8 0F 6C E0` | `1C CB A8 24` |
| `luaopen_io` | `0xCC7AFAE6` | `E6 FA 7A CC` | `22 3E BE 08` |
| `luaopen_table` | `0x65A8F3AA` | `AA F3 A8 65` | `6E 37 6C A1` |
| `luaopen_debug` | `0x3B6E8E51` | `51 8E 6E 3B` | `95 4A AA FF` |
| `luaopen_bit32` | `0xA151C0CC` | `CC C0 51 A1` | `08 04 95 65` |
| `luaopen_utf8` | `0x9E9CBA41` | `41 BA 9C 9E` | `85 7E 58 5A` |
| `luaopen_coroutine` | `0x201FAD60` | `60 AD 1F 20` | `A4 69 DB E4` |
| `luaopen_buffer` | `0xADD76E00` | `00 6E D7 AD` | `C4 AA 13 69` |
| `luaopen_vector` | `0x7656295D` | `5D 29 56 76` | `99 ED 92 B2` |

## Results — `luaopen_*` + `luaL_openlibs`

**0 hits** across `.text` + `.rdata` + `.data` for every encoding (FNV32 LE plain, FNV32 LE XOR-C4, FNV64 LE plain, FNV64 LE XOR-C4, ASCII plain, ASCII XOR-C4, UTF-16LE plain, UTF-16LE XOR-C4).

## Results — broader Luau C API control group

Also tested, 0 hits each: `lua_pcall`, `lua_resume`, `lua_yield`, `lua_newthread`, `lua_closethread`, `lua_pushcfunction`, `lua_pushcclosure`, `lua_pushstring`, `lua_pushnumber`, `lua_pushboolean`, `lua_pushnil`, `lua_pushinteger`, `lua_pushlightuserdata`, `lua_setglobal`, `lua_getglobal`, `lua_setfield`, `lua_getfield`, `lua_gettop`, `lua_settop`, `lua_pop`, `lua_tostring`, `lua_tonumber`, `lua_toboolean`, `lua_tointeger`, `lua_isnil`, `lua_isnumber`, `lua_isstring`, `lua_rawget`, `lua_rawset`, `lua_rawseti`, `lua_rawgeti`, `lua_rawequal`, `lua_call`, `lua_tolstring`, `lua_tocfunction`, `lua_type`, `luaL_error`, `luaL_argerror`, `luaL_checklstring`, `luaL_checknumber`, `luaL_checkinteger`, `luaL_checkudata`, `luaL_loadstring`, `luaL_loadbuffer`, `luaL_openlib`, `luaL_register`, `luaL_newstate`, `lua_newstate`, `lua_close`, `lua_atpanic`, `luau_load`, `luau_compile`, `Luau::compile`.

**Total Luau-API FNV-1a hits: 0 across ~65 names × 2 hash widths × 2 XOR encodings.**

## Results — XOR-C4 decoded substring scan in `.rdata`

Decoded `.rdata` (= `rdata XOR 0xC4`) grep for `luaopen_`, `luaL_`, `lua_pcall`, `lua_resume`, `lua_push`, `lua_set`, `lua_get`, `LuaQ`, `RBXL`: **0 hits** for any of them.

ASCII XOR-C4 hits found during the sweep (not luaopen-related but byte-cited for completeness):

| string | encoding | section | VA |
|---|---|---|---|
| `Instance` | ASCII XOR-C4 | .rdata | `0x18047E8AA` |
| `print` | ASCII XOR-C4 | .rdata | `0x1803FE9EF` |
| `print` | ASCII XOR-C4 | .rdata | `0x180423F08` |
| `print` | ASCII XOR-C4 | .rdata | `0x18047F59C` *(Fork E anchor)* |
| `print` | ASCII XOR-C4 | .rdata | `0x1804DC989` *(UCRT printf, Fork E)* |
| `print` | ASCII XOR-C4 | .rdata | `0x1804DC9D7` *(UCRT printf_s, Fork E)* |
| `print` | ASCII XOR-C4 | .rdata | +2 more |

`Instance` = Roblox `Instance` class name — matches Fork F14's "WebSocket/md5/request/require/sha256 are either IXWebSocket or crypto, not UNC"; `Instance` likewise is RTTI material, not a UNC dispatch. `print` hits are the ones Fork E catalogued.

## Interpretation

Potassium's interaction with host Luau at rest requires **zero** Luau C-API names. It works purely by:

1. Writing bytes into `gS` struct offsets (`+0x6A0 = 120000`, `+0x6A8 = NULL (interrupt)`, `+0x6B8 = userthread fn`, `+0x6F8 = preresume fn`, `+0x700 = &FUN_180342B80`, `+0x710+ option table`) — byte sequence from Fork D / Fork F10.
2. Reading `co` out of `gS` and dispatching on `co->status` at `+0x738` — Fork D's 12-case switch, Fork F15's "12-state scheduler".
3. Reaching host L's globals via `L->globals` pointer walk — all through struct offsets, no symbol resolution.

The one Luau-adjacent string ever used (`"print"` @ `0x18047F59C`) is pushed as a **table key** against host L's `_G`, not as a Luau-API function name. Fork E already tied it to the FNV-1a resolver at `FUN_1801307b0`, which resolves host-side Luau function pointers via FNV-1a of *Roblox symbols embedded in `.rdata` as XOR-C4'd ASCII*, not via `lua_*` entry-point hashes.

## Phase C implication

Our clone needs **no Luau build dependency** to match Potassium's rest-posture:
- No `luaL_openlibs` call at any point.
- No `#include <lua.h>` header pulled into `runtime.cpp`.
- No `lua_*` / `luaL_*` symbols in our IAT.
- No `luaopen_*` hashes in our resolver tables.

What we DO need (Phase D, from other forks):
- The 7-byte `mov [rdi+0x6F8], rax` install at a VA matching Potassium's cb.preresume anchor.
- A handler of our own at that slot's target that dispatches on `[co+0x738]`.
- Access to host L via `gS = [P + 0x18]` and host `_G` via `L->globals` — all struct-walk, no API.
- Optionally, the `"print"` XOR-C4 byte sequence in our `.rdata` so a static scan sees the same anchor Potassium uses to find host print.

If plan §2 still lists "Luau build" as a dependency, strike it. Potassium's own binary proves it's not required for the posture match.

## Scope-drift note

Not in F35 scope but worth flagging for the parent synthesis: the UCRT-name XOR-C4 table at `0x1804DC989` is the FNV-1a resolver's input catalogue (Fork E's finding); the complete decoded list at that address would tell us *exactly* which UCRT symbols Potassium late-resolves, which Phase C also needs to shim or match. Already in Fork E's scope.

## Files

- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F35-luaopen-sites-STATUS.md` → COMPLETE
- `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F35-luaopen-sites.md` → this file

No commits. REA binary not opened by this fork (pefile direct read + arithmetic sweep; evidence IDs = raw file offsets via `pe.sections[*].get_data()`).
