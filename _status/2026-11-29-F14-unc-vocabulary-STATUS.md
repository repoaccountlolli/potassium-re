# F14 UNC vocabulary — STATUS: DONE

Final: `C:\Users\dasti\Desktop\Potassium-RE\2026-11-29-F14-unc-vocabulary.md` (15,449 bytes).

## Headline

**80 of 85 sUNC names have ZERO string presence in Potassium.dll at rest** — plain ASCII, XOR-0xC4 ASCII, UTF-16LE, or XOR-0xC4 UTF-16LE. The 5 that do hit (`WebSocket`, `md5`, `request`, `require`, `sha256`) all trace to C++ library symbols or crypto vocabulary, NOT to UNC dispatch.

## Phase C implication

Potassium's UNC dispatch is **hashed-name-driven, not string-driven** (most likely FNV-1a or similar against the Luau string key pushed at call site). Our clone must drop string literals for UNC names and go hashed — `corvus_hash_resolver.{cpp,hpp}` retained post-pivot (`13c5e84`) is the matching primitive.

`hello from CorvusExec` demo string has zero equivalent in Potassium at rest — build it at runtime or encrypt-in-place with the XOR-C4 scheme.

## Luau internals

Zero plain-ASCII hits for `luaL_`, `lua_*`, `global_State`, `TValue`, etc. Luau VM identifiers are either hashed-dispatched, renamed by Enigma pre-pack, or hidden in the packed body. This is the single strongest invisibility property measured in this scan.
