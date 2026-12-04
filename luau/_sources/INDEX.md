# luau/ - file index

Auto-generated 2026-11-30. One row per file with scope + status. Sorted by filename.

| File | Size | Status | Scope / headline |
|---|---|---|---|
| `2026-11-29-F10-p-to-gs-producer-chain.md` | 13.8 KB | CONCLUDED — static reach terminates a... | P → gS producer backward-caller chain |
| `2026-11-29-F121-instance-binding.md` | 8.1 KB |  | Instance / Roblox object binding (userdata) — XOR-C4 string search + Luau userdata binding site hunt |
| `2026-11-29-F140-6f8-enum.md` | 14 KB | DONE | enumerate every `mov [reg+0x6F8], rax` (and friends) in Potassium.dll `.text` |
| `2026-11-29-F141-6b8-enum.md` | 12.3 KB | COMPLETE | enumerate all `mov [reg+0x6B8], rax` sites in Potassium.dll .text + classify each |
| `2026-11-29-F142-6a8-null-enum.md` | 7 KB |  | F142 — cb.interrupt=NULL enumeration |
| `2026-11-29-F145-real-preresume.md` | 12.8 KB | FINDING — no static cb.preresume inst... | identify REAL Luau cb.preresume handler body (post-F31 falsification of FUN_180343AE0) |
| `2026-11-29-F14-unc-vocabulary.md` | 15.1 KB |  | F14 — UNC + Luau vocabulary string scan on Potassium.dll |
| `2026-11-29-F154-luau-ast-catalog.md` | 13.2 KB |  | F154 — Potassium Luau AST class catalog |
| `2026-11-29-F157-cexplorer.md` | 14.2 KB | DONE | CExplorer class walk - RTTI, vtable, host Datamodel evidence, ScriptContext tie |
| `2026-11-29-F158-game-hooks.md` | 12.4 KB | FINAL | Potassium-own game-event handlers OnTeleport / ForceDefaultCursor / SetGameMenuOpen |
| `2026-11-29-F15-luau-bytecode-constants.md` | 13.7 KB |  | Luau bytecode constants + VM fingerprints |
| `2026-11-29-F184-luau-compiler.md` | 19.6 KB |  | F184 — Luau compiler entry (BytecodeBuilder anchor + class-fingerprint version ID) |
| `2026-11-29-F185-luau-bytecode.md` | 9.1 KB |  | Luau bytecode constants decode |
| `2026-11-29-F186-source-to-bytecode.md` | 6.7 KB |  | Luau source → bytecode → luau_load → execute pipeline |
| `2026-11-29-F187-ast-visitor.md` | 23 KB |  | Luau AST visitor catalog — F187 |
| `2026-11-29-F205-luau-compiler-binding.md` | 20.6 KB | PARTIAL — see §7 Unresolved | Potassium.dll Luau compiler binding — compile→load→execute pipeline |
| `2026-11-29-F21-cb-install-disambiguation.md` | 13.9 KB |  | F21 cb-install disambiguation (Luau vs libcurl) |
| `2026-11-29-F220-sandbox-escape.md` | 8.8 KB | PARTIAL — REA session died mid-walk | F220 |
| `2026-11-29-F224-preresume-return.md` | 9.3 KB | HEADLINE RETRACTION | F224 Luau preresume handler return path |
| `2026-11-29-F246-luau-version.md` | 6.4 KB | DONE | F246 — Luau version pinpoint walk |
| `2026-11-29-F253-branch-b.md` | 6.6 KB | DONE | F253 cb-install branch-B non-NULL interrupt walk |
| `2026-11-29-F259-luau-roblox-fork.md` | 10.5 KB | DONE | Roblox-fork vs upstream Luau diff walk (84-class RTTI catalog cross-ref) |
| `2026-11-29-F274-ast-constant-int.md` | 16.2 KB | DONE | F274 fork-only Luau AST class deep dump |
| `2026-11-29-F275-sunc-whitelist.md` | 11.2 KB | COMPLETE | F275 — Luau builtin whitelist + sUNC registration site enumeration |
| `2026-11-29-F282-luau-abi.md` | 9.2 KB | RESOLVED | F282 Luau 0.748 ABI reconciliation — Struct.hpp vs runtime.cpp vs Nov-14 RE note |
| `2026-11-29-F31-lua-pcall-sites.md` | 9.7 KB |  | F31 — lua_pcall / Luau API call sites (hash-resolved) |
| `2026-11-29-F32-lua-resume-sites.md` | 12.8 KB |  | F32 — lua_resume / lua_newthread call-site catalog |
| `2026-11-29-F33-pushcclosure-sites.md` | 15.2 KB |  | lua_pushcclosure / register-C-fn sites — find UNC surface via hashed resolution |
| `2026-11-29-F34-candidates.tsv` | 4.1 KB |  | va size nresults has_call head_hex |
| `2026-11-29-F34-unc-cfunc-bodies.md` | 13.2 KB | complete | UNC C-function bodies catalog |
| `2026-11-29-F35-luaopen-sites.md` | 7 KB | COMPLETE | luaL_openlibs / luaopen_* call sites in Potassium.dll |
| `2026-11-29-F36-globals.md` | 14.6 KB |  | F36 — lua_getglobal / lua_setglobal patterns + Luau global env access in Potassium.dll |
| `2026-11-29-F37-tvalue-ops.md` | 7.2 KB |  | TValue type-tag immediate writes (pack/unpack sites) |
| `2026-11-29-F38-metatable-ops.md` | 11.2 KB | NEGATIVE (zero at-rest byte evidence) | Luau metatable op hash sites in Potassium.dll |
| `2026-11-29-F39-luau-error.md` | 10.6 KB | complete | Potassium.dll — luaL_error / luaD_throw / xpcall paths + error-vocabulary at rest |
| `2026-11-29-F76-cb-slot-writes.md` | 19 KB |  | F76 — cb-slot writes catalog |
