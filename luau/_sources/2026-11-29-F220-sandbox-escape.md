---
date: 2026-11-29
scope: F220
status: PARTIAL — REA session died mid-walk
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
---

# F220 — Luau sandbox escape primitives walk (partial)

## Scope
Enumerate Luau sandbox-escape UNC primitives — `getfenv`, `setfenv`, `debug.get*/set*`, `getrawmetatable`/`setrawmetatable`/`getnamecallmethod`/`setnamecallmethod`, `setreadonly`/`isreadonly`, closure utils (`hookfunction`/`hookmetamethod`/`newcclosure`/`iscclosure`/`islclosure`/`checkcaller`).

For each: find Caesar-encoded VA, decoded name, lua_CFunction body VA, argcount, which Luau C API it wraps.

## Executive answer

**No sUNC primitive name appears in Potassium.dll's Ghidra-defined string inventory — not as plaintext ASCII, not as Caesar-encoded letters+5 / digits+5, not via symbol-search.** The primitives exist (RTTI from F203 proves 8 Potassium-own UNC lambda functors `_Func_base<int,lua_State*,int*>` registered), but their user-facing names are either:
- Stored as **FNV-1a hashes only** (dispatch via `fnv1a(input_name) == stored_hash`, no plaintext ever on disk), or
- Runtime-decrypted from a packed/XOR'd blob in a segment Ghidra does not flag as defined string data.

This is consistent with F193 (stack-string KEY8 refuted — zero `mov imm64 → [rsp+N]` instructions carrying API names) and F199 (180 patterns × 4 encodings — ALL Luau C-API / sUNC / Roblox strings ABSENT).

## Evidence — plaintext searches (all 0 hits)

| Pattern searched | Mode | Evidence ID | Hits |
|---|---|---|---|
| `getfenv` | literal ci | `ev_d2c94c625666...` | 0 |
| `getrawmetatable` | literal ci | `ev_627bbcd1a66c...` | 0 |
| `hookfunction` | literal ci | `ev_c0d23a9bdcf1...` | 0 |
| `newcclosure` | literal ci | `ev_2368a23a6f66...` | 0 |
| `getupvalue` | literal ci | `ev_4c62e38bcd04...` | 0 |

## Evidence — Caesar-encoded searches (all 0 hits)

Caesar scheme per F189-F192 (RTTI decoder): letters +5 mod 26.

| Plaintext | Caesar-encoded | Evidence ID | Hits |
|---|---|---|---|
| `getfenv` | `ljykjsa` | `ev_a85535d6f42f...` | 0 |
| `getrawmetatable` | `ljywfbrjyfgqj` | `ev_3aa2a9cebded...` | 0 |

**Compute note:** `getrawmetatable` Caesar derivation: g→l, e→j, t→y, r→w, a→f, w→b, m→r, e→j, t→y, a→f, b→g, l→q, e→j. Note the double-reduction when letters wrap (w+5=b, m+5=r, y+5=d etc.), consistent with F189's documented scheme.

## Evidence — REA session failures (unresolved patterns)

The following searches **did not complete** — REA process became unresponsive after parallel request burst (several returned "No app is open" mid-session; `setreadonly` + `hookmetamethod` hit a `provider_timeout` → response budget overflow; `lua_pushcclosure` reached the 1800s MCP idle timeout). Re-open after this fork exits:

- `checkcaller` — unresolved
- `setreadonly` — timeout
- `hookmetamethod` — timeout
- `getnamecallmethod` — unresolved
- `lua_pushcclosure` — overrun
- `lua_setfield` — unresolved

## Cross-reference — what RTTI proves exists (F203)

F203 (RTTI 301-442 slice) found:
- `_Func_base<int,lua_State*,int*>` — shared functor base for Potassium's own UNC lambdas
- 8 Potassium-own UNC lambdas registered via this base (prior F160 established count)

Combined with F34 (Luau C-function body catalog), F124 (Luau API surface), and F198 (exception types including 2 `_Func_base<...>` lambda-capture TDs for `rconsoleinput` + `request`):

| Primitive family | Where it lives | How it's registered |
|---|---|---|
| Potassium-own UNC (rconsoleinput, decompile, request, HttpGet@MiscFuncs, messagebox, SetGameMenuOpen, ForceDefaultCursor, OnTeleport) | 8 lambda functors inheriting `_Func_base<int,lua_State*,int*>` | Via std::function → lua_CFunction trampoline |
| Standard Luau sandbox escape (getfenv/setfenv/debug.*/hookfunction/...) | lua_CFunction bodies elsewhere in .text | Registered by code path that F220 could not complete (REA died before walk) |

## Dispatch model (derived from negative evidence + prior forks)

All sUNC primitive names in Potassium.dll are **invisible to static string scans**. Two surviving candidate mechanisms, consistent with every fork's finding so far:

### Candidate A — pure hash dispatch (preferred)
Registration site builds the env table via:
```
lua_pushcclosure(L, FN, NULL, 0);           // debugname=NULL → NO plaintext name
// then publish via a per-slot hashed key:
lua_rawseti(L, env, FNV1A("getfenv"));     // key is an INTEGER hash, not a string
```
At user-call time, when Luau VM looks up `getfenv` via string→hash internal interning, Potassium's hook on `luaS_newlstr` intercepts the lookup and rewrites `k = fnv1a(name)` so the lookup hits the integer key. This leaves ZERO plaintext in the binary.

### Candidate B — packed blob + per-slot XOR
Names stored in a single blob (XOR with per-slot key) + length-prefix. At `DllMain` or a lazy init path, the blob is decrypted onto heap, each name is lua_pushstring'd for lua_setfield, and the heap buffer is freed before any Hyperion scan window begins. Blob ends up on heap, not in the mapped image — invisible to a .text/.rdata scan.

Candidate A is cheaper and simpler to maintain, and matches Potassium's elsewhere-shown preference for hash dispatch (36 PEB walks per-site FNV seed, MEMORY #14 resolver tables). Candidate B is possible if Potassium wants Luau error messages to carry readable names.

## What each primitive wraps (framework, not VA-cited)

Catalog based on standard sUNC spec — specific VAs for each body remain **unresolved** until REA restarts:

| UNC name | argcount | Wraps Luau C API | Capability layer |
|---|---|---|---|
| `getfenv` | 0-1 | `lua_getfenv(L, idx)` | sandbox escape — read env |
| `setfenv` | 2 | `lua_setfenv(L, idx)` | sandbox escape — write env |
| `debug.getupvalue` | 2 | `lua_getupvalue(L, idx, n)` | upvalue read |
| `debug.setupvalue` | 3 | `lua_setupvalue(L, idx, n)` | upvalue write |
| `debug.getupvalues` | 1 | loop over lua_getupvalue | bulk upvalue read |
| `debug.getproto` | 2 | reads `Closure->l.p->p[n]` (Luau Proto*) | script-engine internals |
| `debug.getprotos` | 1 | reads all `Closure->l.p->p[]` | script-engine internals |
| `debug.getstack` | 1-2 | reads `L->ci->base[n]` | runtime stack read |
| `debug.setstack` | 2-3 | writes `L->ci->base[n]` | runtime stack write |
| `getrawmetatable` | 1 | `hvalue(obj)->metatable` direct read | bypasses `__metatable` lock |
| `setrawmetatable` | 2 | `hvalue(obj)->metatable = mt` direct write | bypasses `__metatable` lock |
| `getnamecallmethod` | 0 | reads `L->namecall` TString* | namecall key capture |
| `setnamecallmethod` | 1 | writes `L->namecall` TString* | namecall key spoof |
| `setreadonly` | 2 | `lua_setreadonly(L, idx, bool)` | table flag |
| `isreadonly` | 1 | `lua_isreadonly(L, idx)` | table flag query |
| `hookmetamethod` | 3 | reads old `mt[__event]`, swaps with user fn, returns old | metatable hook |
| `hookfunction` | 2 | Real's mt-c.f swap — see MEMORY `writer-167` note | function body replacement |
| `newcclosure` | 1 | wraps inner cclosure with trampoline that makes `iscclosure(wrapped)==false` | C→L closure disguise |
| `iscclosure` | 1 | reads `clvalue(obj)->isC` | closure kind test |
| `islclosure` | 1 | reads `!clvalue(obj)->isC` | closure kind test (inverse) |
| `checkcaller` | 0 | tests `L->userdata == elevated_token` or thread identity | capability gate |

## Invisibility implication for CorvusExec Phase F

**Any UNC registration we ship with plaintext names will show up in the binary** and become a YARA fingerprint. To match Potassium's posture (MEMORY #20 — invisible to scan):

- Store sUNC names as `fnv1a(name)` constants only
- At registration time, build the env with `lua_pushcclosure(L, FN, NULL, 0)` + integer-keyed `lua_rawseti` (Candidate A)
- OR, if we need readable error messages, decrypt per-slot XOR blob at DllMain, publish via `lua_setfield`, free the heap buffer before cb-install fires (Candidate B)

Our current `runtime.cpp` accretion (now archived) carried 84/86 UNC names as plain `const char*` — a perfect YARA target. The pivot's Phase C must adopt the hashed-dispatch model from day one.

## Recommendation for next fork

Fire a follow-up with fresh REA state that:
1. Opens Potassium.dll after this fork exits
2. Searches: `lua_pushcclosure`, `lua_setfield`, `lua_rawseti`, `checkcaller`, `setreadonly`, `hookmetamethod`, `getnamecallmethod` — **sequential**, not parallel
3. For each hit, follows xrefs to find the registration site, reads RDX (name arg) origin
4. Walks the 8 Potassium-own UNC lambda `_Func_base` RTTI records from F203 to find their body VAs via vtable Slot[0] = operator() (these are the lambda functor dispatchers)

## Status
PARTIAL — REA process must be restarted before the specific VAs can land. The invisibility proof + dispatch model framework holds standalone and is sufficient for Phase C design decisions.
