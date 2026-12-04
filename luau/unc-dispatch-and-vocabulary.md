---
scope: sUNC surface residence, dispatch model, name-string absence proof
binary: Potassium.dll BUILD-A (sha256 e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233, 10,548,736 B)
merges: F14 vocabulary coverage sweep, F275 sUNC whitelist + FNV hash scan, F220 sandbox-escape primitives walk (partial)
---

# sUNC dispatch and vocabulary

Where the ~100-function sUNC surface lives in Potassium (answer: not in the DLL at rest), by what mechanism it is reachable at runtime, and the Phase-C discipline implied for CorvusExec.

## 1. Headline

**Potassium.dll at rest holds only 12 Potassium-authored UNC-surface name strings.** The canonical sUNC vocabulary (~100 primitives — `getrawmetatable`, `hookfunction`, `newcclosure`, `debug.*`, `crypt.*`, filesystem, input, drawing, raknet, oth, identity) is **absent from the binary** across every encoding and every hash scheme tested:

- Plain ASCII: 0
- UTF-16LE: 0
- XOR-C4 ASCII: 0
- Caesar+5 ASCII: 0
- XOR-C4 + Caesar+5 combined: 0
- FNV-1a 32 (seed `0x811C9DC5`, prime `0x01000193`): 0
- FNV-1a 32 lowercase: 0
- FNV-1a 64 (basis `0xCBF29CE484222325`): 0

Total probe: **~125 sUNC names × 5 string encodings + ~120 names × 3 FNV-1a variants = ALL ZERO** hits (F275 Pass-1 through Pass-4). The full sUNC surface does not live in `Potassium.dll` at rest.

## 2. The 12 Potassium-own name strings that DO exist

All 12 live in `.data` as Caesar+5 MSVC `__type_info` records (F221 control-tested; F275 reproduced byte-identical). Both VAs listed when a name appears twice (short lambda TD + wrapper `_Func_impl_no_alloc` TD):

| Plain name | Caesar+5 bytes | Primary VA | Secondary VA |
|---|---|---|---|
| `rconsoleinput` | `wiutxqjnsuzy` | `0x1804e0c84` | `0x1804e5f5b` |
| `decompile` | `ijhtruznj` | `0x1804e0cf4` | `0x1804e8ceb` |
| `request` | `wjvzjxy` | `0x1804e0df5` | `0x1804e91ec` |
| `HttpGet` | `MyyuLjy` | `0x1804e0e55` | `0x1804e927c` |
| `MiscFuncs` | `RnxhKzshx` | `0x1804e0e5d` | `0x1804e9284` |
| `messagebox` | `rjxxflijgtc` | `0x1804e0eba` | `0x1804e9301` |
| `WebSocket` | `BjgXthpjy` | `0x1804e06b7` | `0x1804e06f5`, `0x1804e0f22` |
| `ForceDefaultCursor` | `KtwhjIjkfzqyHzwxtw` | `0x1804e11e3` | `0x1804e977a` |
| `SetGameMenuOpen` | `XjyLfrjRjszTujs` | `0x1804e1223` | `0x1804e971a` |
| `OnTeleport` | `TsYjqjutwy` | `0x1804e1263` | `0x1804e97ea` |
| `Drawing` | `Iwfbnsl` | `0x1804e8d95` | `0x1804e8dc5`, `0x1804e8df9` |
| `DrawingAPI` | `IwfbnslFUN`  | `0x1804e8d95`* | — |

*`Drawing` and `DrawingAPI` share a VA because `Drawing` matches inside the Caesar-encoded prefix of `DrawingAPI`.

These 12 cover IPC/console/HTTP/UI bridge. Everything else (`hookfunction`, `newcclosure`, `getrawmetatable`, `debug.*`, filesystem, crypto, input, drawing primitives beyond the metatable, raknet, oth, identity) is absent from Potassium.dll in all 8 search modes above.

## 3. Lua auxlib API strings — also absent

F275 Pass-4: `lua_setglobal` / `lua_setfield` / `lua_pushcclosure` / `lua_pushcfunction` / `lua_newtable` / `luaL_register` / `luaL_Reg` / `luaL_newmetatable` / `lua_rawset` / `lua_settable` / `lua_setmetatable` / `luaopen_` / `pcall` — **ALL NOT FOUND** across plain / Caesar+5 / XOR-C4. Potassium does not carry Luau C-API name strings. See `luau-c-api-and-vm-sites.md` §1 for the full 65-name Luau C-API zero-hit table.

## 4. UNC vocabulary sweep (F14 — 85 sUNC names × 4 encodings)

Of 85 sUNC spec names tested:
- Names with ≥1 string hit anywhere in any encoding: **5**
- Names with 0 string hits anywhere: **80**

### 4.1 The 5 UNC-name "hits" are NOT sUNC function names

Each of the 5 hits decodes to unrelated library content:

| Name | Hit count | Actual content |
|---|---|---|
| `WebSocket` | 2 plain + 4 XOR-C4 | MSVC-mangled `std::default_delete<ix::WebSocketMessage>` (IXWebSocket C++ library RTTI) + IXWebSocket HTTP upgrade headers `WebSocket-Protocol`, `CONNECTING`, `UNKNOWN` |
| `md5` | 3 XOR-C4 | crypto library primitive names (OIDs, JOSE identifiers) |
| `request` | 87 XOR-C4 | libcurl dictionary entries; also appears in F275's 12-name list as Potassium's HTTP request UNC |
| `require` | 10 XOR-C4 | STL/libcurl assertion strings (coincidental English word) |
| `sha256` | 12 XOR-C4 | crypto library vocabulary (OIDs, `sha256-s`, `sha256//`) |

**No UNC function-name dispatch table exists in the static image.** F14's `Instance` XOR-C4 hit at `0x18047E8AA` decodes to `"##Instances"` — ImGui window-list label with `##` hidden-ID prefix, not the Luau `Instance` type.

### 4.2 The 80 sUNC names with ZERO presence (verified-absent)

Metatable/env/upvalue/debug: `getgenv`, `getrenv`, `getreg`, `getfenv`, `setfenv`, `getrawmetatable`, `setrawmetatable`, `setreadonly`, `isreadonly`, `getupvalues`, `getupvalue`, `setupvalue`, `getconstants`, `getconstant`, `setconstant`, `getprotos`, `getproto`, `getinfo`, `getcallstack`, `getnamecallmethod`, `setnamecallmethod`

Hooks/closures: `hookfunction`, `hookmetamethod`, `checkcaller`, `clonefunction`, `iscclosure`, `islclosure`, `newcclosure`, `getscriptclosure`, `getcallingscript`, `hookobject`

Scripts/engine: `getscripts`, `getloadedmodules`, `getrunningscripts`, `getscriptbytecode`, `getscripthash`, `getnilinstances`, `getinstances`, `getconnections`, `firesignal`, `fireclickdetector`, `fireproximityprompt`, `firetouchinterest`

Assets/HTTP: `getcustomasset`, `getsynasset`, `loadstring`, `HttpGet`, `HttpPost`

Filesystem: `writefile`, `readfile`, `appendfile`, `isfile`, `isfolder`, `listfiles`, `makefolder`, `delfile`, `delfolder`

Identity: `getthreadidentity`, `setthreadidentity`, `getidentity`, `setidentity`

Input/clipboard/UI: `setclipboard`, `getclipboard`, `mouse1click`, `mouse2click`, `keypress`, `keyrelease`, `messagebox`

Crypto/encoding: `base64_encode`, `base64_decode`, `random_bytes`

Game state: `isrbxactive`, `queue_on_teleport`, `getrawparts`, `getactors`, `getrenderproperty`, `setrenderproperty`

Drawing: `Drawing`, `cleardrawcache`, `getgc`

## 5. Luau internals — 10 of 11 prefixes absent

F14 scan: `luaL_`, `lua_`, `luaC_`, `luaD_`, `luaS_`, `luaT_`, `luaV_`, `TValue`, `global_State`, `LuaThread` → **zero plain-ASCII hits** anywhere in the image.

`Instance` was the only hit (1 XOR-C4) and decodes to `##Instances` ImGui overlay label, NOT a Luau type name.

## 6. Dispatch mechanism — three surviving hypotheses

With names absent from every static-string scan AND every tested FNV-1a hash variant, the sUNC surface is reachable by exactly one of three mechanisms:

### 6.1 Candidate A — Tauri outer UI holds a Luau preamble (highest confidence, per F275)

The outer `Potassium.exe` (27.2 MB Tauri+Rust binary, separate from the 10.5 MB `Potassium.dll`) holds the sUNC preamble as plain Luau source text. On every `{type:"run", body:<user_script>}` IPC command, the outer prepends the preamble to the user script, then sends the concatenated result to the DLL for compilation+execution.

Evidence supporting this:
- F275 shows exactly **12 Potassium-own bridge lambdas** in the DLL — rconsole / HttpGet / request / messagebox / Drawing metatable / WebSocket metatable / SetGameMenuOpen / ForceDefaultCursor / OnTeleport. These are the 12 C-side primitives the preamble needs.
- F234 shows Monaco autocomplete in the Tauri UI surfaces `oth.*` + `raknet.*` names — those names live in the UI's **TypeScript type definitions**, not the runtime DLL. This is consistent with the preamble holding Luau closures over the 12 native bridges and exposing them as the broader sUNC surface in script-visible globals.
- F151 confirms a JSON command dispatcher in the DLL. One of its commands is `{type:"run"}` taking a Lua source body — the DLL compiles whatever string it receives, so a preamble-prepend is trivial on the outer side.

Phase-C recipe implied: hold the preamble as Luau source in `corvus_external/`'s Tauri shell; the runtime.dll stays lean and holds only the 12 native bridges + the cb-install glue.

### 6.2 Candidate B — Pure FNV-1a hash dispatch (F220's preferred)

Registration site builds the env table via:
```c
lua_pushcclosure(L, FN, NULL, 0);           // debugname=NULL -> NO plaintext name
lua_rawseti(L, env, FNV1A("getfenv"));      // key is an INTEGER hash
```
At user-call time, a Potassium hook on `luaS_newlstr` intercepts Luau's internal string-interning and rewrites `k = fnv1a(name)` so the lookup hits the integer key. Leaves ZERO plaintext in the binary.

Evidence supporting this:
- F275 Pass-3 tested 120 sUNC names × 3 FNV-1a variants (seed/prime from F152 PEB walker) → 0 hits. Either the hashes aren't in `.rdata`/`.data` (consistent with the preamble hypothesis where names never make it into the DLL), OR they're inside the MBA-obfuscated `.text` body (F257 ruled out an external packer; MEMORY #14 confirms `.byfron` is obfuscated-in-place, not packed).

### 6.3 Candidate C — Decrypt-at-runtime XOR blob + heap-only publish

Names stored in a single blob (XOR with per-slot key) + length-prefix in `.rdata`. At DllMain or lazy init, the blob is decrypted onto heap, each name is `lua_pushstring`'d for `lua_setfield`, and the heap buffer is freed before any Hyperion scan window begins. Blob ends up on heap, not in the mapped image — invisible to a `.text`/`.rdata` scan.

Candidate blob: the **64 KB encrypted region at `0x180470000`** flagged by F09/F38 as higher entropy than surrounding `.rdata`, NOT XOR-C4 (so not reducible by the standard scheme). 128 B dump at that VA shows random entropy — consistent with AES/ChaCha-strength encryption OR per-slot XOR with different keys.

### 6.4 Ranking

**A wins on evidence** (preamble lives in the Tauri outer binary + Monaco surfaces the full surface + 12-bridge count matches). **B is the fallback** if the outer binary doesn't hold a preamble (F276 follow-up should settle this with a grep of `corvus_external`'s equivalent — the outer Potassium.exe file). **C is possible** but less likely — F275's FNV scan returned 0 hits and hash dispatch (B) is simpler than heap-decrypt (C).

## 7. The 7 Potassium-own UNC lambda functors (F160 + F203 cross-ref)

F275's 12-name list breaks down into:

### 7.1 7 runtime-only Lua functions (lua_CFunction signature)
- `rconsoleinput`
- `decompile`
- `request`
- `HttpGet`
- `messagebox`
- `SetGameMenuOpen`
- `ForceDefaultCursor`
- `OnTeleport`

These 7 (F160 listed 8, F275's `request` makes the 8th; F160 also catalogs a 9th minor) all inherit the shared functor base `_Func_base<int,lua_State*,int*>` per F203 — i.e. each wraps `int (*)(lua_State*, int*)` which is MSVC's Luau C-function shape (`int fn(lua_State*)` returning nresults, with `int*` as the hidden out-arg for the error-code side channel some Luau builds use).

### 7.2 3 Lua userdata metatable names
- `WebSocket` — IXWebSocket binding
- `Drawing` — Drawing library metatable
- `DrawingAPI` — Drawing library interface

### 7.3 1 Lua table name
- `MiscFuncs` — hosts `HttpGet` per F160's naming trail (`MiscFuncs.HttpGet(url)`)

## 8. FNV-1a hash reference table (for sibling forks)

Canonical FNV-1a 32 (seed `0x811C9DC5`, prime `0x01000193`), case-sensitive + lowercase:

| Name | FNV-1a 32 (case-sensitive) | FNV-1a 32 (lowercase) |
|---|---|---|
| `rconsoleinput` | `0x8a41f46e` | `0x8a41f46e` |
| `decompile` | `0x8e2e28ab` | `0x8e2e28ab` |
| `HttpGet` | `0x70459bf7` | `0xda97bfb7` |
| `request` | `0x3eaa09b2` | `0x3eaa09b2` |

If a future fork finds any of these constants in a different section (e.g. in the MBA-obfuscated `.byfron` region after live unpack), that would reopen Candidate B above. At rest in `.rdata`/`.data` of BUILD-A: zero hits.

## 9. Standard sUNC → Luau C-API catalog (framework, not VA-cited in Potassium)

F220 enumerated what each canonical sUNC primitive would wrap, based on the sUNC spec. Specific VAs for each body remain unresolved in Potassium.dll (the body VAs are there — see `luau-c-api-and-vm-sites.md` §5 for the 54 L-capture-prologue CFunction candidates — but their mapping to sUNC names requires live inspect since no name strings exist to anchor them statically):

| sUNC name | argc | Wraps Luau C API | Capability layer |
|---|---|---|---|
| `getfenv` | 0-1 | `lua_getfenv(L, idx)` | sandbox escape — read env |
| `setfenv` | 2 | `lua_setfenv(L, idx)` | sandbox escape — write env |
| `debug.getupvalue` | 2 | `lua_getupvalue(L, idx, n)` | upvalue read |
| `debug.setupvalue` | 3 | `lua_setupvalue(L, idx, n)` | upvalue write |
| `debug.getupvalues` | 1 | loop over `lua_getupvalue` | bulk upvalue read |
| `debug.getproto` | 2 | reads `Closure->l.p->p[n]` | script-engine internals |
| `debug.getprotos` | 1 | reads all `Closure->l.p->p[]` | script-engine internals |
| `debug.getstack` | 1-2 | reads `L->ci->base[n]` | runtime stack read |
| `debug.setstack` | 2-3 | writes `L->ci->base[n]` | runtime stack write |
| `getrawmetatable` | 1 | `hvalue(obj)->metatable` direct read | bypasses `__metatable` lock |
| `setrawmetatable` | 2 | `hvalue(obj)->metatable = mt` direct write | bypasses `__metatable` lock |
| `getnamecallmethod` | 0 | reads `L->namecall` TString* | namecall key capture |
| `setnamecallmethod` | 1 | writes `L->namecall` TString* | namecall key spoof |
| `setreadonly` | 2 | `lua_setreadonly(L, idx, bool)` | table flag |
| `isreadonly` | 1 | `lua_isreadonly(L, idx)` | table flag query |
| `hookmetamethod` | 3 | reads old `mt[__event]`, swaps, returns old | metatable hook |
| `hookfunction` | 2 | Real-executor mt-c.f swap | function body replacement |
| `newcclosure` | 1 | wraps inner cclosure with trampoline that makes `iscclosure(wrapped)==false` | C→L closure disguise |
| `iscclosure` | 1 | reads `clvalue(obj)->isC` | closure kind test |
| `islclosure` | 1 | reads `!clvalue(obj)->isC` | closure kind test (inverse) |
| `checkcaller` | 0 | tests `L->userdata == elevated_token` or thread identity | capability gate |

## 10. Phase-C implications for CorvusExec

### 10.1 Do NOT put UNC names in runtime.dll's `.rdata` as plain strings

Current `runtime.cpp` (pre-pivot `13c5e84`) carried 84/86 UNC names as plain `const char*` — a perfect YARA target. The post-pivot runtime must adopt one of A/B/C above.

### 10.2 Match Potassium's 12-bridge count

CorvusExec runtime.dll should register **only ~12 native bridge functions** matching Potassium's layout (rconsole / HttpGet / request / messagebox / Drawing metatable / WebSocket metatable / SetGameMenuOpen / ForceDefaultCursor / OnTeleport, plus a decompile stub if we ship a lifter). Everything else goes to the preamble in `corvus_external/`.

### 10.3 Monaco TypeScript definitions in `corvus_external/`

List the full sUNC surface (~85+ vocabulary) for IDE autocomplete; the actual implementations live in the Luau preamble prepended by the UI to each user script.

### 10.4 Reuse `corvus_hash_resolver.{cpp,hpp}` (retained post-pivot)

Already implements FNV-1a 32 with seed `0x811C9DC5` + prime `0x01000193` (matches Potassium's scheme per F152/F15/F275). If we go Candidate B instead of A, this is the correct primitive.

### 10.5 Luau internals are invisible by the same mechanism

Zero `luaL_` / `lua_` / `luaC_*` / `TValue` / `global_State` / `LuaThread` strings in Potassium.dll. Our clone must emit **zero** such strings. Delegate all Luau-level interaction to host RobloxPlayerBeta.dll's own symbols via FNV-1a hash resolution (see `luau-c-api-and-vm-sites.md` §10.1).

### 10.6 Explanation of the 10x-IAT-discipline gap

Real.exe's 20 imports 1-per-DLL (byte-cited iter `1f72e4b`) vs CorvusExec's historical 193/5 = 10x gap. The surface area moves to the IPC side: Real's outer binary (and Potassium's) holds the Luau preamble; the DLL stays lean. Our runtime.dll's import discipline + CFunction count must fall under Real's / Potassium's, and the sUNC surface area moves to `corvus_external/`.

## 11. Open items (next-fork territory)

- **F276 (recommended)**: Open the outer Tauri `Potassium.exe` (27.2 MB) and grep for the sUNC preamble source. Specifically look for `function hookfunction` / `function getrawmetatable` / `local HttpGet = ` / embedded `.luau` resource in the Tauri frame. Confirms Candidate A.
- **F277 (recommended)**: Trace the `{type:"run"}` command handler in Potassium.dll (post-F151). Does it compile the raw received body, or does it also look up a bundled preamble DLL-side? If DLL-side preamble exists, it would be a decrypt-at-runtime blob somewhere → Candidate C, with the blob somewhere between `0x180470000` and `0x180480000`.
- **F278 (optional)**: Check the 7 known-Potassium-lambda signatures inside their RTTI. The function-type mangling `?<name>@@YAHPEAUlua_State@@@Z` tells us exactly which Lua stack arity each uses. Caesar-decode the suffix bytes after each name.
- **F279**: Resolve the 54 L-capture-prologue functions (`luau-c-api-and-vm-sites.md` §5) against Potassium's named bridges. 54 >> 12 — most are probably host-vtable methods (see `luau-c-api-and-vm-sites.md` §7's 916 Instance constructors) but some fraction may be the actual bridge CFunctions.

## 12. Cross-references

- `luau-c-api-and-vm-sites.md` §1 — the 65-name Luau C-API zero-hit sweep (plain + XOR-C4 + FNV-1a × 32/64 = 0 hits for every name)
- `luau-c-api-and-vm-sites.md` §5 — 54 L-capture-prologue CFunction body candidates; subset includes these 12 named bridges
- `callback-slots-and-hooks.md` — cb-install triangle that gives Potassium script-side hooks
- `roblox-integration.md` — RBX::Instance binding, DataModel walk, game-event handlers (OnTeleport etc.)

## 13. Source files (archived in `_sources/`)

- F14 — UNC + Luau vocabulary string scan (85 sUNC names × 4 encodings) (10 KB)
- F275 — sUNC whitelist + FNV hash dispatch scan (120 names × 3 FNV variants, 138 names × 5 encodings, Lua auxlib pass) (8 KB)
- F220 — sandbox-escape primitives walk (partial: REA session died mid-walk; framework + invisibility proof hold) (5 KB)
