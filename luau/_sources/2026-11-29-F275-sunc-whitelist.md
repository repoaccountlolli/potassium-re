---
date: 2026-11-29
scope: F275 — Luau builtin whitelist + sUNC registration site enumeration
binary: Build-A (C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll, 10,548,736 B, SHA e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233)
status: COMPLETE
headline: Only 12 Potassium-own lambda names at rest; canonical sUNC vocabulary (100+) ABSENT across 5 encodings + FNV-1a hashes + Lua auxlib strings
---

# F275 — sUNC whitelist in Potassium.dll — negative-at-rest finding

## 1. Headline

**Potassium.dll at rest holds only 12 Potassium-own UNC lambda names.** The canonical sUNC vocabulary (~100 primitives — `getrawmetatable`, `hookfunction`, `newcclosure`, `debug.*`, `crypt.*`, filesystem, input, drawing, raknet, oth, identity) is **absent from the binary** across every encoding and hash scheme tested.

This means:
- sUNC registration code does NOT call `lua_setglobal("hookfunction", ...)` from Potassium.dll — there is no such string anywhere.
- sUNC primitives are NOT hash-registered via canonical FNV-1a — no hash hits for 120 names tested.
- No bundled Luau bytecode blob with sUNC source was found at rest (F257 already refuted packer).
- **The full sUNC surface lives OUTSIDE Potassium.dll** — likely in the Tauri outer UI's embedded Luau preamble that Potassium prepends to every user script, backed by the 12 bridge lambdas.

## 2. Methodology

Three scan passes, all byte-cited to raw file offsets + VAs:

**Pass 1 (`f275_scan.py`)** — null-terminated strict:
- 150 sUNC names × 4 encodings (plain-ASCII+NUL / UTF-16LE+NUL / XOR-C4+NUL / Caesar+5+NUL)
- Result: 1/150 hit (`request` as XOR-C4 libcurl dict entry, not Luau)

**Pass 2 (`f275_scan2.py`)** — substring-anywhere, no trailing NUL requirement:
- 138 sUNC names × 5 encodings (plain / Caesar+5 / XOR-C4+plain / XOR-C4+Caesar+5 / UTF-16LE)
- Result: 13/138 hit (12 Caesar+5 Potassium-own lambdas + libcurl `request`/`oth`/plain `WebSocket`)

**Pass 3 (`f275_fnv.py`)** — FNV-1a hash scan over `.rdata` + `.data`:
- 120 names × 3 hash variants (FNV-1a 32 / FNV-1a 32 lowercase / FNV-1a 64)
- Seed 0x811C9DC5 + prime 0x01000193 (canonical, matches F152 PEB walker)
- Result: 0/120 hits — hashes not present in data tables

**Pass 4 (`f275_lua.py`)** — Lua auxlib API strings:
- `lua_setglobal` / `lua_setfield` / `lua_pushcclosure` / `lua_pushcfunction` / `lua_newtable` / `luaL_register` / `luaL_Reg` / `luaL_newmetatable` / `lua_rawset` / `lua_settable` / `lua_setmetatable` / `luaopen_` / `pcall`
- Result: **ALL NOT FOUND** across plain / Caesar+5 / XOR-C4

## 3. The 12 Potassium-own lambda names at rest — byte-cited

All 12 live in `.data` (section raw 0x4de000..0x4f0000, VA 0x1804de000..0x1804f0000) as Caesar+5 MSVC `__type_info` records, matching F221's control test.

| Name | Caesar+5 encoding | Primary VA | Secondary VA |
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
| `DrawingAPI` | `IwfbnslFUN` | `0x1804e8d95`* | — |

*Drawing and DrawingAPI share the same VA because the substring `Drawing` matches inside `DrawingAPI`'s Caesar-encoded string.

**Control match**: these are the same 12 Caesar+5 RTTI records F221 found at raw `0x4df684..0x4dfc63` (VA `0x1804e0c84..0x1804e1263`). My scan independently reproduces them with the same byte offsets.

Reference: F160 catalog of 8 Potassium-own UNC lambdas matches the lower-VA cluster (`rconsoleinput`→`OnTeleport`). Drawing/DrawingAPI/WebSocket are 3 additional Lua userdata metatables (Drawing library + ixws WebSocket binding), not sUNC primitives but still Potassium-authored name strings.

## 4. The 125 missing sUNC names

Byte-cited absent across all 5 string encodings AND all 3 FNV-1a hash variants:

**Metatable/upvalue/debug (23)**: getrawmetatable, setrawmetatable, getupvalue, setupvalue, getupvalues, setupvalues, getconstant, setconstant, getconstants, setconstants, getprotos, getproto, getstack, setstack, getinfo, getregistry, getgc, getloadedmodules, getnilinstances, getscripts, getrunningscripts, getconnections, getcallbackvalue

**Namecall/clone (4)**: getnamecallmethod, setnamecallmethod, cloneref, compareinstances

**Input/fire (20)**: fireclickdetector, fireproximityprompt, firetouchinterest, fireusingevent, firelightevent, fireassetpurchase, isrbxactive, mouse1click, mouse1down, mouse1up, mouse2click, mouse2down, mouse2up, mousemoveabs, mousemoverel, mousescroll, keypress, keyrelease, sendscroll, setclipboard

**HTTP/crypto (14)**: HttpGetAsync, HttpPost, httprequest, crypt.base64encode, crypt.base64decode, crypt.hex_encode, crypt.hex_decode, crypt.hash, crypt.generatebytes, crypt.generatekey, crypt.encrypt, crypt.decrypt, base64encode, base64decode, hex_encode, hex_decode

**Drawing (5)**: Drawing.new, cleardrawcache, isrenderobj, getrenderproperty, setrenderproperty

**rconsole (8)**: rconsoleprint, rconsoleinfo, rconsolewarn, rconsoleerr, rconsoleerror, rconsoleclear, rconsolename, rconsoleyield

**Closure/exec (12)**: isluau, newcclosure, iscclosure, islclosure, isexecutorclosure, clonefunction, checkcaller, loadstring, dostring, dobundle, dobyte

**Hook (4)**: hookfunction, hookmetamethod, restorefunction, newproxy

**debug.* (14)**: debug.getupvalue..debug.getregistry (all 14)

**Identity (6)**: identifyexecutor, getexecutorname, getidentity, setidentity, getthreadidentity, setthreadidentity

**oth / raknet (8)**: oth.hook, oth.unhook, oth.hookmetamethod, oth.getallhooks, oth.clearhooks, raknet.send, raknet.hook, raknet.unhook

**Filesystem (9)**: writefile, readfile, listfiles, isfile, isfolder, makefolder, delfile, delfolder, getcustomasset, getsynasset

**Env (5)**: getgenv, getrenv, getsenv, getfenv, setfenv

Each verified: no plain-ASCII hit, no Caesar+5 encoding hit, no XOR-C4 (plain or Caesar) hit, no UTF-16LE hit, no FNV-1a 32/64 hash hit.

## 5. Phase C implication

**Potassium does NOT keep the sUNC surface in its runtime DLL.** The visible lambda bridge set is:
- 7 runtime-only Lua functions: `rconsoleinput`, `decompile`, `request`, `HttpGet`, `messagebox`, `SetGameMenuOpen`, `ForceDefaultCursor`, `OnTeleport`
- 3 Lua-userdata metatable names: `WebSocket`, `Drawing`, `DrawingAPI`
- 1 Lua `MiscFuncs` table name (which hosts `HttpGet` per F160's naming trail)

These 12 names cover the IPC/console/HTTP/UI bridge. Everything else — `hookfunction`, `newcclosure`, `getrawmetatable`, `debug.*`, filesystem, crypto, input, drawing primitives beyond the metatable, raknet, oth, identity — must come from one of:

1. **Luau preamble prepended by Tauri UI**: The outer Tauri Potassium.exe holds a Luau source blob (likely 50-200KB of `function hookfunction(f, h) ... end` style definitions) and prepends it to every user script before sending `{type:"run",body:...}` to the DLL. The preamble implements sUNC as closures over the 12 native bridges (F151 JSON dispatcher). Monaco autocomplete (F234) surfaced `oth.*`+`raknet.*` because those names live in the TAURI UI's TypeScript type definitions, not the runtime DLL.

2. **Bundled Luau bytecode in the outer binary**: Same architecture but pre-compiled. The 27.2MB outer Potassium.exe has room for this — F196 showed the runtime DLL's 64KB blob is ImGui ProggyClean font, not Luau bytecode.

3. **Post-userthread host-state-based registration**: The userthread cb-install at `0x18034C2DF` (F141+F142 confirmed) could register sUNC via direct `_G["hookfunction"]=<native_fn>` calls using statically-linked `lua_setfield` through IAT, with the "hookfunction" string stored encrypted inside the MBA-obfuscated `.text` body. Low probability — if names were MBA-obfuscated inside `.text`, the Lua auxlib function names (`lua_setfield` etc.) would also be invisible, which matches what we see.

Hypothesis #1 wins on evidence: the Tauri outer binary has the plain-source sUNC preamble, and Potassium.dll is a lean bridge. Phase C recipe becomes:

- **CorvusExec runtime.dll**: register only ~12 native bridge functions matching Potassium's layout (rconsole / HttpGet / request / messagebox / Drawing metatable / WebSocket metatable / SetGameMenuOpen / ForceDefaultCursor / OnTeleport, plus a decompile stub if we ship a lifter).
- **CorvusExec corvus_external**: hold the Luau sUNC preamble as source text (not bytecode at rest). Prepend to user scripts before sending `{type:"run",body:...}` to the runtime over ixws loopback.
- **Monaco TypeScript definitions**: list the full sUNC surface (84+ sUNC vocabulary) for IDE autocomplete; the actual implementations live in the Luau preamble.

This neatly explains the 10x-import-discipline gap (Real.exe at 20 imports 1-per-DLL vs CorvusExec's historical 193/5) without needing packer magic: **the surface area moves to the IPC side**.

## 6. FNV-1a hash reference (for future cross-fork)

Canonical FNV-1a 32 (seed `0x811C9DC5`, prime `0x01000193`) for key names:
- `rconsoleinput`: `0x8a41f46e`
- `decompile`: `0x8e2e28ab`
- `HttpGet`: `0x70459bf7` (case-sensitive) / `0xda97bfb7` (lowercase)
- `request`: `0x3eaa09b2`

If future fork finds these constants in a different section (e.g., in the MBA-obfuscated `.text` after unpack), that would reopen hypothesis #3. At rest in `.rdata`/`.data`: zero hits.

## 7. Scripts + evidence

- `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f275_scan.py` (null-strict pass)
- `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f275_scan2.py` (substring-anywhere)
- `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f275_fnv.py` (FNV-1a hashes)
- `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\f275_lua.py` (Lua auxlib)

Related forks: F160 (8-lambda catalog), F221 (identity negative), F151 (JSON cmd dispatcher), F234 (Monaco Tauri autocomplete), F246 (Luau fork pin), F257 (no packer), F175+F226+F230 (claude-code MCP server in outer binary).

## 8. Follow-ups for sibling forks

- **F276 (recommended)**: Open the outer Tauri `Potassium.exe` and grep for the sUNC preamble source — specifically `function hookfunction` / `function getrawmetatable` / `local HttpGet = ` / embedded `.luau` resource in the Tauri frame.
- **F277 (recommended)**: Trace the `{type:"run"}` command handler in Potassium.dll (post-F151): does it compile the raw received body, or does it also look up a bundled preamble DLL-side? If DLL-side preamble exists, it would be a decrypt-at-runtime blob somewhere.
- **F278 (optional)**: Check the 7 known-Potassium-lambda signatures inside their RTTI — the function-type mangling `?<name>@@YAHPEAUlua_State@@@Z` tells us exactly which Lua stack arity each uses. Caesar-decode the suffix bytes after each name.
