# gap-07: sUNC Luau preamble in outer Potassium.exe

Date: 2026-11-30
Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
SHA256: `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (verified this session with certutil, matches brief)
Size: 28,502,528 bytes

## Verdict

**preamble-NOT-found (as an executable Luau sUNC bootstrap). Candidate A refuted.**

What IS there: a Monaco-style TypeScript declaration block (`declare function ...`) listing 173 sUNC-surface names, with no bodies. That is editor autocomplete typing, not a bootstrap that runs. Fallback step 8 of the brief hit; nothing in the binary defines `hookfunction` or any other sUNC name as a Luau function that executes.

## Tooling caveat (REA not used for the result)

- `mcp__rea__open_binary` hung for 1800 s on two attempts (`/c/...`, `/C:/...` and `/Users/dasti/...` path forms were tried; the first two were rejected by the server with ENOENT, the third timed out with no response). The F283 attempt in `_empty/2026-11-29-F283-luau-preamble-STATUS.md` is also still `IN_PROGRESS` with no findings, so this is a repeatable stall, not a one-off.
- `mcp__rea__close_binary` returned `{"result":null}` (no session was bound).
- All byte evidence below comes from a direct PE parse plus byte-offset regex scans, run as `python -I` on the target file (read-only, nothing executed). Scripts: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\scan_preamble.py`, `scan2.py`, `scan3.py`.
- Consequence: the REA steps 2-5 (search_strings, inspect_pe_resources, search_bytes) were NOT run through REA. Equivalent raw scans were run instead. Re-run through REA once the stall is understood, before treating this as closed.

## PE layout (byte-cited, scan_preamble.py output)

PE32+ (magic `0x20b`), 6 sections:

| Section | VA | vsize | raw | rsize |
|---|---|---|---|---|
| .text | 0x1000 | 0xe9f2c7 | 0x400 | 0xe9f400 |
| .rdata | 0xea1000 | 0xb8c2c0 | 0xe9f800 | 0xb8c400 |
| .data | 0x1a2e000 | 0xb470 | 0x1a2bc00 | 0x8c00 |
| .pdata | 0x1a3a000 | 0xd1574 | 0x1a34800 | 0xd1600 |
| .rsrc | 0x1b0c000 | 0x1bae0 | 0x1b05e00 | 0x1bc00 |
| .reloc | 0x1b28000 | 0xcfe4 | 0x1b21a00 | 0xd000 |

File-offset to VA in .rdata: VA = raw + 0x1800 (0xea1000 - 0xe9f800). Verified on the TS block start (0x149eac1 -> 0x14a02c1, matches scan2.py output).

## Hit 1: TypeScript declaration block (sUNC surface, types only)

- `declare function` occurrences: 174 raw ASCII matches, 173 parsed as declarations.
- Span: file 0x149eac1 .. 0x160f105 (VA 0x14a02c1 .. 0x1610905), in `.rdata`.
- Format: `declare function NAME(params): ret` lines separated by `\n`. Example at file 0x1569900 (VA 0x156b100):
  `ionhash(func: Function): string\ndeclare function hookfunction(target: Function, hook: Function): Function\ndeclare function iscclosure(func: Function): boolean\nd...`
- Other signatures at file 0x156a632 (getrawmetatable, hookmetamethod, getnamecallmethod) and 0x156a98e (identifyexecutor, httpget, messagebox) are in the same block.

Declared-name list (in file order, parsed from the 173 matches):

warn spawn wait Wait delay Delay elapsedTime ElapsedTime tick time version Version printidentity collectgarbage stats Stats settings UserSettings PluginManager DebuggerManager create_comm_channel get_comm_channel getactors getactorthreads getdeletedactors is_parallel run_on_actor run_on_thread getfunctionhash hookfunction iscclosure isexecutorclosure isfunctionhooked islclosure isnewcclosure isourthread loadstring newcclosure newlclosure restorefunction setstackhidden rconsoleclear rconsolecreate rconsoledestroy rconsoleerror rconsoleinfo rconsoleinput rconsoleprint rconsolesettitle rconsolewarn filtergc getgc getgenv getreg getrenv getsenv gettenv appendfile delfile delfolder dofile isfile isfolder listfiles loadfile makefolder readfile writefile isrbxactive keypress keyrelease keytap mouse1click mouse1press mouse1release mouse2click mouse2press mouse2release mousemoveabs mousemoverel mousescroll fireclickdetector fireproximityprompt firetouchinterest getcallbackvalue getcustomasset gethui getinstances getnilinstances getrendersteppedlist getnamecallmethod getrawmetatable hookmetamethod isreadonly makereadonly makewritable setnamecallmethod setrawmetatable setreadonly clearteleportqueue getfflag getfflagtype getfpscap gethwid getobjects httpget identifyexecutor messagebox queueonteleport request saveinstance setclipboard setfflag setfpscap setrbxclipboard getbspval gethiddenproperties gethiddenproperty getpcd getproperties getproximitypromptduration getsimulationradius isnetworkowner isscriptable sethiddenproperty setproximitypromptduration setscriptable setsimulationradius decompile dumpbytecode getcallingscript getloadedmodules getrunningscripts getscriptbytecode getscriptclosure getscriptfromthread getscripthash getscripts getscriptthread getthreadidentity setthreadidentity cansignalreplicate firesignal getconnection getconnections getsignalarguments getsignalargumentsinfo getsignalwhitelist replicatesignal cloneref compareinstances require getfenv gcinfo print type typeof assert error tostring tonumber rawequal rawget rawset rawlen setfenv ipairs pcall xpcall select loadstring newproxy unpack

Note: the brief's list (rconsoleinput, decompile, request, HttpGet, messagebox, ...) is present in the declarations. This block is the full sUNC type surface Potassium's editor offers, which matches the F275 "absent from the DLL" finding: the surface lives in the outer EXE as declarations, not as implementations.

## Hit 2: Lua-side chunk (MoonScript runtime, not sUNC)

- CRLF Lua (`\r\n`-terminated lines), 203 `\r\nlocal ` statements, span file 0x158282f .. 0x15a6dc7 (VA 0x158402f .. 0x15a85c7; VA = raw + 0x1800).
- Contents: MoonScript runtime helpers (`moon`, `mtype`, `pos_to_line_col`, `get_closest_line`, `debug_posmap`, `dump`, `split`, `trim`), plus `safe_module` at file 0x1584bf1 (VA 0x15863f1):
  `safe_module = function(name, tbl)\r\n  return setmetatable(tbl, {\r\n    __index = function(self, key)\r\n      return error("Attempted to import non-existent ...`
- Not a sUNC bootstrap. Contains no `hookfunction`, `getgenv`, `getrawmetatable`, `newcclosure`, `checkcaller`, `cloneref` or `identifyexecutor` implementation (grep: 0 assignment-form hits for each, see below).

Assignment-form search across the whole file (`name = function`, `name=function`):
- hookfunction, getgenv, getrawmetatable, newcclosure, identifyexecutor, checkcaller, cloneref, isexecutorclosure: 0 hits each.
- `function getgenv` appears once at file 0x1569e45, inside the TS block (`declare function getgenv`), not as a definition.

## Marker sweep (ASCII, byte offsets, scan_preamble.py)

Present (raw ASCII count, first file offset):
- `function hookfunction` 1 @ 0x1569900 (TS block)
- `function getrawmetatable` 1 @ 0x156a632 (TS)
- `function newcclosure` 1 @ 0x1569af1 (TS)
- `function identifyexecutor` 1 @ 0x156a98e (TS)
- `hookmetamethod` 1 @ 0x156a67a (TS)
- `return setmetatable` 3 @ 0x1584c16 (Lua chunk, safe_module)
- `__index = function` 6 @ 0x1584c36 (Lua chunk)
- `rawget` 15 @ 0x15838b7 (Lua chunk)
- `collectgarbage` 2 @ 0x14f98f6 (TS)
- `declare function` 174 @ 0x149eac1 (TS)
- `.lua` 13 @ 0x15744e2 (incl. `.luau` 1 @ 0x15744e2)
- `loadstring` 14 @ 0x1569aa4 (TS and Lua chunk)
- `getfenv` 11 @ 0x15849e1 (Lua chunk)

Absent (0 hits, ASCII and UTF-16LE):
- `function checkcaller`, `local HttpGet`, `function debug.getupvalue`, `function crypt`, `local function __namecall`, `coroutine.wrap`, `declare namespace`, `tauri.conf.json`, `lua-preamble`, `sunc-bootstrap`, `bootstrap.luau`.
- `\nfunction NAME(` (Luau function definition at line start): 0 hits. `\nlocal function `: 0 hits. `\x00f\x00u\x00n\x00c` (UTF-16LE "function"): 0 hits.

UTF-16LE sweep: an earlier shell-based attempt was broken (null-byte stripping in command substitution) and is discarded. The Python sweep in scan_preamble.py encodes markers as UTF-16LE and is the valid result, but it found no UTF-16 hits for any marker above.

## Compressed-blob check (scan3.py, scan2.py)

- gzip magic `1F 8B 08`: 2 raw hits (0x102213d, 0x142388a). Both fail to decompress as gzip streams (header-only magic, not real gzip). Not a payload.
- zstd `28 B5 2F FD`: 0. bzip2 `BZh`: 0. brotli `CE B2 CF 81`: 0.
- zlib `78 9C`: 141 hits; `78 DA`: 124 hits. These two byte pairs are too common in x64 code and tables to be a signal. Not decoded; not evidence of a compressed bootstrap.

## What the binary is NOT carrying

- No Luau-form sUNC function bodies (no `\nfunction NAME(`, no `local function`, no `name = function` for any sUNC name).
- No embedded `.luau` / `.lua` resource with a bootstrap filename (`lua-preamble`, `sunc-bootstrap`, `bootstrap.luau`, `tauri.conf.json` all absent).
- `.rsrc` is 0x1bc00 raw bytes (scan_preamble.py section table). Not inspected at resource-tree level here (inspect_pe_resources not run through REA). Its size is too small to hold a full preamble as a single blob, but this is not verified against the resource directory.

## Implications for the hypothesis

- The brief's hypothesis (Tauri outer EXE prepends a Luau sUNC preamble to every `{type:"run",body:...}`) is **refuted for this binary** as far as static bytes show. No prepend source exists here.
- The TS declaration block is a UI-side autocomplete asset. It does not run code.
- Where the sUNC behaviour actually lives remains open. Candidates to check next (not ranked; need evidence first):
  - the Potassium.dll side: F275 already shows the full surface is absent from the DLL under tested encodings and hashes, so the implementations must be built from C++ registrations, not from text. Check whether the DLL registers names through a table or a hash-keyed dispatch (F275 says FNV-1a was tried for names; check the dispatch tables directly).
  - the MoonScript Lua chunk (0x158282f..0x15a6dc7) as a sandbox/helper layer that is loaded at runtime from the DLL, not from the EXE.
- Do not write up "sUNC is in the EXE" from these declarations alone. They are type names, not behaviour.

## Next steps (not done here)

1. Get REA working on this binary (the open_binary stall needs a timeout raised or a snapshot route) and rerun the REA steps: search_strings for the markers, inspect_pe_resources on .rsrc, search_bytes for compressed magics. Confirm the byte results above.
2. Update the F283 status doc in `_empty/` from IN_PROGRESS to this verdict (not done in this pass).
3. Query the Potassium.dll side for how names are registered (dispatch table / hash keying), since the EXE holds no implementations.

## Byte-cite index

- SHA256 verified: certutil output, this session.
- PE sections: scan_preamble.py, this session.
- TS block span and `declare function` count (174 raw / 173 parsed): scan_preamble.py and scan2.py, this session.
- Lua chunk span (203 `\r\nlocal `): scan3.py, this session.
- Zero-hit markers: scan_preamble.py and scan2.py, this session.
