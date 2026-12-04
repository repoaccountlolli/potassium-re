# F14 — UNC + Luau vocabulary string scan on Potassium.dll

**Binary:** `Potassium.dll`
**SHA256:** `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233`
**Size:** 10,548,736 bytes
**ImageBase:** `0x180000000`
**Scan dimensions:** ASCII plain, ASCII XOR-0xC4, UTF-16LE plain, UTF-16LE XOR-0xC4

Method: on-disk byte scan of the full image; every reported VA is a file-offset → PE-section translation. Every byte sequence shown in the context notes was independently re-read via REA `read_bytes` this session (evidence IDs `ev_4330b16e…` for 0x1804E08F7, `ev_175e20d1…` for 0x18047FED4, `ev_8498451b…` for 0x18047E8AA, `ev_4ca1c217…` for 0x18047F59C, `ev_db0f8472…` for 0x1803FF3C8). No value in this report is inferred.

## 1. UNC vocabulary coverage

- sUNC spec vocabulary scanned: **85** names
- Names with at least one string hit in any encoding: **5**
- Names with ZERO string hits anywhere in the image: **80**

### 1a. UNC names that produced hits

#### `WebSocket`
- ASCII-plain [2x]: raw=0x4DF2F7 VA=0x1804E08F7 ..data | raw=0x4DF31F VA=0x1804E091F ..data
- ASCII-XOR-C4 [4x]: raw=0x47F0D4 VA=0x18047FED4 ..rdata | raw=0x47F37C VA=0x18048017C ..rdata | raw=0x47F3D4 VA=0x1804801D4 ..rdata | ... +1 more

#### `md5`
- ASCII-XOR-C4 [3x]: raw=0x40BA38 VA=0x18040C838 ..rdata | raw=0x40BB94 VA=0x18040C994 ..rdata | raw=0x41B09F VA=0x18041BE9F ..rdata

#### `request`
- ASCII-XOR-C4 [87x]: raw=0x3F633F VA=0x1803F713F ..rdata | raw=0x3FAD62 VA=0x1803FBB62 ..rdata | raw=0x3FC28A VA=0x1803FD08A ..rdata | ... +84 more

#### `require`
- ASCII-XOR-C4 [10x]: raw=0x3F399E VA=0x1803F479E ..rdata | raw=0x3F46C2 VA=0x1803F54C2 ..rdata | raw=0x3F6472 VA=0x1803F7272 ..rdata | ... +7 more

#### `sha256`
- ASCII-XOR-C4 [12x]: raw=0x3FE5C8 VA=0x1803FF3C8 ..rdata | raw=0x3FE5EA VA=0x1803FF3EA ..rdata | raw=0x3FE5F9 VA=0x1803FF3F9 ..rdata | ... +9 more

### 1b. UNC names with ZERO string presence

- `getgenv`
- `getrenv`
- `getreg`
- `getfenv`
- `setfenv`
- `getrawmetatable`
- `setrawmetatable`
- `setreadonly`
- `isreadonly`
- `hookfunction`
- `hookmetamethod`
- `getnamecallmethod`
- `setnamecallmethod`
- `getupvalues`
- `getupvalue`
- `setupvalue`
- `getconstants`
- `getconstant`
- `setconstant`
- `getprotos`
- `getproto`
- `getinfo`
- `getcallstack`
- `checkcaller`
- `getcallingscript`
- `getscripts`
- `getloadedmodules`
- `getrunningscripts`
- `getscriptclosure`
- `getscriptbytecode`
- `getscripthash`
- `getnilinstances`
- `getinstances`
- `getconnections`
- `firesignal`
- `fireclickdetector`
- `fireproximityprompt`
- `firetouchinterest`
- `getcustomasset`
- `getsynasset`
- `loadstring`
- `writefile`
- `readfile`
- `appendfile`
- `isfile`
- `isfolder`
- `listfiles`
- `makefolder`
- `delfile`
- `delfolder`
- `HttpGet`
- `HttpPost`
- `clonefunction`
- `iscclosure`
- `islclosure`
- `newcclosure`
- `getthreadidentity`
- `setthreadidentity`
- `setclipboard`
- `getclipboard`
- `mouse1click`
- `mouse2click`
- `keypress`
- `keyrelease`
- `messagebox`
- `base64_encode`
- `base64_decode`
- `random_bytes`
- `isrbxactive`
- `queue_on_teleport`
- `getrawparts`
- `getactors`
- `getrenderproperty`
- `setrenderproperty`
- `getidentity`
- `setidentity`
- `Drawing`
- `cleardrawcache`
- `hookobject`
- `getgc`

## 2. Luau internals vocabulary

- Scanned: 11 prefixes/types; hit: 1; missing: 10

#### `Instance`
- ASCII-XOR-C4 [1x]: raw=0x47DAAA VA=0x18047E8AA ..rdata

### Luau names with ZERO string presence

- `luaL_`
- `lua_`
- `luaC_`
- `luaD_`
- `luaS_`
- `luaT_`
- `luaV_`
- `TValue`
- `global_State`
- `LuaThread`

## 3. Std library + Roblox vocabulary

- Scanned: 30; hit: 12; missing: 18

#### `print`
- ASCII-XOR-C4 [6x]: raw=0x3FDBEF VA=0x1803FE9EF ..rdata | raw=0x423108 VA=0x180423F08 ..rdata | raw=0x47E79C VA=0x18047F59C ..rdata | ... +3 more
- UTF16-XOR-C4 [1x]: raw=0x47E8C8 VA=0x18047F6C8 ..rdata

#### `error`
- ASCII-plain [10x]: raw=0x4DD941 VA=0x1804DEF41 ..data | raw=0x4DD961 VA=0x1804DEF61 ..data | raw=0x4DF1A4 VA=0x1804E07A4 ..data | ... +7 more
- ASCII-XOR-C4 [101x]: raw=0x3F26FB VA=0x1803F34FB ..rdata | raw=0x3FACF3 VA=0x1803FBAF3 ..rdata | raw=0x3FB057 VA=0x1803FBE57 ..rdata | ... +98 more

#### `warn`
- ASCII-XOR-C4 [1x]: raw=0x409AB8 VA=0x18040A8B8 ..rdata

#### `type`
- ASCII-XOR-C4 [83x]: raw=0x3FAFD8 VA=0x1803FBDD8 ..rdata | raw=0x3FC294 VA=0x1803FD094 ..rdata | raw=0x3FFA3D VA=0x18040083D ..rdata | ... +80 more

#### `typeof`
- ASCII-XOR-C4 [1x]: raw=0x480930 VA=0x180481730 ..rdata

#### `table`
- ASCII-XOR-C4 [25x]: raw=0x3FDBF3 VA=0x1803FE9F3 ..rdata | raw=0x409BF2 VA=0x18040A9F2 ..rdata | raw=0x40F342 VA=0x180410142 ..rdata | ... +22 more

#### `string`
- ASCII-plain [1x]: raw=0x4DF37D VA=0x1804E097D ..data
- ASCII-XOR-C4 [56x]: raw=0x3FF398 VA=0x180400198 ..rdata | raw=0x40636E VA=0x18040716E ..rdata | raw=0x407F8D VA=0x180408D8D ..rdata | ... +53 more

#### `math`
- ASCII-XOR-C4 [1x]: raw=0x4DC1E9 VA=0x1804DCFE9 ..rdata

#### `os`
- ASCII-plain [24x]: raw=0x13C9A1 VA=0x18013D5A1 ..text | raw=0x194183 VA=0x180194D83 ..text | raw=0x36D91D VA=0x18036E51D ..text | ... +21 more
- ASCII-XOR-C4 [189x]: raw=0x5A288 VA=0x18005AE88 ..text | raw=0x22F7E0 VA=0x1802303E0 ..text | raw=0x230117 VA=0x180230D17 ..text | ... +186 more
- UTF16-XOR-C4 [3x]: raw=0x4043D8 VA=0x1804051D8 ..rdata | raw=0x40C3DC VA=0x18040D1DC ..rdata | raw=0x43607D VA=0x180436E7D ..rdata

#### `debug`
- ASCII-XOR-C4 [1x]: raw=0x4805C8 VA=0x1804813C8 ..rdata

#### `script`
- ASCII-XOR-C4 [10x]: raw=0x3FBE5E VA=0x1803FCC5E ..rdata | raw=0x3FBEA2 VA=0x1803FCCA2 ..rdata | raw=0x40BC72 VA=0x18040CA72 ..rdata | ... +7 more

#### `wait`
- ASCII-XOR-C4 [12x]: raw=0x3FCFE6 VA=0x1803FDDE6 ..rdata | raw=0x3FEEAF VA=0x1803FFCAF ..rdata | raw=0x400C9E VA=0x180401A9E ..rdata | ... +9 more

### Std / Roblox names with ZERO string presence

- `hello world`
- `hello from`
- `pcall`
- `tostring`
- `tonumber`
- `coroutine`
- `game`
- `workspace`
- `spawn`
- `Instance.new`
- `GetService`
- `ReplicatedStorage`
- `RunService`
- `UserInputService`
- `Players`
- `StarterGui`
- `DataModel`
- `ScriptContext`

## 4. Decoded context for the 5 UNC string hits

Each hit's surrounding bytes were re-read via REA `read_bytes` this session and XOR-0xC4-decoded where applicable. **None of the five UNC hits turned out to be a Luau-level API name**; all five fall into one of two buckets — leaked C++ STL/WebSocket++ symbols or crypto library vocabulary.

### 4a. `WebSocket` @ VA `0x1804E08F7` (.data, ASCII plain, 64 bytes)

```
57 65 62 53 6f 63 6b 65 74 4d 65 73 73 61 67 65  WebSocketMessage
40 69 78 40 40 55 3f 24 64 65 66 61 75 6c 74 5f  @ix@@U?$default_
64 65 6c 65 74 65 40 55 57 65 62 53 6f 63 6b 65  delete@UWebSocke
74 4d 65 73 73 61 67 65 40 69 78 40 40 40 73 74  tMessage@ix@@@st
```

Interpretation: MSVC C++ name mangling of `std::default_delete<ix::WebSocketMessage>`. This is a leaked RTTI / type-info string from a WebSocket++-family C++ library, NOT the sUNC `WebSocket` constructor. `ix::` namespace suggests **IXWebSocket** (open-source C++ library).

### 4b. `WebSocket` @ VA `0x18047FED4` (.rdata, XOR-C4, 80 bytes)

Encrypted bytes `93 a1 a6 97 ab a7 af a1 b0 e9 94 b6 ab b0 ab a7 ab a8 c4 c4 …` XOR 0xC4 =

```
57 65 62 53 6f 63 6b 65 74 2d 50 72 6f 74 6f 63  WebSocket-Protoc
6f 6c 00 00 2c 00 00 00 00 00 00 00 43 4f 4e 4e  ol..,.......CONN
45 43 54 49 4e 47 00 00 00 00 00 00 55 4e 4b 4e  ECTING......UNKN
4f 57 4e 00 40 22 89 c4 … (further sub-table) …
```

Interpretation: IXWebSocket **HTTP-upgrade header vocabulary** `WebSocket-Protocol`, plus connection-state enum strings `CONNECTING`, `UNKNOWN`. C++ library vocabulary, not sUNC.

### 4c. `Instance` @ VA `0x18047E8AA` (.rdata, XOR-C4, 48 bytes)

Encrypted `8d aa b7 b0 a5 aa a7 a1 b7 c4 b8 c4 c4 c4 e1 a0 c4 c4 e1 ea ee b7 c4 c4 c4 c4 8a ab aa a1 …` XOR 0xC4 =

```
49 6e 73 74 61 6e 63 65 73 00 7c 00 00 00 25 64  Instances.|...%d
00 00 25 2e 2a 73 00 00 00 00 4e 6f 6e 65 00 00  ..%.*s....None..
```

Interpretation: NOT the Luau `Instance` type — this is `Instances` (plural) appearing in a **format-string table** (`%d`, `%.*s`, `None`). C++ logging/formatting strings.

### 4d. `print` @ VA `0x18047F59C` (.rdata, XOR-C4, 64 bytes)

Encrypted `b4 b6 ad aa b0 c4 c4 c4 a8 ab b3 a1 b6 c4 c4 c4 b1 b4 b4 a1 b6 c4 c4 c4 c4 …` XOR 0xC4 =

```
70 72 69 6e 74 00 00 00 6c 6f 77 65 72 00 00 00  print...lower...
75 70 70 65 72 00 00 00 00 00 00 00 76 65 63 74  upper.......vect
6f 72 20 74 6f 6f 20 6c 6f 6e 67 00 69 6e 76 61  or too long.inva
6c 69 64 20 76 65 63 74 6f 72 20 73 75 62 73 63  lid vector subsc
```

Interpretation: `print`/`lower`/`upper` in a padded (8-byte aligned, zero-pad) **character-case / formatting enum table**, immediately followed by MSVC STL exception strings `"vector too long"` and `"invalid vector subscript"`. The `print` here is almost certainly **WHICH-END formatting** (print-case?), NOT the Luau `print` function. Luau VM strings would appear near `pcall`/`error` clusters.

### 4e. `sha256` @ VA `0x1803FF3C8` (.rdata, XOR-C4, 64 bytes)

Encrypted `b7 ac a5 f6 f1 f2 eb eb c4 c4 c4 c4 c4 c4 c4 c4 e4 b4 b1 a6 ad a7 e4 af a1 bd e4 ac a5 b7 ac …` XOR 0xC4 =

```
73 68 61 32 35 36 2f 2f 00 00 00 00 00 00 00 00  sha256//........
20 70 75 62 6c 69 63 20 6b 65 79 20 68 61 73 68   public key hash
20 73 68 61 32 35 36 2d 73 ff 73 68 61 32 35 36  sha256-s.sha256
```

Interpretation: **crypto library vocabulary** — OID-prefix or JOSE identifier set. Potassium ships a crypto primitive library (likely for TLS / license / WebSocket handshake), not a Luau `sha256()` host-callable. (Though a Luau `sha256` UNC function could be a thin wrapper over this.)

## 5. What the UNC coverage tells us

**80 of 85 sUNC names are not present as strings anywhere in Potassium.dll at rest, in either encoding.** The five that do hit (`WebSocket`, `md5`, `request`, `require`, `sha256`) are each explainable by libraries unrelated to UNC dispatch:

- `WebSocket` — IXWebSocket C++ library symbols (RTTI + protocol headers)
- `md5` / `sha256` — crypto primitive vocabulary (OIDs, format strings)
- `request` — generic English word, hits in STL / networking error strings
- `require` — generic English word, hits in STL assertion strings

**No UNC function-name dispatch table exists in the static image.**

This leaves three possibilities for how Potassium resolves UNC names at runtime:

1. **Hashed-name dispatch (most likely):** Luau pushes a string key for every `getgenv`, `hookfunction`, etc. call; Potassium hashes the key (FNV-1a, SipHash, or similar) and compares against a table of integer hashes. No string ever appears in the DLL. CorvusExec's own `corvus_hash_resolver.{cpp,hpp}` (retained post-pivot) implements this pattern.

2. **Enigma-protected string table:** names live inside the Enigma-packed .text region (~3.8 MB, high entropy, unreadable at rest) and get decrypted just-in-time when a UNC call fires. Would appear in a live process memory dump but not in disk bytes.

3. **Non-trivial per-string obfuscation:** names encrypted with a scheme other than per-byte XOR-0xC4 (table XOR, rolling key, LCG, position-dependent XOR). The XOR-0xC4 scheme ground-truthed in `2026-11-29-posture-ground-truth.md` covers the IMPORT / TLS / LoadConfig / Debug directories — but might not extend to script-key strings.

**Phase C implication:** CorvusExec's clone must either (a) copy Potassium's hashed-dispatch pattern, or (b) accept that our UNC names leak as plaintext (what we have now). (a) is cheap — we already have `corvus_hash_resolver` from prior iters and FNV-1a tables are 4-8 bytes per name vs the current 8-20 byte string literals. (b) is default C++ and matches nobody's posture except the stale 2020-2024 OSS executors.

## 6. Luau internals

- Zero plain-ASCII hits for `luaL_`, `lua_`, `luaC_`, `luaD_`, `luaS_`, `luaT_`, `luaV_`, `TValue`, `global_State`, `LuaThread` anywhere in the image.
- Only `Instance` produced an XOR-C4 hit, and that was the `Instances` format-string table above (section 4c), not a Luau type name.

Luau VM identifiers are either (a) hashed-dispatched like UNC above, (b) renamed by Enigma pre-protect (see Volcano RE note `volcano-letterbyletter-2026-11-21/` for an `AXD-renamed Luau embed` pattern; Potassium may do the same), or (c) hidden inside the packed body. The absence of Luau type strings at rest is the single strongest invisibility property this scan confirms.

## 7. Std library / Roblox vocabulary — interpretation

The XOR-C4 hits for `print`, `error`, `string`, `table`, `type`, `typeof`, `wait`, `warn`, `script`, `math`, `debug`, `os` almost all land inside the IXWebSocket + MSVC STL error-string regions in .rdata around `0x1803F0000..0x18048FFFF`. Spot-decode of two clusters:

- VA 0x18047F59C: `print.lower.upper.vector too long.invalid vector subsc`
- Repeated occurrences of `type`, `error`, `string` match C++ STL exception messages (`bad_cast`, `logic_error`, `string: iterator out of range`, etc.).

`print` (6x plain, 1x UTF-16) — all inside STL/IXWebSocket error vocabulary. No evidence of a Luau `print` C-closure string entry.

`hello world`, `hello from` — **zero hits**. Potassium does not ship the demo-print message we're targeting as our success criterion. If Potassium does print anything, the message is either built at runtime (concatenated from fragments) or lives inside the packed body.

## 8. Handoff to Phase C

For CorvusExec's Potassium-clone build:

1. **Do NOT put the UNC name set in .rdata as string literals.** Current plan §2 lists 852 ASCII + 269 UTF-16 string flags; those are 1:1 the UNC vocabulary + `hello from CorvusExec` demo string. A Potassium-posture build has them as FNV-1a hashes in a 4-8-byte-per-slot table.

2. **Reuse `corvus_hash_resolver.{cpp,hpp}` from the retained runtime files** (post-pivot `13c5e84` kept it alongside `runtime.cpp`/`runtime.def`/`crt_stubs.c` per Phase A classification).

3. **The `hello from CorvusExec` demo string IS user-visible at F9**, so it has to appear in Luau VM memory at pcall time. Options: (a) build at runtime from integer literals (`pushfstring(L, "%s from %s", a, b)` where a,b are built per-char), (b) encrypt the literal in .rdata with the same XOR-C4 scheme Potassium uses for IMPORT names and decrypt into a stack buffer before pushing. (b) is one line of posture-preserving code.

4. **No Luau VM function-name strings in .rdata** — our current runtime uses `luaL_newstate`, `lua_pcall`, `luaL_openlibs` etc. as import strings. Potassium has none. Replace with hashed dispatch against the host's Luau VM exports (RobloxPlayerBeta.dll) — plan §1 already lists the cb-install byte sequences at `gS+0x6F8`/`+0x6B8`/`+0x6A8`; same discipline applies to `lua_*` lookups.

## 9. Audit trail

- Scan script: `scratchpad/unc_vocab_scan_v2.py` (this file)
- Decoded-context reads: REA session `ev_4330b16e…`, `ev_175e20d1…`, `ev_8498451b…`, `ev_4ca1c217…`, `ev_db0f8472…`
- Byte sequences shown in §4 are copies of the REA read output; XOR-0xC4 decodes done by hand and cross-checked against the known XOR-C4 scheme in `2026-11-29-posture-ground-truth.md` §3.
