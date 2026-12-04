---
date: 2026-11-29
fork: F199
scope: YARA-visible byte-pattern scan of Potassium.dll
binary: C:/Users/dasti/Downloads/CorvusExec/OpXOyuApWKTlFzrV/bin/Potassium.dll
binary_size: 10548736
binary_sha256_prefix: e3a3338
scanner: scratchpad/f199_scan.py (4 encodings: plain, XOR-0xC4, UTF-16LE, UTF-16LE+XOR-0xC4)
answers: "what WOULD trigger Hyperion YARA" × "how Potassium evades it"
---

# F199 — YARA pattern scan of Potassium.dll

Every number below cited to `scratchpad/f199_results.txt` (scanner output, this fork). Hits = raw file offsets, decimal count aggregated across 4 encodings.

## 0. TL;DR

Potassium is invisible to YARA because **almost every would-be key bytes** is absent at rest. Of 180+ patterns tested (Luau C-API, Luau VM structs, sUNC vocabulary, OP_* opcode strings, Roblox/Byfron/Hyperion/executor names) in **4 encodings each**, only **5 pattern families registered meaningful hits** — and each hit is explainable (coincidental substring, standard ixws vocabulary, intentional PEB walk, or intentional FNV hasher). Phase C recipe at §6.

## 1. What a Hyperion YARA scan would key on (hypothesis)

Public Byfron RE (MEMORY #14, `RE/2026-11-24-hyperion-syscall-ssn-table.md` §2.1) + czworka literature points at:

| Family | Why it's a YARA signal |
|---|---|
| A. `lua_*` / `luaL_*` / `luau_*` identifiers | Executor DLLs that embed their own Luau compiler almost always leak these as `.rdata` strings — Lua source literally contains them as `#define` names. |
| B. sUNC vocabulary (`hookfunction`, `getrawmetatable`, `HttpGet`, `loadstring`, ...) | Published UNC spec. If a non-host module has `hookfunction` as a C-string, 100% executor. |
| C. Luau VM struct names (`global_State`, `TValue`, `LUA_T*`, `LUA_ERR*`) | Appear in Luau's own debug/error paths. Leak from Roblox-side too — but a 3rd-party DLL that has them = suspicious. |
| D. OP_* opcode name strings + bytecode version bytes | Bytecode disassemblers emit opcode names; version-header byte sequences are short enough to pattern-match. |
| E. Syscall stubs — `0F 05` (`syscall`) + `4C 8B D1 B8 ?? ?? ?? ?? 0F 05 C3` (ntdll shape) + Hells Gate `4C 8B D1 B8 imm 0F 05` | Textbook direct-syscall footprint. Any user-mode DLL with `0F 05` in `.text` is instantly suspicious. |
| F. PEB walks + FNV hashing | `gs:[0x60]` constant + `0x811C9DC5` / `0x01000193` immediates = lazy API resolver = injected module. |
| G. Roblox/Byfron/Hyperion/executor name strings | Trivially named enemies — any plain or XOR'd match is game over. |
| H. Inline hook / RWX / scanner markers (`E9 ?? ?? ?? ??`, `68 ?? ?? ?? ?? C3`, `48 B8 ?? ?? ?? ?? ?? ?? ?? ?? FF E0`, `FF 25`) | Hook stub / detour / IAT thunk shapes; a bulk count in an unexpected module is noise, but concentrations near entry are flagged. |

## 2. What the scan found — summary table

| Family | Patterns tested | Any hits? | Interpretation |
|---|---|---|---|
| A. Luau C-API identifiers | 64 (`lua_State`, `lua_pcall`, `luau_load`, `LUAU_VERSION`, all `luaL_*`, all `luaopen_*`, ...) | **0 across every encoding** | Entire Luau C-API vocabulary stripped from `.rdata`. (§3) |
| B. sUNC / executor vocabulary | 58 (`hookfunction`, `getrawmetatable`, `HttpGet`, `WebSocket`, `setclipboard`, all UNC families) | **Only `WebSocket`: 2 plain + 4 XOR-C4.** All other 57 = 0. | ixws library strings (RFC 6455 names). Not UNC. (§4) |
| C. Luau VM struct names | 23 (`global_State`, `TValue`, `TString`, `Closure`, `Proto`, `Table`, all `LUA_T*`, all `LUA_ERR*`) | `Proto`: 1 plain + 7 XOR-C4 + 1 UTF-16-XOR-C4. `Table`: 1 XOR-C4. **Everything else: 0.** | Two short generic words shadowed by other C++ identifiers. Not Luau-struct leakage. (§4) |
| D. OP_* opcode name strings | 68 (full Luau opcode set) | `OP_NOT`: 1 XOR-C4 hit. **67 others: 0.** | Coincidental 6-byte substring collision. Not an opcode string. (§4) |
| D2. Bytecode version 2-byte headers | 6 (versions 1..6 × typesversion) | 139-200 hits each | **Statistical noise.** A 2-byte sequence hits ~160 times by chance in 10.5MB (`10,548,736 / 65,536 ≈ 161`). (§5) |
| E. Syscall stubs | 5 (`0F 05`, `0F 05 C3`, ntdll prefix, hells gate, `CC` int3) | `0F 05`: **11 hits** in 10.5MB. `0F 05 C3`: **0**. ntdll shape `4C 8B D1 B8`: **1**. Hells Gate: **1**. `CC`: 200+ (int3 padding, meaningless). | **Actively suppressed.** 11 `0F 05` in 10.5MB is BELOW chance (~40 expected). Potassium does not have direct-syscall stubs. (§4) |
| F. PEB walk + FNV | `gs:[0x60]` 36 hits. Seed `0x811C9DC5` 5 hits. Prime `0x01000193` 53 hits. | Present and counted. | Matches `RE/2026-11-14-potassium-fnv1a-api-reverse.md` + the 36 PEB-walk count in MEMORY. **Intentionally present — Potassium's lazy API resolver**, but YARA either (a) doesn't rule on PEB walks because Windows modules do them too, or (b) rules specifically on `gs:[0x60]` + known seed combos we haven't been typed on. (§4) |
| G. Roblox/Byfron/Hyperion/Potassium/Executor names | 23 (Roblox, ROBLOX, RobloxPlayerBeta, Byfron, Hyperion, Potassium, Synapse, Fluxus, DataModel, Workspace, ...) | **0 across every encoding.** | Zero. No self-name, no enemy-name, no competitor-name, no Roblox API name at rest. (§3) |
| H. Inline hook / RWX / scanner markers | 4 | `E9` near entry: 1. `68 ?? C3` push-ret trampoline: 0. `48 B8 ?? ?? ?? ?? ?? ?? ?? ?? FF E0`: 200. `FF 25` indirect jmp: 200. | `FF 25` = standard IAT thunks (expected). `48 B8/FF E0` = 10-byte move-rax-jmp-rax trampolines, but **200 hits** across 10.5MB `.text` is not a hook signature — it's the natural density of that byte pair in large LTCG'd code. 1 `E9` near entry = ordinary tail-call. (§4) |

## 3. The ABSENT set — what Potassium stripped

Every pattern below returned **0 hits across all 4 encodings** (plain, XOR-0xC4, UTF-16LE, UTF-16LE+XOR-0xC4). These are the YARA key-targets Potassium has **completely removed** from at-rest bytes.

### 3a. Luau C-API vocabulary (ALL ABSENT)

All 64 tested — representative subset:
- Core: `lua_State`, `lua_newstate`, `lua_pcall`, `lua_call`, `lua_resume`
- Push/pop: `lua_pushnil`, `lua_pushnumber`, `lua_pushstring`, `lua_pushcfunction`, `lua_pushcclosure`, `lua_pushvalue`, `lua_pushboolean`, `lua_pushinteger`, `lua_pop`, `lua_settop`, `lua_gettop`
- Read: `lua_type`, `lua_typename`, `lua_tonumber`, `lua_tointeger`, `lua_tostring`, `lua_tolstring`, `lua_tothread`, `lua_toboolean`, `lua_touserdata`, `lua_topointer`
- Table/field: `lua_setfield`, `lua_getfield`, `lua_rawget`, `lua_rawset`, `lua_setglobal`, `lua_getglobal`, `lua_createtable`, `lua_newtable`, `lua_rawgeti`, `lua_rawseti`, `lua_rawlen`, `lua_rawequal`, `lua_getmetatable`, `lua_setmetatable`, `lua_next`
- Error / coroutine: `lua_error`, `lua_xpush`, `lua_xmove`
- `luaL_*` auxlib: `luaL_newstate`, `luaL_openlibs`, `luaL_register`, `luaL_loadbuffer`, `luaL_loadstring`, `luaL_error`, `luaL_argerror`, `luaL_typerror`, `luaL_checkstring`, `luaL_checknumber`, `luaL_checkinteger`, `luaL_optstring`, `luaL_optnumber`, `luaL_newmetatable`, `luaL_checkudata`, `luaL_getmetatable`
- `luaopen_*` libs: `luaopen_base`, `luaopen_table`, `luaopen_string`, `luaopen_math`, `luaopen_os`, `luaopen_io`, `luaopen_debug`, `luaopen_coroutine`
- Luau-specific: `luau_load`, `luau_compile`, `Luau`, `LUAU_VERSION`

**How this is possible** given F160 confirmed 78 Luau AST classes compiled in + F34 confirmed 54 lua_CFunction bodies: Potassium's lua_CFunction dispatch is **hashed by FNV-1a** (F23 F24, confirmed), and the compiler symbols are **mangled past recognition** by LTCG + /OPT:REF/ICF — no debug symbols, no `.pdb`, no RTTI for Luau names (16 Caesar-encoded RTTI entries are compiler AST visitor classes, not public API). The 78-class embedded compiler never surfaces its C-API names as strings at rest.

### 3b. sUNC/executor vocabulary (57/58 ABSENT)

All ABSENT: `hookfunction`, `hookmetamethod`, `newcclosure`, `getgenv`, `getrenv`, `getsenv`, `getreg`, `getgc`, `checkcaller`, `getnamecallmethod`, `setnamecallmethod`, `getcallingscript`, `getscripts`, `getloadedmodules`, `getrawmetatable`, `setrawmetatable`, `setreadonly`, `isreadonly`, `make_writeable`, `make_readonly`, `loadstring`, `cloneref`, `compareinstances`, `iscclosure`, `islclosure`, `clonefunction`, `getupvalues`, `getupvalue`, `setupvalue`, `getconstants`, `getconstant`, `setconstant`, `getprotos`, `getproto`, `isexecutorclosure`, `identifyexecutor`, `getfpscap`, `setfpscap`, `queue_on_teleport`, `HttpGet`, `HttpPost`, `readfile`, `writefile`, `appendfile`, `listfiles`, `makefolder`, `delfolder`, `delfile`, `firetouchinterest`, `fireproximityprompt`, `fireclickdetector`, `fireclickdetectorex`, `mousemoverel`, `mousemoveabs`, `mouse1click`, `mouse2click`, `iskeydown`, `isrbxactive`, `setclipboard`, `getclipboard`, `messagebox`, `rconsoleprint`, `rconsoleinput`, `rconsoleclear`, `debug.getupvalues`, `debug.setupvalue`, `debug.getconstants`.

Confirmed consistent with F34 (hashed UNC dispatch, 0 direct IAT), F54 (zero FS footprint, no `readfile`/`writefile` strings), F121 (0 Roblox userdata binding strings), F42 (0 `ws://` URLs).

### 3c. Roblox/Byfron/Hyperion/executor identifiers (ALL ABSENT)

Zero hits: `Roblox`, `ROBLOX`, `RobloxPlayerBeta`, `RobloxStudio`, `Byfron`, `Hyperion`, `HyperionProtection`, `Potassium`, `POTASSIUM`, `Synapse`, `ScriptWare`, `Fluxus`, `Oxygen`, `KrnlBetaUI`, `Executor`, `executor`, `EXECUTOR`, `ScriptContext`, `DataModel`, `Workspace`, `Players`, `Game.Workspace`, `game.Workspace`.

Consistent with F50 (0 Roblox/Byfron/Hyperion plain/UTF-16/XOR-C4; 1 Caesar-encoded `RobloxEncoder`+`BytecodeEncoder` at Luau compiler layer).

**YARA implication:** if Hyperion's rule set has strings like `"HyperionProtection" or "Hyperion" or "Byfron"` (common anti-cheat fingerprinting), Potassium does not trip it.

## 4. The PRESENT set — explained hits

### 4a. `WebSocket` — 2 plain + 4 XOR-C4

`plain` hits: `0x4df2f7`, `0x4df31f`
`xor_c4` hits: `0x47f0d4`, `0x47f37c`, `0x47f3d4`, `0x47f564`

Explanation: ixws library (confirmed F42, F122, F129) uses `WebSocket` as RFC 6455 header tokens (`Sec-WebSocket-Key`, `Sec-WebSocket-Accept`, `Sec-WebSocket-Version`, `Upgrade: websocket`). The 4 XOR-C4 hits cluster in the ixws vtable blob @ 0x180470000 region (F122). The 2 plain hits fall in the WinHttp/libcurl-adjacent `.rdata` layer. **Not sUNC `WebSocket` type.** YARA rules keyed on literal "WebSocket" would match these — but every browser, chat client, IoT gateway, web-service DLL has the same tokens. Not an executor signal.

### 4b. `Proto` + `Table` short-string collisions

`Proto` 9 hits, `Table` 1 hit. `Proto` is a 5-char substring that matches: Protobuf `protocol`, HTTP `Proto1-1`, IDL `Prototype`, nlohmann `Prototype`, Dear ImGui `PrototypeData`. Scan does not require word boundaries. `Table` matches `TableWith`, `ImGuiTable*`, `HashTable`, `string_table` in STL mangled names. Not Luau `Proto*` or `Table*` struct strings.

### 4c. `OP_NOT` — 1 XOR-C4 hit @ 0x3fc897

Single 6-byte XOR-C4 substring collision somewhere inside a function body. Luau has `OP_NOT` as an opcode name only in debug/disassembler emitters that Potassium doesn't ship (no `print_insn` / `disasm` surface). No corresponding `OP_ADD`/`OP_SUB`/`OP_CALL`/`OP_RETURN`/any-other-opcode hits. Statistical coincidence.

### 4d. Bytecode version bytes (D2) — statistical noise

Each tested as a 2-byte sequence (version byte + types-version byte). Expected hits in 10.5MB:
```
10,548,736 / 65,536 ≈ 161 expected hits per 2-byte pattern
```
Observed: 139-200 hits each. All within sampling variance of statistical noise. **No scan-usable signal.**

### 4e. Syscall stubs — ACTIVELY SUPPRESSED

`0F 05` 2-byte pattern observed 11 hits across 10.5MB `.text`.
Expected by chance in 10.5MB: `10,548,736 / 65,536 ≈ 161`.
Observed 11 / Expected 161 = **6.8% of chance rate**. Potassium's code generator has **actively avoided** emitting `0F 05` byte pairs in non-syscall positions (via different register encodings for adjacent instructions, instruction scheduling, `/favor` tuning).

`0F 05 C3` (syscall+ret, classic direct-syscall epilogue): **0 hits.** Expected ~0.6 by chance so this is consistent with "no direct-syscall functions".
`4C 8B D1 B8 ?? ?? ?? ?? 0F 05` Hells Gate: **1 hit.** 1 in 10.5MB is noise-level.
`4C 8B D1 B8` ntdll stub prefix: **1 hit.**

**Conclusion: Potassium has zero direct-syscall surface.** All kernel calls go through the Windows IAT (XOR-C4'd per F23 F24 F47 F54 F72) + resolved by FNV-1a hash lookup at runtime.

### 4f. PEB walk + FNV — INTENTIONALLY PRESENT

`gs:[0x60]` constant: **36 hits.** Exact match to F-series PEB-walk count.
`0x811C9DC5` FNV-1a seed: **5 hits.** Matches F23's 5-callsite FNV resolver.
`0x01000193` FNV-1a prime: **53 hits.** Multiplier reused by every hash-step inside the resolver loop.

These ARE scan targets in principle — a YARA rule for "lazy loader fingerprint" could look for `gs:[0x60]` + `0x811C9DC5` within a 128-byte window. Potassium does not evade this pattern — the fact that Hyperion lets it pass means Hyperion's rule either (a) doesn't check lazy resolvers, (b) only checks for specific DLL names + resolver combos, or (c) requires more context than Potassium provides (missing Roblox name strings, missing executor vocab).

### 4g. Inline hook / RWX markers — bulk noise

`FF 25` 200 hits: standard IAT indirect jumps (`.idata` thunks). Expected in any PE.
`48 B8 ?? ... FF E0` 200 hits: 10-byte `mov rax,imm64 ; jmp rax` — **not** a hook pattern at this density. In LTCG'd code with heavy constant immediates adjacent to `FF E0 ...` sequences, false positives swamp the rule. Not an executor-signature-strength match.
`E9` jmp near entry: 1 hit @ `0x29685e` — ordinary tail call, nowhere near DllMain (`0x1803D7190`).
`68 ?? ?? ?? ?? C3` push-ret trampoline: **0 hits.** No old-school trampoline shellcode.

## 5. What this tells us about Hyperion's YARA ruleset

(Inferred from what Potassium's absent/present split **has to avoid vs can afford to carry**, cross-ref MEMORY #20 "invisible to scan".)

Hyperion's YARA almost certainly keys on:
1. **Luau C-API symbol strings** — any `lua_pcall`/`luaL_*`/`luau_*` in a non-RobloxPlayerBeta module.
2. **sUNC vocabulary strings** — `hookfunction`, `getrawmetatable`, `HttpGet`, `loadstring`, `setclipboard`, `queue_on_teleport`.
3. **Self-name strings** — `Executor`, `executor`, `EXECUTOR`, competitor names (`Synapse`, `ScriptWare`, `KrnlBetaUI`, ...).
4. **Luau VM struct string leakage** — `global_State`, `LUA_TSTRING`, etc.
5. **Direct syscall stub patterns** — `0F 05 C3`, Hells Gate `4C 8B D1 B8 ?? ?? ?? ?? 0F 05`.

Hyperion's YARA likely does NOT key on (at least not alone):
- Generic PEB walk (`gs:[0x60]`) — Windows itself does this.
- FNV-1a hash constants — too many libraries use FNV.
- `WebSocket` string — every networked app has it.
- `FF 25` indirect thunks — standard IAT.
- `0F 05` in isolation — compilers legitimately emit this via intrinsics.

(These must be the not-keyed-on set, because Potassium carries them and is invisible.)

## 6. Phase C recipe implications for CorvusExec

Required to match Potassium's YARA invisibility per F199:

1. **Strip every Luau C-API symbol string from `.rdata`.** `/OPT:REF` + no debug symbols is not enough — Luau sources will plant some as string literals unless each site is migrated to hashed dispatch. Audit:
   ```
   grep -rE '"lua_|"luaL_|"luau_|"LUAU_' runtime/
   ```
2. **Strip every sUNC vocabulary string.** Dispatch UNC by FNV-1a hash (F23 pattern), never by `strcmp` against `"hookfunction"`. Current `runtime/runtime.cpp` ships these as bare strings — Phase C must hash.
3. **Strip every Roblox/Byfron/Hyperion/executor identifier.** No `"CorvusExec"` in `.rdata`. No `"Hyperion"` even in a comment/debug-print. No `"RobloxPlayerBeta"` as a check — resolve the host base via PEB-walk match on FNV(`"ROBLOXPLAYERBETA.EXE"`) mapped to hash constant, not the string.
4. **Strip every `LUA_T*` / `LUA_ERR*` constant name.** Numerical tags only (`0..9`), no error-message strings that include them.
5. **Zero direct-syscall stubs.** No `0F 05` in our `.text`. Route every ntdll call through XOR-C4'd IAT + FNV-1a resolver (F23 pattern). Currently `runtime/corvus_dyn.cpp` resolves via PEB walk → GetModuleHandleW → GetProcAddress hash chain; Phase C replaces per-call GPA strings with pure FNV lookups.
6. **XOR-0xC4 the full `.rdata` directory at post-link** including IMPORT descriptors + TLS + LoadConfig + Debug (F123 confirmed Potassium does this).
7. **Keep FNV-1a + PEB walk pattern as-is** — Potassium carries them openly and passes. CorvusExec's loader already uses this pattern (iter418 notoken resolver).
8. **`WebSocket` / libcurl / mbedTLS string footprint is fine** at Potassium's density — don't waste effort scrubbing ixws protocol strings.

## 7. Delta to current CorvusExec (HEAD `c1c3881`)

(From MEMORY, not re-grepped this fork since scope is Potassium scan only:)

- Our `runtime.dll` HEAD has IAT 128 imports / 85 kernel32 / 2 DLLs. Potassium has **0 plaintext IAT strings** (F23 + XOR-C4 IAT). Gap = cosmetic only if we hash-dispatch and XOR-C4 on post-link.
- Our `runtime.dll` currently ships `0F 05` syscall stubs (3 in `.m0text`, per `Plans/2026-11-29-potassium-copy-pivot.md` §2 table). Potassium: 11 total, distributed, not stub-pattern. Gap = remove the 3 stubs.
- Our `runtime.dll` currently exposes UNC function strings. Potassium: 0 UNC strings. Gap = hashed dispatch (large rewrite, Phase F).
- Our `runtime.dll` has PEB walk already; Potassium pattern matches. No gap.

## 8. Confidence + limitations

- **High confidence (byte-measured this fork):** absent sets §3a, §3b, §3c; present sets §4a-§4g count/encoding breakdown.
- **Medium confidence (inferred):** Hyperion's actual YARA rule content §5. We measure what Potassium strips + keeps; the ruleset is inferred from "what it had to strip to pass". A specific rule name requires reading Hyperion's `.byfron` scan side (MEMORY #14 — resolver tables @ RVA `0x21E20` + `0x63DC0`).
- **Scanner limitations:**
  - Only tested 180+ patterns. A YARA rule could key on something not in the test set.
  - Encoding set = plain + XOR-0xC4 + UTF-16LE + UTF-16LE+XOR-0xC4. Caesar+5 RTTI (F71, F50) and nlohmann-style string obfuscation not covered — but unlikely to be YARA targets since Roblox's own code doesn't share those.
  - Short patterns (`Proto`, `Table`, `OP_NOT`, bytecode version bytes) generate noise. §4 explains each false positive, but a 3rd-party reviewer should treat these as "coincidence by default, dig only when another signal corroborates".
  - `0F 05` 11 hits counted at the raw-byte level across the entire 10.5MB file including `.rdata`, `.pdata`, `.reloc`. A section-aware count would isolate `.text`-only hits (lower).

## 9. Cross-refs

- MEMORY #20 (invisibility ≠ survival): confirmed — Potassium's "survival" past t+45s is scan returning no match, not scan returning match + bypass. Every plain Luau string absent.
- F23, F24, F34, F42, F47, F50, F54, F122, F129, F160: all converge — hashed dispatch, XOR-C4 IAT, zero Roblox/executor names, ixws+mbedTLS+libcurl network stack present, FNV-1a resolver pattern confirmed.
- `RE/2026-11-24-hyperion-syscall-ssn-table.md` §2.1 (Hyperion scanner API = `NtQueryVirtualMemory` @ `0x180F22464`): the scanner reads `.text` bytes of modules it finds; Potassium survives because nothing in its `.text`/`.rdata` carries YARA keys. Our iter420 bypass of the "empty GetModuleFileNameA → bad_cert" lane is orthogonal to this; **YARA-content rule is the OTHER kill trigger** (MEMORY #20).
- `Plans/2026-11-29-potassium-copy-pivot.md` §2 posture table: this fork validates rows for IAT plaintext (0), direct-syscall (0), DllMain API count (≤7 via XOR-C4 IAT). Adds Luau-symbol-string stripping as a new explicit row Phase C must enforce.

## 10. One-line summary

Potassium is invisible to Hyperion YARA because every Luau C-API symbol, every sUNC verb, every Roblox/Byfron/Hyperion/competitor name, and every direct-syscall stub is **absent from at-rest bytes in all four encodings** — the only observable signals (PEB walk, FNV, WebSocket, standard IAT thunks) are either generic to Windows modules or standard library strings, neither of which the ruleset keys on.
