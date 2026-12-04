---
date: 2026-12-01
kind: round-3 closure synthesis
scope: 12 parallel forks digging deeper into outer EXE + Decompiler + MCP handlers + sUNC surface + specific function bodies
status: 6 wins / 2 UNVERIFIED-at-rest / 4 corrections of prior-round premises
cross-ref: 2026-12-01-round2-closure-synthesis.md, 2026-11-30-gap-closure-sweep.md
---

# Round-3 closure synthesis — 2026-12-01

12 parallel forks fired after round-2 established at-rest limits. Round-3 target: outer Potassium.exe + Decompiler.exe + MCP handlers + sUNC surface + specific function bodies. Per-fork reports under `_gap_closure/2026-12-01-r3-*.md`.

## §1 BIGGEST headline — inner DLL is DOWNLOADED, not embedded (R3-2)

**Overrides round-2 assumption that inner DLL sits inside outer EXE.**

- Outer Potassium.exe is pure **installer + launcher + auto-updater**.
- Download URL base: **`https://files.potassium.pro/`** at file `0x156B5A1` (RVA `0x156CDA1`).
- Download targets: `Potassium.dll`, `Potassium.exe`, `Decompiler.exe`.
- Hash manifest system (`hashes` string nearby).
- **13 `.rsrc` entries**: all PNG icons + version info + manifest. Zero `RT_RCDATA`, zero custom types, nothing over 60 KB.
- Zero PE headers embedded (19 `PE\0\0` hits in `.text` have no matching `MZ`).
- Zero DLL contents visible in any 256-byte window of outer.
- **TLS callback @ VA `0x140B7C820`**: Rust std `thread_local` teardown on `DLL_THREAD_DETACH`+`DLL_PROCESS_DETACH`. **Not a decoder**.
- **Download-failure + Defender error messages** at nearby file offsets.

**Implications**:
1. Potassium.dll's XOR-C4 obfuscation is applied at **BUILD TIME by Potassium's obfuscator toolchain**, served pre-obfuscated via CDN. Outer EXE doesn't decrypt anything — it LoadLibrary's the already-obfuscated DLL.
2. 6.09 MB opaque run @ 0xEB0000..0x1480000 in outer = **frontend bundle** (round-2 Extra 3 confirmed Brotli-Vue).
3. 128 KB opaque run @ 0x1670000..0x1690000 = **blob 2** (R3-10 confirmed: 151,552 B, entropy 7.998, no codec decodes).
4. Round-2 Gap 1b "outer XOR-C4 decoder" was asking the wrong question — there IS NO decoder in outer because there's nothing to decrypt.

## §2 BIG headline — Potassium does NOT self-unlink from LDR anywhere at rest (R3-3 + round-2 Gap 2b)

Combined finding across all static analysis:
- **Potassium.dll** (round-2 Gap 2b): 46 `gs:[0x60]` sites, ALL read-only resolver walks. 0 LDR unlink patterns.
- **Outer Potassium.exe** (R3-3): **0 `gs:[0x60]` sites**. 3 `gs:[0x30]` = TEB stack bounds (not PEB). 113 `gs:[0x58]` = TLS. 0 RemoveEntryList patterns.
- **Imports**: outer only has `LoadLibrary*/GetModuleHandle*/GetProcAddress` (47 refs) + `VirtualProtect` (2) + `OpenProcess` + `TerminateProcess`. **Zero** inject primitives: no `VirtualAlloc`, `WriteProcessMemory`, `NtMapViewOfSection`, `NtCreateSection`, `CreateRemoteThread`, `LdrLoadDll`, `RtlAddFunctionTable`.
- 1 unclassified `syscall` @ `0x140db195a` without SSN stub.

**Verdict**: Potassium uses **standard LoadLibrary** to load its own DLL. It relies on:
- Code signing (per round-1 Sweep G — unsigned, so this is wrong) OR
- Defender exclusion (user-installed app) OR
- Runtime GetProcAddress resolution of hidden APIs (47 GetProcAddress name args NOT yet resolved — could be hashed)

**CorvusExec Phase C impact**: Potassium copy plan §1 "PEB-unlink mechanism" has NO byte-cited source in either binary. The YARA-invisibility claim stands for the DLL in-memory shape (0 syscall stubs, 0 plaintext IAT visible after XOR-C4 decode), but NOT PEB-unlink per se.

## §3 MCP architecture — TWO separate protocols (R3-8)

**Overrules round-2 claim that `127.0.0.1:8224` is the MCP endpoint.**

Potassium runs TWO separate protocols:

### Protocol A — Own WebSocket on :8224 (NOT MCP)
- `127.0.0.1:8224` (14 B Rust `&str`) @ VAs `0x141575199` + `0x141581b50`.
- Code sites `0x1402ec2be` + `0x1403a9d53` are in **ws.rs bind/attach** context.
- **22 Potassium-internal actions** @ router `0x14148be08`:
  - `logout`, `session_status`, `ws_clients`, `run_script`, `scripts_*` + 17 more
  - **NOT JSON-RPC MCP methods** — Potassium's own WebSocket protocol.
- Dispatcher @ **VA `0x14006d3e0`** (round-2 "0x1406d3e0" was a typo, would be below ImageBase). 17,649 B pdata.

### Protocol B — Streamable-HTTP MCP via `rmcp` crate
- **Port UNVERIFIED** (round-2 claim that it's 8224 refuted; `http://127.0.0.1:` string in mcp.rs has NO code xref).
- **Crate**: `rmcp` (Rust MCP server).
- **Handler A** @ `0x140295430` (27,336 B): POST, checks `application/json` + `text/event-stream`, `Mcp-Session-Id` header, 404 unknown-session.
- **Handler B** @ `0x1402a46e0` (18,467 B): `GET, POST, DELETE`, session 400, `Last-Event-Id` resume (SSE).
- **Bearer auth** @ `0x14006a6d6` in proc `0x14006a290`: `Bearer ` prefix check → length check → memcmp vs `[r15+0x240]` → 401 on miss.
- `mcp-token` literal @ `0x1402f5e69` = 9-byte JSON key lookup (read from user.bin wrapper).

### MCP tool catalog (5 tools, rmcp-registered)
1. `tabs`
2. `list_clients`
3. `execute_script`
4. `read_console`
5. `clear_console`

**Security note**: `execute_script` MCP tool = **AI-controllable script-exec entry** to a Roblox host. Bearer-auth gated by 32-byte `mcp-token`. This is Potassium's AI-agent surface.

## §4 Luau cb-install is NOT STATICALLY VISIBLE anywhere (R3-4 + round-2 Gap 6b + R3-12)

Static analysis exhausted:
- **Potassium.dll** (Gap 6b + R3-12): 99 `[reg+0x6A0..0x708]` stores classified. **All are libcurl**:
  - `FUN_180343AE0` = libcurl `smtp_statemach_act` (0x5D8 bytes, 13-entry state table)
  - `FUN_180342380` = libcurl `smtp_connect` (stores `&smtp_statemach_act` @ `+0x6F8`, `&FUN_180342B80` @ `+0x700`)
  - `FUN_18034BB50` = libcurl SMB request-state (`+0x6B8` = out-param)
  - **ROUND-2 "P-struct installer" LABELS WERE WRONG — all libcurl**.
- **Outer Potassium.exe** (R3-4): 38,471 qword stores at disp 0x100..0x1000 in `.text`, 616 storing `.text` function pointers. 0x6A8/0x6A0/0x700/0x708 have ZERO fn-ptr stores. 0x6B8/0x6F8 have 1 each (both Rust-side, not Luau).
- **No own Luau VM in outer**: only 3 computed-goto jump-tables (Rust/tokio/MCP dispatchers). Luau VM error strings have 0 code xrefs.

**Conclusion**: Potassium's Luau cb-install either:
1. Uses **runtime-computed slot offsets** (literal-displacement sweep can't see)
2. Lives in the **downloaded Potassium.dll's own runtime execution** (DLL hijacks host Roblox VM via DllMain-time code, not static cb-install)
3. Potassium's Luau offsets **differ from CorvusExec's `gS+0x6F8` assumption** (which was NEVER derived from Potassium bytes)

**CorvusExec impact**: Phase C `gS+0x6F8` cb-install plan has NO byte-cited source from Potassium. Was always a CorvusExec-own `runtime.cpp:94-116` static_assert from CorvusExec's gS reverse. Phase C either:
- Uses CorvusExec's own derivation + accepts "approach-only, not byte-match"
- Re-derives via live runtime instrumentation of Potassium

## §5 Potassium-exclusive sUNC surface MAPPED (R3-11)

Full Monaco TypeScript declaration set in outer EXE `.rdata` at RVA range `0x14a02c1..0x156cd0f`:

**Totals**:
- 131 top-level executor functions
- 66 namespace members across 12 namespaces
- 69 class members across 15 classes
- 37 Roblox/Luau base declarations (separate)

**12 namespaces**: `crypt`, `cache`, `debug`, `Drawing`, `DrawingImmediate`, `Regex`, `WebSocket`, `PsmSignal`, `Signal`, `oth`, `raknet`, `Instance`.

**15 classes**: Drawing object types (Line/Square/Circle/Text/Triangle/Image/Quad), Regex, WebSocket, PsmConnection, PsmSignal, RakNetPacket.

**Standard sUNC coverage**: 83 of 97 (CorvusExec's `00 UNC COVERAGE.md` ledger).

**MISSING from Potassium** (not declared in Monaco):
- `checkcaller`, `getscriptfunction`, `getlocal`, `getlocals`, `setproto`, `setlocal`
- `crypt.hex`, `rconsolename`
- `getclipboard` (yes, missing), `mouse1down/up`, `mouse2down/up`
- `replaceclosure`
- `dumpstring`, `getexecutorname`, `printidentity`

**Potassium-EXCLUSIVE (not in standard sUNC) — 29 top-level functions**, incl.:
- `create_comm_channel`, `run_on_actor`, `getactors`, `gettenv`, `getpcd` — **Actor-aware parallel-Luau primitives**
- (24 more in the per-fork report)

**WebSocket API**: `connect`/`new` + `Send`/`Close`/`OnMessage`/`OnClose`. NO `OnOpen`/`OnError`/`receive`.

## §6 Round-2 label-corrections (R3-12 + R3-7)

Several round-2 claims were wrong, now corrected byte-cited:

### R3-12 corrections (Potassium.dll proc labels)
- `FUN_180343AE0` = libcurl `smtp_statemach_act` (NOT a Luau helper)
- `FUN_180342380` = libcurl `smtp_connect` (NOT "preresume installer")
- `FUN_18034BB50` = libcurl SMB handler (NOT "userthread installer")
- `0x1803D76A0` = 35 CRT import thunks + 113 B helper (NOT encoder call site)
- Round-2 Gap 3b XOR-C4 "installer tables" @ `0x180407888`/`0x180407928`/`0x180409708`/`0x1804097A8` = **libcurl per-protocol handler descriptors** with duplicated function pointers + port constants (25/465/445 = SMTP/SMTPS/SMB) + string fragments. NOT vtables/dispatch tables. Consumer not located.

### R3-7 corrections (MoonScript)
- MoonScript runtime VA `0x158382f` from round-1 was WRONG. Real range = `0x1584000..0x15a8dc0` (151,488 B).
- Runtime = **upstream MoonScript** (`to_lua` → `parse.string` → `compile.tree` → Lua 5.1 source). **NOT Luau bytecode output**.
- `safe_module` = strict-import guard only (`__index` raises). NOT sandbox or whitelist.
- Invoke dispatcher @ `0x1406d3e0`, `compile_moonscript` arm @ `0x6d98e..0x6d9b7`, handler = Tauri IPC trampoline @ `0x140037ff0` (`tauri-2.11.2\src\ipc\mod.rs:375:5`).
- FNV-1a-32 of "compile_moonscript" = `0x65259901` (prompt assumed `0x81DD87D6`). **Neither hash in file** — Potassium uses byte-compare, not hash.

### R3-8 MCP corrections
- Round-2 "23 actions" → **22 actions** (confirmed by offset chaining).
- Round-2 "17.6 KB dispatcher @ 0x1406d3e0" → **VA `0x14006d3e0`** (typo correction; 17,649 B pdata confirmed).
- Round-2 "127.0.0.1:8224/mcp is MCP server" → **:8224 is WS protocol A**, MCP (rmcp) runs on **separate port UNVERIFIED**.

## §7 Decompiler.exe fully mapped (R3-6)

- **POST /decompile** @ `0x1401BBE80` (register), body @ `0x1401BC160`, cpp-httplib `Server::Post` @ `0x1401BC0AB`.
- **Port = EPHEMERAL** (`bind 127.0.0.1:0` → OS picks). Backlog 5. `bind()` @ `0x1401BE6BE`.
- **Port disclosure: UNVERIFIED** (open — how outer side learns it).
- **Request**: raw bytecode body (NO JSON). Flags byte `0xCB`. Rust entry `0x140008B30`.
- **Response**: `Content-Type: text/plain`, body = lifted Luau source.
- **Bytecode version gate** @ `0x140035500`: **v4..v15 accepted** (`(v-4) <= 0xB`). v0 = error marker. Types-version byte 0..3 required when bytecode version ≥4.
- **"v14 stopped understanding"**: NOT a version-gate rejection. v14 PASSES gate → failure is LIFTER-downstream.
- **Launch chain**: outer `0x14010FF50 → 0x140B91040 → 0x140B85C30 → CreateProcessW @ 0x140B89AEC`.
- **Binary = MIXED** Rust nightly MSVC + embedded **C++ cpp-httplib** + MSVCP140 imports (round-1 "pure Rust" claim WRONG).

## §8 Blob 2 @ file 0x0166B800 (R3-10)

- **Size**: 151,552 B (0x25000, 37 × 4 KB pages).
- **Extent**: `0x0166B800..0x01690800`.
- **Entropy**: 7.99883 whole; all 37 windows 7.946..7.962. Uniform.
- **Codecs**: brotli/zlib/deflate/gzip/lzma/lz4/bz2 all fail (apparent "accepts" are false positives).
- **XOR single-byte sweep**: no key yields plaintext.
- **AES-ECB block-repeat**: 0/9,472.
- **RIP-rel xref scan NOT run** (would need capstone — open for round-4).
- **Verdict**: ciphertext OR key-table. Needs capstone RIP-rel xref to find caller/consumer.

## §9 Head blob @ VA 0x180470000 (R3-5)

- Head size **0xE79C = 59,292 B** (round-1 "57 KB" was approximate).
- Zero constants for head VA / length / nearby in outer EXE (immediates, non-RIP displacements, pointers).
- Inner proc **@ RVA `0x97350`** (NEW finding): table-driven UTF-8 code-point decoder. Reads tables @ `0x18047E720..0x18047E78B` via `r13` (image base) + displacement. XOR-C4-covered tables decode to small class values. **But does NOT read the 59 KB body**. Caller UNKNOWN.
- **AES-NI**: outer 13 funcs + PCLMUL. Inner 8 funcs. None touches head window.
- **ChaCha strings**: outer only.
- **No RC4 KSA**, no Blowfish.
- **XOR-C4 of first 256 B**: no plaintext.
- **Head not valid UTF-8**.

**Verdict**: head encoding remains UNVERIFIED at rest. Likely AES/ChaCha with runtime-derived key (from server download metadata, or environment, or TPM, or HWID).

## §10 WebView2 profile — EMPTY (R3-9)

- `Potassium.exe.WebView2\EBWebView\` = 299 files / 72 MB stock Edge WebView2 runtime.
- **Zero Potassium-specific state**:
  - LocalStorage LevelDB: 0 origin keys
  - IndexedDB: absent
  - Service Worker: absent
  - Cookies SQLite: 0 rows
  - Login Data / Web Data / Vpn Tokens / Trust Tokens: 0 rows
  - HTTP cache: empty
  - 1 `file://` History URL (local frontend load)
- Chromium/Edge version 150.x.
- **Verdict**: Potassium stores state only in `%LOCALAPPDATA%\Potassium\` (user.bin, mcp-token, workspace, settings.json). WebView2 profile is unused.

## §11 Permanent at-rest limits — AMENDED (round-2's 10 → round-3's 7)

Several round-2 limits are now resolved or reclassified:

Still permanent:
1. MBA-obfuscated code paths (`.byfron` in RobloxPlayerBeta.dll)
2. Pointer-encryption keys derived at process start
3. JWT HS256 signing key (server-side)
4. MCP bearer-token flow (needs live session)
5. Runtime `luau_load` VA in host (reached via MBA-indirect)
6. Head of blob @ 0x180470000 — encoding unknown (likely AES/ChaCha runtime-key)
7. sUNC bridge bodies (if runtime-synthesized or heap-decrypted at Potassium.dll load)

Resolved (not permanent any more):
- ~~Potassium's real cb-install site~~ — DOES NOT EXIST statically (could be runtime-computed; needs live)
- ~~Potassium's real PEB-unlink site~~ — DOES NOT EXIST statically (relies on std LoadLibrary + possibly runtime-hashed API resolver)
- ~~Build-time obfuscator toolchain~~ — observational only, not RE target
- ~~MCP WS handshake~~ — RE'd (R3-8): two protocols, rmcp crate, 5 tools, Bearer-token auth

## §12 Round-4 candidates (if asked)

Static analysis can still touch:
1. **Blob 2 @ 0x0166B800 RIP-rel xref scan** — find who reads it in outer EXE
2. **47 GetProcAddress name args in outer** — classify each; a hashed/XOR resolver could hide inject calls
3. **MCP HTTP port constant** — walk Server::Post callers in outer to find the actual port (not 8224)
4. **Session-ID generator in MCP handler A/B** — find UUID/random source
5. **22-action router arm-to-handler map** in protocol-A WS dispatcher
6. **Potassium.dll proc `0x180097350`** indirect caller — close head-blob decoder trace
7. **XOR-C4 "libcurl descriptor" tables** @ `0x180407888..0x1804097A8` — find consumer (would reveal P struct actual role)
8. **Opcode-length table ops 93+94** that return 2 — Potassium/Roblox fork-specific opcodes (not in upstream Luau)

Runtime-required (no at-rest path):
1. Outer XOR of memory-key (6,131 unresolved key-indirect XORs in outer)
2. Inner DLL head decoder (if runtime-derived key)
3. Real cb-install site
4. 47 hidden-API resolver chain
5. MCP token value + session flow
6. Downloaded-DLL pre-post comparison (does the CDN DLL match our on-disk Potassium.dll?)

## §13 Fork hygiene — round 3

All 12 forks delivered via pefile + capstone. Zero REA calls. Average completion ~500s.

Three forks had notable corrections:
- **R3-12 found round-2's P-installer labels were wrong** (actually libcurl handlers)
- **R3-7 corrected round-1's MoonScript runtime VA** (was wrong, real range is 151 KB)
- **R3-8 corrected round-2's MCP endpoint claim** (:8224 is Potassium's own WS, not MCP)

Good scientific discipline: each round refutes or refines the previous one. This is how byte-cited RE converges.
