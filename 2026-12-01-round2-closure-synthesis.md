---
date: 2026-12-01
kind: round-2 closure synthesis
scope: 11 parallel forks closing 7 primary gaps + 4 extras from 2026-11-30 sweep
status: 6 wins / 2 UNVERIFIED (encoding + head decoder, both point outside DLL) / 3 partial
cross-ref: 2026-11-30-gap-closure-sweep.md (round-1), 2026-11-30-gap-list.md (prior tracker)
supersedes: round-1 verdicts marked here with "ROUND-1 → ROUND-2"
---

# Round-2 closure synthesis — 2026-12-01

11 parallel forks fired 2026-11-30 against round-1's 3 unresolved primary gaps + 4 new ones + 4 extras. All returned. Per-fork reports under `_gap_closure/2026-11-30-*b-*.md` / `_gap_closure/2026-11-30-extra*.md`.

## §1 Headline deltas — overrule round-1

### Delta A: Encoder permutation ALGORITHM IDENTIFIED (Gap 9b)

**Round-1**: Gap 9 UNVERIFIED — COL unreachable by RVA32 (XOR-C4 covered).

**Round-2 (byte-cited)**:
- **RobloxEncoder vftable** @ VA `0x18048E078` (RVA `0x48E078`, file offset `0x48D278`), in `.rdata`, **XOR-C4 covered**.
- **Slot 0** (dtor) @ `0x1802C9A90` — writes base vptr `0x18048E098`, frees 8 B.
- **Slot 1** (encode) @ `0x1802C9AC0`, **60 bytes**.
- **Signature**: `encode(uint32_t* data, size_t count)` (NOT `encode(BytecodeBuilder&, uint8_t&)` from Luau spec — Potassium uses a flat-array variant).
- **Permutation algorithm**: `op = low_byte(data[i]); len = getOpLength(op); low_byte(data[i]) = (op * 0xE3) mod 256; i += len;`
- **Inverse multiplier**: 203 (0xCB). Modular inverse of 0xE3 mod 256 since gcd(0xE3, 256) = 1.
- **Uniqueness**: of 189 shape-matched candidates, ONLY this one has `imul ..., 0xE3` in slot 1.
- **.rdata XOR-C4 coverage**: whole-section (not just COL). 0 plaintext pointers in `.rdata`; 9,250 after XOR-C4 decode. Round-1 finding "only COL encoded" was too narrow.

**CorvusExec Phase C impact**: Potassium's encoder = 1-insn op-byte multiply, trivial to clone. Length-helper table @ `0x180159ED0`, encode call site @ `0x1803D76A0` not yet traced.

### Delta B: RTTI layout STANDARD MSVC — round-1 anchor was wrong (Gap 11b)

**Round-1**: Gap 11 UNRESOLVED — "TD-at-name-0x10 wrong", "bytes before each name decode as text".

**Round-2**: Round-1 conclusion was a BAD ANCHOR, not a bad layout.

- **TD layout**: `.?AV` / `.?AU` prefix marks name start. `TD = name_start - 0x10` holds **463/463**. vfptr `0x180435B78`, spare `0`.
- **Round-1 error**: anchored on mid-name substrings. Bytes before mid-name DO read as text (they're the start of the name).
- **COL encoding**: 24 bytes XOR-0xC4. Decoded: `sig=1, offset=0, cdOffset=0`. pTypeDescriptor + pSelf match TD/COL RVAs (8/8 wrappers verified).
- **Vftable encoding**: every qword XOR-0xC4. `vft[-1]` = absolute COL VA. **6 `.text` slots**.
- **Slot role correction (OVERRULES round-1)**:
  - Slot 0 = **copy-construct**
  - Slot 1 = **move-construct**
  - Slot 2 = **`_Do_call`** ← was claimed as slot 1 in round-1
  - Only slot 2 reads the `int*` 3rd argument.
- **Caesar decode**: **mod-26 letters + mod-10 digits**, NOT byte-5 as prior F202 claimed. Round-1 anomalies (`messagebo^`, `=ebSocket`) are naive-decoder artifacts → actual `messagebox`, `WebSocket`.
- **12-bridge mapping — 5 resolved bodies**:
  - rconsoleinput → `0x180192D20`
  - decompile → `0x1802525D0`
  - request → `0x180283800`
  - messagebox → `0x180192DF0`
  - OnTeleport → `0x1802C8650`
- **3 inlined** (no standalone body VA): HttpGet, ForceDefaultCursor, SetGameMenuOpen.
- **4 n/a**: `MiscFuncs` (namespace), `Drawing`/`DrawingAPI` (data classes), `WebSocket` (ix:: lambda).
- **None of 5 resolved bodies in F34 54-row list** — F34's `mov eax,N` epilogue filter does not catch them. Does NOT prove they are not `lua_CFunction`; proves filter was too narrow.

### Delta C: Potassium.dll is NOT SELF-HIDING (Gap 2b)

**Round-1**: Gap 2 PARTIAL — "18 `gs:[0x60]` sites in Potassium.dll await characterization".

**Round-2 — devastating finding**: Potassium.dll **does not unlink itself from any LDR list, does not zero DllBase, does not clear BaseDllName/FullDllName**.

- **Site count correction**: **46** `gs:[0x60]` sites (not 18 — round-1 was inferred from REA mis-binding). 36 `mov rax`, 10 `mov rcx`. All READ-ONLY. All walks: PEB+0x18 (Ldr) → +0x10 (list) → entry+0x30 (DllBase) → parse export directory. **This is a resolver, not a hider**. 14 enclosing functions.
- **21 `gs:[0x30]` (TEB) sites**: 19 go TEB+0x60 (PEB) → PEB+0x20 (ProcessParameters). Of those:
  - 1 saves and zeros `PP+0x10` (ImagePathName)
  - 6 zero PP+0x10
  - 12 set PP+0x10 from register
- **PEB-unlink patterns**: 0 stores to LDR entry `+0x0`, `+0x8`, `+0x30`, `+0x48`, `+0x58` inside any PEB-reading function.
- **34 reg-agnostic unlink shapes** elsewhere in `.text`: NONE is a PEB reader or a direct callee of one. These are std::list / std::map node unlinks, not PEB.
- **Only writes**: `PEB->ProcessParameters+0x10` = ImagePathName (cmd-line / image-path hiding, NOT module hiding).

**Verdict**: If PEB-unlink exists at all, it is in **outer `Potassium.exe`** (round-1 Gap 2 noted outer EXE has 0 `gs:[0x60]` hits too — so verify this claim).

**CorvusExec Phase C impact**: Potassium copy plan §1 "PEB-unlink mechanism" has no byte-cited source. The "Potassium hides itself from LDR" assumption is UNVERIFIED across both binaries.

### Delta D: Installer-table is XOR-C4 FN-PTR TABLE, consumer outside DLL (Gap 3b)

**Round-1**: Gap 3 PARTIAL — "callers: 0 refs found".

**Round-2**:
- **Both installers in XOR-C4 encoded fn-ptr tables in `.rdata`**:
  - `FUN_180342380` @ `0x180407888` and `0x180407928` (duplicated, 0xA0 apart)
  - `FUN_18034bb50` @ `0x180409708` and `0x1804097a8` (duplicated, 0xA0 apart)
  - Encoding: raw qword XOR `0xC4C4C4C4C4C4C4C4`
  - 2 extra encoded RVA4 records for `FUN_18034bb50` @ `0x1804d12e8` + `0x1804d12f8`
- **No RIP-relative references into any table run** → **consumer is OUTSIDE this DLL image** (outer Potassium.exe likely, or a runtime writer).
- **10 P-passing callees** (not 7 from round-1). Three new: `0x180318f90`, `0x18034c5a0`, `0x1803255a0`.
- **New P-struct fields** (merged into table): `+0x1c8`, `+0x1e8`, `+0x980`, `+0x98c`, `+0xa22`, `+0xa60`, `+0xa68`, `+0xa90`, `+0xad4`, `+0x1338`, `+0x13f3`. Highest byte: `+0x1427`. **P size ≥ 0x1428 holds**.

### Delta E: Luau cb-install is NOT in Potassium.dll (Gap 6b)

**Round-1**: Gap 6 CLOSED (libcurl triangle refuted).

**Round-2**: No Luau cb-install site exists in `Potassium.dll`.

- Disassembled 1,029,766 instructions over 11,147 pdata functions + gap sweep.
- 99 stores at offsets {0x6A0, 0x6A8, 0x6B8, 0x6F8, 0x700, 0x708} classified.
- **Function-pointer installs by offset**: +0x6F8 and +0x700 ONLY, from 2 functions. ZERO at +0x6A8 or +0x6B8.
- Enclosing functions `0x180342380` + `0x180344710` — NOT Luau:
  - Targets `0x180342B80` + `0x1803456D0` are **3-digit SMTP/FTP reply-code parser** + **struct-state handler**. None takes `int cb(lua_State*)`.
- **`[P+0x18]` bases are not gS** — stores with `load [X+0x18]` bases write zeros or call out-params.
- Offsets 0x6A0..0x6E0 are **C++ std::string fields** in jump-table dispatcher.
- **No plaintext Luau strings** anywhere in DLL (`lua_`, `global_State`, `preresume`, `interrupt` = 0 hits).

**3 remaining hypotheses (UNVERIFIED)**:
1. Potassium computes slot offset at runtime (literal-displacement sweep misses this).
2. Luau cb-install lives in **outer Potassium.exe**, not the DLL.
3. Potassium's Luau offsets **differ from CorvusExec's** 0x6A8/0x6F8 assumption (which was never derived from Potassium, only assumed).

**CorvusExec Phase C impact**: cb-install @ `gS+0x6F8` plan was derived from CorvusExec's own `runtime.cpp:94-116` static_asserts (prior gS reverse), NOT from Potassium bytes. Phase C must re-derive from live Potassium runtime, or accept the 3-hypothesis uncertainty.

### Delta F: Frontend codec IDENTIFIED (Extra 3)

**Round-1 Sweep D**: codec UNIDENTIFIED.

**Round-2**: **Raw Brotli (RFC 7932), no container, 16 assets, 16/16 decode**.

- **Descriptor table** @ file `0x01486858..0x01486A58`, 16 entries × 32 B, each `{name_VA, name_len, body_VA, body_len}`. Pointers resolve under `file = RVA - 0x1800`.
- Names + bodies interleave across `0x00EA1DF0..0x01486854` (what round-1 called "blob 1").
- **Total**: 6,178,964 compressed → 10,086,996 B decoded.
- **Framework**: **Vue 3.5.35 + Vite** (banner: `@vue/runtime-core v3.5.35`), 691 `data-v-` scoped-style hashes, 0 React markers. **Monaco** `editor.worker` present. **Tauri IPC** present.
- **Blob 2 @ 0x0166B800** (0.14 MiB): UNVERIFIED. Entropy 7.9988. No descriptor, no qword pointer targets it. Brotli fails. XOR-0xC4 reveals no header. Likely encrypted/covered.

### Delta G: MCP is HTTP streamable (Extra 4)

**Round-1 Sweep G**: `127.0.0.1:8224/mcp` found, no handler identified.

**Round-2**:
- `127.0.0.1:8224` literal (14 B, non-NUL-terminated Rust `&str`) at VA `0x141575199` + `0x141581b50`.
- Both reach `bind + listen` (proc `0x140ae7430`) + `accept` (`0x140b7c4e0`) via direct calls.
- **Verdict: Potassium runs MCP SERVER** (not client). Round-1 Sweep G verdict confirmed.
- **Streamable-HTTP MCP** protocol (not WebSocket). Strings found:
  - `POST and OPTIONS are allowed`
  - `Content-Type must be application/json`
  - `Mcp-Session-Id` (session header)
  - `text/event-stream` (SSE for streaming)
  - No `WWW-Authenticate` — bearer or token via another header (likely `Authorization: Bearer <mcp-token>`).
- **Handler procs**: `0x140295430` + `0x1402a46e0`.
- **`/mcp` path** assembler: proc `0x1405dcb20` builds `http://127.0.0.1` + `/mcp`.

### Delta H: RobloxPlayerBeta.dll is FULLY OBFUSCATED (Extra 4 Task 2)

**MEMORY #14 UPDATE NEEDED**:

- Prior MEMORY: "Hyperion = MBA-obfuscated code + lazy API resolver w `RobloxPlayerBeta.dll .byfron`, NOT packed blob. Entry `run` @ RVA `0xEA0190`. `.byfron` entropy 6.77."
- **Current build (`RobloxPlayerBeta.dll` SHA `4a551a3e`)**:
  - `run` export is @ RVA `0x7F5CE0` (NOT `0xEA0190`) — **drift of 0x6AE4B0 (6.8 MB)**.
  - **Only executable section is `.byfron`** — 15.6 MB, entropy 6.78 (confirmed). **There is NO `.text` section**.
  - Only export is `run`.
  - Zero plaintext Luau strings (`luau_load`, `lua_pcall`, `LUAU_VERSION`, 3 error messages — 0 ASCII hits, 0 UTF-16 hits).
  - No Luau exports.

**Implication**: 100% of this DLL's code is behind MBA obfuscation. Luau loader VA is not statically derivable.

**CorvusExec impact**: MEMORY #14 run RVA is stale (build drift). Needs refresh per build.

## §2 Byte-cited facts worth folding into subject docs

### JWT / MCP token (Extra 1) — characterize-only, do not echo raw

- **user.bin**: JSON wrapper `{jwt, username}`. JWT header `{alg: "HS256"}` (no `typ`). Payload `{id, iat, exp}`. 
  - **TTL**: 72 h (259200 s)
  - **id**: `691b6338b672c930902eb2fc` — 24 hex, MongoDB ObjectId shape. Embedded timestamp: 2025-11-17 (year before issue — unexplained).
  - No `iss`, `sub`, `aud` claims.
- **mcp-token**: 43 base64url → 32 raw bytes. Entropy 4.94 bits/byte (near 5.0 max for 32 samples), 31 distinct values. No prefix/version byte/structure. **Consistent with 256-bit random bearer or session secret**. Likely used as `Authorization: Bearer` for `/mcp`.
- **settings.json**: 28 B, CRLF. Exact: `{ "menu_keybind": 45 }`. 45 = 0x2D = **VK_INSERT** (keyboard code, not verified against consumer code).

### Workspace structure (Extra 2)

- **16,995 files** in `%LOCALAPPDATA%\Potassium\workspace\`.
- Extensions: `.lua` 8,531 (only script type — zero `.luau`, zero `.moon`).
- Breakdown: **4,892 game dumps** / **3,561 Potassium-decompiled output** / **63 authored scripts** / **15 dump headers**.
- `autoexec/` **empty**. `scripts/` 6 tiny launcher loaders.
- `.rbxlx` 7 files, 23 MB..122 MB — full place exports, Script/ModuleScript source is plaintext Potassium decompile or `-- Empty bytecode`.
- **Brand marker**: `Executor: Potassium v2.5.2` in dump headers.
- **Decompiler limitation**: dump comment says "stopped understanding Luau bytecode v14".

### sUNC usage histogram (authored-only, Extra 2)

| Call | Count | Call | Count |
|---|---|---|---|
| getgenv | 450 | request | 74 |
| isfile | 121 | cloneref | 57 |
| makefolder | 110 | identifyexecutor | 40 |
| readfile | 106 | hookmetamethod | 26 |
| writefile | 98 | getnamecallmethod | 22 |
| loadstring | 94 | hookfunction | 12 |
| HttpGet | 77 | | |

**Zero** authored call sites: `getrawmetatable`, `getrenv`, `getreg`, `getinstances`, `Drawing.new`, `WebSocket.connect`, `rconsole*`, `debug.getupvalue`, `replaceclosure`, `getsenv`. (Absence of usage ≠ Potassium lacks them.)

Only `getgenv` has a fallback shim (`local getgenv = getgenv or function`) in 5 files. All other sUNC names are assumed as **bare globals before user script runs**. Does NOT discriminate Candidate A/B/C — all three satisfy that.

### Head blob encoding (Gap 10b)

- **No reader in Potassium.dll** (913,854 insns scanned, 0 refs in `0x180470000..0x18047e79b`).
- **Tail bytes `b0 b6 b1 a1 c4 c4 c4 c4` decode as `true\0\0\0\0`** → head/tail decode runs **before DLL code**, i.e. outside `.text`. Consistent with "external loader decrypts, DLL reads decoded".
- **Encoding REFUTED**: XOR-C4 text, XOR-C4 pointer table (0/7,411 aligned qwords are image VAs), gzip, zlib, raw deflate, raw lzma1 (offsets 0..63), zstd, bzip2, LZ4 frame/block, stb_compress, RC4-1byte-key.
- **Structured non-uniform binary with unknown coding**. Top 16 byte values cover 26.6% (uniform would be 6.25%). 4-gram repeat count far above random.
- **Round-1 F122 "XOR-C4 pointer table" CORRECTED to REFUTED**.
- Needs AES/ChaCha/RC4-larger-key tests (keys not in DLL → can't test at rest).

### Outer EXE XOR-C4 search (Gap 1b)

- Full `.text` sweep (15,332,039 B, 3,968,572 insns):
  - 0 XOR instructions with 0xC4 immediate
  - 0 rip-relative XOR operands targeting 0xC4 byte
  - 0 `mov reg, 0xC4` → XOR register chains
  - 0 broadcast 0xC4 constants
- **Outer EXE has ZERO 0xC4 runs in entire file** (round-1 only `.rdata` was XOR-C4; round-2 confirms whole exe has no 0xC4 obfuscation).
- Inner DLL blob is NOT embedded in outer EXE in XOR-C4 form.
- `src\injector.rs` string @ `0x14157af14`. Rust `Location` records @ `0x14157af28` (line 323) + `0x14157afb8` (line 189).
- Code xrefs: `0x140351c86`, `0x140351466`, `0x1403519df` in pdata function `0x140351150..0x140351d45`; `0x1403524f1` in `0x140352340..0x140352540`.
- **Hypothesis**: inner DLL is either (a) compressed (Brotli like the frontend?), (b) in `.rsrc` resources, (c) downloaded at runtime, (d) XOR-key from memory (not immediate). Round-1 Sweep G said "no file-mapping APIs" so not memory-mapped at rest.

### Build-A vs Build-B diff (Extra 4 Task 3)

- `+68` (round-1 Gap 4) = NET `.pdata` entry-count delta (11147→11215), not 68 new functions.
- **Normalized body hash match**: 1,432 new functions in B, 1,388 dropped from A. Layout shifted → begin-RVA matching only 299 hits.
- Top 20 new functions by VA: all **30-byte RVA-store thunks**. Indirect-call slots outside import table. Callees unidentified.
- 601 of 1,432 fall into "other" — not classified.
- **220 functions with matched begin addresses changed body size >8 bytes** — see per-fork report.

## §3 Permanent at-rest limits — AMENDED

Round-1 listed 8. Round-2 confirms 7 of 8 and adds 2.

1. MBA-obfuscated code paths (`.byfron` in RobloxPlayerBeta.dll: **15.6 MB, entire executable section** — refined)
2. Pointer-encryption keys derived at process start
3. JWT HS256 signing key (server-side) — confirmed 72h-TTL constraint
4. MCP streamable-HTTP handshake + wire protocol (not WS: refined from round-1)
5. Runtime `luau_load` VA in host (reached via MBA-indirect dispatch)
6. Head of blob @ 0x180470000 (57 KB, encoder outside DLL — **refined**, decoder is NOT in Potassium.dll at rest)
7. sUNC bridge bodies (if runtime-synthesized or heap-decrypted)
8. Build-time obfuscator toolchain + Caesar skip-rule source
9. **NEW**: Potassium's REAL cb-install site (if it exists statically at all — Gap 6b showed not in DLL)
10. **NEW**: Potassium's REAL PEB-unlink site (if it exists statically at all — Gap 2b showed not in DLL)

## §4 Corrections to apply to subject docs

| Doc | Line / Section | Correction |
|---|---|---|
| `luau/callback-slots-and-hooks.md` | cb-install site | **cb-install NOT in Potassium.dll**. Mark 3 remaining hypotheses (runtime slot / outer EXE / different offsets). |
| `luau/roblox-integration.md` | Encoder section | **Encoder vftable @ `0x18048E078`** (XOR-C4), slot 1 @ `0x1802C9AC0`. Permutation = `op * 0xE3 mod 256`, inverse 203. |
| `obfuscation/xor-c4-and-string-encoding.md` | .rdata scope | **Whole `.rdata` XOR-C4 covered**, not just COL records (ROUND-1 WAS TOO NARROW). 9,250 pointers after decode. |
| `obfuscation/encrypted-blobs-and-packing.md` | Blob head 0x180470000 | Decoder is NOT in Potassium.dll. Lives in outer EXE or external loader. Encoding REFUTED for all standard codecs tested. |
| `rtti/rtti-catalog-full.md` | Caesar rule | **Mod-26 letters + mod-10 digits**, NOT byte-5. Round-1 anomalies reversed: `messagebox`, `WebSocket`. |
| `rtti/vtables-and-eh.md` | Slot roles | **Slot 2** is `_Do_call`, not slot 1. Slot 0 = copy-ctor, slot 1 = move-ctor. 6 slots total per vftable. |
| `rtti/rtti-catalog-full.md` | TD layout | Confirmed STANDARD MSVC x64. `TD = name_start - 0x10`, vfptr `0x180435B78`, spare 0, 463/463 TDs. Round-1 "wrong" was bad anchor. |
| `injection-peb/peb-walker-and-fnv-resolver.md` | Site count + unlink | **46** `gs:[0x60]` sites (not 18). **All read-only resolver walks**. PEB-unlink NOT in Potassium.dll. 14 enclosing resolver functions. |
| `cmds-mcp/mcp-server.md` | Protocol | **Streamable-HTTP** (not WS). `POST and OPTIONS`, `Content-Type must be application/json`, `Mcp-Session-Id`, `text/event-stream`. Handler procs `0x140295430` + `0x1402a46e0`. |
| `outer-exe/outer-injector-and-posture.md` | XOR-C4 | **Outer EXE has ZERO 0xC4 runs** in entire file. Inner DLL NOT embedded in outer in obvious XOR-C4 form. |
| `ui-render/external-tauri-launcher.md` (new) | Frontend | **Vue 3.5.35 + Vite + Monaco**, 16 Brotli-compressed assets, descriptor table @ file `0x01486858`. |
| `cmds-mcp/filesystem-footprint.md` (new) | Config files | JWT 72h TTL, ObjectId `691b6338b672c930902eb2fc` user-id, mcp-token 32 random bytes, settings.json `{menu_keybind: 45}`. **16,995 workspace files**, brand `Potassium v2.5.2`. |

## §5 MEMORY corrections needed

- **MEMORY #14**: `run` export RVA changed `0xEA0190` → `0x7F5CE0` on current build. `.byfron` is the ONLY executable section (no `.text`). Entropy 6.78 confirmed.
- **MEMORY #21**: Potassium.dll IMPHASH `65efe276` claim (if referenced) — Gap 4 found DLL has 0 readable imports (817 encoded). IMPHASH likely referred to runtime.dll not Potassium.dll.

## §6 Round-3 candidates (if asked)

Only runtime instrumentation can close these. None at-rest:
1. **Outer EXE XOR-C4 decoder** with memory-key (Gap 1b suggests register-indirect, not immediate).
2. **Head blob decoder VA** in outer EXE or external loader.
3. **Luau cb-install real site** — needs host-process memory dump during Potassium load.
4. **PEB-unlink real site** — same; may live in a shellcode stub, not either static binary.
5. **Blob 2 @ 0x0166B800** inside outer EXE — 0.14 MiB entropy-7.99 store, no descriptor.
6. **MCP bearer token flow** — live capture needed.
7. **sUNC bridge bodies** — Candidate B (runtime decrypt) vs C (host-join synthesis) needs live instrumentation.
8. **MoonScript dispatcher** — Sweep E found compile_moonscript invoke + MoonScript runtime VA `0x158382f`, but handler chain not traced.

## §7 Fork hygiene — round 2

All 11 round-2 forks used pefile+capstone (zero REA calls). Average completion: ~400s. One minor conflict: Gap 11b notes `scratchpad\common.py` was overwritten mid-session by another fork — Gap 11b used its own `lib.py`. No wrong results produced.

REA stays off-limits for binaries >10 MB until the cross-binding bug is fixed.
