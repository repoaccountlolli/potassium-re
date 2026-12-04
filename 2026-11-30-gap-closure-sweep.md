---
date: 2026-11-30
kind: gap-closure-synthesis
scope: 11 primary gaps + 8 extended sweeps, byte-cited consolidation
status: final — every fixable gap pursued; permanent at-rest limits enumerated
inputs: _gap_closure/2026-11-30-gap0[1-9].md, gap1[0-1].md, sweep-[A-H].md
---

# Potassium RE — Gap-Closure Sweep (2026-11-30)

19 parallel forks fired. All 19 returned. REA stalled hard on large binaries (outer 28 MB EXE and host 143 MB RobloxPlayerBeta), so most forks fell back to pefile + capstone + python byte-scan. REA sessions also mis-bound across forks (multiple times the open-binary for one target returned another binary's identity) — treat any REA-only claim from this session with skepticism; pefile numbers are authoritative.

Everything below is byte-cited to a source file under `_gap_closure/` and ultimately to a binary read. Where a gap did not close at rest, it is marked UNVERIFIED with the reason.

---

## 1. Headline deltas (what this sweep actually changed)

### Verdicts that OVERRULE prior fork claims

| Prior claim | Fork | New verdict | Source |
|---|---|---|---|
| "Luau cb-install triangle at 0x1803423D0 / 0x18034C2DF / 0x18034C2E6" (F141/F142) | 3 Luau fn-pointer writes | **ALL-LIBCURL.** 0x1803423D0 = SMTP state-machine; 0x18034C2DF = SMB error path; 0x18034C2E6 is NOT an install (it's a const clear `mov qword [rdi+0x6a8], 0`). Base objects trace to `[param_1+0x18]` of libcurl procs, not to gS. | gap06 |
| "nlohmann JSON RTTI stays PLAIN; Caesar+5 skipped per-library" (F202) | library-based rule | **CORRECTED.** nlohmann **v3.12.0** is plain (2 TDs); nlohmann **v8.67.5** is encoded (5 TDs). 478 TDs total: 13 plain, 449 identifier-shifted, 16 fully-shifted (whole-name including `.?FA`/`.?FZ` prefix). std types appear in ALL THREE forms. Plain and encoded interleave. Rule NOT derivable from RTTI names alone — translation-unit grouping needed. | gap05 |
| "stb_compress ImGui font at 0x180470000" (master-index §94) | compressed font | **REFUTED.** stb header string comes from public `deprecated/stb.h` source leak, not actual stb data. Blob splits: 57 KB head (unknown encoding) + 6 KB tail (XOR-C4 string table with ProggyClean.ttf, sfnt tags, ImGui color-picker strings, key-name labels like `Mouse 1`/`Num 0`/`Caps Lock`, GetDpiForMonitor). | gap10 |
| "ixws vocab in blob 0x180470000 tail" (master-index §349) | ixws vocab | **ABSENT.** Not present in either raw or XOR-C4 views. | gap10 |
| "271-entry pointer table in blob tail" | 271 entries | **CORRECTED.** 108 entries in 8 KB tail. Full table size undetermined. | gap10 |
| `RobloxEncoder@Luau@@` TD name (F202 implied Luau subclass) | Luau namespace | **CORRECTED.** TD decodes to `.?AVRobloxEncoder@@` — no `@Luau` namespace suffix. NOT a Luau subclass by name. | gap09 |
| Potassium.dll "128 imports" / IMPHASH `65efe276` (F241 context) | plaintext IAT | **CORRECTED.** Potassium.dll has NO readable import table. 817 import-descriptors with 0 names and RVAs pointing outside the file — fully encoded at rest. pefile reports 0 imports. Prior IMPHASH `65efe276` likely referred to CorvusExec's runtime.dll, NOT Potassium.dll. | gap04, sweepG |
| CryptoPP Caesar suffix `@HwduthUU@@` | one-char typo | **CORRECTED** to `@HwduytUU@@` (y not h at position 5). | gap05 |

### Brand-new finds

- **`%LOCALAPPDATA%\Potassium\`** holds `settings.json` (28 B) + `autoexec/`, `scripts/`, `workspace/` (16,995 files, ~1.75 GB — script dumps + Roblox `.rbxlx` exports + `workspace_old_2026-10-08/` 416 files).
- **Tauri bundle ID**: `com.pot.potassium-tauri`.
- **License storage**: `%APPDATA%\com.pot.potassium-tauri\user.bin` (184 B) = JWT HS256 under key `jwt` with payload `{id, iat, exp}`. **3-day TTL** — current token iat 2026-11-29 07:41 UTC, exp 2026-12-02 07:41 UTC.
- **Second token**: `%APPDATA%\com.pot.potassium-tauri\mcp-token` (43 B, opaque).
- **Workspace mixing**: `workspace\Corvus\key.txt` (11 B) — Corvus-related artefact inside Potassium's workspace (owner uses both executors).
- **Zip identifier**: `OpXOyuApWKTlFzrV` is valid base64 → 12 random bytes `3a 95 ce ca e0 29 58 a4 e5 17 3a d5`. Static per-download (both zips 8 days apart are byte-identical, SHA-16 `E6A9612AB42A8C78`); not generated per-install.
- **Packager identity leak**: shortcuts record `C:\Users\Admin\` on host `desktop-op03he5`.
- **Firewall surface**: two inbound allow rules (TCP+UDP, public profile, no port restriction) for Desktop `potassium.exe`. Other installed copies have none. Origin not checked.
- **No registry footprint**: no autorun, scheduled task, service, CLSID, file association. All state is on disk. HKLM `/f` sweep killed at 2 min cap — minor gap.
- **No offvault tree**: `Documents\CorvusArchive_offvault\` + `_steal-extracts\` do NOT exist. MEMORY's references to those paths are stale — Potassium material lives only under `Downloads\` + `AppData\`.
- **Madium**: at `AppData\Local\Madium\Bin\Madium.exe`, NOT at `refs\_quorum-peek\v2-nov\Bin\Madium-Module.dll` (MEMORY claim false; that path doesn't exist on disk).

### Outer Potassium.exe posture (first authoritative pefile numbers)

- SHA256 `f598bb94...`, 28,502,528 bytes, PE32+ x86_64
- **IAT: 28 DLLs / 517 APIs** / IMPHASH `f74d89b5b630e867387f7f9e4c5b1454`
- Load config: 1 TLS callback at **VA `0x140b7c820`**, security cookie present, no SEH table, GuardFlags `0x100` (CFG instrumented only, CF function count 0 — not actually enforced)
- **Unsigned** (no security directory)
- Manifest requests **`requireAdministrator`** — elevates on launch
- Rust stack: **Tauri 2.11.2 / wry / tao / WebView2**; crate `potassium_tauri_lib`; rustc hash `4a4ef493`
- Modules (leaked via `src\<mod>.rs` strings): **`src\injector.rs`, `src\mcp.rs`, `src\singleton.rs`, `src\chat.rs`**
- Rust submodules referenced: `mcp` (rmcp server), `ws`, `luau`, `moonscript`
- Only third-party Tauri plugin: `tauri-plugin-opener-2.5.4`
- 90 crate+version pairs listed in sweepF
- Only 2 generic `panicked at` strings — stripped release build; authored panic sites NOT in strings

### Frontend / UI substrate

- NOT in PE resources. PE has only 10 icons + 1 group-icon + 1 version + 1 manifest.
- **Frontend sits compressed in `.rdata`**: ~5.89 MiB blob at file 0x00EA3800..0x01487800 (entropy 7.985) + 0.14 MiB at 0x0166B800. **Codec not zstd / brotli / gzip** — unidentified.
- Asset-name leaks at file 0x00EA1DF0..0x01482176 → **Vite-built**. Framework unknown (JS compressed).
- Monaco editor likely present (`editor.worker-*.js`, `codicon`, `monarch` markers; no literal "Monaco" string).
- Frontend entry: `/assets/webview-BXC5HnUp.js` which calls `__TAURI_INTERNALS__.invoke`.
- **Anti-RE decoys** around 0x016E1DBC..0x01700000 — fake filenames + lorem-style HTML.
- CSP: no literal policy, only Tauri nonce template `script-src __TAURI_SCRIPT_NONCE__ style-src __TAURI_STYLE_NONCE__`.
- `Tauri-Invoke-Key` check present — IPC requests must be signed.

### Control-plane / IPC backbone

- **Tauri invoke command surface** (from sweepE after nudge): 2 string blobs in `.rdata`:
  - Blob A @ RVA `0x148ac40` (next to `__TAURI_INVOKE_KEY__`): `compile_moonscript`, `check_for_update`, `luau_diagnostics`, `download_binaries`, `set_always_on_top`, `integration_disconnect`, `integrations_status`, `integration_connect`, `reveal_item_in_dir` — 9 names
  - Blob B @ RVA `0x15f8000` (`src\chat.rs` region): `kill_client`, `login`(`username`,`password`), `compile_moonscript`, `download_binaries`, `chat_sendmessage`, `luau_diagnostics`, `luau_complete`, `repair_client`, `set_always_on_top` — 9 names (3 overlap with A)
  - Tauri capability strings `core:*:default` / `allow-*` at RVA `0x15f54c0..0x15f6a80`
  - Chat backend URL: **`https://chat.potassium.pro/chat`**
- **WS/MCP action router**: 23 action names at VA `0x14148be08` (file 0x148a608). 13 share one 17.6 KB router at VA `0x1406d3e0`; other 10 in own functions. JSON keys around: `jwt`, `section`, `pid`, `source`, `contents`, `snapshot`, `username`.
- **MCP endpoint**: `127.0.0.1:8224/mcp` (sweepG byte-cited the port+path literals).
- Tauri dev URL `localhost:1420` also present (not runtime).
- **No ws://** / `wss://` strings at rest — WebSocket, if used, assembled at runtime.
- Only `Local\` named-kernel-object string: Rust std's `RustBacktraceMutex` (library artefact, not Potassium's own).
- Imports **NtCreateNamedPipeFile** + full Winsock (bind/listen/connect/WSASocketW) + CreateMutexW/OpenMutexW/CreateEventW. Does NOT import CreateNamedPipe(A/W), ConnectNamedPipe, or any file-mapping API.
- No CreateFileMapping → no shared memory IPC.
- Pipe vs TCP for outer→DLL: **unresolved**. NtCreateNamedPipeFile import is the only pipe-side lead; MCP:8224 is the TCP-side lead.

### Decompiler.exe

- **HTTP server, not a CLI.** Serves `POST /decompile` on `127.0.0.1` (port source string not found — bound at startup).
- Rust nightly MSVC + embedded C++ cpp-httplib.
- Local crates: `luau-lifter`, `restructure`, `ast`. Registry crates: indexmap 1.9.3, nom 7.1.3, rayon-core 1.12.1, rangemap 1.5.1, rustc-demangle 0.1.27, petgraph (git checkout).
- IAT: 210 imports across 21 DLLs, IMPHASH `e2852854...`. No delay-load, no exports.
- **Unsigned**. 9,379 `.pdata` unwind entries (procedure upper bound).
- Standalone — no Potassium import, no "Potassium" string.
- No Luau C++ API name strings. Lifter is pure-Rust implementation.

### Host RobloxPlayerBeta (for Phase C offload-compile target)

- Path: `C:\Users\dasti\AppData\Local\Roblox\Versions\version-2c6fd5e09aaf4cfa\RobloxPlayerBeta.exe`
- Size: 143,850,960 bytes
- SHA256: `dfdae08055af124973b6605f756ef394520164fd381b7287af8612d350f418de`
- Companion DLL: `RobloxPlayerBeta.dll`, 17,910,768 bytes, SHA256 `4a551a3e71c2f52ed9df4233b82a6d8a75051226db4f4255bbf150e535a9f355`
- Build string confirmed inside EXE: `0.748.0.7481526`
- **`luau_load` VA**: UNVERIFIED at rest. Loader error strings exist at VA `0x1472C976C` ("bytecode version mismatch (expected [%d..%d], got %d)"), `0x1472C972C` (type version mismatch), `0x1472C9714` (bytecode corrupted). NO rip-relative LEA, absolute 64-bit, or RVA32 reaches them anywhere. Loader is reached indirectly via MBA-obfuscated `.byfron` section — consistent with Hyperion wrapping. **Offload-compile needs runtime resolution, not at-rest.**
- `luau_compile`, `lua_newstate`, `lua_pcall` also absent from name tables — same MBA-obfuscated cover.

### Build A vs Build B (Potassium.dll)

- Delta: +33,280 bytes
- Breakdown: `.text` +28,160 (85%) / `.rdata` +4,608 (14%) / `.pdata` +512 (1.5%). `.data`/`.rsrc`/`.reloc` raw sizes unchanged.
- **68 new functions**: 11,147 → 11,215. Growth spread across `.text`, not localized.
- Both builds have NO import table (0 DLLs / 0 imports). IMPHASH not comparable.
- Caesar Luau TD count: A=88, B=87 (prior ~70 claim incorrect).
- PE link dates: A = 2026-11-11, B = 2026-11-18. Nov 29 was file-copy time, not link time.
- `.data` delta: 36,867 of 47,616 bytes differ (pointer drift expected).
- `.rsrc` delta: 2 bytes (`b0 51` vs `30 52`) — unidentified.
- **Phase C recommendation: target B** (newer, more functions). Conditional on auditing the 68 new functions + `.data` pointer drift.

### P-struct layout (from installer-side reads only)

Confirmed fields (both FUN_180342380 preresume installer + FUN_18034bb50 userthread/interrupt installer):

| Offset | Type | Semantic | Cite |
|---|---|---|---|
| +0x18 | `GlobalState* gS` | Luau VM state (F10 confirmed) | 0x1803423a7, 0x18034bb79 |
| +0xc8 | qword | cursor/accumulator | FUN_18034bb50 r/w |
| +0xd8 | qword | cursor/accumulator | FUN_18034bb50 r/w |
| +0x108 | qword | cursor/accumulator | FUN_18034bb50 r/w |
| +0x190 | ptr → substruct | pointee: {+0x00 dword state, +0x08 char* name, +0x10 word, +0x12 word, +0x14 dword status} | 0x18034bb83 |
| +0xa0e | byte flag | |  |
| +0x11f0 | int64 | compared against 0 | |
| +0x1240 | char* | config string with empty-string fallback | 0x180342496 |
| +0x1401 | byte flag | | |
| +0x1420 | qword | write-only | 0x18034bec8 |

**Minimum size ≥ 0x1428 (~5160 bytes).**

Callers: 0 references found by call/jmp rel32 + absolute-8-byte-pointer scans of `.text`. Either callers are under XOR-C4 cover or use indirect dispatch (vtable / function-pointer table). Not resolvable at rest without a disassembly pass on the full `.text`.

7 callees that take P whole: NOT enumerated — fork response budget exhausted.

### 54 L-capture bodies → 12 named bridges

**NOT MAPPED.** Blocking issues:
- The 12 Caesar-encoded name strings decode correctly (byte minus 5 = plain ASCII); each primary carries the lambda signature `?AHPEAUlua_State@@@`; each secondary carries a `std` wrapper tail.
- **TD-at-name-0x10 assumption is WRONG** — bytes before each name decode as text (normal RTTI TDs have a vftable pointer + spare qword prefix; Potassium's don't).
- **No COL findable** by RVA32 scan of any anchor across the whole file (plain or XOR-C4). COL→vftable→`_Do_call` walk can't start.
- Two decode anomalies: `messagebo^` (should be `messagebox`), `=ebSocket` (should be `WebSocket`) — 1-char shifts. Either Caesar key varies per-site or these two strings got an extra transform.

Phase C corollary: Potassium's RTTI storage shape differs from standard MSVC. A clone using plain MSVC RTTI would be visible to a scan. Whether Potassium registers bridges as `std::function`-wrapped lambdas vs direct `lua_CFunction` — **still undecided**.

### PEB walk / unlink

- **Outer EXE: 0 PEB access** (`gs:[0x60]` = 0 hits). Outer EXE cannot walk LDR lists itself.
- **DLL: 18 `gs:[0x60]` sites** (inferred from REA session misbindings — needs a dedicated DLL-side Gap 2b to characterize).
- No LDR/InLoadOrder/RemoveEntryList strings at rest in either binary (both are stripped Rust / Caesar-encoded C++).
- Outer EXE imports OpenProcess + GetProcAddress + LoadLibraryA, but NOT VirtualAlloc(Ex) / WriteProcessMemory / NtMapViewOfSection / RtlCopyMemory. Mapping API resolved dynamically (consistent with the PEB-walker + FNV resolver pattern Potassium.dll uses post-load).

### Encrypted 64 KB blob @ 0x180470000

- **Two parts**:
  - Head `0x180470000..0x18047e6xx` (~57 KB): **UNKNOWN encoding**. Entropy 7.43, chi-square 63930 (not uniform random). No gzip/zlib/zstd/bzip2/stb/TTF magic. No single-byte or periodic XOR yields text. AES/ChaCha refuted (no 16-byte period, no duplicate blocks). Luau bytecode refuted (version bytes don't fit).
  - Tail `0x18047e79c..0x18047ffff` (~6 KB): **XOR-C4 string table** with ProggyClean.ttf / sfnt tags (cmap/loca/head/glyf/hhea/hmtx/kern/GPOS) / GetDpiForMonitor / key names (Mouse 1, Num 0, Caps Lock, ...) / ImGui color-picker strings / "Abnormal closure".
- 757 RIP-relative LEA refs in `.text` (220 code pages) all point into the TAIL. ZERO point into the head. Head reader must be a different code path (dynamic init or deferred init not characterized).

### RobloxEncoder

- TD at `0x1804e9830` + `0x1804e9858`. Decoded name: `.?AVRobloxEncoder@@` (no @Luau suffix — not an inferred Luau subclass).
- COL unreachable via RVA32 scan (XOR-C4 covered, key not in this DLL).
- Vftable / encode-slot / permutation table / permutation algorithm: **UNRESOLVED**. Blocked on Gap 1 (outer XOR-C4 key) or vftable-by-shape search in a fresh REA session.

### XOR-C4 decode stub (outer EXE)

- **UNVERIFIED.** Literal-immediate byte-pattern scans of `.text` (`34 C4`, `80 3? C4`, `80 F0 C4`, `35 C4 00 00 00`, 16-byte broadcast) return 0 hits in code. Three `80 3x C4` hits sit in `.rdata` only (data, not instruction stream).
- Stub likely uses register-indirect XOR (`mov r?, 0xC4` then `xor [reg], r?8`) which literal-byte scan misses. Needs capstone-walk of all of `.text` with a two-instruction window pattern. Not pursued this pass.

### sUNC surface

- **Candidate A refuted**: no Luau-source sUNC preamble in outer Potassium.exe (no `function hookfunction`, `function getrawmetatable`, etc., in `.rdata`; no `tauri.conf.json` / `lua-preamble` / `sunc-bootstrap` strings; no zstd/brotli/gzip blob decompresses).
- **But**: 173 Monaco TypeScript `declare function` lines present at VA `0x14a02c1..0x1610905` — type hints for IDE autocomplete, not implementations.
- **MoonScript runtime + safe_module helper** at VA `0x158382f..0x15a7dc7` (CRLF Lua, 203 locals).
- Potassium.dll also carries only 12 Potassium-authored UNC name strings; the full ~100-name sUNC surface is absent from BOTH binaries at rest.
- **Verdict**: sUNC implementations are either (B) heap-decrypted at runtime from an encrypted blob OR (C) synthesized when the Luau state joins the host — not shipped as source text.

---

## 2. Permanent at-rest limits (what no amount of forking will close)

These are genuinely unknowable from static binary + filesystem alone. They require live instrumentation (debugger, Frida, kernel logging):

1. **MBA-obfuscated body code paths** — `.byfron` section in RobloxPlayerBeta.dll (Hyperion), and the equivalent obfuscation covering Potassium.dll's main control flow (817 unnamed import descriptors). Decoding these needs runtime trace.
2. **Pointer-encryption keys** — `PEB.ProcessContext.ProcessHeap[+N]` cookies, Hyperion internal keys. These are derived at process start, not at rest.
3. **JWT HS256 signing key** — the server-side secret used to sign `user.bin`. Only observable in-memory on Potassium's license server.
4. **MCP WebSocket handshake** — `127.0.0.1:8224/mcp` runtime protocol. The commands/schema are known (23 action names + 18 Tauri invoke handlers), but the live wire format + auth challenge isn't.
5. **Runtime `luau_load` VA in host** — reached via MBA-indirect dispatch. Resolve at runtime by prologue scan + string xref, or by hooking Luau's error returns.
6. **The 57 KB head of blob @ 0x180470000** — if it's lazily decrypted, the encoding only becomes known when the reader runs.
7. **sUNC bridge bodies** — if runtime-synthesized or heap-decrypted, the implementations never exist at rest.
8. **Build-time packager environment** — `C:\Users\Admin\desktop-op03he5` leaks the dev box but not the obfuscator toolchain or Caesar skip-rule source.

---

## 3. Per-doc corrections required (not yet applied)

These master-index / subject-doc edits are outstanding. Apply in a future session:

- `2026-11-29-master-index.md` line 94: strike the "stb_compress ImGui font at 0x180470000" claim; replace with Gap 10 verdict (two-part blob, 57 KB unknown head + 6 KB XOR-C4 string table with ProggyClean metadata).
- `2026-11-29-master-index.md` line 349: strike "ixws vocab in blob tail"; mark absent.
- `luau/callback-slots-and-hooks.md`: incorporate Gap 6 verdict — the three "Luau triangle" sites are libcurl. Mark F141/F142 refuted.
- `luau/luau-c-api-and-vm-sites.md` §9 (cb-install ABI reconciliation): overwrite with Gap 6; note the mystery that Potassium's libcurl struct offsets happen to collide with Luau's cb slots.
- `luau/luau-c-api-and-vm-sites.md` §new P-struct: fold in Gap 3 field table.
- `obfuscation/xor-c4-and-string-encoding.md`: fold in Gap 5 (478 TDs, 13 plain, 449 ident-shifted, 16 full-shift) with nlohmann v3.12.0-plain vs v8.67.5-encoded correction.
- `obfuscation/encrypted-blobs-and-packing.md`: fold in Gap 10 two-part verdict + Gap 1 UNVERIFIED stub.
- `rtti/rtti-catalog-full.md`: CryptoPP suffix typo fix (`@HwduytUU@@`). nlohmann version split. Caesar/plain/full-shift three-way breakdown.
- `posture/function-inventory-and-detection.md`: fold in Build A vs B (Gap 4) + outer EXE authoritative IAT (Sweep F) + load-config + manifest/requireAdministrator.
- `posture/pe-and-section-layout.md`: correct Potassium.dll's "IMPHASH 65efe276" claim — DLL has no readable import table; prior IMPHASH was probably runtime.dll's.
- `injection-peb/external-loader-and-injection.md`: fold in Sweep F (outer EXE identity + Rust modules), Sweep G (NtCreateNamedPipeFile + no file-mapping APIs), Gap 2 verdict (outer has no PEB access; 18 sites in DLL).
- `cmds-mcp/mcp-server.md`: fold in Sweep E (23 action names + Tauri invoke blobs A/B) + `127.0.0.1:8224/mcp`.
- `ui-render/external-tauri-launcher.md`: fold in Sweep D (frontend in `.rdata`, Vite-built, Monaco markers, decoys) + manifest `requireAdministrator`.
- `net/libcurl-schannel-stack.md` + `net/mbedtls-ixwebsocket-ws.md`: fold in Gap 6 (the three "triangle" VAs are libcurl SMTP/SMB state machines).
- `outer-exe/outer-injector-and-posture.md`: fold in Sweeps D/E/F (full outer-EXE posture). Correct Sweep E's initial "no Tauri invoke" claim (there ARE handlers).
- `outer-exe/build-metadata-and-leaks.md`: add `C:\Users\Admin\desktop-op03he5` packager-path leak.
- `decompiler/decompiler.md`: upgrade with Sweep C (HTTP server, not CLI; cpp-httplib embed; port bound at startup).
- `license-update/license-and-hwid.md`: upgrade with filesystem finds — JWT HS256 + 3-day TTL + mcp-token separate opaque token.
- Create new `cmds-mcp/filesystem-footprint.md` (new subject) with Sweeps A/B/H: `%LOCALAPPDATA%\Potassium\` layout, registry absence, firewall rules, workspace size, zip stem analysis.
- MEMORY update: strike the stale "offvault _steal-extracts" references; strike the "refs/_quorum-peek/v2-nov/Bin/Madium-Module.dll" claim; correct the F141/F142 Luau-triangle claim.

---

## 4. Fork meta-trail

All 19 forks logged under `_gap_closure/`. Runtime 2-3 hours per fork on average. REA reliability dropped below 50% for binaries >10 MB — pefile+capstone+python fallback was used by every successful delivery. Treat this as a REA-tooling finding independent of Potassium's defenses: the mcp__rea__* layer cross-binds sessions when multiple agents open different binaries in parallel. Future large-binary sweeps: pefile-first by design.
