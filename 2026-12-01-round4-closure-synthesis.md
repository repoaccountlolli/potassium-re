---
date: 2026-12-01
kind: round-4 closure synthesis
scope: 12-fork parallel sweep closing remaining round-3 gaps; corrects round-2 and round-3 where bytes disagree
companion: 2026-12-01-round3-closure-synthesis.md, 2026-12-01-gap-list-v3.md
status: 7 round-4 gaps closed, 3 partial, 2 unresolved; 4 round-3 overrules, 3 round-2 overrules
---

# Round-4 closure synthesis — 12 forks

Byte-cited; MEMORY #0 enforced. Each fork used pefile + capstone (no REA). All 12 reports under `_gap_closure/2026-12-01-r4-*.md`.

## 0. Executive overrules (new deltas since round-3)

| Prior claim | Round-4 bytes | Source |
|---|---|---|
| R3-10: proc `0x180097350` has 0 callers | **27 direct `E8 rel32` callers in 14 owner funcs** (RVA 0x996A5..0xEE73F) | R4-5 |
| R3-10 head-blob decoder = proc `0x97350` | **Generic UTF-8 reader**, class table @ `0x47E750` is standard UTF-8 partition (ASCII=1, cont=0, 2B=2, 3B=3, 4B=4) | R4-5 |
| Round-2: "817 encoded import descriptors" | **26 DLLs / 484 thunks** (DataDirectory[1] = 540 B = 26 desc + null); imports fully readable after XOR-C4 decode | R4-12 |
| Round-2 / Gap 11b: TD + COL + vftable all XOR-covered | **TDs sit in `.data` PLAIN** (463 raw hits, 0 after decode); only COLs + vtables are in XOR-C4 `.rdata` | R4-12 |
| Potassium copy spec: "1 export" | **Zero exports** — DataDirectory[0] RVA 0 size 0 | R4-12 |
| R3-12: XOR-C4 tables `0x180407888`/`0x180407928`/`0x180409708`/`0x1804097A8` are 4 "duplicated" libcurl Curl_handler records | They are **TLS twins** of the same 2 records: SMTP (`0x180407860`) + SMTPS (`0x180407900`) share handler ptrs differing only in scheme/port/protocol bit; SMB (`0x1804096D0`) + SMBS (`0x180409770`) same | R4-6 |
| R3-12 "0 RIP-rel refs to libcurl descriptors" | `lea` @ `0x180343B10` points to SMTPS record | R4-6 |
| R3-6: Decompiler port is ephemeral, outer learns via disclosure mechanism | **Port FIXED @ 56535 (0xDCD7)** literal @ `0x1401BE559` in bind helper `0x1401BE4D0`; no port disclosure (only stderr via `0x1401DC690` to STD_ERROR_HANDLE) | R4-9 |
| R3-6: v4..v15 Luau version gate | **v4..v14** (v15 rejected); raw `8D 41 FC 3C 0B 0F 83` @ `0x140035545` | R4-9 |
| R3-8: 22-action Potassium-internal WS router | **38 names matched by dispatcher** (22 blob + 16 extras: login/attach/chat_send/kill_clients/chat_cancel/release_notes/legacy_import/repair_client/explore_fetch/luau_complete/set_mcp_enabled/check_for_update/luau_diagnostics/download_binaries/set_always_on_top/compile_moonscript). **Combined WS + Tauri IPC router**, not pure WS | R4-4 |
| R3-8: 3 handler VAs (list_clients/read_console/execute_script @ `0x1402eee80`/`0x1402eefc0`/`0x1402ef270`) | **Refuted** — those VAs reference rmcp SSE/drain strings, not tool data | R4-10 |
| R3-3: 47 GetProcAddress call sites "direct" | **33 direct `FF 15` + 14 `FF 25` tail thunks** (47 total but mixed form) | R4-1 |

## 1. R4-1 — GetProcAddress resolver chain  [`_gap_closure/2026-12-01-r4-01-getprocaddress-resolver.md`]

- **47 confirmed** via per-function `.pdata` decode (initial linear sweep desynced at 121,100 insns — same blind spot as R4-5 hit).
- 33 direct `FF 15 disp32` → kernel32 IAT slot RVA `0xea1b18`.
- 14 `48 FF 25` tail thunks to same slot.
- **28 visible plaintext names** via `lea rdx,[rip+X]` into `.rdata`. Examples: SetWindowCompositionAttribute (4 sites), Sym* dbghelp family, AppModel package APIs, WaitOnAddress, NtCreateKeyedEvent.
- **5 register-passed** via wrappers `0xa70c60, 0xa7fdc0, 0xa92660, 0xabbd80, 0xc4a200`; 4 reached only through E9 stubs with no static callers.
- **14 thunks**: zero E8/E9 callers, zero rip-rel refs, zero table refs — names **not statically recoverable**.
- **NO hash resolver**: FNV-1a / DJB2 / ROR13 scans of 8,115 system exports all negative; no mask loop in GetProcAddress-containing procs.
- kernel32 import set: **no VirtualAlloc / WriteProcessMemory / CreateRemoteThread**. ntdll NOT enumerated — NtMapViewOfSection / LdrLoadDll absence **UNVERIFIED**.

Verdict: hidden inject primitive, if any, must live among the 19 unresolved sites (5 wrapper + 14 thunk).

## 2. R4-2 — Blob 2 @ 0x0166B800 RIP-rel xrefs  [`_gap_closure/2026-12-01-r4-02-blob2-xrefs.md`]

- Blob 2 VA range `0x14166D000..0x141692000` (exclusive), in `.rdata`.
- **2 RIP-rel LEAs** across all of `.text`:
  - `lea r15,[rip+…]` @ `0x140E669A0` in proc `0x140E66970`
  - `lea r14,[rip+…]` @ `0x140E66D62` in proc `0x140E66D30`
- **Structure (byte-verified from disasm)**: 37 pages × 64 records × 64 bytes.
- Two branchless decoders select records by 7-bit digits from a 32-byte input, one digit per page.
- Blob bytes copied/masked without transform.
- **Verdict (inference)**: windowed fixed-base scalar-multiplication table over a 512-bit group/field. 512-bit sub/sbb helpers consistent. Curve **NOT matched** to known constants.
- Callees `0x140902880, 0x140902B20` read only at prologues.
- Callers `0x1408F2FA0, 0x1408F1A00` located but not traced; 256-bit input source + 512-bit output consumer unknown.

Verdict: Blob 2 is a **precomputed crypto lookup table**, not ciphertext. R3-10's "no codec decodes it" question was the wrong frame.

## 3. R4-3 — MCP HTTP bind + session  [`_gap_closure/2026-12-01-r4-03-mcp-port-session.md`]

- **MCP bind site**: `0x14065FBB5` (`call 0x140AD9870`) inside fn `0x14065EB90`. Wrapper chain `0x140AD9870 → 0x140AE7430`, `bind` @ `0x140AE74D3`, `listen(…, 0x80)` @ `0x140AE74E6`.
- **Advertised URL formatter** @ `0x1402EDBB0`: `"http://127.0.0.1:{port}/mcp"`.
  - Port = `u16 [rdi+0x38]` when `[rdi+0x28]` non-zero
  - Else literal **0x2021 = 8225** @ `0x1402EDC25` (default fallback)
- **MCP endpoint ≠ 8224**: WS server is on 8224; MCP uses separate port (default 8225, usually ephemeral read back via getsockname).
- **Session-create** fn `0x1402AC520` called from handler A `0x140295430` @ `0x1402959E9`.
- **HashMap `RandomState::new()`**: 16-byte ProcessPrng fill via `0x140B84020` (called twice @ `0x1402ACA82` + `0x1402ACA98`), (k0,k1) read, k0+1 store — hashmap seed, **not** session ID.
- **UUID-v4 session-ID generator NOT located**: no `&0x0F|0x40` version/variant mask on session-create path. 6 other ProcessPrng wrappers are candidates; 8-4-4-4-12 formatting not yet checked.
- **Last-Event-Id resume**: read @ `0x1402A52DB` (length 13 literal) in handler B `0x1402A46E0`; ASCII-range checked before parse. Parser + per-session buffer NOT located.

## 4. R4-4 — 22+16 action router  [`_gap_closure/2026-12-01-r4-04-ws-router-arms.md`]

- **Dispatch key = name length**: `[rdx+0x1d8]` is length, `add rcx,-5; cmp rcx,0x11` indexes jump table @ `0x14148fe10` (lengths 5..22). Resolves R3-8's "unresolved discriminant."
- **22 blob names** @ `0x14148be08..0x14148bf2f` (+ `main` trailing); **16 extras** not in blob: login, attach, chat_send, kill_clients, chat_cancel, release_notes, legacy_import, repair_client, explore_fetch, luau_complete, set_mcp_enabled, check_for_update, luau_diagnostics, download_binaries, set_always_on_top, compile_moonscript.
- Combined WS + Tauri IPC router, not pure WS.
- **Expected sUNC names ABSENT** from dispatcher: `tabs`, `ping`, `get_version`, `update_check`, `inject`, `eject`, `process_list`, `settings_*`, `console_*`, `autoexec_*`, `scripts_save` (`tabs` is rmcp-only).
- 22 blob → 9 dedicated handler procs + 2 share helper (`logout` + `session_status` → `0x140036e40`) + 11 inline in dispatcher.
- **No auth gate at dispatcher entry**. Only bearer gate = 401 path in HTTP function `0x14006a290` at `0x14006a6ab` (body text `0x14148bdb0`); WS path pass-through not verified.
- WS client URL path NOT verified (only `src\ws.rs` literal + `127.0.0.1:8224` + MCP endpoint strings; `/ws` byte hits have no code xref).

## 5. R4-5 — Proc 0x180097350 callers  [`_gap_closure/2026-12-01-r4-05-proc-97350-caller.md`]

- **27 direct `E8 rel32` callers in 14 owner funcs** (RVA 0x996A5..0xEE73F). R3-10 / Gap 10b "no callers" overruled.
- Initial linear sweep stopped @ 121,100 insns (same desync as R4-1). Per-function decode via `.pdata` + raw E8 byte scan both find all 27.
- **Zero indirect refs**: no qword/dword form in XOR-C4 or plain `.rdata`/`.data`/`.pdata`/`.reloc`. Only dword hit = own `.pdata` unwind entry. No vtable/fn-ptr table.
- Caller shape: `(rcx=&u32_out, rdx=&byte, r8=end)` on non-ASCII path of string reader.
- Table range is **108 bytes** (not 0x7C): `0x47E720..0x47E78B`. Class table @ `0x47E750` indexed by `byte>>3` = **standard UTF-8 partition** (ASCII=1, cont=0, 2-byte lead=2, 3-byte lead=3, 4-byte lead=4). So proc is a **generic UTF-8 reader**, not head-specific.
- **Head-blob link NOT established**: head is not valid UTF-8 in either view (replacement counts over 59,292 bytes: raw 35,655, XOR-C4 12,470). None of the 14 owners rip-refs head window `0x470000..0x47E79C`.

## 6. R4-6 — libcurl handler hash table  [`_gap_closure/2026-12-01-r4-06-libcurl-descriptors.md`]

- XOR-C4 windows R3-12 flagged are **offsets inside 0xA0-byte Curl_handler records**, not record starts.
- 20 populated records: file, gophers, smtp, smb, smtps, telnet, gopher, tftp, ftps, http, imap, https, rtsp, smbs, pop3, dict, mqtt, pop3s, imaps, ftp.
- **67-bucket hash table @ VA `0x1803FF990`**. Hash: `h = 0x3D2; h = (h<<5) + tolower(c)`, then `h % 67`.
- **3 consumers**:
  - `0x1803145D0` — C-string name lookup, 7 call sites
  - `0x1803146A0` — length-given lookup, called only from `0x1802FF0D8` in `0x1802FF09A` (CURLOPT_PROTOCOLS parser: splits comma list, ORs `+0x94` protocol bit into mask)
  - `0x180316D30` — URL scheme resolver with inlined hash; only caller `0x180315110`
- **Field layout**: port @ `+0x90` u32 (NOT `+0x80`); `+0x78..+0x88` zero in 4 records inspected.
- **"Duplicates" = TLS twins**: SMTP (`0x180407860`) + SMTPS (`0x180407900`) share handler pointers; SMB (`0x1804096D0`) + SMBS (`0x180409770`) same. Twins differ only in scheme/port/protocol bit.
- Consumers read bucket qwords without XOR — bucket values stored encoded, decoder in-memory not located in this DLL (gap01 points to outer EXE).

## 7. R4-7 — Opcodes 93+94  [`_gap_closure/2026-12-01-r4-07-opcodes-93-94.md`]

- Length fn @ `0x180159ED0`: `op-7 <= 0x57`, then `len = (byte_table[op-7]==0) ? 2 : 1`.
- Byte table @ `0x180159F0C`, **88 entries covering ops 7..94**. Ops 0..6 and 95+ default to 1.
- vs upstream `refs/luau-master`: ops 7..92 match, length-2 set is 31 ops both. **Ops 93 + 94 are only extra length-2 entries.**
- **Premise refuted**: "FORGPREP_INEXT variants" — upstream ordinal 59 is length-1 in Potassium too.
- **No VM dispatch loop in Potassium.dll**: no 256-entry opcode table; qword table @ `0x1804DF168` (109 slots) is not VM — slots 45..108 all point to `mov eax,-1; ret` stub, slot 0 does arg/type checks. 0x5D/0x5E bound hits = char classifier + path separator scan.
- Existing Potassium-RE luau notes: Potassium.dll has no 256-entry opcode table, host VM uses permuted opcode set.
- **Verdict**: `getOpLength` is compiler/encoder-side, not dispatcher-side. Opcode 93/94 semantics NOT recoverable from this DLL at rest.
- Handler disasm NOT done (no handler); encoder-side 0x5D/0x5E writes NOT scanned.

## 8. R4-8 — Build A vs B full delta  [`_gap_closure/2026-12-01-r4-08-build-delta-full.md`]

- Reproduces: .pdata 11,147 → 11,215; .text VSize +28,192 (raw +28,160).
- **1,463 new** records (1,434 distinct hashes) + **1,418 dropped** (1,382 distinct). Not exactly matching Round-2's 1,432/1,388 (normalization differences, non-branch immediates unmasked inflates counts).
- **Volume: 1.91 MB new / 1.88 MB dropped** (median 377 B each) — **NOT** small 30-byte thunks like Round-2 claimed.
- Round-2's "top 20 = 30-byte thunks" holds only when sorted by RVA, not by size (positional artifact).
- **851 of 1,463 new have constant-only identical-skeleton twins** among dropped set. All 66 new RVA-store thunks have such twins. Most "new" procs = **rewritten bodies with literal churn**, not new functionality.
- 1,386/1,463 unknown; vtable/trampoline/error-path buckets empty; 0 ud2; no new panic strings.
- Size-changed 220: reproduced exactly by begin-RVA matching, but **positional, not semantic**. RVA `0x19ec0` goes from 119 B → 248,834 B with one `ret` — not the same function.
- Strings: 11 dropped, 1 new (all listed in report).

## 9. R4-9 — Decompiler pipeline + v14  [`_gap_closure/2026-12-01-r4-09-decompiler-lifter.md`]

- **Port FIXED at 56535** (0xDCD7 literal @ `0x1401BE559` in bind helper `0x1401BE4D0`), formatted to `"56535"` by `0x1401AC0A0`, passed to getaddrinfo @ `0x1401BE582`.
- **No port disclosure**: Decompiler writes only stderr (writer `0x1401DC690` to STD_ERROR_HANDLE).
- **Outer spawn** @ `0x140B89AEC` + STARTUPINFOEX dwFlags=0x100 (STARTF_USESTDHANDLES) with hStdOutput/hStdError pipes. r14 stdout handle source branch-dependent, unresolved.
- Outer **client-side port NOT located**: `connect` wrapper `0x140AE4D50`'s 3 callers don't contain 0xDCD7 or 0xD7DC literal.
- **Version gate v4..v14** (not v4..v15 — round-3 R3-6 overrule): raw `8D 41 FC 3C 0B 0F 83` @ `0x140035545`; `jae → panic` when `(v-4)&0xFF >= 0x0B`.
- v14 **statically ACCEPTED**: passes gate, takes varint path at `0x140118CB8`. Chunk type byte must be `<=3`. Constant tags accepted up to `0x10`. **v14 downstream failure VA NOT located** — likely in lifter cfg/ssa/restructure/ast stages.
- Pipeline mapped from entry `0x140008B30` through gate → chunk parser → constant parser → lifter body `0x140062840` → named-stage source files.

## 10. R4-10 — rmcp 5 tools schemas  [`_gap_closure/2026-12-01-r4-10-rmcp-5-tools-schemas.md`]

- **Full schemas NOT recoverable at rest** — built at runtime by schemars Rust macro; zero hits for `"type":"object"`, `"properties"`, `"$schema"`, `"inputSchema"`, `"outputSchema"` in .rdata.
- Recovered byte-cited for all 5 tools:
  - **Name** + **description** VAs (all 5)
  - `clear_console` description @ `0x141573f93` (176 B, closes R3-8 gap)
- **Input fields** located as shared literal blob: `after_cursor`, `pid`, `limit`, `wait_ms`, `source`. `TabsInput.{id,name,content}` inferred from doc text + error strings.
- **Output structs** (inferred from adjacency):
  - `ListClientsOutput {clients, count}`
  - `ReadConsoleOutput {entries, next_cursor, latest_cursor, truncated}`
  - `ClearConsoleOutput {console_cursor}`
  - `ExecuteScriptOutput {targets}`
- **Caps**: read `limit` default 200 max 1000; `wait_ms` max 30000.
- **R3-8 handler VAs refuted**: `0x1402eee80, 0x1402eefc0, 0x1402ef270` reference rmcp SSE/drain strings, not list_clients/read_console/execute_script data. Tool-handler attributions open.
- No MCP rate-limit strings.

## 11. R4-11 — 29 Potassium-exclusive signatures  [`_gap_closure/2026-12-01-r4-11-potassium-exclusive-sigs.md`]

- **151 top-level `declare function` lines** at RVA `0x14a02c1..0x156cd0f` (byte-cited).
- 20 Roblox base globals + 131 executor-side.
- **29-split vs 83 standard NOT reproduced** — sunc.io doc fetches as 79 names in 12 headings (not the full 97); casing + family coverage issues. 93 names not in the fetched list = superset, not verified 29.
- **12 namespaces fully dumped (byte-cited)**:
  - `crypt` (11 members) @ `0x1569dc3` — base64decode/encode, decrypt/encrypt, generatebytes/key, hash, hmac, lz4compress/decompress, random
  - `cache` (3) @ `0x156a029` — invalidate, iscached, replace
  - `debug` (26) @ `0x156a0cd` — superset of upstream + getcallstack/getregistry/getsafeenv/isvalidlevel/setinfo/setname/setsafeenv/setmemorycategory/resetmemorycategory/profilebegin/profileend
  - `Drawing` (10 overloads + Fonts) @ `0x156a625`
  - `DrawingImmediate` (9 immediate-mode draw fns) @ `0x156a7cb`
  - `Regex` (2 + Match/MatchMany/Replace) @ `0x156abb3`
  - `WebSocket` (2 + Send/Close + OnMessage/OnClose RBXScriptSignals) @ `0x156ac10`
  - `oth` (5: get_original_thread, get_root_callback, hook, is_hook_thread, unhook) @ `0x156acc6`
  - `raknet` (5: add/remove send/receive hooks, send) @ `0x156ad94`
  - `PsmSignal` / `Signal` (new) @ `0x156ac70` / `0x156ac9c` (Signal = PsmSignal alias)
  - `Instance` (executor, 1 member) @ `0x15691e6` + Roblox stock (new + fromExisting) @ `0x1566169` — **two declare blocks exist**, which wins at load unverified
- **Actor-model answers (byte-cited)**:
  - `create_comm_channel(): (number, BindableEvent)` — closes R3-11's ??? (RVA `0x156aeff`)
  - `run_on_actor(actor: Actor, script: string, ...: any): ()` — takes **script string** (not closure), varargs, no return
  - `run_on_thread(thread: thread, script: string, ...: any): ()`
  - `getdeletedactors(): { Actor }` — deleted actors reachable
  - Cross-actor boundaries NOT verified from declarations alone
- **Extern types** (shapes only, byte-cited): DrawingObject/Line/Circle/Square/Text/Image/Triangle/Quad/Font/Shader, Regex, WebSocket, PsmConnection, PsmSignal, RakNetPacket.

## 12. R4-12 — Inner DLL XOR-C4 full map  [`_gap_closure/2026-12-01-r4-12-inner-xor-c4-full-map.md`]

- **9,250 pointers confirmed** — exactly reproduces Gap 9b. Full histogram (124,137 aligned qwords):
  - other (floats/strings/tables/padding): 100,334
  - zero: 6,352
  - small const (<0x10000): 3,468
  - VA→.text: 9,250
  - VA→.rdata: 2,135
  - RVA-like→.rdata: 1,752
  - RVA-like→.text: 755
  - RVA-like→.data: 83
  - RVA-like→.pdata: 6
  - VA→.data: 2
- **Section scope**:
  - `.text` not decoded (code)
  - `.rdata` XOR-C4 **yes** (printable frac 0.132 raw → 0.410 decoded; `%s` 1/730; ntdll.dll 0/2; KERNEL32.dll 0/1)
  - `.data` **plain** (printable frac 0.640 raw; `.?A[A-Z]` 463 raw / 0 decoded)
  - `.pdata` **plain** (2000/2000 RUNTIME_FUNCTIONs valid raw / 0 decoded)
  - `.reloc` **plain** (83/83 base-reloc blocks valid raw)
- **Import directory 26 descriptors** (not 817): WS2_32 35 (10 named + 25 ordinal), CRYPT32 16, KERNEL32 80, USER32 57, GDI32 1, ADVAPI32 14, SHELL32 1, MSVCP140 103, IMM32 4, D3DCOMPILER_47 1, bcrypt 1, ntdll 1 (RtlInitUnicodeString only), VCRUNTIME140_1 1, VCRUNTIME140 22, api-ms-win-crt-* 16 DLLs totalling ~148 names. **Total: 484 thunks (459 named + 25 ordinal)**, IAT 510 slots = 484 + 26 null terminators.
- **432 text-pointer runs (vtables candidates), 9,171 slots**.
- **325 of 432** have COL prefix (sig=1, pSelf==own RVA); 107 do not.
- **Unexplained: 3,705-slot run @ RVA `0x3EC030`** (immediately after IAT 0x3EBFF0), prefix qword decodes to 0 = no COL, not a class vtable; role unknown.
- **COL vs TD**: 278 strict COLs / 364 relaxed (sig=1, pSelf==own, any offset/cdOffset) vs 463 TDs. Gap unresolved — TDs without COL (typeid/catch-only refs) one plausible source.
- **Format strings**: 944 of 6,132 printable `.rdata` runs contain `%`; text is **libcurl diagnostic**. Specifier top 5: `%s` 618, `%d` 288, `%zu` 136, `%u` 129, `%lld` 82. First 100 listed in companion data.
- **Zero exports**, zero bound, zero delay. Debug @ `0x48EAC0`, TLS @ `0x48EB00`, LoadConfig @ `0x48E980` present.

## 13. Overrules to MEMORY and master-index

- **MEMORY #14**: still-valid Build SHA, add correction that round-2's claim of "TDs XOR-covered" was wrong — TDs plain in `.data`.
- **Round-3 R3-10 head-blob decoder → proc 0x97350**: wrong; 0x97350 is generic UTF-8 reader.
- **Round-3 R3-8 MCP on port 8224**: wrong; 8224 is Potassium's own WS + Tauri router (now proven 38-name combined router). MCP is separate port, default 8225, usually ephemeral.
- **Round-3 R3-6 Decompiler v15-max + ephemeral port**: wrong; v14-max + fixed 56535.
- **Round-3 R3-12 libcurl 4 duplicated descriptors**: refined; 2 records × 2 TLS twins + 20 total in 67-bucket hash.
- **Potassium copy spec "1 export"**: wrong; **0 exports**. Update plan.
- **Potassium copy spec "PEB unlink in Potassium.dll"**: round-2 already refuted; no unlink anywhere at rest in this DLL.

## 14. Remaining at-rest UNVERIFIED (round-5 candidates)

1. 19 unresolved GetProcAddress names (5 wrapper + 14 thunk) — any hidden inject primitive would be here. Needs runtime trace.
2. Blob 2 curve identification — 37×64×64 B scalar-mult table over 512-bit group. Try match vs secp521r1 / Ed448 / M-511 fixed-base precompute formats.
3. MCP session-ID generator — 6 ProcessPrng wrapper candidates; check 8-4-4-4-12 formatting + `&0x0F|0x40` masking.
4. Last-Event-Id resume parser + per-session buffer type.
5. 16 Tauri IPC command bodies (login/attach/chat_send/etc.) — not characterized.
6. 3,705-slot pointer table @ `0x3EC030` in Potassium.dll — role unknown.
7. 107 text-pointer vtable-shaped runs without COL prefix — reason unknown.
8. COL/TD gap (364 vs 463) — typeid/catch-only TDs one theory, not tested.
9. MSVCP140 103 names mangled — demangle for behavioral reading.
10. Decompiler v14 downstream failure VA — in cfg/ssa/restructure/ast stages.
11. Outer EXE client-side MCP connect port (0xDCD7 not found on connect path).
12. Potassium's real Luau cb-install site — if it exists in DLL at all.
13. ntdll import enumeration (NtMapViewOfSection / LdrLoadDll absence unverified from R4-1 scope).
14. 14 thunk GetProcAddress names (no static refs).
15. MCP tool handlers (R3-8 attributions refuted; need fresh trace from router).
16. WS/Tauri 11 inline-arm bodies in combined dispatcher.

## 15. Fork hygiene

- 12 forks, all pefile + capstone (no REA).
- 12/12 delivered byte-cited reports under 500-1000 lines each + companion data files where needed.
- Avg completion ~500-900s; 1 fork hit ~1,117s (R4-3 MCP).
- **Replicated blind spot**: linear capstone sweep of Potassium.dll `.text` desyncs around 121,100 insns (R4-1 + R4-5 both hit it). Remedy: per-function decode via `.pdata` + raw byte scan for E8/FF15/48FF25 as a second pass. Report in all future sweeps.
- Round-1 → Round-2 → Round-3 → Round-4 overrule chain shows that single-pass results on this binary are unreliable — second-pass verification is routine, not exceptional.
