# R4-03: MCP HTTP bind port + session-ID generator + session store (outer Potassium.exe)

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
- sha256 prefix `f598bb944f5b8317`, size 28,502,528 B (verified this session with sha256sum / stat).
- ImageBase `0x140000000`, EntryRVA `0xE673A0`. Sections: .text VA `0x1000` (raw 0xE9F400), .rdata VA `0xEA1000`, .pdata VA `0x1A3A000`.
- Tools: pefile 2024.8.26, capstone 5.0.7 (Python 3.12, `-I`). No REA.
- Scripts (scratch, not in repo): `%TEMP%\...\scratchpad\r4\{sections,xref,dis,raw,flt,refs,strs,fn}.py`, IAT/pdata map in `xref.json`.

Status legend: **BYTE** = read in this session from bytes, address given. **NOT VERIFIED** = named but not traced to source.

---

## 0. Result summary

| Question | Answer | Status |
|---|---|---|
| MCP bind port constant | **Not found.** No `127.0.0.1` u32/u8 immediate on the MCP path, no `127.0.0.1:<port>` literal for MCP. Port reaches `bind` through a `to_socket_addrs` iterator; its origin is not traced. | Bind site BYTE. Port value NOT VERIFIED. |
| MCP bind call site | `0x14065FBB5` (`call 0x140AD9870`) inside fn `0x14065EB90` (8788 B). | BYTE |
| Advertised MCP URL | `"http://127.0.0.1:" + port + "/mcp"` built by fn `0x1402EDBB0`. Port = `u16 [rdi+0x38]` if `[rdi+0x28] != 0`, else literal `0x2021` (= 8225). | BYTE |
| Session-ID generator | **Not identified.** The only 16-byte CSPRNG fill inside the session-create path (`0x1402AC520`) is a `RandomState::new()` key fill (HashMap seed), not a session ID. No UUID-v4 version/variant mask pair found. | Negative result BYTE; candidate fns listed in §4 NOT VERIFIED. |
| Session store | `std::collections::HashMap` with `RandomState` hasher, constructed in `0x1402AC520`. Key/value types NOT VERIFIED. | Hasher BYTE; types NOT VERIFIED. |
| Last-Event-Id resume | Header read in handler B `0x1402A46E0` at `0x1402A52DB`. Resume buffer NOT located. | Read site BYTE; storage NOT VERIFIED. |

The R3-8 framing (handler A `0x140295430`, handler B `0x1402A46E0`, `Mcp-Session-Id` 404, Bearer auth) is confirmed by string xrefs below.

---

## 1. Socket surface (IAT + call sites)

IAT slots, pefile import table, BYTE:

| API | IAT VA | Call sites (`call [rip+d]`) |
|---|---|---|
| ws2_32 `getsockname` | `0x140EA2060` | `0x140B805CC` (fn `0x140B80580`) |
| ws2_32 `accept` | `0x140EA2078` | `0x140B7C510` (fn `0x140B7C4E0`) |
| ws2_32 `setsockopt` | `0x140EA2098` | 6 sites: `0x140AE4B16 0x140AE4B6F 0x140AE4BC3 0x140AE4C13 0x140AE5369 0x140B7C67A` |
| ws2_32 `WSASocketW` | `0x140EA20B0` | 4 sites: `0x140AE4C86 0x140AEEE5A 0x140B806EC 0x140B80730` |
| ws2_32 `bind` | `0x140EA20B8` | 3 sites: `0x140AE4D1E 0x140AE74D3 0x140B80982` |
| ws2_32 `listen` | `0x140EA20C0` | 1 site: `0x140AE74E6` (fn `0x140AE7430`) |
| ws2_32 `WSAStartup` | `0x140EA20F8` | `0x140E9BCDC` |
| bcrypt `BCryptGenRandom` | `0x140EA1668` | **0 call sites** in .text |
| bcryptprimitives `ProcessPrng` | `0x140EA1678` | 7 sites: `0x14090E266 0x1409EC336 0x1409F1204 0x1409F8F4D 0x140B2C24A 0x140B8403A 0x140E84D03` |

`BCryptGenRandom` is imported but never called. Rust `getrandom` on Windows resolves to `ProcessPrng`, so all random bytes go through the 7 `ProcessPrng` sites.

Bind-path wrappers:

- **`0x140AE7430`** (292 B, fn range `0x140AE7430-0x140AE7554`): builds a Rust `SocketAddr` in a stack struct (`cmp byte [rdi],1` selects V6 vs V4; `rol ax,8` = htons; family `0x17` = AF_INET6, `2` = AF_INET), calls `bind` at `0x140AE74D3`, then `listen(sock, 0x80)` at `0x140AE74E6` (`mov edx,0x80`, backlog 128). **BYTE.**
- **`0x140AD9870`** (119 B): `call 0x140AE7430` at `0x140AD987D`; on error builds a message via `0x140AC4330`. Single caller of `0x140AE7430`. **BYTE.**
- **`0x140B808E0`** (221 B): another bind wrapper, `bind` at `0x140B80982`. Callers: `0x140AE4E79` (fn `0x140AE4D90`), `0x140AEB789` (fn `0x140AEB6C0`). Not the MCP path (not reached from `0x14065EB90`). **BYTE.**
- **`0x140B80580`** (311 B): `getsockname` wrapper (`call [IAT 0x140EA2060]` at `0x140B805CC`, buffer `[rbp-0x60]`, len `[rbp+0x34]=0x80`). Caller `0x140B7C440` (32 B) at `0x140B7C451`. Caller chain: `0x140B7C440 -> 0x140AE73C0 (22 B, 0x140AE73C8) -> 0x140ACB870 (46 B, 0x140ACB883) -> 0x14097DBB0 (0x14097DC26)`. Not traced past `0x14097DBB0`. **BYTE for chain; meaning NOT VERIFIED.**
- **`0x140B7C4E0`** (311 B): `accept` wrapper (`0x140B7C510`), caller `0x140AE6D40` (`0x140AE6D67`). **BYTE.**

---

## 2. MCP bind port

### 2.1 The MCP bind is in fn `0x14065EB90`, not in the WS path

Evidence:
- `0x14065EB90` (8788 B, 1556 insns) contains three calls to the URL builder `0x1402EDBB0`: at `0x14065F4F2`, `0x14065FAC6`, `0x1406602F2`. **BYTE.**
- The same function contains `call 0x140AD9870` at `0x14065FBB5` (the bind wrapper). **BYTE.**
- `0x1402EDBB0` is the only function that references the format pieces `"http://127.0.0.1:"` and `"/mcp"` (xref from `0x1402EDC42`, the `lea rdx` of the piece array). Pieces at `0x141575338`: `\x11`-prefixed `"http://127.0.0.1:"` (17 B), then `"/mcp"` (4 B). **BYTE.**

Other `0x140AD9870` callers:
- `0x1402EC6F0` in fn `0x1402EC240`. This is the WS server (`0x1402EC2BF` references `"127.0.0.1:8224"` / `src\ws.rs`, string at `0x141575199`).
- `0x1403AA480` in fn `0x1403A9CD0`. References `"127.0.0.1:8224"` (`0x141581B50`, string `0x141581B40` block).

So WS (protocol A, :8224) and MCP (protocol B) share the same bind wrapper, and the MCP caller is `0x14065EB90`.

### 2.2 How the bind address is produced

Trace in `0x14065EB90` (BYTE):
1. `0x14065FA9E`: `call 0x140AC0250` (vtable dispatch `jmp [rax+0x20]`, i.e. an iterator/trait method, not identified).
2. `0x14065FB08..0x14065FB20`: copies a 24-byte record into `[rbp+0x300]` (`mov [rbp+0x300],ebx`, `mov [rbp+0x304],r14d`, `mov [rbp+0x308],rsi`) and `[rbp+0x310..]`.
3. Loop head `0x14065FB73`: `mov rdx,rbx (=rbp+0x300)`, `call 0x140AC1140`.
4. `0x140AC1140` (BYTE): if `[rdx]==1` it pops the next 0x20-byte element from an IntoIter (`cmp rcx,[rdx+0x20]`, `lea r8,[rcx+0x20]`, two `movups` 16-byte copies), else copies 0x20 bytes from `[rdx+4]` and sets `word [rdx+4]=2` (consumed marker). Shape = `Iterator::next` over a `Vec<SocketAddr>`-like buffer. Its input is the `to_socket_addrs()` result of an address source NOT VERIFIED.
5. `0x14065FB85`: `cmp word [rbp+0x60],2; je 0x14065FC88` (AF_INET takes a different branch). Fall-through (`family != 2`, e.g. AF_INET6 = 0x17 or the "no element" tag) reaches bind at `0x14065FBB5` with `rcx=[rbp+0xC0]`-out, `rdx=[rbp+0xA0]`-addr. Bind result is then checked at `0x14065FBC1` (`cmp r13,2`; `jne 0x140660059`). The branch sense is BYTE; which family is the MCP family is NOT VERIFIED, and this contradicts a naive reading that the listener is always IPv4.

**The port is not a constant at any point of this trace.** The source of the `(host,port)` record at `[rbp+0x300]` (loaded from `ebx`, `r14d`, `rsi` at `0x14065FB20..0x14065FB2D`) is **NOT VERIFIED**. The host is not `127.0.0.1` as a literal anywhere in code: the only u8 `7F 00 00 01` hits in .text are at `0x140B55AAC`, `0x140B55BCC`, `0x140B5F7EC`, which are inside data-like byte runs, not MCP code.

### 2.3 Port immediates scan

- Scanned all `.text` for `mov word ptr`/`mov r16` immediates in the `0x1F00..0x2FFF` range within fn `0x14065EB90`. Hits were noise (struct-layout moves), not a bind port.
- `.rdata` has no `:0`, `:3000`, `:8080`, `MCP_PORT` strings. Only `127.0.0.1:8224` (WS), `ping -n 2 127.0.0.1 >nul` (`0x14156D14D`), and the `http://127.0.0.1:` format.

### 2.4 Advertised port (URL builder)

Fn `0x1402EDBB0` (405 B) BYTE excerpt:
- `0x1402EDBF9..` `lock cmpxchg byte [rdx+0x20]` = OnceCell/lazy init guard.
- `0x1402EDC02`: `movzx ecx, byte [rdi+0x21]` (init flag).
- `0x1402EDC12`: `mov r14, [rdi+0x28]` (Option tag/value). `test r14,r14`.
- `0x1402EDC1E`: `movzx r15d, word [rdi+0x38]` if `r14 != 0`.
- `0x1402EDC25`: **`mov r15w, 0x2021`** if `r14 == 0` (default port, 0x2021 = **8225**).
- `0x1402EDC2A`: `mov [rbp-0xA], r15w` (u16 port stored as the format arg).
- `0x1402EDC42`: `lea rdx, [piece array]` ("http://127.0.0.1:", "/mcp"), `call 0x140BA28E0` = `alloc::fmt::format`.

So the URL port is `[rdi+0x38]` when `[rdi+0x28]` is Some, else 8225. `[rdi+0x28]` / `[rdi+0x38]` are populated by the caller; the caller was not traced.

Interpretation (NOT VERIFIED, needs one more trace): `[rdi+0x38]` is most likely the **bound local port read back via getsockname** (the only getsockname user in this neighbourhood is `0x140B805CC`, reached from the listener bind path via `0x140AE73C0`/`0x140ACB870`). The 8225 default is a pre-bind fallback. Whether the bind itself uses port 0 (OS ephemeral) is **NOT VERIFIED**. The bind record `[rbp+0x300]` was not traced to its immediate.

### 2.5 Decompiler port (R3-6 cross-ref)

Not resolved here. `0x14065EB90` is a single function that binds and advertises; its `[rdi+0x38]` port source is the best lead for both the MCP and the Decompiler-port mechanism. Lead: trace who writes `[rdi+0x28]`/`[rdi+0x38]` for `0x1402EDBB0` (callers `0x140009CED` fn `0x140009AE0`, `0x140009E19` fn `0x140009DF0`, `0x140075FE6` fn `0x140075EE0`, `0x14065F4F2`, `0x14065FAC6`, `0x1406602F2`).

---

## 3. Auth and routing (context for the session path)

- `"Bearer "` at `0x14156D65A`, xref from fn `0x14026A4E0` (`0x14026C444`). `"A valid Potassium MCP bearer token is required."` in `src\mcp.rs` at `0x14148BDB0` area. **BYTE (xref); the check body not traced.**
- Header strings (`.rdata`):
  - `Mcp-Session-Id` `0x14156F048`
  - `Last-Event-Id` `0x14156F100`
  - `Not Acceptable: Client must accept text/event-stream` `0x14156EFE8`
  - `Bad Request: Session ID is required` `0x14156F048+`
  - `Not Found: Session not found` `0x14156F0B0`
  - `Unsupported Media Type: Content-Type must be application/json` `0x14156F218`
  - `create session id header`, `create new session`, `create stream`, `accept message`, `restore session`, `Failed to persist session `, `Failed to delete session `, `session store load failed during restore` (`0x14156F2E0..0x14156F4B8`).
- rmcp crate paths in .rdata: `rmcp-2.2.0\src\transport\streamable_http_server\session\local.rs` (`0x14149B338`, `0x141574798`), `...\tower.rs` (`0x14149B718`), `...\server_side_http.rs` (`0x14156F860`).
- `Mcp-Session-Id` xrefs (BYTE): handler A `0x140295430` at `0x1402989B3`, `0x14029A1D0`; handler B `0x1402A46E0` at `0x1402A4926`, `0x1402A563C`.
- `Last-Event-Id` xref (BYTE): handler B at `0x1402A52CC` (see §5).
- `create new session` / `create session id header` xrefs (BYTE): fn `0x1402AC520` at `0x1402AC66A` and `0x1402AC7FA`.
- `0x1402AC520` callers (BYTE): handler A at `0x1402959E9` (fn `0x140295430`), and `0x1402A0DD1` in fn `0x14029FFE0`.

---

## 4. Session-ID generator

### 4.1 The session-create function

Fn `0x1402AC520` (1456 B, 298 insns). It is the function that makes the new session. It is called from handler A at `0x1402959E9`. Strings in it: `create new session` (`0x14156F828`), `create session id header` (`0x14156F2E0`-family).

### 4.2 The only 16-byte CSPRNG fill in the path

BYTE:
- `0x1402ACA82: call 0x140B84020` and `0x1402ACA98: call 0x140B84020`.
- Fn `0x140B84020` (46 B):
  - `0x140B8402A..0x140B84035`: zero 16 bytes at `[rbp-0x10]`, `mov edx,0x10`.
  - `0x140B8403A: call qword ptr [rip+0x31D638]` = IAT `ProcessPrng` (`0x140EA1678`). This is a 16-byte random fill.
  - returns `(rax,rdx)` = the 16 bytes as u128.

After the call (BYTE, `0x1402ACA87..0x1402ACA93`):
- `mov [r14], rax; mov [r14+8], rdx; mov byte [r14+0x10], 1`.
- Then at `0x1402AC8ED`/`0x1402AC92B`: `mov rax,[r14]; mov rdx,[r14+8]; lea rcx,[rax+1]; mov [r14],rcx`.
- `0x1402AC912: call 0x140B8C0F0` returns `r14`, with the check `cmp byte [rax+0x10],1; jne 0x1402ACA98` (lazy-init flag at +0x10).

Reading: a thread-local `(k0, k1)` pair with an initialised flag. The function returns `(k0, k1)` and stores `k0 + 1` back. This is the exact shape of `std::collections::hash_map::RandomState::new()` (`KEYS.with(|k| { let (k0,k1)=k.get(); k.set((k0.wrapping_add(1),k1)); ... })`). **Conclusion: these 16 bytes are HashMap hash keys, not the session ID.** Shape match is BYTE; the attribution to std is by pattern, not by symbol.

### 4.3 UUID-v4 mask check (negative)

If the session ID were `uuid::Uuid::new_v4()`, the code would contain `byte6 = (byte6 & 0x0F) | 0x40` and `byte8 = (byte8 & 0x3F) | 0x80`.
- Searched all `.text` for AL-short / imm8 forms: `24 0F` / `80 E0-E7 0F` / `83 E0-E7 0F` followed within 10 B by `0C 40` / `80 C8-CF 40` / `83 C8-CF 40`. **0 pairs.**
- Same for `0x3F`/`0x80`: 129 candidate pairs, all in unrelated functions (none in session code; not inspected individually, so **not a proof of absence**). 
- Conclusion (BYTE, scoped): no inline UUID-v4 version-nibble mask in the session-create path. A 128-bit constant-mask fold (`and rax, imm64`) would not be caught by this scan, so UUID-v4 is **not excluded**, only not seen.

### 4.4 Candidate fns for the real generator (NOT VERIFIED)

The 6 other `ProcessPrng` wrapper functions (each 16 B+ randomness site):
- `0x14090E240` (164 B) site `0x14090E266`
- `0x1409EC300` (343 B) site `0x1409EC336`
- `0x1409F11D0` (740 B) site `0x1409F1204`
- `0x1409F8E00` (1655 B) site `0x1409F8F4D`
- `0x140B2C230` (160 B) site `0x140B2C24A`
- `0x140E84CC0` (598 B) site `0x140E84D03`

Next step: for each, check (a) whether its caller set reaches `0x1402AC520` or handler A, (b) whether it formats 16 random bytes as 8-4-4-4-12 hex (`0x2D` `-` at 8/13/18/23, hex table `0123456789abcdef` in .rdata). Not done this session.

---

## 5. Session store

BYTE: `0x1402AC520` builds the std hasher state. The `HashMap` (or `HashSet`) container is therefore allocated in this function or its callees. The struct it writes is `[rsi+0x18..0x58]` and `[rsi+0xF0]` (`movups` 16-byte stores at `0x1402AC93A..0x1402AC966`). **Type (`HashMap<K,V>`), K, V NOT VERIFIED.**

Persistence path: strings `Failed to persist session `, `Failed to delete session `, `session store load failed during restore`, `restore_session returned AlreadyPresent unexpectedly; session manager might have modified the session store outside of the restore_session API` (`0x14156F520`) indicate a pluggable session-store trait with `restore_session` (rmcp `session/local.rs` is the in-memory default). Confirmed by string only; trait impl layout NOT VERIFIED.

Shadow stream buffer: `Shadow stream limit reached, dropping oldest` at `0x141577108` (string only, xref NOT traced). Likely the per-session event replay buffer used by Last-Event-Id.

---

## 6. Last-Event-Id resume

- Read site (BYTE): handler B `0x1402A46E0`, `0x1402A52CB: lea rdx,[rip+0x12C9E2E]` = `0x14156F100` (`Last-Event-Id`), `0x1402A52D2: mov r8d, 0xD` (length 13 = `len("Last-Event-Id")`), `0x1402A52DB: call 0x14035FB20` (header lookup, returns `*Option<HeaderValue>`).
- `0x1402A52E9: mov r14,[rax+8]` (value ptr), `0x1402A52ED: mov rbx,[rax+0x10]` (value len).
- `0x1402A52F8..0x1402A5300`: per-byte loop `movzx ecx, byte [r14+rax]; lea edx,[rcx-0x20]; cmp dl,0x5F` = a printable-range test (`0x20..0x7F`). Value is validated as ASCII before parsing. Parser body NOT traced.
- `0x1402A5277..0x1402A5282`: branch on `r14b & 1` and `[rbp+0x960]`. NOT traced.

Resume state: **NOT VERIFIED.** Not located: the counter/cursor per session (the R3-8 "counter per session" hypothesis is NOT confirmed). Leads: `Shadow stream limit...` string, and the `0x1402A5257..0x1402A5272` path which reads `[rax+8]`/`[rax+0x10]` of `[rbp+0x950]` before the Last-Event-Id branch.

---

## 7. What is confirmed vs open

Confirmed (BYTE):
1. MCP bind call site `0x14065FBB5` in fn `0x14065EB90`, via wrapper `0x140AD9870 -> 0x140AE7430` (bind at `0x140AE74D3`, listen(128) at `0x140AE74E6`).
2. Advertised URL format `"http://127.0.0.1:{port}/mcp"` built in `0x1402EDBB0`. Port = `[rdi+0x38]` if `[rdi+0x28]!=0`, else 8225.
3. `getsockname` is in the listener chain (`0x140B805CC`, caller chain to `0x14097DBB0`), which is consistent with port readback but not proven as the advertised-port source.
4. Session create `0x1402AC520` is reached from handler A `0x140295430`. Its only 16-byte CSPRNG fill (`0x140B84020`, `ProcessPrng`) feeds a `RandomState`-shaped `(k0,k1)` pair, so it is HashMap seeding, not the session ID.
5. No UUID-v4 version/variant mask pair in the session-create path.
6. `Last-Event-Id` read in handler B `0x1402A46E0` at `0x1402A52DB`, value ASCII-validated.

Open (NOT VERIFIED):
1. Numeric bind port: the `(host,port)` record at `[rbp+0x300]` in `0x14065EB90`. Trace from `0x14065FB20` back to its writer.
2. Whether the bind uses port 0 (OS ephemeral) and `[rdi+0x38]` is the `getsockname` result. Trace `0x14097DBB0` and the writers of `[rdi+0x28]`/`[rdi+0x38]` for `0x1402EDBB0`.
3. Session-ID algorithm. Candidates: `0x1409F8E00` (1655 B), `0x1409F11D0` (740 B), `0x140E84CC0` (598 B), `0x14090E240`, `0x1409EC300`, `0x140B2C230`. Check caller reach and 8-4-4-4-12 hex formatting.
4. Session store concrete type and K/V.
5. Last-Event-Id parser and resume buffer (`Shadow stream` path).

## 8. Next three steps

1. Trace the `(host,port)` writer for `0x14065FB20`: walk xrefs of `0x14065EB90` (callers `0x14072FE80`, `0x14074F620`), read the code that fills `[rbp+0x300]` from `ebx`/`r14d`/`rsi`.
2. Caller-reach for the 6 `ProcessPrng` wrappers in §4.4 to `0x1402AC520` / handler A, then check each for 8-4-4-4-12 formatting.
3. Trace `0x14097DBB0` (getsockname consumer) to see whether it writes `[rdi+0x38]` on `0x1402EDBB0`'s input struct.
