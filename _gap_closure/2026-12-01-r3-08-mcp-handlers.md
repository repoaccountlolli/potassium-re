# r3-08: MCP :8224 handlers, action catalog, auth, session (Potassium.exe)

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, SHA256 `f598bb94...`, 28,502,528 B.
ImageBase `0x140000000`. Tools: pefile 2024.8.26, capstone 5.0.7. No REA.
Full annotated disasm (handler A/B first 4 KB, dispatcher full, auth site, router blob): `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r3-08-mcp-handlers-disasm.txt`
Scratch helpers: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r3\`

## 0. Premise corrections (byte-checked this session)

| Round-2 claim | Result |
|---|---|
| `127.0.0.1:8224` @ `0x141575199` and `0x141581b50`, 14 B | CONFIRMED. Both are the same 14-B literal `127.0.0.1:8224` followed by `src\ws.rs` in .rdata. |
| 8224 = MCP HTTP port | NOT CONFIRMED. Both code sites that load the literal are ws.rs bind/error contexts (see §6). The MCP HTTP port source was not located. |
| Handler procs `0x140295430` / `0x1402a46e0` | CONFIRMED as function starts (pdata). Sizes 27336 B / 18467 B. |
| 23-action router @ `0x14148be08` | CORRECTED to **22** actions (contiguous, offset-chain verified §3). The blob is a packed name table, not code. `main` follows it and is a thread-name literal. |
| Dispatcher `0x1406d3e0`, 17.6 KB | VA typo. `0x1406d3e0` is below ImageBase. Real VA is **`0x14006d3e0`**, pdata size 17649 B (= 17.2 KiB / 17.6 kB). |
| Router names = MCP methods (`initialize`, `tools/list`, ...) | NOT the 22 names. The MCP method literals exist in .rdata (`tools/list`, `tools/call`, `initialize`, `notifications/initialized`, `logging/setLevel`, ...) but have no RIP-relative code xref. They are rmcp-library strings. |
| `mcp-token` 32-byte compare in handler | NOT an HTTP compare. The `mcp-token` literal (9 B) is a JSON key lookup at `0x1402f5e69` (fn `0x1402f5c30`). The actual bearer compare is at `0x14006a6d6` (§5). |
| Tool catalog = static 14-method list | CORRECTED. The MCP surface is **5 tools** (`tabs`, `list_clients`, `execute_script`, `read_console`, `clear_console`), built with `rmcp` (Rust MCP SDK). |

Identified stack: Tauri app (`__TAURI_INVOKE_KEY__`, `potassium_tauri_lib::mcp::*`), `rmcp` server, `axum` router (`/{*__private__axum_fallback}` strings), hyper-style SSE.

## 1. Handler A: proc `0x140295430` (POST path)

pdata 27336 B, frame `sub rsp, 0x24e8`. Full first 0x1000 B annotated in companion file.

Verified branch points (all byte-cited, `A_full.txt`):

| VA | Instr / literal | Meaning |
|---|---|---|
| `0x140295534` | `lea rcx,[application/json]`, `mov edx,0x10`, `call 0x1402ae1e0`, `je 0x140295bf5` | Accept contains `application/json` (16 B). Miss goes to 406 path. |
| `0x140295553` | `lea rcx,[text/event-stream]`, `mov edx,0x11`, `call 0x1402ae1e0`, `je 0x140295bf5` | Accept contains `text/event-stream` (17 B). Miss goes to 406 path. |
| `0x140295d88` | string `Not Acceptable: Client must accept both application/json and text/event-stream` | 406 body. |
| `0x140295766` | `lea rax,[Unsupported Media Type: Content-Type must be application/json]`, `mov [rbp+0x550],0x3d` | Content-Type 415 path (body len 0x3d = 61). |
| `0x1402989b2` | `lea rdx,[Mcp-Session-Id ...]`, `mov r8d,0xe` (14 B), `call 0x140360610`, `cmp byte [rbp+0x2180],3` | Session header lookup. Missing branch returns "Bad Request: Session ID is required". |
| `0x140296405` | `lea rdx,[accept message/create stream/create session id header/empty response/...]`, `mov r8d,0xe`, `call 0x1402ad690` | Span/log label block, not an HTTP header read. Session-create site NOT verified (§7). |
| `0x1402960a8` | `Not Found: Session not found` | 404 on unknown session. |

Handler A also references `initialize request` (`0x14156f2b0`, xrefs `0x14029a831`, `0x14029b09d`), `get service`, `get session`, `no response message received from handler`, `empty response`, and `Resume failed` (in B).

## 2. Handler B: proc `0x1402a46e0` (OPTIONS / GET / DELETE + resume)

pdata 18467 B. Full first 0x1000 B in companion file.

| VA | Literal / site | Meaning |
|---|---|---|
| `0x1402a47c4` | `GET, POST, DELETE` (`0x14156f6ec`) | Allow header value. |
| `0x1402a47cb` | `POSTGET, POST, DELETE` (`0x14156f6e8`) | Overlapping literal. |
| `0x1402a4925` | `Mcp-Session-Id` (14 B) + `Bad Request: Session ID is required` | Missing session header -> 400. |
| `0x1402a4e7d` | `restore session` (`0x14156f0bd`) | Resume-path label. |
| `0x1402a5010` | `Not Found: Session not found` | 404. |
| `0x1402a52cb` | `Last-Event-Id` (13 B) | SSE resume header. |
| `0x1402a561b` | `text/event-stream` + `Not Acceptable: Client must accept both application/json and text/event-stream` (`0x14156f180`) | Accept gate. |

Method routing (which method reaches A vs B) is NOT resolved. No `cmp` against `GET`/`POST`/`DELETE`/`OPTIONS` immediates was found in either proc. Method split is assumed to happen in the axum/rmcp route layer. NOT VERIFIED.

## 3. Action router: 22 names at `0x14148be08`

Offset-chain verified. Each literal starts where the previous one ends. Lengths from `.rdata` blob, starts from `0x14148be08`:

| # | Action | VA | Len | Code use-site (lea) | Enclosing fn |
|---|---|---|---|---|---|
| 1 | logout | 0x14148be08 | 6 | 0x14006ed42 | dispatcher 0x14006d3e0 |
| 2 | session_status | 0x14148be0e | 14 | 0x14006f022 | dispatcher |
| 3 | ws_clients | 0x14148be1c | 10 | 0x14006f1a1 | dispatcher |
| 4 | run_script | 0x14148be26 | 10 | 0x14006f797 | dispatcher |
| 5 | mcp_status | 0x14148be30 | 10 | 0x140075f5c | 0x140075ee0 |
| 6 | mcp_reply | 0x14148be3a | 9 | 0x14006e816 | dispatcher |
| 7 | integrations_status | 0x14148be43 | 19 | 0x14006e693 | dispatcher |
| 8 | integration_connect | 0x14148be56 | 19 | 0x1400753d2 | 0x140075350 |
| 9 | integration_disconnect | 0x14148be69 | 22 | 0x14006e149 | dispatcher |
| 10 | set_config | 0x14148be7f | 10 | 0x140075a32 | 0x1400759b0 |
| 11 | set_multi_instance | 0x14148be89 | 18 | 0x14006ec10 | dispatcher |
| 12 | ws_listening | 0x14148be9b | 12 | 0x14006eb21 | dispatcher |
| 13 | detach | 0x14148bea7 | 6 | 0x14006db19 | dispatcher |
| 14 | scripts_list | 0x14148bead | 12 | 0x14006fed2 | dispatcher |
| 15 | scripts_read | 0x14148beb9 | 12 | 0x1400705c5 | dispatcher |
| 16 | scripts_write | 0x14148bec5 | 13 | 0x14006ddd6 | dispatcher |
| 17 | scripts_create_file | 0x14148bed2 | 19 | 0x140076cc0 | 0x140076c40 |
| 18 | scripts_create_folder | 0x14148bee5 | 21 | 0x140074252 | 0x1400741d0 |
| 19 | scripts_delete | 0x14148befa | 14 | 0x140077642 | 0x1400775c0 |
| 20 | scripts_reveal | 0x14148bf08 | 14 | 0x140074a80 | 0x140074a00 |
| 21 | scripts_rename | 0x14148bf16 | 14 | 0x140076340 | 0x1400762c0 |
| 22 | scripts_move | 0x14148bf24 | 12 | 0x140073670 | 0x1400735f0 |

Notes:
- "1 use-site per name" is byte-verified (rip-relative scan of all .text). The mapping from each use-site to its handler body is NOT verified. Use-sites are split between the dispatcher and separate fns (`0x140073xxx`-`0x14007xxxx`), so the arm bodies are not fully traced.
- The dispatcher's length/pointer pairs also reference JSON field names (`state`, `section`, `path`, `client`, `manager`, `id`, `ok`, `value`, `enabled`, `app`, `pid`, `source`, `error`, `content`). These are the internal request field names, not actions.
- Other dispatcher-matched names exist in a second blob at `0x1489480`-`0x14894e0` and `0x148a6xx`: `compile_moonscript`, `check_for_update`, `luau_diagnostics`, `download_binaries`, `set_always_on_top`, `reveal_item_in_dir`. Their `.rdata` position is Tauri-adjacent. Whether they are MCP actions or Tauri IPC commands is NOT verified.
- `set_multi_instance` also has a second literal at `0x14148ac60` (xref `0x14006d96a`). Duplicate literal, same name.

Dispatcher `0x14006d3e0` (pdata 17649 B): contains a SIMD `pcmpeqb` name ladder and a discriminant-jump-table on `[rdx+0x1d8]` (`add rcx,-5; cmp rcx,0x11`). The jump-table arm-to-action map is NOT resolved. The `[rdx+0x1d8]` field is the dispatch discriminant, unresolved.

## 4. Tool catalog (rmcp, 5 tools)

Source: `.rdata` `potassium_tauri_lib::mcp::*` type names, rmcp schema strings, and `description` literals (byte-cited xrefs).

| Tool | Description (verbatim, from .rdata) | Input | Output | Desc xref fn |
|---|---|---|---|---|
| `tabs` | "Work with the editor tabs open in Potassium: list them, read or replace a tab's text, open a new script tab, switch to a tab, or close one." | `TabsInput` (action enum `TabAction`: list / read / open / write / activate / close; tab id; content for write) | `TabsOutput`, `TabInfo` | 0x1402f25a0 (1244 B), 0x1402f3a90 (1440 B) |
| `list_clients` | "List every currently connected and authenticated Potassium client. Call this before choosing a PID for execute_script." | none (no params) | `ListClientsOutput { clients, count }` | 0x1402eee80 (254 B) |
| `execute_script` | "Execute Luau source on one connected Potassium client or all clients. Returns a console cursor for a subsequent read_console call." | Luau `source`; `pid` (connected PID or `all`, omit = all) | `ExecuteScriptOutput { targets }` | 0x1402ef270 (297 B) |
| `read_console` | "Read captured console output. Pass after_cursor from execute_script and optionally wait_ms ..." | `after_cursor`, optional `pid`, `limit` (default 200, max 1000), `wait_ms` | `ReadConsoleOutput { entries, next_cursor, latest_cursor, truncated }` | 0x1402eefc0 (297 B) |
| `clear_console` | NOT LOCATED in this pass. No desc xref found. | not verified | `ClearConsoleOutput { console_cursor }` | not verified |

Field names above are byte-read from the output-schema strings (`ListClientsOutputclientscount`, `ReadConsoleOutputentriesnext_cursorlatest_cursortruncated`, `ClearConsoleOutputconsole_cursor`, `ExecuteScriptOutputtargets`, `TabsInput`, `TabInfo`).

Protocol: MCP protocolVersion string `2026-07-28` at `0x141576910`. rmcp `InitializeRequestParams`, `InitializeResult { serverInfo, instructions, ...}`, `ListToolsResult`, `CallToolResult` present in .rdata. Tool call handler for `tools/call` literal is NOT resolved.

Note: the 14-tool count and "static tool array" from the Round-2 framing are WRONG. Tools are rmcp `#[tool]`-registered, not a static struct array.

## 5. Auth: bearer check

Site: proc `0x14006a290` (pdata 3154 B), check at `0x14006a669`-`0x14006a6b1`. Verified bytes:

```
0x14006a679: mov eax, 0x72616542        ; "Bear"
0x14006a67e: xor eax, [rcx]
0x14006a680: mov edx, 0x20726572        ; "er "
0x14006a685: xor edx, [rcx+3]
0x14006a688: or edx, eax
0x14006a68a: jne 0x14006a6b1            ; prefix != "Bearer "
0x14006a68c: add r8, -7                 ; remaining len
0x14006a690: cmp r8, [r15+0x248]        ; == expected token length
0x14006a697: jne 0x14006a6b1
0x14006a699: add rcx, 7                 ; token ptr
0x14006a69d: mov rdx, [r15+0x240]      ; expected token ptr
0x14006a6a4: call 0x140e6f980           ; compare helper
0x14006a6a9: test eax, eax
0x14006a6ab: je 0x14006ad90             ; authorized
0x14006a6b1: mov word [rbp+0x340], 0x191   ; 401
```

Failure path: `lea` at `0x14006a6d6` loads a 6-B literal `Bearer` (`0x14148bdb0`, purpose not verified, likely WWW-Authenticate), then `0x14006a6ef` loads `A valid Potassium MCP bearer token is required.` (len `0x2f` = 47). Body and status code are stored into the response struct at `[rbp+0x310..0x350]`; the `0x191` status (401) write is at `0x14006a6b1`.

- Compare helper `0x140e6f980`: byte-wise compare, returns 0 on equal (usage-consistent, `test eax,eax; je` = authorized). Not independently verified beyond the caller.
- Expected token source: `[r15+0x240]` ptr / `[r15+0x248]` len. `r15` is a state struct not resolved here. Whether the token is loaded from the `mcp-token` config key (§0) is NOT verified.
- Gate `cmp byte [r15+0x469],0` at `0x14006a745` (je to `0x14006a7b1`): meaning NOT resolved.
- Token alphabet literal `ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_` (64 B, base64url) at `0x1415760b4`. Token generator site NOT located (no code xref found for the alphabet). NOT VERIFIED.

## 6. 127.0.0.1:8224 (ws.rs) xref

- Literal `127.0.0.1:8224` (14 B) at `0x141575199`, second copy `0x141581b50`. Both followed by `src\ws.rs`.
- Code sites loading the literal (`lea rdx, [rip+...]`, `mov r8d/[..],0xe`):
  - `0x1402ec2be`, fn `0x1402ec240` (3904 B)
  - `0x1403a9d53`, fn `0x1403a9cd0` (6162 B)
- Strings nearby: `Can't listen on `, `Connected to the client port. Attach should work now.`, `clients can't attach until it closes.`. Context is the client-attach listener, not the rmcp HTTP service.
- `http://127.0.0.1:` at `0x141575339` (file `src\mcp.rs`) has NO code xref. The MCP HTTP bind port is built dynamically or from config. NOT VERIFIED.

Conclusion: 8224 = the ws.rs client listener literal. Whether the MCP HTTP service also listens on 8224 is NOT established. Recommend checking the rmcp service bind call (search for the `axum::serve`/`TcpListener::bind` callers that also reach the handler procs `0x140295430`/`0x1402a46e0`).

## 7. Session-ID lifecycle

Byte-verified:
- Header name `Mcp-Session-Id` (14 B) at `0x14156f048`. Read sites: handler A `0x1402989b2`, handler B `0x1402a4925` and `0x1402a563b` (B reads, and checks it).
- Missing header -> 400 `Bad Request: Session ID is required` (B `0x1402a4c1d`, A and B share the path).
- Unknown session -> 404 `Not Found: Session not found` (A `0x1402960a8`, B `0x1402a5010`).
- Resume: `Last-Event-Id` (13 B) at `0x14156f100`, B `0x1402a52cb`. Message `Resume failed (..), returning empty stream`.
- Session map / store (`session_manager`, `LocalSessionManager`) strings: NOT present in .rdata. Store type is NOT identified.
- `Uuid` appears only as Luau doc strings (`0x14155b5e4`). The session-ID generator (UUID, random, or counter) is NOT located. NOT VERIFIED.
- `BCryptGenRandom` is an import-name string (`0x1a2a400`). Use site NOT located.

Lifecycle summary (verified parts only): session created in POST path (A) after initialize; read via `Mcp-Session-Id` in A and B; destroyed/validated through 404 path; GET resumes via `Last-Event-Id` (B). Creation, storage, and expiry sites are not verified.

## 8. Still open

1. Map each of the 22 router names to its handler body. Needs the arm-body trace from the `[rdx+0x1d8]` jump table in `0x14006d3e0` and the separate `scripts_*` fns.
2. MCP HTTP bind port (`http://127.0.0.1:` + dynamic value): find the `TcpListener::bind` call that reaches the axum router containing `/mcp`.
3. Method-to-handler split (POST -> A, GET/DELETE -> B). Trace the axum/rmcp route match.
4. Session-ID generator and store (`uuid`/`rand` use site, map type).
5. Token source for `[r15+0x240]` and the `mcp-token` JSON lookup at `0x1402f5c30`.
6. `clear_console` description literal.

Companion file contains all listings: `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r3-08-mcp-handlers-disasm.txt`.
Not committed anywhere. No live runs. Static analysis only.
