# r4-04: WS router arms, action names, handler map (Potassium.exe outer EXE)

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
- size 28,502,528 B, SHA256 `f598bb944f5b8317...` (prefix, computed this session)
- ImageBase `0x140000000`; .text `0x140001000` (15,332,039 B); .rdata `0x140ea1000`; .pdata `0x141a3a000`
- Tools: pefile 2024.8.26 + capstone 5.0.7 (no REA). Scripts in `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r4b\` (`r4lib.py` read_va, `cfg.py` disasm, `decode2.py` compare-chain decoder, `succ.py` success-path walker, `jt.py` jump-table decode).
- Dispatcher proc: `0x14006d3e0`, pdata size 17,649 B.

## 0. Summary

- The discriminant `[rdx+0x1d8]` (R3-8 "unresolved") is the **action-name length**. Table `add rcx,-5; cmp rcx,0x11; ja default` indexes a length-keyed jump table at `0x14148fe10` (verified below). Each length arm compares the name bytes against immediates or SSE16 constants, then calls the handler (or runs inline code).
- **22 blob names (R3-8 list) are all confirmed** as contiguous `.rdata` literals at `0x14148be08..0x14148bf2f`. Every one is matched in the dispatcher and mapped to a success-path arm (table in §3).
- **The dispatcher matches 16 more names that are not in that blob** (`attach`, `login`, `chat_send`, `kill_clients`, `chat_cancel`, `release_notes`, `legacy_import`, `repair_client`, `explore_fetch`, `luau_complete`, `set_mcp_enabled`, `check_for_update`, `luau_diagnostics`, `download_binaries`, `set_always_on_top`, `compile_moonscript`). Total matched set = **38 names**. The dispatcher is a combined WS/Tauri router (`download_binaries`, `set_always_on_top`, `compile_moonscript`, `check_for_update`, `luau_diagnostics` are the R3-8 "Tauri-adjacent" names).
- Names in the user's expected list that are **not found** in the decoded compare set: `tabs`, `ping`, `get_version`, `update_check`, `inject`, `eject`, `process_list`, `settings_get`, `settings_set`, `console_clear`, `console_read`, `autoexec_list/save/delete`, `scripts_save`. `tabs` exists only as an rmcp MCP tool name (R3-8 §4), not as a dispatcher compare.
- Auth gate: **no auth compare at dispatcher entry**. The only bearer check found is in the enclosing HTTP function `0x14006a290` (401 path, §5).
- WS client URL path: **NOT VERIFIED** (§6).

## 1. Length-keyed dispatch (verified)

Entry code (`0x14006d3e0` onward, byte-cited):

```
0x14006d40c: mov rcx, qword ptr [rdx + 0x1d8]     ; name length
0x14006d413: add rcx, -5
0x14006d417: cmp rcx, 0x11
0x14006d41b: ja  0x14006e54e                       ; default, return false
0x14006d421: mov rax, qword ptr [rdx + 0x1d0]     ; name ptr
0x14006d428: lea r8, [rip + 0x14229e1]            ; table = 0x14148fe10
0x14006d42f: movsxd rcx, dword ptr [r8 + rcx*4]
0x14006d433: add rcx, r8
0x14006d436: jmp rcx
```

Table base `0x14148fe10` (= `0x14006d42f + 0x14229e1`), 18 signed int32 entries, target = base + entry:

| len | target | | len | target |
|---|---|---|---|---|
| 5 | 0x14006d438 (login) | | 14 | 0x14006dfca |
| 6 | 0x14006da54 | | 15 | 0x14006e52a |
| 7 | 0x14006e54e (default) | | 16 | 0x14006e45c |
| 8 | 0x14006e54e (default) | | 17 | 0x14006d597 |
| 9 | 0x14006d76f | | 18 | 0x14006d95e |
| 10 | 0x14006e223 | | 19 | 0x14006d68d |
| 11 | 0x14006e305 | | 20 | 0x14006e54e (default) |
| 12 | 0x14006d86d | | 21 | 0x14006d50f |
| 13 | 0x14006dc5b | | 22 | 0x14006e0a8 |

Default `0x14006e54e`: `call 0x140098ea0; xor eax,eax; jmp 0x1400718bd` (return 0). Matched success returns 1 via `0x1400718bb: mov al,1`. Lengths < 5 and > 22 also take the default.

Length of each blob name equals its arm: verified by lengths of the decoded compare chains (§2) and by SSE window sizes (21, 19, 22, 18, 17, 16).

## 2. Name-compare evidence (byte-cited)

Immediate compare chains (decoded from `mov/movabs reg, IMM` + `xor reg, [rax+k]` or `xor reg, IMM`, then `je/jne`):

| compare VA | jcc | target | decoded bytes |
|---|---|---|---|
| 0x14006d448 | jne | 0x14006e54e | `login` (len 5: `0x69676f6c`,`0x6e`) |
| 0x14006d788 | je | 0x14006e773 | `mcp_reply` (`0x6c7065725f70636d`+`0x79`) |
| 0x14006d7a6 | jne | 0x14006e54e | `chat_send` (`0x6e65735f74616863`+`0x64`) |
| 0x14006d888 | je | 0x14006ea7e | `ws_listening` (`0x657473696c5f7377`+`0x676e696e`) |
| 0x14006d8a9 | je | 0x14006f4bb | `kill_clients` (`0x696c635f6c6c696b`+`0x73746e65`) |
| 0x14006d8cd | je | 0x14006fe5d | `scripts_list` (`0x5f73747069726373`+`0x7473696c`) |
| 0x14006d8e7 | je | 0x14007054f | `scripts_read` (same prefix + `0x64616572`) |
| 0x14006d8fc | jne | 0x14006e54e | `scripts_move` (same prefix + `0x65766f6d`), fall-through = success |
| 0x14006da6a | je | 0x14006eccc | `logout` (`0x6f676f6c`+`0x7475`) |
| 0x14006da86 | je | 0x14006f57c | `attach` (`0x61747461`+`0x6863`) |
| 0x14006da9e | jne | 0x14006e54e | `detach` (`0x61746564`+`0x6863`), fall-through = success |
| 0x14006dc79 | je | 0x14006ee4c | `release_notes` |
| 0x14006dc9d | je | 0x14006f658 | `legacy_import` |
| 0x14006dcc1 | je | 0x14006ffd8 | `repair_client` |
| 0x14006dce5 | je | 0x14007079c | `explore_fetch` |
| 0x14006dd09 | je | 0x140070aa3 | `luau_complete` |
| 0x14006dd2d | jne | 0x14006e54e | `scripts_write` (len 13), fall-through = success |
| 0x14006dfe8 | je | 0x14006efac | `session_status` |
| 0x14006e00f | je | 0x14006f6b4 | `scripts_delete` |
| 0x14006e02c | je | 0x14007006f | `scripts_reveal` |
| 0x14006e046 | jne | 0x14006e54e | `scripts_rename`, fall-through = success |
| 0x14006e23f | je | 0x14006f12c | `ws_clients` |
| 0x14006e261 | je | 0x14006f710 | `run_script` |
| 0x14006e283 | je | 0x1400700cb | `mcp_status` |
| 0x14006e2a3 | jne | 0x14006e54e | `set_config`, fall-through = success |
| 0x14006e323 | jne | 0x14006e54e | `chat_cancel` (len 11), fall-through = success |
| 0x14006e548 | je | 0x14006f39e | `set_mcp_enabled` (len 15) |

SSE16 ladder compares (`movdqu xmm,[rax+k]` + `pcmpeqb xmm,[rip+C]` + `pmovmskb` + `cmp eax,0xffff`), constants read from `.rdata`:

| compare VA | window | const VA(s) | reconstructed name | jcc |
|---|---|---|---|---|
| 0x14006d50f..0x14006d535 | [rax]/[rax+5] | 0x14148ac50 `scripts_create_f`, 0x14148ac40 `ts_create_folder` | scripts_create_folder (21) | jne fail 0x14006d535 |
| 0x14006d5a3..0x14006d5c1 | [rax]/[rax+0x10] | 0x14148acc0 `download_binarie`, 0x14148acd0 `s` | download_binaries (17) | je 0x14006d5c1 -> 0x14006e55d |
| 0x14006d5d3..0x14006d5f0 | [rax]/[rax+0x10] | 0x14148ace0 `set_always_on_to`, 0x14148acf0 `p` | set_always_on_top (17) | jne fail 0x14006d5f0 |
| 0x14006d696..0x14006d6b4 | [rax]/[rax+3] | 0x14148ad30 `integrations_sta`, 0x14148ad20 `egrations_status` | integrations_status (19) | je 0x14006d6b4 -> 0x14006e61e |
| 0x14006d6c3..0x14006d6db | [rax+3] | 0x14148ad50 `integration_conn`, 0x14148ad40 `egration_connect` | integration_connect (19) | je 0x14006d6db -> 0x14006f45f |
| 0x14006d6f0..0x14006d70d | [rax]/[rax+3] | 0x14148ac50 `scripts_create_f`, 0x14148ad60 `ipts_create_file` | scripts_create_file (19) | jne fail 0x14006d70d |
| 0x14006d96a..0x14006d988 | [rax]/[rax+0x10] | 0x14148ac60 `set_multi_instan`, 0x14148ac70 `ce` | set_multi_instance (18) | je 0x14006d988 -> 0x14006eb9b |
| 0x14006d99a..0x14006d9b7 | [rax]/[rax+0x10] | 0x14148ac80 `compile_moonscri`, 0x14148ac90 `pt` | compile_moonscript (18) | jne fail 0x14006d9b7 |
| 0x14006e0b1..0x14006e0ce | [rax+6]/[rax] | 0x14148ad10 `integration_disc`, 0x14148ad00 `ation_disconnect` | integration_disconnect (22) | jne fail 0x14006e0ce |
| 0x14006e460..0x14006e472 | [rax] | 0x14148aca0 `check_for_update` | check_for_update (16) | je 0x14006e472 -> 0x14006f2dd |
| 0x14006e47c..0x14006e488 | [rax] | 0x14148acb0 `luau_diagnostics` | luau_diagnostics (16) | jne fail 0x14006e488 |

Blob names not matched via immediate or SSE16 compare are matched via the immediate chains in §2 (`ws_clients`, `run_script`, `mcp_status`, `set_config`, `logout`, `detach`, `mcp_reply`, `scripts_*`, `session_status`).

Blob literal use-sites: R3-8 reports one rip-relative use-site per name (not re-verified this pass). Example: `lea rbx,[rip+0x141d0bf]` = `0x14148be08` at `0x14006ed42` (logout), inside the matched arm. That lea builds a `&str` pair, not the compare itself.

## 3. Action -> handler map (22 blob names)

Columns: action; len; blob VA (verified offsets, `.rdata` 0x14148be08 contiguous, "main" follows at 0x14148bf30); match jcc (VA, target = arm entry); handler call VA (call site); handler kind.

Kinds: **DIRECT** = dedicated proc called from arm, arm exits via `jmp 0x1400718bb`. **INLINE** = no dedicated call, body is in the dispatcher arm; listed are its helper calls. **SHARED** = handler call target is reused by other arms.

| # | action | len | blob VA | match | arm | handler VA (call @) | kind |
|---|---|---|---|---|---|---|---|
| 1 | logout | 6 | 0x14148be08 | je 0x14006da6a | 0x14006eccc | 0x140036e40 (@0x14006ee42), pre-call 0x140103c00 (@0x14006ed9e) | SHARED (with session_status, mcp_reply) |
| 2 | session_status | 14 | 0x14148be0e | je 0x14006dfe8 | 0x14006efac | 0x140036e40 (@0x14006f122), pre-call 0x140103c00 (@0x14006f07e) | SHARED |
| 3 | ws_clients | 10 | 0x14148be1c | je 0x14006e23f | 0x14006f12c | none; helpers 0x14038b960 (@0x14006f1fa), 0x140e76210, 0x14000e930, 0x14003a850, 0x14044a310; tail 0x14007189f | INLINE |
| 4 | run_script | 10 | 0x14148be26 | je 0x14006e261 | 0x14006f710 | none; helpers 0x14039f6f0 (@0x14006f7f3), 0x140042310 (@0x14006f865), 0x1404de910, 0x140007670; tail 0x140071316 | INLINE |
| 5 | mcp_status | 10 | 0x14148be30 | je 0x14006e283 | 0x1400700cb | 0x140075ee0 (@0x14007011d) | DIRECT |
| 6 | mcp_reply | 9 | 0x14148be3a | je 0x14006d788 | 0x14006e773 | none; helpers 0x14039f740 (@0x14006e872), 0x140043a30, 0x140043c20, 0x140184a40, 0x140036e40 (@0x14006ea74) | INLINE (uses SHARED 0x140036e40) |
| 7 | integrations_status | 19 | 0x14148be43 | je 0x14006d6b4 | 0x14006e61e | none; helpers 0x14039f740 (@0x14006e6ef), 0x140009df0, 0x14003c190 (@0x14006e769); tail 0x14006fa03 | INLINE |
| 8 | integration_connect | 19 | 0x14148be56 | je 0x14006d6db | 0x14006f45f | 0x140075350 (@0x14006f4b1) | DIRECT |
| 9 | integration_disconnect | 22 | 0x14148be69 | jne fail 0x14006e0ce | fall 0x14006e0d4 | none; helpers 0x1404de910 (@0x14006e1a5), 0x14000a0b0 (@0x14006e1ea); tail 0x140071251 | INLINE |
| 10 | set_config | 10 | 0x14148be7f | jne fail 0x14006e2a3 | fall 0x14006e2a9 | 0x1400759b0 (@0x14006e2fb) | DIRECT |
| 11 | set_multi_instance | 18 | 0x14148be89 | je 0x14006d988 | 0x14006eb9b | none; helpers 0x140043c20 (@0x14006ec6c), 0x1400095b0 (@0x14006ec93); tail 0x140071185 | INLINE |
| 12 | ws_listening | 12 | 0x14148be9b | je 0x14006d888 | 0x14006ea7e | none; helpers 0x14038b960 (@0x14006eb7a), 0x14003c800 (@0x14007019e), 0x140443010 | INLINE |
| 13 | detach | 6 | 0x14148bea7 | jne fail 0x14006da9e | fall 0x14006daa4 | none; helpers 0x14038b960 (@0x14006db72), 0x140e76210, 0x14000d970, 0x14003d0b0, 0x140443010 | INLINE |
| 14 | scripts_list | 12 | 0x14148bead | je 0x14006d8cd | 0x14006fe5d | none; helpers 0x1404de910 (@0x14006ff2e), 0x140007f10 (@0x14006ff73), 0x140e9d91c (@0x14006ffce); tail 0x1400716c0 | INLINE |
| 15 | scripts_read | 12 | 0x14148beb9 | je 0x14006d8e7 | 0x14007054f | none; helpers 0x1404de910 (@0x140070621), 0x140263cb0 (@0x1400706fb), 0x140e9d91c (@0x140070792); tail 0x1400716c0 | INLINE |
| 16 | scripts_write | 13 | 0x14148bec5 | jne fail 0x14006dd2d | fall 0x14006dd33 | none; helpers 0x1404de910 (@0x14006de32, 0x14006deb4, 0x14006df3d), 0x140008390 (@0x14006df91); tail 0x140071818 | INLINE |
| 17 | scripts_create_file | 19 | 0x14148bed2 | jne fail 0x14006d70d | fall 0x14006d713 | 0x140076c40 (@0x14006d765) | DIRECT |
| 18 | scripts_create_folder | 21 | 0x14148bee5 | jne fail 0x14006d535 | fall 0x14006d53b | 0x1400741d0 (@0x14006d58d) | DIRECT |
| 19 | scripts_delete | 14 | 0x14148befa | je 0x14006e00f | 0x14006f6b4 | 0x1400775c0 (@0x14006f706) | DIRECT |
| 20 | scripts_reveal | 14 | 0x14148bf08 | je 0x14006e02c | 0x14007006f | 0x140074a00 (@0x1400700c1) | DIRECT |
| 21 | scripts_rename | 14 | 0x14148bf16 | jne fail 0x14006e046 | fall 0x14006e04c | 0x1400762c0 (@0x14006e09e) | DIRECT |
| 22 | scripts_move | 12 | 0x14148bf24 | jne fail 0x14006d8fc | fall 0x14006d902 | 0x1400735f0 (@0x14006d954) | DIRECT |

Matches R3-8 §3 "enclosing fn" column for the DIRECT rows (`0x140075ee0`, `0x140075350`, `0x1400759b0`, `0x140076c40`, `0x1400741d0`, `0x1400775c0`, `0x140074a00`, `0x1400762c0`, `0x1400735f0`). R3-8 listed `0x140075ee0` for mcp_status, which is confirmed.

## 4. Extra names matched by the dispatcher (not in the 22-name blob)

| name | len | match | arm / fall | handler (call @) | kind |
|---|---|---|---|---|---|
| login | 5 | jne fail 0x14006d448 | fall 0x14006d44e | 0x1400c6850 (@0x14006d505, rdata arg 0x141489a50), tail 0x14006f638 | DIRECT-ish (rdata arg) |
| attach | 6 | je 0x14006da86 | 0x14006f57c | 0x1400c2020 (@0x14006f633) | DIRECT |
| chat_send | 9 | jne fail 0x14006d7a6 | fall 0x14006d7ac | 0x1400b1ae0 (@0x14006d863, rdata arg 0x141c1f0), tail 0x14006f638 | DIRECT (rdata arg) |
| kill_clients | 12 | je 0x14006d8a9 | 0x14006f4bb | 0x1400b6d60 (@0x14006f572), tail 0x14006f638 | DIRECT |
| chat_cancel | 11 | jne fail 0x14006e323 | fall 0x14006e329 | 0x14025bd20 (@0x14006e3be), tail not traced | DIRECT (tail not traced) |
| release_notes | 13 | je 0x14006dc79 | 0x14006ee4c | 0x1400b3660 (@0x14006ef2a, rdata arg 0x141ab29), then shared 0x140ac1df0 / 0x140ac0250 | DIRECT-ish (rdata arg) |
| legacy_import | 13 | je 0x14006dc9d | 0x14006f658 | 0x140077df0 (@0x14006f6aa) | DIRECT |
| repair_client | 13 | je 0x14006dcc1 | 0x14006ffd8 | 0x1400377d0 (@0x140070065) | DIRECT |
| explore_fetch | 13 | je 0x14006dce5 | 0x14007079c | 0x140039790 (@0x140070829) | DIRECT |
| luau_complete | 13 | je 0x14006dd09 | 0x140070aa3 | 0x140038450 (@0x140070b30) | DIRECT |
| set_mcp_enabled | 15 | je 0x14006e548 | 0x14006f39e | 0x1400bf6e0 (@0x14006f455), tail 0x14006f638 | DIRECT |
| check_for_update | 16 | je 0x14006e472 | 0x14006f2dd | 0x1400be5b0 (@0x14006f394), tail 0x14006f638 | DIRECT |
| luau_diagnostics | 16 | jne fail 0x14006e488 | fall 0x14006e48d | 0x1400375a0 (@0x14006e520) | DIRECT |
| download_binaries | 17 | je 0x14006d5c1 | 0x14006e55d | 0x1400c9190 (@0x14006e614), tail 0x14006f638 | DIRECT |
| set_always_on_top | 17 | jne fail 0x14006d5f0 | fall 0x14006d5f6 | 0x140039a80 (@0x14006d683) | DIRECT |
| compile_moonscript | 18 | jne fail 0x14006d9b7 | fall 0x14006d9bd | 0x140037ff0 (@0x14006da4a) | DIRECT |

## 5. Auth gate

- **Dispatcher entry** (`0x14006d3e0..0x14006d40c`): no compare against any session, token or user field. The first effective op is the length jump (§1). Arms `login` (len 5) and the others do their own copies of the request struct (`memcpy` at `0x140e6f2f0`).
- **Bearer gate (MCP HTTP path)**: enclosing function `0x14006a290..0x14006aee2` (pdata). Byte-cited:
  - `0x14006a690: cmp r8, qword ptr [r15 + 0x248]` (length) and `0x14006a69d: mov rdx, qword ptr [r15 + 0x240]` (expected token ptr).
  - `0x14006a6a4: call 0x140e6f980` (byte compare helper) then `0x14006a6ab: je 0x14006ad90` (accept).
  - Reject path: `0x14006a6b1: mov word ptr [rbp + 0x340], 0x191` (HTTP 401) and body string `"A valid Potassium MCP bearer token"` at VA `0x14148bdb0` (xref `0x14006a6d6: lea rax,[rip+0x14216d3]`).
  - Caller of `0x14006a290`: none direct (indirect dispatch), NOT RESOLVED.
- **Dispatcher invocation**: wrapper `0x140081730` (copies 0x3b0 B via `0x140e6f2f0`, then `0x1400e7960`, and reaches dispatcher at `0x14008174e`). No direct caller (indirect), NOT RESOLVED. Whether the WS path passes through the same 401 gate is NOT VERIFIED.
- JWT in JSON field table: `jwt`, `username`, `user` appear in the field-name blob near `0x14148c0c9` (xref not traced to a compare). Not verified as a gate.

## 6. Client connection URL path

NOT VERIFIED. Facts only:
- `127.0.0.1:8224` at `0x141575199` and `0x141581b50`, each followed by `src\ws.rs` (R3-8 §6). This is the ws.rs listener/bind context, no route literal.
- MCP HTTP: `http://127.0.0.1:` at `0x141575340` followed by `/mcp` (`0x14157534c`). Second: `http://127.0.0.1/mcp` at `0x1415f7f0e` region. MCP path is `/mcp`.
- `/ws` byte hits at `0x1411f5267` and `0x14135e0c4` sit inside non-string data with no code xref. Not a route literal.
- `ws://`, `Sec-WebSocket-Protocol` literal (ASCII) absent; tungstenite header literals `sec-websocket-*` present at `0x14164b63d..0x14164b67a` (library, not a route).
- Route for the WS handshake remains open. Next step: find the axum/tungstenite route registration that reaches `0x140081730`.

## 7. Descriptions (3-5 lines per action, evidence-based)

Evidence level: NAME = handler body not traced; description is the action name plus its callees. TRACED partial = DIRECT handler found and its rip-relative refs listed. The field-name table at `0x14148c0a5..0x14148c0ef` (`section, path, client, enabled, app, content, manager, id, value, error, snapshot, pid, source, exp, jwt, username, user.bin`) is referenced by these handlers, but per-field attribution was not split, so field names below are the table entries the handler's refs fall into, not confirmed inputs.

1. **logout** (NAME). Arm `0x14006eccc` runs `0x140103c00` lookup, then shared helper `0x140036e40`, then tail `0x14007041e`. Name suggests session teardown. Auth semantics not traced.
2. **session_status** (NAME). Arm `0x14006efac`, same shared helper `0x140036e40` as logout. Name suggests status read of the same session record.
3. **ws_clients** (NAME). Inline arm `0x14006f12c`, helpers `0x14038b960`, `0x140e76210`, `0x14000e930`, `0x14003a850`, `0x14044a310`. Name suggests listing connected WS clients; not traced.
4. **run_script** (NAME). Inline arm `0x14006f710`, helpers `0x14039f6f0`, `0x140042310`, `0x140007670`, tail `0x140071316`. Name suggests script execution; body not traced.
5. **mcp_status** (TRACED partial). `0x140075ee0` (DIRECT). Field refs: `mcp_status` table entry and `jwt`, `username`, `user` in the field blob. Reports MCP server state.
6. **mcp_reply** (NAME). Inline arm `0x14006e773`, helpers `0x14039f740`, `0x140043a30`, `0x140043c20`, `0x140184a40`, shared `0x140036e40`. Name suggests forwarding an MCP tool reply.
7. **integrations_status** (NAME). Inline arm `0x14006e61e`, helpers `0x14039f740`, `0x140009df0`, `0x14003c190`. Name suggests integration state read; `integrations` `connect`/`disconnect` siblings share the field `client`.
8. **integration_connect** (TRACED partial). `0x140075350` (DIRECT). Field refs `client`, `enabled`, `app`, `manager`, `id`, `value` (field blob at `0x14148c0b2`, `0x14148c0c9`). Connects an integration client.
9. **integration_disconnect** (NAME). Inline arm fall-through `0x14006e0d4`, helpers `0x1404de910`, `0x14000a0b0`, tail `0x140071251`. Name suggests disconnect of the same integration.
10. **set_config** (TRACED partial). `0x1400759b0` (DIRECT). Field refs `state`, `from`, `to`, `Section`, `path`, `client`, `enabled`, `app`, `content`, `user.bin` (blob `0x14148c088`, `0x14148c0de`). `user.bin` filename literal suggests config persistence.
11. **set_multi_instance** (NAME). Inline arm `0x14006eb9b`, helpers `0x140043c20`, `0x1400095b0`, tail `0x140071185`. Name suggests a multi-instance flag.
12. **ws_listening** (NAME). Inline arm `0x14006ea7e`, helpers `0x14038b960`, `0x14003c800`, `0x140443010`. Name suggests WS listen state query.
13. **detach** (NAME). Inline fall-through `0x14006daa4`, helpers `0x14038b960`, `0x140e76210`, `0x14000d970`, `0x14003d0b0`, `0x140443010`. Name suggests detaching the current attached client/tab; not traced.
14. **scripts_list** (NAME). Inline arm `0x14006fe5d`, helpers `0x1404de910`, `0x140007f10`, `0x140e9d91c`. Name suggests enumerating the script store; field refs `section`, `path`.
15. **scripts_read** (NAME). Inline arm `0x14007054f`, helpers `0x1404de910`, `0x140263cb0`, `0x140e9d91c`. Name suggests reading a script file.
16. **scripts_write** (NAME). Inline fall-through `0x14006dd33`, helpers `0x1404de910` x3, `0x140008390`, `0x14003d0b0`. Name suggests writing script content; field refs `content`, `path`.
17. **scripts_create_file** (TRACED partial). `0x140076c40` (DIRECT). Field refs `section`, `path`, `client`, `content` (blob `0x14148c0a7`, `0x14148c0ef`). Creates a file in the script store.
18. **scripts_create_folder** (TRACED partial). `0x1400741d0` (DIRECT). Field refs `section`, `path`. Creates a folder.
19. **scripts_delete** (TRACED partial). `0x1400775c0` (DIRECT). Field refs `section`, `path`. Deletes a script/folder; blob `0x14148befa` holds the failure literal "failed to spawn thread" nearby (neighbour string, not this arm's).
20. **scripts_reveal** (TRACED partial). `0x140074a00` (DIRECT). Field refs `section`, `path`. Opens/reveals the item in the OS file manager (name-level; `0x140001be90` and `0x140008620` are its callees, not traced).
21. **scripts_rename** (TRACED partial). `0x1400762c0` (DIRECT). Field refs `from`, `to`, `section`, `path`.
22. **scripts_move** (TRACED partial). `0x1400735f0` (DIRECT). Field refs `from`, `to`, `section`, `path`, `content`. Moves between sections/paths.

Extra (non-blob) names: `login` (`0x1400c6850`), `attach` (`0x1400c2020`), `chat_send` (`0x1400b1ae0`), `kill_clients` (`0x1400b6d60`), `chat_cancel` (`0x14025bd20`), `release_notes` (`0x1400b3660`), `legacy_import` (`0x140077df0`), `repair_client` (`0x1400377d0`), `explore_fetch` (`0x140039790`), `luau_complete` (`0x140038450`), `set_mcp_enabled` (`0x1400bf6e0`), `check_for_update` (`0x1400be5b0`), `luau_diagnostics` (`0x1400375a0`), `download_binaries` (`0x1400c9190`), `set_always_on_top` (`0x140039a80`), `compile_moonscript` (`0x140037ff0`). Bodies not traced.

## 8. Corrections to R3-8

- Discriminant `[rdx+0x1d8]` = action-name length (not a tag or state). Jump table `0x14148fe10` decoded (R3-8 had none).
- Table has 18 entries for lengths 5..22. Lengths 7, 8, 20 are default.
- R3-8 "router names = MCP method literals" remains correct: the 22 blob literals are WS dispatcher names, distinct from the rmcp method names.
- Dispatch matches 38 names, not 22 (16 extras, §4).

## 9. Open

- Handler bodies for INLINE arms (ws_clients, run_script, mcp_reply, integrations_status, integration_disconnect, set_multi_instance, ws_listening, detach, scripts_list/read/write, and extras) not traced. First 128 bytes not dumped.
- Indirect caller of wrapper `0x140081730` and of `0x14006a290` not resolved.
- WS URL path not resolved (§6).
- Whether the WS path shares the MCP bearer gate not verified.
