# r5-12: inline arms of the WS+Tauri name dispatcher (outer Potassium.exe)

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
- size 28,502,528 B, SHA256 `f598bb944f5b8317...` (matches the brief; re-hashed this session)
- ImageBase `0x140000000`; `.text` `0x140001000`; `.rdata` `0x140ea1000`; `.data` `0x141a2e000`
- Tools: pefile 2024.8.26 + capstone 5.0.7 + python. No REA.
- Scripts: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r5\` (`lib.py` VA reader, `cfg.py` CFG walk, `arms.py`, `reach.py`, `callee1.py`, `gen.py`).
- Full 256 B disassembly, one instruction per line: `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r5-12-ws-inline-arms-disasm.txt`

Evidence tags used below:
- **[B]** read from file bytes this session (byte-cited VA).
- **[CFG]** reached by a CFG walk from the arm start (follows jcc/jmp, stops at other arm starts, does not follow calls).
- **[R6]** reachable through the direct-call graph to depth 6 (indirect calls not followed). Over-approximates. Means "possibly reaches", not "proven on the success path".
- **[N]** name or string only, body not traced.

## 0. Summary

- The 22 blob names are at `0x14148be08..0x14148bf2f` [B], 296 bytes, concatenated with no separators. Lengths sum to 296 and every start offset matches R4-4 §3.
- Of the 22: **9 DIRECT**, **2 SHARED** (`logout`, `session_status` → `0x140036e40`), **11 INLINE**. The 11 INLINE are the subject here. These counts are from R4-4 §3, not re-verified this pass, except that the 11 inline arm starts and match jcc VAs were byte-checked.
- Breakdown correction to the brief: the brief lists 11 names as "dedicated". R4-4's DIRECT set is `mcp_status`, `integration_connect`, `set_config`, `scripts_create_file`, `scripts_create_folder`, `scripts_delete`, `scripts_reveal`, `scripts_rename`, `scripts_move` (9). The brief omits `scripts_create_file` and `scripts_create_folder` and counts `scripts_*` as four.
- Inline arm classes (primary, [CFG]/[R6]):
  - **FILE, script store**: `scripts_list`, `scripts_read`, `scripts_write`
  - **FILE, external client config**: `integration_disconnect` (`0x14000a0b0` literals `claude-code`, `codex`, `cursor`, `vscode`, `Bearer `, `.potassium`, `.potassium.bak` [B])
  - **FILE, probable read**: `integrations_status` (only `NtReadFile` at R6)
  - **OS object**: `set_multi_instance` (`CreateMutexW`/`OpenMutexW`/`CloseHandle` on `ROBLOX_singletonEvent` [B])
  - **Sync / resolve reply**: `run_script`, `mcp_reply`, plus the resolve tail of the FILE arms above
  - **Sync / state read, no I/O reached**: `ws_clients`, `ws_listening`, `detach`
- **Network I/O: none.** No inline arm reaches `send`, `recv`, `WSASend`, `connect`, `getaddrinfo` at R6. The binary imports no WinHTTP, WinINet or libcurl.
- **Shared global state: none written directly.** No rip-relative store, no `lock`, `xchg`, `cmpxchg` or `xadd` in any of the 11 arms [CFG]. The only shared sink is the resolver helper `0x140036e40` (string `resolver consumed`), called from 6 arms.
- **No arm tail-calls a DIRECT handler.** The earlier linear sweep suggested `set_config`, `scripts_rename`, `scripts_reveal` and `mcp_status` as tails. The CFG shows those were overrun from neighbouring arms. Discarded.

## 1. Dispatcher (re-verified)

- `0x14006d40c` `mov rcx,[rdx+0x1d8]` (name length), `0x14006d413` `add rcx,-5`, `0x14006d417` `cmp rcx,0x11` [B]. The `ja` default target `0x14006e54e` is R4-4 §1 (not re-read this pass).
- Jump table `0x14148fe10`, 18 × int32 (`raw 28d6bdfe 44dcbdfe ...`) [B]. Targets (`base + entry`) match R4-4 §1 for all 18 lengths. Lengths 7, 8 and 20 go to the default at `0x14006e54e`.
- Lengths of the 11 inline names: 6 `detach`, 9 `mcp_reply`, 10 `ws_clients` and `run_script`, 12 `ws_listening`, `scripts_list`, `scripts_read`, 13 `scripts_write`, 18 `set_multi_instance`, 19 `integrations_status`, 22 `integration_disconnect`. Several names share a length row; the final name-compare jcc picks the arm.

## 2. The 22 blob names [B]

Byte-read `0x14148be08..0x14148bf30` (296 B). "main" begins at `0x14148bf30`.

| # | name | VA | len | | # | name | VA | len |
|---|---|---|---|---|---|---|---|---|
| 1 | logout | 0x14148be08 | 6 | | 12 | ws_listening | 0x14148be9b | 12 |
| 2 | session_status | 0x14148be0e | 14 | | 13 | detach | 0x14148bea7 | 6 |
| 3 | ws_clients | 0x14148be1c | 10 | | 14 | scripts_list | 0x14148bead | 12 |
| 4 | run_script | 0x14148be26 | 10 | | 15 | scripts_read | 0x14148beb9 | 12 |
| 5 | mcp_status | 0x14148be30 | 10 | | 16 | scripts_write | 0x14148bec5 | 13 |
| 6 | mcp_reply | 0x14148be3a | 9 | | 17 | scripts_create_file | 0x14148bed2 | 19 |
| 7 | integrations_status | 0x14148be43 | 19 | | 18 | scripts_create_folder | 0x14148bee5 | 21 |
| 8 | integration_connect | 0x14148be56 | 19 | | 19 | scripts_delete | 0x14148befa | 14 |
| 9 | integration_disconnect | 0x14148be69 | 22 | | 20 | scripts_reveal | 0x14148bf08 | 14 |
| 10 | set_config | 0x14148be7f | 10 | | 21 | scripts_rename | 0x14148bf16 | 14 |
| 11 | set_multi_instance | 0x14148be89 | 18 | | 22 | scripts_move | 0x14148bf24 | 12 |

## 3. Arm map

Each inline arm starts at the target of the final name-compare jcc [B]. Earlier chunk compares of the same name were not dumped individually. Fall-through arms are marked `(fall)`.

| arm | arm start | match jcc (VA) | keys read from request | calls inside arm [CFG] | class |
|---|---|---|---|---|---|
| ws_clients | 0x14006f12c | je 0x14006e23f | state | 0x14038b960, 0x140e76210, 0x14000e930, 0x14003a850, 0x14044a310 | sync (state read) |
| run_script | 0x14006f710 | je 0x14006e261 | state, pid, source | 0x14039f6f0, 0x140042310, 0x1404de910, 0x140007670, 0x140036e40 ×3 | sync (forward / resolve) |
| mcp_reply | 0x14006e773 | je 0x14006d788 | manager, id, ok, value | 0x14039f740, 0x140043a30, 0x140043c20, 0x140184a40, 0x140036e40 ×2 | sync (resolve reply) |
| integrations_status | 0x14006e61e | je 0x14006d6b4 | manager | 0x14039f740, 0x140009df0, 0x14003c190, 0x140036e40, 0x140443010 | file read (probable) + resolve |
| integration_disconnect | 0x14006e0d4 | jne 0x14006e0ce (fall) | client | 0x1404de910, 0x14000a0b0 | file (client config) |
| set_multi_instance | 0x14006eb9b | je 0x14006d988 | enabled | 0x140043c20, 0x1400095b0, 0x140036e40 | OS object (mutex) + resolve |
| ws_listening | 0x14006ea7e | je 0x14006d888 | state | 0x14038b960, 0x140e76210, 0x14003c800, 0x140443010 | sync (state read) |
| detach | 0x14006daa4 | jne 0x14006da9e (fall) | state | 0x14038b960, 0x140e76210, 0x14000d970, 0x14003d0b0, 0x140443010 | sync (state read) |
| scripts_list | 0x14006fe5d | je 0x14006d8cd | section | 0x1404de910, 0x140007f10, 0x140e9d91c, 0x14003be60, 0x140036e40 | file (dir enum) + resolve |
| scripts_read | 0x14007054f | je 0x14006d8e7 | section, path | 0x1404de910 ×2, 0x140263cb0, 0x14003b0b0, 0x14009ab20, 0x140036e40 ×2 | file (read) + resolve |
| scripts_write | 0x14006dd33 | jne 0x14006dd2d (fall) | section, path, content | 0x1404de910 ×3, 0x140008390 | file (write) |

Key pointers (`.rdata` [B]): `state` 0x14148c088 (5), `section` 0x14148c0a7 (7), `path` 0x14148c0ae (4), `client` 0x14148c0b2 (6), `enabled` 0x14148c0b8 (7), `id` 0x14148c0d0 (2), `ok` 0x14148c0d2 (2), `value` 0x14148c0d4 (5), `manager` 0x14148c0c9 (7), `content` 0x14148c0c2 (7), `pid` 0x14148c0e6 (3), `source` 0x14148c0e9 (6).

Request-read pattern, same shape in all 11 arms [B]: the arm copies the request in two or more chunks (`call 0x140e6f2f0`, args `(dst=rcx, src=rdx, n=r8)`, `r8` = `0x190` or `0x208`). It then builds a pair array on stack at `[rbp+0x3458]`: element 0 is the arm's own action name (ptr + len, e.g. `ws_clients`, len 10 stored at `[rbp+0x3460]`), element 1 is the field key from the table above (ptr at `[rbp+0x3468]`, len at `[rbp+0x3470]`). It calls a generic accessor with `(out=[rbp+0x3660|0x3820|0x3860], pair_array)` and gates on `cmp byte ptr [out],6` then `jne fail`. The meaning of tag 6 is not traced; it is only the success gate.

## 4. Per-arm detail

Each block: arm start, match, 256 B disassembly [B] (compact, three instructions per line, separated by `;`; full one-per-line form in the `-disasm.txt` companion), and a classification. Disassembly is decoded from file bytes; the 256 B window can cut the last instruction, so the last whole instruction is in the window.

### 4.1 ws_clients (arm `0x14006f12c`, match `je 0x14006e23f`)

Reads `state` from the request. Calls the accessor `0x14038b960`, then `0x140e76210`, then three helpers (`0x14000e930`, `0x14003a850`, `0x14044a310`). No resolver call. No file or socket import reached at R6 except `ReadFileEx`, which is an over-approximation hit not confirmed on this path. Class: in-memory WS client state read. Evidence [CFG] for the body, [N] for the purpose.

```text
    0x14006f12c lea rdi, [rdx + 0x208]  ;  0x14006f133 lea rsi, [rbp + 0x1220]  ;  0x14006f13a mov r8d, 0x190
    0x14006f140 mov rcx, rsi  ;  0x14006f143 mov rbx, rdx  ;  0x14006f146 mov rdx, rdi
    0x14006f149 call 0x140e6f2f0  ;  0x14006f14e lea r14, [rbp - 0x50]  ;  0x14006f152 mov r8d, 0x208
    0x14006f158 mov rcx, r14  ;  0x14006f15b mov rdx, rbx  ;  0x14006f15e call 0x140e6f2f0
    0x14006f163 lea rcx, [rbp + 0x32a8]  ;  0x14006f16a mov r8d, 0x190  ;  0x14006f170 mov rdx, rdi
    0x14006f173 call 0x140e6f2f0  ;  0x14006f178 mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006f17f mov qword ptr [rbp + 0x3870], rax
    0x14006f186 movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006f18e movdqa xmmword ptr [rbp + 0x3860], xmm0  ;  0x14006f196 mov qword ptr [rbp + 0x3488], 0
    0x14006f1a1 lea rax, [rip + 0x141cc74]  ;  0x14006f1a8 mov qword ptr [rbp + 0x3458], rax  ;  0x14006f1af mov qword ptr [rbp + 0x3460], 0xa
    0x14006f1ba lea rax, [rip + 0x141cec7]  ;  0x14006f1c1 mov qword ptr [rbp + 0x3468], rax  ;  0x14006f1c8 mov qword ptr [rbp + 0x3470], 5
    0x14006f1d3 mov qword ptr [rbp + 0x3478], r14  ;  0x14006f1da lea rax, [rbp + 0x3860]  ;  0x14006f1e1 mov qword ptr [rbp + 0x3480], rax
    0x14006f1e8 mov rcx, qword ptr [rbp + 0x1b0]  ;  0x14006f1ef add rcx, 0x10  ;  0x14006f1f3 mov byte ptr [rbp + 0x388f], 1
    0x14006f1fa call 0x14038b960  ;  0x14006f1ff test rax, rax  ;  0x14006f202 jne 0x14006f239
    0x14006f204 lea r8, [rbp + 0x3468]  ;  0x14006f20b mov byte ptr [rbp + 0x388f], 1  ;  0x14006f212 lea rcx, [rbp + 0x3660]
    0x14006f219 lea rdx, [rbp + 0x3458]  ;  0x14006f220 call 0x140e76210  ;  0x14006f225 cmp byte ptr [rbp + 0x3660], 6
```

### 4.2 run_script (arm `0x14006f710`, match `je 0x14006e261`)

Reads `state`, `pid`, `source` (three pair-array lookups). Calls `0x14039f6f0`, `0x140042310`, `0x1404de910`, `0x140007670`, then the resolver `0x140036e40` at three sites (`0x14007029e`, `0x140070a99`, `0x140070de9`). Reaches no file or socket import at R6. The Luau execution itself is not in this arm; it is presumably in `0x140042310` or `0x140007670`, which were not traced. Class: forward to the execution path and resolve the reply. [CFG] for calls, [N] for the execution target.

```text
    0x14006f710 lea rcx, [rbp + 0x1018]  ;  0x14006f717 mov r8d, 0x208  ;  0x14006f71d mov rbx, rdx
    0x14006f720 call 0x140e6f2f0  ;  0x14006f725 lea r14, [rbx + 0x208]  ;  0x14006f72c lea rsi, [rbp + 0x1220]
    0x14006f733 mov r8d, 0x190  ;  0x14006f739 mov rcx, rsi  ;  0x14006f73c mov rdx, r14
    0x14006f73f call 0x140e6f2f0  ;  0x14006f744 lea rdi, [rbp - 0x50]  ;  0x14006f748 mov r8d, 0x208
    0x14006f74e mov rcx, rdi  ;  0x14006f751 mov rdx, rbx  ;  0x14006f754 call 0x140e6f2f0
    0x14006f759 lea rcx, [rbp + 0x32a8]  ;  0x14006f760 mov r8d, 0x190  ;  0x14006f766 mov rdx, r14
    0x14006f769 call 0x140e6f2f0  ;  0x14006f76e mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006f775 mov qword ptr [rbp + 0x3710], rax
    0x14006f77c movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006f784 movdqa xmmword ptr [rbp + 0x3700], xmm0  ;  0x14006f78c mov qword ptr [rbp + 0x3488], 0
    0x14006f797 lea r14, [rip + 0x141c688]  ;  0x14006f79e mov qword ptr [rbp + 0x3458], r14  ;  0x14006f7a5 mov qword ptr [rbp + 0x3460], 0xa
    0x14006f7b0 lea rax, [rip + 0x141c8d1]  ;  0x14006f7b7 mov qword ptr [rbp + 0x3468], rax  ;  0x14006f7be mov qword ptr [rbp + 0x3470], 5
    0x14006f7c9 mov qword ptr [rbp + 0x3478], rdi  ;  0x14006f7d0 lea r15, [rbp + 0x3700]  ;  0x14006f7d7 mov qword ptr [rbp + 0x3480], r15
    0x14006f7de mov byte ptr [rbp + 0x38ae], 1  ;  0x14006f7e5 lea rcx, [rbp + 0x3860]  ;  0x14006f7ec lea rdx, [rbp + 0x3458]
    0x14006f7f3 call 0x14039f6f0  ;  0x14006f7f8 cmp byte ptr [rbp + 0x3860], 6  ;  0x14006f7ff jne 0x14007020c
    0x14006f805 mov rbx, qword ptr [rbp + 0x3868]
```

### 4.3 mcp_reply (arm `0x14006e773`, match `je 0x14006d788`)

Reads `manager`, `id`, `ok`, `value`. Copies the request into `[rbp+0x13b0]` and `[rbp+0x13c0]`, then `0x14039f740`, `0x140043a30`, `0x140043c20`, `0x140184a40`. Resolver `0x140036e40` at `0x14006ea74` and `0x14006fafe`. Reply completion: the `id`/`ok`/`value` triple is what gets handed to the resolver. Class: sync, resolve an outstanding MCP call. [CFG].

```text
    0x14006e773 lea rcx, [rbp + 0x1018]  ;  0x14006e77a mov r8d, 0x208  ;  0x14006e780 mov rbx, rdx
    0x14006e783 call 0x140e6f2f0  ;  0x14006e788 lea r14, [rbx + 0x208]  ;  0x14006e78f lea rsi, [rbp + 0x1220]
    0x14006e796 mov r8d, 0x190  ;  0x14006e79c mov rcx, rsi  ;  0x14006e79f mov rdx, r14
    0x14006e7a2 call 0x140e6f2f0  ;  0x14006e7a7 movups xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006e7ae movups xmmword ptr [rbp + 0x13b0], xmm0
    0x14006e7b5 mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006e7bc mov qword ptr [rbp + 0x13c0], rax  ;  0x14006e7c3 lea rdi, [rbp - 0x50]
    0x14006e7c7 mov r8d, 0x208  ;  0x14006e7cd mov rcx, rdi  ;  0x14006e7d0 mov rdx, rbx
    0x14006e7d3 call 0x140e6f2f0  ;  0x14006e7d8 lea rcx, [rbp + 0x32a8]  ;  0x14006e7df mov r8d, 0x190
    0x14006e7e5 mov rdx, r14  ;  0x14006e7e8 call 0x140e6f2f0  ;  0x14006e7ed mov rax, qword ptr [rbx + 0x3a8]
    0x14006e7f4 mov qword ptr [rbp + 0x3730], rax  ;  0x14006e7fb movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006e803 movdqa xmmword ptr [rbp + 0x3720], xmm0
    0x14006e80b mov qword ptr [rbp + 0x3488], 0  ;  0x14006e816 lea r13, [rip + 0x141d61d]  ;  0x14006e81d mov qword ptr [rbp + 0x3458], r13
    0x14006e824 mov qword ptr [rbp + 0x3460], 9  ;  0x14006e82f lea rax, [rip + 0x141d893]  ;  0x14006e836 mov qword ptr [rbp + 0x3468], rax
    0x14006e83d mov qword ptr [rbp + 0x3470], 7  ;  0x14006e848 mov qword ptr [rbp + 0x3478], rdi  ;  0x14006e84f lea r12, [rbp + 0x3720]
    0x14006e856 mov qword ptr [rbp + 0x3480], r12  ;  0x14006e85d mov byte ptr [rbp + 0x38af], 1  ;  0x14006e864 lea rcx, [rbp + 0x3700]
    0x14006e86b lea rdx, [rbp + 0x3458]
```

### 4.4 integrations_status (arm `0x14006e61e`, match `je 0x14006d6b4`)

Reads `manager` only. Calls `0x14039f740`, `0x140009df0`, `0x14003c190`, resolver `0x140036e40` at `0x14006f9fe`, and `0x140443010`. `NtReadFile` reachable at R6 (not confirmed on this path). Class: probable config or status read, then resolve. Confidence on the file part is low; the `integration_*` family works on external client configs (see 4.5), which is why a read is plausible.

```text
    0x14006e61e lea rdi, [rdx + 0x208]  ;  0x14006e625 lea rsi, [rbp + 0x1220]  ;  0x14006e62c mov r8d, 0x190
    0x14006e632 mov rcx, rsi  ;  0x14006e635 mov rbx, rdx  ;  0x14006e638 mov rdx, rdi
    0x14006e63b call 0x140e6f2f0  ;  0x14006e640 lea r14, [rbp - 0x50]  ;  0x14006e644 mov r8d, 0x208
    0x14006e64a mov rcx, r14  ;  0x14006e64d mov rdx, rbx  ;  0x14006e650 call 0x140e6f2f0
    0x14006e655 lea rcx, [rbp + 0x32a8]  ;  0x14006e65c mov r8d, 0x190  ;  0x14006e662 mov rdx, rdi
    0x14006e665 call 0x140e6f2f0  ;  0x14006e66a mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006e671 mov qword ptr [rbp + 0x3870], rax
    0x14006e678 movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006e680 movdqa xmmword ptr [rbp + 0x3860], xmm0  ;  0x14006e688 mov qword ptr [rbp + 0x3488], 0
    0x14006e693 lea rax, [rip + 0x141d7a9]  ;  0x14006e69a mov qword ptr [rbp + 0x3458], rax  ;  0x14006e6a1 mov qword ptr [rbp + 0x3460], 0x13
    0x14006e6ac lea rax, [rip + 0x141da16]  ;  0x14006e6b3 mov qword ptr [rbp + 0x3468], rax  ;  0x14006e6ba mov qword ptr [rbp + 0x3470], 7
    0x14006e6c5 mov qword ptr [rbp + 0x3478], r14  ;  0x14006e6cc lea rax, [rbp + 0x3860]  ;  0x14006e6d3 mov qword ptr [rbp + 0x3480], rax
    0x14006e6da mov byte ptr [rbp + 0x388a], 1  ;  0x14006e6e1 lea rcx, [rbp + 0x3660]  ;  0x14006e6e8 lea rdx, [rbp + 0x3458]
    0x14006e6ef call 0x14039f740  ;  0x14006e6f4 cmp byte ptr [rbp + 0x3660], 6  ;  0x14006e6fb jne 0x14006f96c
    0x14006e701 mov rdx, qword ptr [rbp + 0x3668]  ;  0x14006e708 mov byte ptr [rbp + 0x388a], 1  ;  0x14006e70f lea rcx, [rbp + 0x3820]
    0x14006e716 call 0x140009df0
```

### 4.5 integration_disconnect (arm `0x14006e0d4`, fall-through of `jne 0x14006e0ce`)

Reads `client`. Calls the accessor `0x1404de910`, then `0x14000a0b0`. `0x14000a0b0` holds the literals `claude-code`, `codex`, `cursor`, `vscode`, `Bearer `, `.potassium` and `.potassium.bak` [B, `0x1415a9034..0x1415a904e`, loaded by `mov`/`movzx` from `[rip+X]`]. It reaches `CreateFileW`, `CopyFileExW`, `MoveFileExW`, `NtWriteFile` and `FindFirstFileExW` at R6. Class: file. Rewrites an external MCP client config (Claude Code, Codex, Cursor, VS Code) with a `.potassium.bak` backup. Whether this arm adds or removes the entry was not traced in `0x14000a0b0`. The arm itself ends in `0x140071251` (drop-flag clear, `mov byte ptr [rbp+0x3858],0` [B]).

```text
    0x14006e0d4 lea rdi, [rdx + 0x208]  ;  0x14006e0db lea rsi, [rbp + 0x1220]  ;  0x14006e0e2 mov r8d, 0x190
    0x14006e0e8 mov rcx, rsi  ;  0x14006e0eb mov rbx, rdx  ;  0x14006e0ee mov rdx, rdi
    0x14006e0f1 call 0x140e6f2f0  ;  0x14006e0f6 lea r14, [rbp - 0x50]  ;  0x14006e0fa mov r8d, 0x208
    0x14006e100 mov rcx, r14  ;  0x14006e103 mov rdx, rbx  ;  0x14006e106 call 0x140e6f2f0
    0x14006e10b lea rcx, [rbp + 0x32a8]  ;  0x14006e112 mov r8d, 0x190  ;  0x14006e118 mov rdx, rdi
    0x14006e11b call 0x140e6f2f0  ;  0x14006e120 mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006e127 mov qword ptr [rbp + 0x3810], rax
    0x14006e12e movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006e136 movdqa xmmword ptr [rbp + 0x3800], xmm0  ;  0x14006e13e mov qword ptr [rbp + 0x3488], 0
    0x14006e149 lea rax, [rip + 0x141dd19]  ;  0x14006e150 mov qword ptr [rbp + 0x3458], rax  ;  0x14006e157 mov qword ptr [rbp + 0x3460], 0x16
    0x14006e162 lea rax, [rip + 0x141df49]  ;  0x14006e169 mov qword ptr [rbp + 0x3468], rax  ;  0x14006e170 mov qword ptr [rbp + 0x3470], 6
    0x14006e17b mov qword ptr [rbp + 0x3478], r14  ;  0x14006e182 lea rax, [rbp + 0x3800]  ;  0x14006e189 mov qword ptr [rbp + 0x3480], rax
    0x14006e190 mov byte ptr [rbp + 0x388e], 1  ;  0x14006e197 lea rcx, [rbp + 0x3660]  ;  0x14006e19e lea rdx, [rbp + 0x3458]
    0x14006e1a5 call 0x1404de910  ;  0x14006e1aa cmp byte ptr [rbp + 0x3660], 6  ;  0x14006e1b1 jne 0x14006fd73
    0x14006e1b7 mov rax, qword ptr [rbp + 0x3678]  ;  0x14006e1be mov qword ptr [rbp + 0x3830], rax  ;  0x14006e1c5 movdqu xmm0, xmmword ptr [rbp + 0x3668]
```

### 4.6 set_multi_instance (arm `0x14006eb9b`, match `je 0x14006d988`)

Reads `enabled`. Calls `0x140043c20`, then `0x1400095b0`, then resolver `0x140036e40`. `0x1400095b0` contains `ROBLOX_singletonEvent` and `src\singleton.rs` [B], and imports `CreateMutexW`, `OpenMutexW`, `CloseHandle` [B IAT, reached in its CFG]. The `enabled` value gates which of create or open runs was not traced. Class: OS object, named mutex. This is the Roblox multi-instance singleton.

```text
    0x14006eb9b lea rdi, [rdx + 0x208]  ;  0x14006eba2 lea rsi, [rbp + 0x1220]  ;  0x14006eba9 mov r8d, 0x190
    0x14006ebaf mov rcx, rsi  ;  0x14006ebb2 mov rbx, rdx  ;  0x14006ebb5 mov rdx, rdi
    0x14006ebb8 call 0x140e6f2f0  ;  0x14006ebbd lea r14, [rbp - 0x50]  ;  0x14006ebc1 mov r8d, 0x208
    0x14006ebc7 mov rcx, r14  ;  0x14006ebca mov rdx, rbx  ;  0x14006ebcd call 0x140e6f2f0
    0x14006ebd2 lea rcx, [rbp + 0x32a8]  ;  0x14006ebd9 mov r8d, 0x190  ;  0x14006ebdf mov rdx, rdi
    0x14006ebe2 call 0x140e6f2f0  ;  0x14006ebe7 mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006ebee mov qword ptr [rbp + 0x3870], rax
    0x14006ebf5 movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006ebfd movdqa xmmword ptr [rbp + 0x3860], xmm0  ;  0x14006ec05 mov qword ptr [rbp + 0x3488], 0
    0x14006ec10 lea rax, [rip + 0x141d272]  ;  0x14006ec17 mov qword ptr [rbp + 0x3458], rax  ;  0x14006ec1e mov qword ptr [rbp + 0x3460], 0x12
    0x14006ec29 lea rax, [rip + 0x141d488]  ;  0x14006ec30 mov qword ptr [rbp + 0x3468], rax  ;  0x14006ec37 mov qword ptr [rbp + 0x3470], 7
    0x14006ec42 mov qword ptr [rbp + 0x3478], r14  ;  0x14006ec49 lea rax, [rbp + 0x3860]  ;  0x14006ec50 mov qword ptr [rbp + 0x3480], rax
    0x14006ec57 mov byte ptr [rbp + 0x388d], 1  ;  0x14006ec5e lea rcx, [rbp + 0x3660]  ;  0x14006ec65 lea rdx, [rbp + 0x3458]
    0x14006ec6c call 0x140043c20  ;  0x14006ec71 cmp byte ptr [rbp + 0x3660], 6  ;  0x14006ec78 jne 0x14006fb08
    0x14006ec7e movzx edx, byte ptr [rbp + 0x3661]  ;  0x14006ec85 mov byte ptr [rbp + 0x388d], 1  ;  0x14006ec8c lea rcx, [rbp + 0x3820]
    0x14006ec93 call 0x1400095b0
```

### 4.7 ws_listening (arm `0x14006ea7e`, match `je 0x14006d888`)

Reads `state`. Copies the request, calls `0x14038b960`, `0x140e76210`, `0x14003c800`, `0x140443010`. No resolver, no file or socket import at R6. Class: sync, state read (WS listener).

```text
    0x14006ea7e lea rcx, [rbp + 0x1018]  ;  0x14006ea85 mov r8d, 0x208  ;  0x14006ea8b mov rdi, rdx
    0x14006ea8e call 0x140e6f2f0  ;  0x14006ea93 lea rbx, [rdi + 0x208]  ;  0x14006ea9a lea rsi, [rbp + 0x1220]
    0x14006eaa1 mov r8d, 0x190  ;  0x14006eaa7 mov rcx, rsi  ;  0x14006eaaa mov rdx, rbx
    0x14006eaad call 0x140e6f2f0  ;  0x14006eab2 movups xmm0, xmmword ptr [rdi + 0x398]  ;  0x14006eab9 movups xmmword ptr [rbp + 0x13b0], xmm0
    0x14006eac0 mov rax, qword ptr [rdi + 0x3a8]  ;  0x14006eac7 mov qword ptr [rbp + 0x13c0], rax  ;  0x14006eace lea r14, [rbp - 0x50]
    0x14006ead2 mov r8d, 0x208  ;  0x14006ead8 mov rcx, r14  ;  0x14006eadb mov rdx, rdi
    0x14006eade call 0x140e6f2f0  ;  0x14006eae3 lea rcx, [rbp + 0x32a8]  ;  0x14006eaea mov r8d, 0x190
    0x14006eaf0 mov rdx, rbx  ;  0x14006eaf3 call 0x140e6f2f0  ;  0x14006eaf8 mov rax, qword ptr [rdi + 0x3a8]
    0x14006eaff mov qword ptr [rbp + 0x3870], rax  ;  0x14006eb06 movdqu xmm0, xmmword ptr [rdi + 0x398]  ;  0x14006eb0e movdqa xmmword ptr [rbp + 0x3860], xmm0
    0x14006eb16 mov qword ptr [rbp + 0x3488], 0  ;  0x14006eb21 lea rax, [rip + 0x141d373]  ;  0x14006eb28 mov qword ptr [rbp + 0x3458], rax
    0x14006eb2f mov qword ptr [rbp + 0x3460], 0xc  ;  0x14006eb3a lea rax, [rip + 0x141d547]  ;  0x14006eb41 mov qword ptr [rbp + 0x3468], rax
    0x14006eb48 mov qword ptr [rbp + 0x3470], 5  ;  0x14006eb53 mov qword ptr [rbp + 0x3478], r14  ;  0x14006eb5a lea rax, [rbp + 0x3860]
    0x14006eb61 mov qword ptr [rbp + 0x3480], rax  ;  0x14006eb68 mov rcx, qword ptr [rbp + 0x1b0]  ;  0x14006eb6f add rcx, 0x10
    0x14006eb73 mov byte ptr [rbp + 0x3889], 1
```

### 4.8 detach (arm `0x14006daa4`, fall-through of `jne 0x14006da9e`)

Reads `state` (pair element 1; element 0 is `detach`). Calls `0x14038b960`, `0x140e76210`, `0x14000d970`, `0x14003d0b0`, `0x140443010`. The tail is `jmp 0x14006dc2f`. `ReadFileEx` at R6 is not confirmed here. Class: sync, state read. Not a socket close; no `closesocket` or `send` reached.

```text
    0x14006daa4 lea rdi, [rdx + 0x208]  ;  0x14006daab lea rsi, [rbp + 0x1220]  ;  0x14006dab2 mov r8d, 0x190
    0x14006dab8 mov rcx, rsi  ;  0x14006dabb mov rbx, rdx  ;  0x14006dabe mov rdx, rdi
    0x14006dac1 call 0x140e6f2f0  ;  0x14006dac6 lea r14, [rbp - 0x50]  ;  0x14006daca mov r8d, 0x208
    0x14006dad0 mov rcx, r14  ;  0x14006dad3 mov rdx, rbx  ;  0x14006dad6 call 0x140e6f2f0
    0x14006dadb lea rcx, [rbp + 0x32a8]  ;  0x14006dae2 mov r8d, 0x190  ;  0x14006dae8 mov rdx, rdi
    0x14006daeb call 0x140e6f2f0  ;  0x14006daf0 mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006daf7 mov qword ptr [rbp + 0x3870], rax
    0x14006dafe movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006db06 movdqa xmmword ptr [rbp + 0x3860], xmm0  ;  0x14006db0e mov qword ptr [rbp + 0x3488], 0
    0x14006db19 lea rax, [rip + 0x141e387]  ;  0x14006db20 mov qword ptr [rbp + 0x3458], rax  ;  0x14006db27 mov qword ptr [rbp + 0x3460], 6
    0x14006db32 lea rax, [rip + 0x141e54f]  ;  0x14006db39 mov qword ptr [rbp + 0x3468], rax  ;  0x14006db40 mov qword ptr [rbp + 0x3470], 5
    0x14006db4b mov qword ptr [rbp + 0x3478], r14  ;  0x14006db52 lea rax, [rbp + 0x3860]  ;  0x14006db59 mov qword ptr [rbp + 0x3480], rax
    0x14006db60 mov rcx, qword ptr [rbp + 0x1b0]  ;  0x14006db67 add rcx, 0x10  ;  0x14006db6b mov byte ptr [rbp + 0x388c], 1
    0x14006db72 call 0x14038b960  ;  0x14006db77 test rax, rax  ;  0x14006db7a jne 0x14006dbb1
    0x14006db7c lea r8, [rbp + 0x3468]  ;  0x14006db83 mov byte ptr [rbp + 0x388c], 1  ;  0x14006db8a lea rcx, [rbp + 0x3660]
    0x14006db91 lea rdx, [rbp + 0x3458]  ;  0x14006db98 call 0x140e76210  ;  0x14006db9d cmp byte ptr [rbp + 0x3660], 6
```

### 4.9 scripts_list (arm `0x14006fe5d`, match `je 0x14006d8cd`)

Reads `section`. Calls `0x1404de910`, `0x140007f10`, `0x140e9d91c` (Rust `capacity overflow` path), `0x14003be60`, resolver `0x140036e40` at `0x1400708c5`. `CreateFileW` and `FindFirstFileExW` reachable at R6. Class: file, enumerate the script store, then resolve.

```text
    0x14006fe5d lea rdi, [rdx + 0x208]  ;  0x14006fe64 lea rsi, [rbp + 0x1220]  ;  0x14006fe6b mov r8d, 0x190
    0x14006fe71 mov rcx, rsi  ;  0x14006fe74 mov rbx, rdx  ;  0x14006fe77 mov rdx, rdi
    0x14006fe7a call 0x140e6f2f0  ;  0x14006fe7f lea r14, [rbp - 0x50]  ;  0x14006fe83 mov r8d, 0x208
    0x14006fe89 mov rcx, r14  ;  0x14006fe8c mov rdx, rbx  ;  0x14006fe8f call 0x140e6f2f0
    0x14006fe94 lea rcx, [rbp + 0x32a8]  ;  0x14006fe9b mov r8d, 0x190  ;  0x14006fea1 mov rdx, rdi
    0x14006fea4 call 0x140e6f2f0  ;  0x14006fea9 mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006feb0 mov qword ptr [rbp + 0x3810], rax
    0x14006feb7 movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006febf movdqa xmmword ptr [rbp + 0x3800], xmm0  ;  0x14006fec7 mov qword ptr [rbp + 0x3488], 0
    0x14006fed2 lea rax, [rip + 0x141bfd4]  ;  0x14006fed9 mov qword ptr [rbp + 0x3458], rax  ;  0x14006fee0 mov qword ptr [rbp + 0x3460], 0xc
    0x14006feeb lea rax, [rip + 0x141c1b5]  ;  0x14006fef2 mov qword ptr [rbp + 0x3468], rax  ;  0x14006fef9 mov qword ptr [rbp + 0x3470], 7
    0x14006ff04 mov qword ptr [rbp + 0x3478], r14  ;  0x14006ff0b lea rax, [rbp + 0x3800]  ;  0x14006ff12 mov qword ptr [rbp + 0x3480], rax
    0x14006ff19 mov byte ptr [rbp + 0x388b], 1  ;  0x14006ff20 lea rcx, [rbp + 0x3660]  ;  0x14006ff27 lea rdx, [rbp + 0x3458]
    0x14006ff2e call 0x1404de910  ;  0x14006ff33 cmp byte ptr [rbp + 0x3660], 6  ;  0x14006ff3a jne 0x140070833
    0x14006ff40 mov rax, qword ptr [rbp + 0x3678]  ;  0x14006ff47 mov qword ptr [rbp + 0x3870], rax  ;  0x14006ff4e movdqu xmm0, xmmword ptr [rbp + 0x3668]
```

### 4.10 scripts_read (arm `0x14007054f`, match `je 0x14006d8e7`)

Reads `section` and `path` (two accessor calls). Calls `0x140263cb0` (Rust strings, `[crates]\index.c` literal in that helper; not related to the script store), `0x14003b0b0`, `0x14009ab20`, resolver `0x140036e40` at `0x140070d2a` and `0x14007104a`. `CreateFileW`, `NtReadFile`, `NtWriteFile` reachable at R6. Class: file, read a script file, then resolve. The `0x140263cb0` literal is noted, not used as evidence.

```text
    0x14007054f lea rbx, [rdx + 0x208]  ;  0x140070556 lea rsi, [rbp + 0x1220]  ;  0x14007055d mov r8d, 0x190
    0x140070563 mov rcx, rsi  ;  0x140070566 mov r14, rdx  ;  0x140070569 mov rdx, rbx
    0x14007056c call 0x140e6f2f0  ;  0x140070571 lea rdi, [rbp - 0x50]  ;  0x140070575 mov r8d, 0x208
    0x14007057b mov rcx, rdi  ;  0x14007057e mov rdx, r14  ;  0x140070581 call 0x140e6f2f0
    0x140070586 lea rcx, [rbp + 0x32a8]  ;  0x14007058d mov r8d, 0x190  ;  0x140070593 mov rdx, rbx
    0x140070596 call 0x140e6f2f0  ;  0x14007059b mov rax, qword ptr [r14 + 0x3a8]  ;  0x1400705a2 mov qword ptr [rbp + 0x3810], rax
    0x1400705a9 movdqu xmm0, xmmword ptr [r14 + 0x398]  ;  0x1400705b2 movdqa xmmword ptr [rbp + 0x3800], xmm0  ;  0x1400705ba mov qword ptr [rbp + 0x3488], 0
    0x1400705c5 lea r14, [rip + 0x141b8ed]  ;  0x1400705cc mov qword ptr [rbp + 0x3458], r14  ;  0x1400705d3 mov qword ptr [rbp + 0x3460], 0xc
    0x1400705de lea rax, [rip + 0x141bac2]  ;  0x1400705e5 mov qword ptr [rbp + 0x3468], rax  ;  0x1400705ec mov qword ptr [rbp + 0x3470], 7
    0x1400705f7 mov qword ptr [rbp + 0x3478], rdi  ;  0x1400705fe lea r15, [rbp + 0x3800]  ;  0x140070605 mov qword ptr [rbp + 0x3480], r15
    0x14007060c mov byte ptr [rbp + 0x389c], 1  ;  0x140070613 lea rcx, [rbp + 0x3820]  ;  0x14007061a lea rdx, [rbp + 0x3458]
    0x140070621 call 0x1404de910  ;  0x140070626 cmp byte ptr [rbp + 0x3820], 6  ;  0x14007062d jne 0x140070c98
    0x140070633 mov rax, qword ptr [rbp + 0x3828]  ;  0x14007063a mov qword ptr [rbp + 0x3890], rax  ;  0x140070641 mov rax, qword ptr [rbp + 0x3830]
    0x140070648 mov qword ptr [rbp + 0x38a0], rax
```

### 4.11 scripts_write (arm `0x14006dd33`, fall-through of `jne 0x14006dd2d`)

Reads `section`, `path`, `content` (three accessor calls). Calls `0x140008390` (the write step is not traced inside it). `CreateFileW`, `NtWriteFile` reachable at R6 from this arm. Tail `0x140071818` (drop-flag clear, `mov byte ptr [rbp+0x384c],0` [B]). No resolver call in the arm body: the reply for scripts_write is not in this arm. Class: file, write a script file.

```text
    0x14006dd33 lea rcx, [rbp + 0x1018]  ;  0x14006dd3a mov r8d, 0x208  ;  0x14006dd40 mov rbx, rdx
    0x14006dd43 call 0x140e6f2f0  ;  0x14006dd48 lea r14, [rbx + 0x208]  ;  0x14006dd4f lea rsi, [rbp + 0x1220]
    0x14006dd56 mov r8d, 0x190  ;  0x14006dd5c mov rcx, rsi  ;  0x14006dd5f mov rdx, r14
    0x14006dd62 call 0x140e6f2f0  ;  0x14006dd67 movups xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006dd6e movups xmmword ptr [rbp + 0x13b0], xmm0
    0x14006dd75 mov rax, qword ptr [rbx + 0x3a8]  ;  0x14006dd7c mov qword ptr [rbp + 0x13c0], rax  ;  0x14006dd83 lea rdi, [rbp - 0x50]
    0x14006dd87 mov r8d, 0x208  ;  0x14006dd8d mov rcx, rdi  ;  0x14006dd90 mov rdx, rbx
    0x14006dd93 call 0x140e6f2f0  ;  0x14006dd98 lea rcx, [rbp + 0x32a8]  ;  0x14006dd9f mov r8d, 0x190
    0x14006dda5 mov rdx, r14  ;  0x14006dda8 call 0x140e6f2f0  ;  0x14006ddad mov rax, qword ptr [rbx + 0x3a8]
    0x14006ddb4 mov qword ptr [rbp + 0x3730], rax  ;  0x14006ddbb movdqu xmm0, xmmword ptr [rbx + 0x398]  ;  0x14006ddc3 movdqa xmmword ptr [rbp + 0x3720], xmm0
    0x14006ddcb mov qword ptr [rbp + 0x3488], 0  ;  0x14006ddd6 lea rbx, [rip + 0x141e0e8]  ;  0x14006dddd mov qword ptr [rbp + 0x3458], rbx
    0x14006dde4 mov qword ptr [rbp + 0x3460], 0xd  ;  0x14006ddef lea rax, [rip + 0x141e2b1]  ;  0x14006ddf6 mov qword ptr [rbp + 0x3468], rax
    0x14006ddfd mov qword ptr [rbp + 0x3470], 7  ;  0x14006de08 mov qword ptr [rbp + 0x3478], rdi  ;  0x14006de0f lea r14, [rbp + 0x3720]
    0x14006de16 mov qword ptr [rbp + 0x3480], r14  ;  0x14006de1d mov byte ptr [rbp + 0x389f], 1  ;  0x14006de24 lea rcx, [rbp + 0x3860]
    0x14006de2b lea rdx, [rbp + 0x3458]
```

## 5. Behavior grouping

| group | arms | evidence |
|---|---|---|
| config (client MCP config) | integration_disconnect; integrations_status (probable read) | [B] literals + [R6] file APIs |
| UI | none | no window, message or `SendMessage` in any arm |
| network | none | no send/recv/connect reached at R6; no winhttp/curl import |
| file (script store) | scripts_list, scripts_read, scripts_write | [R6] CreateFileW / FindFirstFileExW / NtReadFile / NtWriteFile |
| OS object | set_multi_instance | [B] CreateMutexW / OpenMutexW / `ROBLOX_singletonEvent` |
| no-op | none | every arm reads at least one request field |
| error / trampoline to DIRECT | none | no arm tail-calls a DIRECT handler [CFG] |
| sync / notify | ws_clients, ws_listening, detach (state); run_script, mcp_reply (resolve) | [CFG] calls to `0x140036e40` |

Primary-class counts (11 arms): file 4 (`integration_disconnect`, `scripts_list`, `scripts_read`, `scripts_write`), file probable 1 (`integrations_status`), OS object 1 (`set_multi_instance`), sync 5 (`ws_clients`, `ws_listening`, `detach` state reads; `run_script`, `mcp_reply` resolve/forward). Network 0, UI 0, no-op 0, error-trampoline 0. `set_multi_instance` and `integrations_status` also resolve through `0x140036e40`.

## 6. Direct answers

- **Network I/O (libcurl or socket call)**: none of the 11. Socket imports exist (`ws2_32` `send`, `recv`, `WSASend`, `connect`, `getaddrinfo`) but none is reached from an inline arm at R6.
- **Touch disk (CreateFileW)**: `scripts_list`, `scripts_read`, `scripts_write`, `integration_disconnect`, plus `integrations_status` at lower confidence. All at R6 through helpers. No arm body calls `CreateFileW` directly.
- **Shared flag or global state (atomic store)**: none in the 11 arm bodies. No rip-relative store into `.data` (`0x141a2e000..0x141a3a000`), no `lock`/`xchg`/`cmpxchg`/`xadd` [CFG]. The shared sinks are the resolver `0x140036e40` (consumes a pending oneshot) and the named mutex from `0x1400095b0`.

## 7. Corrections and open items

- R4-4 §7 item 20 writes `0x140001be90` as a callee of `scripts_reveal`. This is malformed (10 hex digits, outside the image). Not used here.
- Not traced: `0x140042310`, `0x140007670` (run_script execution), `0x140008390` (scripts_write write step), `0x140263cb0` (scripts_read content step), `0x1400095b0` enable/disable branch, `0x14000a0b0` add vs remove branch, `0x140036e40` resolver internals beyond the string.
- Tag value 6 at `cmp byte ptr [out],6` is read as the success gate only. Its enum meaning is not traced.
- The R6 reachability is a direct-call over-approximation. Each "reached" claim needs a path-specific read before it is used as proof of the success behavior.
