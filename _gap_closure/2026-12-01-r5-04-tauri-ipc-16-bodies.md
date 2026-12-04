# r5-04: Tauri/WS IPC command bodies, 16 extras (outer Potassium.exe)

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 B, ImageBase `0x140000000`. Tools: pefile 2024.8.26, capstone 5.0.7, numpy 2.5.5 (no REA). Scripts: `scratchpad\r5_04\`.

## 0. Result summary

- All 16 handler VAs verified: each dispatcher `call <handler>` decoded from bytes. 16/16 match R4-4.
- The bodies are thin. Two templates cover 15 of 16 (`chat_cancel` is the exception):
  - **Family A (bus stub, 455/461 B)**: copies the request (`memcpy` size = immediate `mov r8d`), reads global `0x141a31a20` (`[+0x60]` busy flag, `[+0x10]==2` ready), then calls a per-command helper (507 B, reads global `0x141a32188`).
  - **Family B (thin wrapper, 172-178 B)**: copies 0x470/0x168 etc., then `lea rdx,[0x141489a50]` and calls a per-command body or shared invoker `0x1400b2c10` (family A template).
- Both families hand off through one IOCP: helper -> `PostQueuedCompletionStatus` (IAT `0x140ea1828`, call sites `0x140ae8930`, `0x140aebc40`). Consumer = `GetQueuedCompletionStatusEx` loop at `0x140aec9a0` (1340 B, indirect dispatch via `[r12+0x20]`).
- Per-command behavior therefore lives in the IOCP consumer. I did not decode it to per-command arms, so the classes below are inference from name, arg-table and URL evidence, not traced control flow.
- Closure test (depth 6, 160-171 funcs per stub or helper): none reaches the network consumers or the process-kill function. Non-sync imports reached: `PostQueuedCompletionStatus`, `NtCancelIoFileEx`, `HeapAlloc`, console APIs.

## 1. Injection surface (flag)

- `attach` body `0x1400c2020` (455 B) and helper `0x1403e5470` (507 B): static closure (depth 6) has NO `CreateRemoteThread`, `NtMapViewOfSection`, `VirtualAllocEx`, `WriteProcessMemory`. None of these four is in the 517-entry IAT.
- `attach` copies 0x6b8 B and sets flags `[rbp+0xd36]/[rbp+0xd37]`, then queues through the IOCP. Inject, if present, is in the consumer (not decoded).
- Process APIs that ARE in the IAT:
  - `OpenProcess`: callers `0x140352340`, `0x140353010`, `0x1403549d0`.
  - `TerminateProcess`: callers `0x140353010`, `0x140b90eb0`.
  - `0x140353010` (331 B) holds literal `could not close the Roblox client: `. Callers: `0x14005fdb0`, `0x140060910` (914 B, literals `Closing Roblox`, `Looking up the build`), `0x14010f900`.
  - `CreateProcessW`: only call site inside `0x140b85c30` (18,029 B, cmd.exe / PATH literals). Callers `0x140b91040`, `0x140b910b0`, `0x140b91590`. Not connected to the 16.
  - `SetWindowPos` (IAT `0x140ea1f80`): 20 call sites. Not connected to `set_always_on_top` by closure.
- Verdict: no inject primitive is reachable from any of the 16 bodies or their helpers. Process-kill `0x140353010` sits in the update flow (`0x140060910`) and the Decompiler download flow (`0x14010f900`). Link to `kill_clients` NOT established.

## 2. Grouping

| group | commands |
|---|---|
| network | login, chat_send, check_for_update, download_binaries, explore_fetch (probable) |
| file | download_binaries (Decompiler.exe), repair_client (probable), legacy_import (probable) |
| inject / process | attach (candidate; no inject in closure), kill_clients (kill intent; link open) |
| config | set_mcp_enabled |
| UI | set_always_on_top, luau_complete, luau_diagnostics |
| internal | compile_moonscript, chat_cancel, release_notes (unverified) |

## 3. Shared facts used by every row

- Dispatcher `0x14006d3e0`: length jump table `0x14148fe10` (R4-4, re-read). Arms set `rdx = 0x141489a50`.
- `0x141489a50` = `core::panic::Location` for `tauri-2.11.2/src/ipc/mod.rs`, line 375, col 5 (path literal `0x140ea3154`, len 0x45). Same for every arm, so it does NOT identify the command.
- Global `0x141a31a20`: referenced by 133 functions (121 stubs of 455/461 B; 12 larger 536-755 B at `0x1400acd10..0x1400af4b0`). Global `0x141a32188` (label inferred: channel global): 157 functions reference it.
- Dispatch-literal VAs: contiguous `.rdata` hits (compare constants at `0x14148aca0`, `0x14148acb0`, `0x14148acc0`, `0x14148ace0`, `0x14148ac80`). Arg-name table `0x1415f7f9a..0x1415f80f0` is concatenated with no separators.
- Arg-name table adjacency (inferred pairing): explore_fetch -> url; attach -> state; autocheck_for_update -> app; set_mcp_enabled -> manager, enabled, port; set_always_on_top -> window, on; repair_client -> pid, installDir; kill_clients -> pids; login -> username, password; compile_moonscript -> engine, source; download_binaries -> none; chat_send -> messages; luau_diagnostics -> analyzer; luau_complete -> line, column. Then `Potassium`, `https://chat.potassium.pro/chat`, `src\chat.rs` at `0x1415f80db`.
- Correction to R4-4: `release_notes` arm `lea rdx,[rip+0x141ab29]` at `0x14006ef20` resolves to `0x141489a50` (next-ip + disp), not `0x141ab29`. `chat_send` arm `lea rdx,[rip+0x141c1f0]` at `0x14006d859` also resolves to `0x141489a50`.
- Correction to R5-2 framing: IAT has `OpenProcess`, `TerminateProcess`, `CreateProcessW`, `SetWindowPos`, `CreateFileW`, `ReadFile`. It lacks `CreateRemoteThread`, `NtMapViewOfSection`, `VirtualAllocEx`, `WriteProcessMemory`.

## 4. Per-command rows

Format: dispatch call site -> handler VA (verified) | family | request copy | next hop | name literal VAs | class | confidence. Disasm: 128 B from handler entry, 3 instructions per line.

### login

- Dispatch `0x14006d505` -> handler `0x1400c6850`. Family A. Request copy `0xfb8`. Next hop `0x1403ee310`.
- Name literal: dispatch `0x1415f804e`; arg-table `0x1415f804e`.
- Class: **NETWORK (auth)**. Confidence: medium-high.
- Behavior: Family A stub copies 0xfb8 B of request and queues via helper `0x1403ee310` (IOCP post). The login consumer is `0x140079d60` (2666 B): literal `https://api.potassium.pro/login` and `Incorrect username or password.`, reached from `0x140060790` (E8 caller, rip-ref `0x140060817`). Stub-to-consumer link not established.
- 128 B disasm:
```
    0x1400c6850: push rbp | 0x1400c6851: push rsi | 0x1400c6852: push rdi
    0x1400c6853: mov eax, 0x1fc0 | 0x1400c6858: call 0x140e673d0 | 0x1400c685d: sub rsp, rax
    0x1400c6860: lea rbp, [rsp + 0x80] | 0x1400c6868: mov qword ptr [rbp + 0x1f38], 0xfffffffffffffffe | 0x1400c6873: mov rsi, rdx
    0x1400c6876: mov qword ptr [rbp + 0x1f10], rcx | 0x1400c687d: mov rdi, qword ptr [rip + 0x196b19c] ;[0x141a31a20] | 0x1400c6884: mov eax, dword ptr [rdi + 0x60]
    0x1400c6887: test eax, eax | 0x1400c6889: jne 0x1400c6a05 | 0x1400c688f: lea rcx, [rbp + 0xf58]
    0x1400c6896: mov r8d, 0xfb8 | 0x1400c689c: mov rdx, qword ptr [rbp + 0x1f10] | 0x1400c68a3: call 0x140e6f2f0
    0x1400c68a8: cmp dword ptr [rdi + 0x10], 2 | 0x1400c68ac: jne 0x1400c6942 | 0x1400c68b2: mov byte ptr [rbp + 0x1f36], 1
    0x1400c68b9: mov rdx, qword ptr [rip + 0x196b160] ;[0x141a31a20] | 0x1400c68c0: lea rcx, [rbp + 0x1f18] | 0x1400c68c7: call 0x140ac4d40
    0x1400c68cc: lea rdi, [rbp - 0x60]
```

### attach

- Dispatch `0x14006f633` -> handler `0x1400c2020`. Family A. Request copy `0x6b8`. Next hop `0x1403e5470`.
- Name literal: dispatch `0x1415f7fc8`; arg-table `0x1415f7fc8`.
- Class: **INJECT-SURFACE candidate; bus only, no inject API in body or closure**. Confidence: high (negative).
- Behavior: Family A stub copies 0x6b8 B (`memcpy` at `0x1400c206d`), sets `[rbp+0xd36]/[rbp+0xd37]`, calls helper `0x1403e5470` (IOCP post). Static closure has no CreateRemoteThread / NtMapViewOfSection / VirtualAllocEx / WriteProcessMemory and no OpenProcess/CreateProcessW. The inject step, if any, is in the IOCP consumer, not decoded.
- 128 B disasm:
```
    0x1400c2020: push rbp | 0x1400c2021: push rsi | 0x1400c2022: push rdi
    0x1400c2023: sub rsp, 0xdc0 | 0x1400c202a: lea rbp, [rsp + 0x80] | 0x1400c2032: mov qword ptr [rbp + 0xd38], 0xfffffffffffffffe
    0x1400c203d: mov rsi, rdx | 0x1400c2040: mov qword ptr [rbp + 0xd10], rcx | 0x1400c2047: mov rdi, qword ptr [rip + 0x196f9d2] ;[0x141a31a20]
    0x1400c204e: mov eax, dword ptr [rdi + 0x60] | 0x1400c2051: test eax, eax | 0x1400c2053: jne 0x1400c21cf
    0x1400c2059: lea rcx, [rbp + 0x658] | 0x1400c2060: mov r8d, 0x6b8 | 0x1400c2066: mov rdx, qword ptr [rbp + 0xd10]
    0x1400c206d: call 0x140e6f2f0 | 0x1400c2072: cmp dword ptr [rdi + 0x10], 2 | 0x1400c2076: jne 0x1400c210c
    0x1400c207c: mov byte ptr [rbp + 0xd36], 1 | 0x1400c2083: mov rdx, qword ptr [rip + 0x196f996] ;[0x141a31a20] | 0x1400c208a: lea rcx, [rbp + 0xd18]
    0x1400c2091: call 0x140ac4d40 | 0x1400c2096: lea rdi, [rbp - 0x60]
```

### chat_send

- Dispatch `0x14006d863` -> handler `0x1400b1ae0`. Family A. Request copy `0x2278`. Next hop `0x1403f32b0`.
- Name literal: dispatch `0x1415f8092`; arg-table `0x1415f8092`.
- Class: **NETWORK (chat)**. Confidence: medium-high.
- Behavior: Family A stub copies 0x2278 B and queues via helper `0x1403f32b0`. The chat consumer `0x14069e0c0` (12,279 B) holds `https://chat.potassium.pro/chat` and strings `Couldn't reach the assistant.` / `chat-delta`. That consumer has no direct E8 caller (rip-refs `0x14023be51`, `0x14023b831`, `0x140723dea`), so the link is not established.
- 128 B disasm:
```
    0x1400b1ae0: push rbp | 0x1400b1ae1: push rsi | 0x1400b1ae2: push rdi
    0x1400b1ae3: mov eax, 0x4540 | 0x1400b1ae8: call 0x140e673d0 | 0x1400b1aed: sub rsp, rax
    0x1400b1af0: lea rbp, [rsp + 0x80] | 0x1400b1af8: mov qword ptr [rbp + 0x44b8], 0xfffffffffffffffe | 0x1400b1b03: mov rsi, rdx
    0x1400b1b06: mov qword ptr [rbp + 0x4490], rcx | 0x1400b1b0d: mov rdi, qword ptr [rip + 0x197ff0c] ;[0x141a31a20] | 0x1400b1b14: mov eax, dword ptr [rdi + 0x60]
    0x1400b1b17: test eax, eax | 0x1400b1b19: jne 0x1400b1c95 | 0x1400b1b1f: lea rcx, [rbp + 0x2218]
    0x1400b1b26: mov r8d, 0x2278 | 0x1400b1b2c: mov rdx, qword ptr [rbp + 0x4490] | 0x1400b1b33: call 0x140e6f2f0
    0x1400b1b38: cmp dword ptr [rdi + 0x10], 2 | 0x1400b1b3c: jne 0x1400b1bd2 | 0x1400b1b42: mov byte ptr [rbp + 0x44b6], 1
    0x1400b1b49: mov rdx, qword ptr [rip + 0x197fed0] ;[0x141a31a20] | 0x1400b1b50: lea rcx, [rbp + 0x4498] | 0x1400b1b57: call 0x140ac4d40
    0x1400b1b5c: lea rdi, [rbp - 0x60]
```

### kill_clients

- Dispatch `0x14006f572` -> handler `0x1400b6d60`. Family A. Request copy `0x6e8`. Next hop `0x1403f38b0`.
- Name literal: dispatch `0x1415f803e`; arg-table `0x1415f803e`.
- Class: **PROCESS-KILL intent (pids); link to kill primitive not established**. Confidence: low-medium.
- Behavior: Family A stub copies 0x6e8 B and queues via helper `0x1403f38b0`; arg `pids`. Process-kill primitive `0x140353010` (OpenProcess + TerminateProcess, literal `could not close the Roblox client: `) exists but is not in this stub's closure (depth 6).
- 128 B disasm:
```
    0x1400b6d60: push rbp | 0x1400b6d61: push rsi | 0x1400b6d62: push rdi
    0x1400b6d63: sub rsp, 0xe20 | 0x1400b6d6a: lea rbp, [rsp + 0x80] | 0x1400b6d72: mov qword ptr [rbp + 0xd98], 0xfffffffffffffffe
    0x1400b6d7d: mov rsi, rdx | 0x1400b6d80: mov qword ptr [rbp + 0xd70], rcx | 0x1400b6d87: mov rdi, qword ptr [rip + 0x197ac92] ;[0x141a31a20]
    0x1400b6d8e: mov eax, dword ptr [rdi + 0x60] | 0x1400b6d91: test eax, eax | 0x1400b6d93: jne 0x1400b6f0f
    0x1400b6d99: lea rcx, [rbp + 0x688] | 0x1400b6da0: mov r8d, 0x6e8 | 0x1400b6da6: mov rdx, qword ptr [rbp + 0xd70]
    0x1400b6dad: call 0x140e6f2f0 | 0x1400b6db2: cmp dword ptr [rdi + 0x10], 2 | 0x1400b6db6: jne 0x1400b6e4c
    0x1400b6dbc: mov byte ptr [rbp + 0xd96], 1 | 0x1400b6dc3: mov rdx, qword ptr [rip + 0x197ac56] ;[0x141a31a20] | 0x1400b6dca: lea rcx, [rbp + 0xd78]
    0x1400b6dd1: call 0x140ac4d40 | 0x1400b6dd6: lea rdi, [rbp - 0x60]
```

### chat_cancel

- Dispatch `0x14006e3be` -> handler `0x14025bd20`. Family direct. Request copy `n/a`. Next hop `n/a (no global ref)`.
- Name literal: dispatch `none contiguous (R4-4 compare 0x14006e323)`; arg-table `none`.
- Class: **INTERNAL (cancel); not traced**. Confidence: low.
- Behavior: Direct handler (no global-state ref). Calls `0x1409e13e0`, `0x1409e1c40`, `0x1409e1a20`, `0x140e9bf30`. Closure depth 4 reaches 6 functions and no network, file or process API. Effect not traced.
- 128 B disasm:
```
    0x14025bd20: push rbp | 0x14025bd21: push rsi | 0x14025bd22: sub rsp, 0x48
    0x14025bd26: lea rbp, [rsp + 0x40] | 0x14025bd2b: mov qword ptr [rbp], 0xfffffffffffffffe | 0x14025bd33: mov cl, 1
    0x14025bd35: xor eax, eax | 0x14025bd37: lock cmpxchg byte ptr [rip + 0x17dad61], cl ;[0x141a36aa0] | 0x14025bd3f: jne 0x14025bdd8
    0x14025bd45: mov rsi, qword ptr [rip + 0x17d6604] ;[0x141a32350] | 0x14025bd4c: mov rax, qword ptr [rsi] | 0x14025bd4f: shl rax, 1
    0x14025bd52: test rax, rax | 0x14025bd55: jne 0x14025bde9 | 0x14025bd5b: xor eax, eax
    0x14025bd5d: movzx ecx, byte ptr [rip + 0x17dad3d] ;[0x141a36aa1] | 0x14025bd64: test cl, cl | 0x14025bd66: jne 0x14025bdff
    0x14025bd6c: mov rcx, qword ptr [rip + 0x17dad35] ;[0x141a36aa8] | 0x14025bd73: mov qword ptr [rip + 0x17dad2a], 0 ;[0x141a36aa8] | 0x14025bd7e: test rcx, rcx
    0x14025bd81: je 0x14025bdb2 | 0x14025bd83: mov dword ptr [rbp - 0x14], eax | 0x14025bd86: mov qword ptr [rbp - 0x10], rcx
    0x14025bd8a: lea rcx, [rbp - 0x10] | 0x14025bd8e: call 0x1409e13e0 | 0x14025bd93: lea rcx, [rbp - 0x10]
    0x14025bd97: call 0x1409e1c40 | 0x14025bd9c: mov rax, qword ptr [rbp - 0x10]
```

### release_notes

- Dispatch `0x14006ef2a` -> handler `0x1400b3660`. Family A. Request copy `0x218`. Next hop `0x1403f82b0`.
- Name literal: dispatch `none contiguous (R4-4 compare 0x14006dc79)`; arg-table `none`.
- Class: **UNVERIFIED: no release-notes URL literal in .rdata**. Confidence: low.
- Behavior: Family A stub copies 0x218 B and queues via helper `0x1403f82b0`. Searched `.rdata` for release-notes / notes / .json literals: no release-notes URL or file found. Effect unverified.
- 128 B disasm:
```
    0x1400b3660: push rbp | 0x1400b3661: push rsi | 0x1400b3662: push rdi
    0x1400b3663: sub rsp, 0x480 | 0x1400b366a: lea rbp, [rsp + 0x80] | 0x1400b3672: mov qword ptr [rbp + 0x3f8], 0xfffffffffffffffe
    0x1400b367d: mov rsi, rdx | 0x1400b3680: mov qword ptr [rbp + 0x3d0], rcx | 0x1400b3687: mov rdi, qword ptr [rip + 0x197e392] ;[0x141a31a20]
    0x1400b368e: mov eax, dword ptr [rdi + 0x60] | 0x1400b3691: test eax, eax | 0x1400b3693: jne 0x1400b380f
    0x1400b3699: lea rcx, [rbp + 0x1b8] | 0x1400b36a0: mov r8d, 0x218 | 0x1400b36a6: mov rdx, qword ptr [rbp + 0x3d0]
    0x1400b36ad: call 0x140e6f2f0 | 0x1400b36b2: cmp dword ptr [rdi + 0x10], 2 | 0x1400b36b6: jne 0x1400b374c
    0x1400b36bc: mov byte ptr [rbp + 0x3f6], 1 | 0x1400b36c3: mov rdx, qword ptr [rip + 0x197e356] ;[0x141a31a20] | 0x1400b36ca: lea rcx, [rbp + 0x3d8]
    0x1400b36d1: call 0x140ac4d40 | 0x1400b36d6: lea rdi, [rbp - 0x60]
```

### legacy_import

- Dispatch `0x14006f6aa` -> handler `0x140077df0`. Family B-direct. Request copy `0x208/0x168`. Next hop `0x1400bf370`.
- Name literal: dispatch `none contiguous (R4-4 compare 0x14006dc9d)`; arg-table `none`.
- Class: **FILE-probable (no file API reached in closure)**. Confidence: low.
- Behavior: Direct wrapper (family B shape, DESCRIPTOR passed): copies 0x208 B then 0x168 B, calls `0x1400bf370` and `0x140ac1df0`. Closure has no file API. Effect unverified.
- 128 B disasm:
```
    0x140077df0: push rbp | 0x140077df1: push r15 | 0x140077df3: push r14
    0x140077df5: push r12 | 0x140077df7: push rsi | 0x140077df8: push rdi
    0x140077df9: push rbx | 0x140077dfa: sub rsp, 0x470 | 0x140077e01: lea rbp, [rsp + 0x80]
    0x140077e09: mov qword ptr [rbp + 0x3e8], 0xfffffffffffffffe | 0x140077e14: mov r12, rcx | 0x140077e17: lea rcx, [rbp - 0x58]
    0x140077e1b: mov r8d, 0x208 | 0x140077e21: mov rdx, r12 | 0x140077e24: call 0x140e6f2f0
    0x140077e29: lea rdx, [r12 + 0x208] | 0x140077e31: mov rdi, qword ptr [r12 + 0x388] | 0x140077e39: mov r14, qword ptr [r12 + 0x398]
    0x140077e41: mov rbx, qword ptr [r12 + 0x3a0] | 0x140077e49: mov r15, qword ptr [r12 + 0x3a8] | 0x140077e51: mov rax, qword ptr [r12 + 0x380]
    0x140077e59: mov qword ptr [rbp + 0x328], rax | 0x140077e60: movups xmm0, xmmword ptr [r12 + 0x370] | 0x140077e69: movups xmmword ptr [rbp + 0x318], xmm0
```

### repair_client

- Dispatch `0x140070065` -> handler `0x1400377d0`. Family B. Request copy `0x470/0x168`. Next hop `0x1400b2c10`.
- Name literal: dispatch `0x1415f8024`; arg-table `0x1415f8024`.
- Class: **FILE/INSTALL-probable (arg installDir)**. Confidence: low-medium.
- Behavior: Family B wrapper: copies 0x470 B then 0x168 B, passes DESCRIPTOR, calls invoker `0x1400b2c10` (family A template with global `0x141a31a20`). Args `pid`, `installDir`. Repair consumer not located.
- 128 B disasm:
```
    0x1400377d0: push rsi | 0x1400377d1: push rdi | 0x1400377d2: push rbx
    0x1400377d3: sub rsp, 0xaa0 | 0x1400377da: mov rsi, rcx | 0x1400377dd: mov rbx, qword ptr [rcx + 0x180]
    0x1400377e4: mov rax, qword ptr [rcx + 0x178] | 0x1400377eb: mov qword ptr [rsp + 0x1a0], rax | 0x1400377f3: movups xmm0, xmmword ptr [rcx + 0x168]
    0x1400377fa: movups xmmword ptr [rsp + 0x190], xmm0 | 0x140037802: lea rcx, [rsp + 0x1b0] | 0x14003780a: mov r8d, 0x470
    0x140037810: call 0x140e6f2f0 | 0x140037815: lea rdi, [rsp + 0x28] | 0x14003781a: mov r8d, 0x168
    0x140037820: mov rcx, rdi | 0x140037823: mov rdx, rsi | 0x140037826: call 0x140e6f2f0
    0x14003782b: mov qword ptr [rsp + 0x1a8], rbx | 0x140037833: mov rax, qword ptr [rsi + 0x188] | 0x14003783a: mov qword ptr [rsp + 0xa90], rax
    0x140037842: mov byte ptr [rsp + 0xa98], 0
```

### explore_fetch

- Dispatch `0x140070829` -> handler `0x140039790`. Family B. Request copy `0x440/0x168`. Next hop `0x1400bb900`.
- Name literal: dispatch `0x1415f7f9a`; arg-table `0x1415f7f9a`.
- Class: **NETWORK-probable (arg url); no URL literal reached**. Confidence: low.
- Behavior: Family B wrapper: copies 0x440 B, calls `0x1400bb900`. Arg `url` suggests a remote fetch. No URL literal reached in closure. Effect not traced.
- 128 B disasm:
```
    0x140039790: push rsi | 0x140039791: push rdi | 0x140039792: push rbx
    0x140039793: sub rsp, 0xa40 | 0x14003979a: mov rsi, rcx | 0x14003979d: mov rbx, qword ptr [rcx + 0x180]
    0x1400397a4: mov rax, qword ptr [rcx + 0x178] | 0x1400397ab: mov qword ptr [rsp + 0x1a0], rax | 0x1400397b3: movups xmm0, xmmword ptr [rcx + 0x168]
    0x1400397ba: movups xmmword ptr [rsp + 0x190], xmm0 | 0x1400397c2: lea rcx, [rsp + 0x1b0] | 0x1400397ca: mov r8d, 0x440
    0x1400397d0: call 0x140e6f2f0 | 0x1400397d5: lea rdi, [rsp + 0x28] | 0x1400397da: mov r8d, 0x168
    0x1400397e0: mov rcx, rdi | 0x1400397e3: mov rdx, rsi | 0x1400397e6: call 0x140e6f2f0
    0x1400397eb: mov qword ptr [rsp + 0x1a8], rbx | 0x1400397f3: mov rax, qword ptr [rsi + 0x188] | 0x1400397fa: mov qword ptr [rsp + 0xa30], rax
    0x140039802: mov byte ptr [rsp + 0xa38], 0
```

### luau_complete

- Dispatch `0x140070b30` -> handler `0x140038450`. Family B. Request copy `0x2f0/0x168`. Next hop `0x1400c8e20`.
- Name literal: dispatch `0x1415f80bb`; arg-table `0x1415f80bb`.
- Class: **UI/IDE (args line, column)**. Confidence: medium.
- Behavior: Family B wrapper: copies 0x2f0 B, calls `0x1400c8e20`. Args `line`, `column`. IDE completion request. No network or process API reached.
- 128 B disasm:
```
    0x140038450: push rsi | 0x140038451: push rdi | 0x140038452: push rbx
    0x140038453: sub rsp, 0x7a0 | 0x14003845a: mov rsi, rcx | 0x14003845d: mov rbx, qword ptr [rcx + 0x180]
    0x140038464: mov rax, qword ptr [rcx + 0x178] | 0x14003846b: mov qword ptr [rsp + 0x1a0], rax | 0x140038473: movups xmm0, xmmword ptr [rcx + 0x168]
    0x14003847a: movups xmmword ptr [rsp + 0x190], xmm0 | 0x140038482: lea rcx, [rsp + 0x1b0] | 0x14003848a: mov r8d, 0x2f0
    0x140038490: call 0x140e6f2f0 | 0x140038495: lea rdi, [rsp + 0x28] | 0x14003849a: mov r8d, 0x168
    0x1400384a0: mov rcx, rdi | 0x1400384a3: mov rdx, rsi | 0x1400384a6: call 0x140e6f2f0
    0x1400384ab: mov qword ptr [rsp + 0x1a8], rbx | 0x1400384b3: mov rax, qword ptr [rsi + 0x188] | 0x1400384ba: mov qword ptr [rsp + 0x790], rax
    0x1400384c2: mov byte ptr [rsp + 0x798], 0
```

### set_mcp_enabled

- Dispatch `0x14006f455` -> handler `0x1400bf6e0`. Family A. Request copy `0xc28`. Next hop `0x1403f99a0`.
- Name literal: dispatch `0x1415f7fea`; arg-table `0x1415f7fea`.
- Class: **CONFIG (MCP toggle; args manager, enabled, port)**. Confidence: medium.
- Behavior: Family A stub copies 0xc28 B, helper `0x1403f99a0`. Args `manager`, `enabled`, `port`. MCP literals: `http://127.0.0.1/mcp` (`0x1415f7f1a`), `Could not start MCP server on port ` (`0x1415f7f70`, consumer `0x14065eb90`, callers `0x14072fe80`, `0x14074f620`). Stub-to-consumer link not established.
- 128 B disasm:
```
    0x1400bf6e0: push rbp | 0x1400bf6e1: push rsi | 0x1400bf6e2: push rdi
    0x1400bf6e3: mov eax, 0x18a0 | 0x1400bf6e8: call 0x140e673d0 | 0x1400bf6ed: sub rsp, rax
    0x1400bf6f0: lea rbp, [rsp + 0x80] | 0x1400bf6f8: mov qword ptr [rbp + 0x1818], 0xfffffffffffffffe | 0x1400bf703: mov rsi, rdx
    0x1400bf706: mov qword ptr [rbp + 0x17f0], rcx | 0x1400bf70d: mov rdi, qword ptr [rip + 0x197230c] ;[0x141a31a20] | 0x1400bf714: mov eax, dword ptr [rdi + 0x60]
    0x1400bf717: test eax, eax | 0x1400bf719: jne 0x1400bf895 | 0x1400bf71f: lea rcx, [rbp + 0xbc8]
    0x1400bf726: mov r8d, 0xc28 | 0x1400bf72c: mov rdx, qword ptr [rbp + 0x17f0] | 0x1400bf733: call 0x140e6f2f0
    0x1400bf738: cmp dword ptr [rdi + 0x10], 2 | 0x1400bf73c: jne 0x1400bf7d2 | 0x1400bf742: mov byte ptr [rbp + 0x1816], 1
    0x1400bf749: mov rdx, qword ptr [rip + 0x19722d0] ;[0x141a31a20] | 0x1400bf750: lea rcx, [rbp + 0x17f8] | 0x1400bf757: call 0x140ac4d40
    0x1400bf75c: lea rdi, [rbp - 0x60]
```

### check_for_update

- Dispatch `0x14006f394` -> handler `0x1400be5b0`. Family A. Request copy `0xd78`. Next hop `0x1403f06d0`.
- Name literal: dispatch `0x14148aca0`; arg-table `0x1415f7fd7`.
- Class: **NETWORK (version endpoint)**. Confidence: medium-high.
- Behavior: Family A stub copies 0xd78 B, helper `0x1403f06d0`. Version consumers: `0x1402579b0` (literal `https://files.potassium.pro/version`, error `no 'versionRoblox'`), `0x140260ea0` (`versionPotassium`), `0x140267660` (`versionUIv2`, `gui_name`). Direct callers `0x140060910`, `0x140060e30`, `0x14005e6c0`.
- 128 B disasm:
```
    0x1400be5b0: push rbp | 0x1400be5b1: push rsi | 0x1400be5b2: push rdi
    0x1400be5b3: mov eax, 0x1b40 | 0x1400be5b8: call 0x140e673d0 | 0x1400be5bd: sub rsp, rax
    0x1400be5c0: lea rbp, [rsp + 0x80] | 0x1400be5c8: mov qword ptr [rbp + 0x1ab8], 0xfffffffffffffffe | 0x1400be5d3: mov rsi, rdx
    0x1400be5d6: mov qword ptr [rbp + 0x1a90], rcx | 0x1400be5dd: mov rdi, qword ptr [rip + 0x197343c] ;[0x141a31a20] | 0x1400be5e4: mov eax, dword ptr [rdi + 0x60]
    0x1400be5e7: test eax, eax | 0x1400be5e9: jne 0x1400be765 | 0x1400be5ef: lea rcx, [rbp + 0xd18]
    0x1400be5f6: mov r8d, 0xd78 | 0x1400be5fc: mov rdx, qword ptr [rbp + 0x1a90] | 0x1400be603: call 0x140e6f2f0
    0x1400be608: cmp dword ptr [rdi + 0x10], 2 | 0x1400be60c: jne 0x1400be6a2 | 0x1400be612: mov byte ptr [rbp + 0x1ab6], 1
    0x1400be619: mov rdx, qword ptr [rip + 0x1973400] ;[0x141a31a20] | 0x1400be620: lea rcx, [rbp + 0x1a98] | 0x1400be627: call 0x140ac4d40
    0x1400be62c: lea rdi, [rbp - 0x60]
```

### luau_diagnostics

- Dispatch `0x14006e520` -> handler `0x1400375a0`. Family B. Request copy `0x2d8/0x168`. Next hop `0x1400bcda0`.
- Name literal: dispatch `0x14148acb0`; arg-table `0x1415f80a3`.
- Class: **UI/IDE (arg analyzer)**. Confidence: medium.
- Behavior: Family B wrapper: copies 0x2d8 B, calls `0x1400bcda0`. Arg `analyzer`. IDE diagnostics. No network or process API reached.
- 128 B disasm:
```
    0x1400375a0: push rsi | 0x1400375a1: push rdi | 0x1400375a2: push rbx
    0x1400375a3: sub rsp, 0x770 | 0x1400375aa: mov rsi, rcx | 0x1400375ad: mov rbx, qword ptr [rcx + 0x180]
    0x1400375b4: mov rax, qword ptr [rcx + 0x178] | 0x1400375bb: mov qword ptr [rsp + 0x1a0], rax | 0x1400375c3: movups xmm0, xmmword ptr [rcx + 0x168]
    0x1400375ca: movups xmmword ptr [rsp + 0x190], xmm0 | 0x1400375d2: lea rcx, [rsp + 0x1b0] | 0x1400375da: mov r8d, 0x2d8
    0x1400375e0: call 0x140e6f2f0 | 0x1400375e5: lea rdi, [rsp + 0x28] | 0x1400375ea: mov r8d, 0x168
    0x1400375f0: mov rcx, rdi | 0x1400375f3: mov rdx, rsi | 0x1400375f6: call 0x140e6f2f0
    0x1400375fb: mov qword ptr [rsp + 0x1a8], rbx | 0x140037603: mov rax, qword ptr [rsi + 0x188] | 0x14003760a: mov qword ptr [rsp + 0x760], rax
    0x140037612: mov byte ptr [rsp + 0x768], 0
```

### download_binaries

- Dispatch `0x14006e614` -> handler `0x1400c9190`. Family A. Request copy `0x9e8`. Next hop `0x1403fa250`.
- Name literal: dispatch `0x14148acc0`; arg-table `0x1415f8081`.
- Class: **NETWORK + FILE (files.potassium.pro resource/hashes; Decompiler.exe)**. Confidence: medium-high.
- Behavior: Family A stub copies 0x9e8 B, helper `0x1403fa250`. Resource consumer `0x14025f3e0` (4098 B): `https://files.potassium.pro/resource`, `/hashes`, `Couldn't reach the download server`, `Decompiler.exe`. Direct caller `0x140061500`, which also calls `0x14010f900` (`Decompiler.exe`, `src\decompiler.rs`) and `0x14010fb40`.
- 128 B disasm:
```
    0x1400c9190: push rbp | 0x1400c9191: push rsi | 0x1400c9192: push rdi
    0x1400c9193: mov eax, 0x1420 | 0x1400c9198: call 0x140e673d0 | 0x1400c919d: sub rsp, rax
    0x1400c91a0: lea rbp, [rsp + 0x80] | 0x1400c91a8: mov qword ptr [rbp + 0x1398], 0xfffffffffffffffe | 0x1400c91b3: mov rsi, rdx
    0x1400c91b6: mov qword ptr [rbp + 0x1370], rcx | 0x1400c91bd: mov rdi, qword ptr [rip + 0x196885c] ;[0x141a31a20] | 0x1400c91c4: mov eax, dword ptr [rdi + 0x60]
    0x1400c91c7: test eax, eax | 0x1400c91c9: jne 0x1400c9345 | 0x1400c91cf: lea rcx, [rbp + 0x988]
    0x1400c91d6: mov r8d, 0x9e8 | 0x1400c91dc: mov rdx, qword ptr [rbp + 0x1370] | 0x1400c91e3: call 0x140e6f2f0
    0x1400c91e8: cmp dword ptr [rdi + 0x10], 2 | 0x1400c91ec: jne 0x1400c9282 | 0x1400c91f2: mov byte ptr [rbp + 0x1396], 1
    0x1400c91f9: mov rdx, qword ptr [rip + 0x1968820] ;[0x141a31a20] | 0x1400c9200: lea rcx, [rbp + 0x1378] | 0x1400c9207: call 0x140ac4d40
    0x1400c920c: lea rdi, [rbp - 0x60]
```

### set_always_on_top

- Dispatch `0x14006d683` -> handler `0x140039a80`. Family B. Request copy `0xcc8/0x168`. Next hop `0x1400b4420`.
- Name literal: dispatch `0x14148ace0`; arg-table `0x1415f800b`.
- Class: **UI (args window, on); SetWindowPos link not established**. Confidence: medium.
- Behavior: Family B wrapper: copies 0xcc8 B, calls `0x1400b4420`. Args `window`, `on`. `SetWindowPos` has 20 call sites in the binary (IAT `0x140ea1f80`); none in this closure.
- 128 B disasm:
```
    0x140039a80: push rsi | 0x140039a81: push rdi | 0x140039a82: push rbx
    0x140039a83: mov eax, 0x1b50 | 0x140039a88: call 0x140e673d0 | 0x140039a8d: sub rsp, rax
    0x140039a90: mov rsi, rcx | 0x140039a93: mov rbx, qword ptr [rcx + 0x180] | 0x140039a9a: mov rax, qword ptr [rcx + 0x178]
    0x140039aa1: mov qword ptr [rsp + 0x1a0], rax | 0x140039aa9: movups xmm0, xmmword ptr [rcx + 0x168] | 0x140039ab0: movups xmmword ptr [rsp + 0x190], xmm0
    0x140039ab8: lea rcx, [rsp + 0x1b0] | 0x140039ac0: mov r8d, 0xcc8 | 0x140039ac6: call 0x140e6f2f0
    0x140039acb: lea rdi, [rsp + 0x28] | 0x140039ad0: mov r8d, 0x168 | 0x140039ad6: mov rcx, rdi
    0x140039ad9: mov rdx, rsi | 0x140039adc: call 0x140e6f2f0 | 0x140039ae1: mov qword ptr [rsp + 0x1a8], rbx
    0x140039ae9: mov rax, qword ptr [rsi + 0x188] | 0x140039af0: mov qword ptr [rsp + 0x1b40], rax | 0x140039af8: mov byte ptr [rsp + 0x1b48], 0
```

### compile_moonscript

- Dispatch `0x14006da4a` -> handler `0x140037ff0`. Family B. Request copy `0x2d8/0x168`. Next hop `0x1400bded0`.
- Name literal: dispatch `0x14148ac80`; arg-table `0x1415f8063`.
- Class: **INTERNAL compile (args engine, source)**. Confidence: low-medium.
- Behavior: Family B wrapper: copies 0x2d8 B, calls `0x1400bded0`. Args `engine`, `source`. No MoonScript runtime reached in closure. Note: R3-7 cites dispatcher `0x1406d3e0`; the dispatcher confirmed here is `0x14006d3e0`.
- 128 B disasm:
```
    0x140037ff0: push rsi | 0x140037ff1: push rdi | 0x140037ff2: push rbx
    0x140037ff3: sub rsp, 0x770 | 0x140037ffa: mov rsi, rcx | 0x140037ffd: mov rbx, qword ptr [rcx + 0x180]
    0x140038004: mov rax, qword ptr [rcx + 0x178] | 0x14003800b: mov qword ptr [rsp + 0x1a0], rax | 0x140038013: movups xmm0, xmmword ptr [rcx + 0x168]
    0x14003801a: movups xmmword ptr [rsp + 0x190], xmm0 | 0x140038022: lea rcx, [rsp + 0x1b0] | 0x14003802a: mov r8d, 0x2d8
    0x140038030: call 0x140e6f2f0 | 0x140038035: lea rdi, [rsp + 0x28] | 0x14003803a: mov r8d, 0x168
    0x140038040: mov rcx, rdi | 0x140038043: mov rdx, rsi | 0x140038046: call 0x140e6f2f0
    0x14003804b: mov qword ptr [rsp + 0x1a8], rbx | 0x140038053: mov rax, qword ptr [rsi + 0x188] | 0x14003805a: mov qword ptr [rsp + 0x760], rax
    0x140038062: mov byte ptr [rsp + 0x768], 0
```

## 5. Not verified / open

- IOCP consumer `0x140aec9a0`: not decoded to per-command arms. The indirect target `[r12+0x20]` and the per-command packet tag are unresolved. This is the step that turns the 16 rows into verified behavior.
- Stub -> consumer links for login, chat_send, set_mcp_enabled, download_binaries, check_for_update are not traced. Consumer functions are identified by URL literal and E8 callers only.
- `chat_cancel`, `release_notes`, `legacy_import`: effect not traced. `release_notes` has no URL literal in `.rdata`.
- Arg-name pairings come from the concatenated `.rdata` table (adjacency). Not verified against a serde field map.
- Inject: no inject primitive found in the 16 bodies or their closures. CreateRemoteThread and NtMapViewOfSection are absent from the IAT. Dynamic resolution via `GetProcAddress` (R4-1) was not checked here.
- Side finding, not one of the 16: `0x14026a4e0` (8,666 B, consumer of `https://telemetry.potassium.pro/v1/re-events`, reached from `0x1405d2c30`) reads `Software\Hex-Rays\IDA\History64` and `Software\Vector 35\Binary Ninja\ui` recent-file keys via `RegOpenKeyExW`.

