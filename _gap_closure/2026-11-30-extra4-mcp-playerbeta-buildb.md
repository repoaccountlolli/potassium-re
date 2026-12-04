# Extra4: MCP :8224 xref, RobloxPlayerBeta.dll luau scan, Build-B new-function diff

Date: 2026-11-30. Tools: pefile 2024.8.26, capstone 5.0.7 (Python). Raw outputs and scripts live in
`C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\`
(`task1.py`, `task1b.py`, `task1c.py`, `task1d.py`, `task1e.py`, `task2.py`, `task3b.py`, `task3c.py`; outputs `*.out`).

SHA256 prefixes checked this session against the brief:
- `OpXOyuApWKTlFzrV (1)\Potassium.exe` = f598bb944f5b8317 (match)
- `CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll` (Build A) = e3a33383 (match)
- `OpXOyuApWKTlFzrV (1)\bin\Potassium.dll` (Build B) = 2f7e7a1c (match)
- `RobloxPlayerBeta.dll` = 4a551a3e (match)

Method note: pefile did not attach the EXCEPTION (.pdata) directory for the DLLs under `fast_load`, and
for the Build A/B DLLs even on a full parse. `.pdata` was read raw as RUNTIME_FUNCTION[] (12-byte records).

---

## Section 1: Task 1, `127.0.0.1:8224` and `/mcp` in outer Potassium.exe

### 1.1 The `127.0.0.1:8224` literal

The literal is NOT NUL-terminated in the binary, so a `b"127.0.0.1:8224\x00"` search finds nothing. The
first pass reported 0 hits; that was a search bug, corrected here. Two copies, both in `.rdata`:

- VA `0x141575199`: 14 bytes `127.0.0.1:8224`, inside the bytes at `0x141575178`:
  `after_cursorpidlimitwait_mssource127.0.0.1:8224s`
- VA `0x141581b50`: 14 bytes, followed by `src\ws.rs\0` at `0x141581b5e`
  (a Rust Location-shaped blob: `\x18..`, `127.0.0.1:8224`, `src\ws.rs`, length 9).

### 1.2 RIP-relative xrefs (full `.text` capstone sweep, `.text` = only exec section)

| insn VA | instruction | target | enclosing proc (pdata) | size | follow-on bytes |
|---|---|---|---|---|---|
| `0x1402ec2be` | `lea rdx,[rip+0x1288ed4]` | `0x141575199` | `[0x1402ec240, 0x1402ed180)` | 3904 | `mov [rcx+0x58],rdx; mov qword [rcx+0x60],0xe` (&str, len 14) |
| `0x1403a9d53` | `lea rdx,[rip+0x11d7df6]` | `0x141581b50` | `[0x1403a9cd0, 0x1403ab4e2)` | 6162 | `mov [r9+0x58],rdx; mov qword [r9+0x60],0xe` (&str, len 14) |

Both procs store the literal as a Rust `&str` (ptr+len 14). Neither calls a ws2_32 IAT slot directly.

### 1.3 Classification: who consumes the literal

Call-graph reach over direct `call` targets (depth <= 6), with IAT names resolved against the import table:

- Literal 1 (proc `0x1402ec240`): depth 2 -> proc `0x140ae7430` (IAT `bind` + `listen`);
  depth 3 -> `0x140aeee20` (`WSASocketW` + `ioctlsocket`); depth 4 -> `0x140b7c4e0` (`accept`).
- Literal 2 (proc `0x1403a9cd0`): depth 2 -> `0x140ae7430` (`bind` + `listen`);
  depth 3 -> `0x140aeee20`, `0x140b7c4e0` (`accept`).
- A connect-only proc exists (`0x140ae4d50`, IAT `connect`), but neither literal path reaches it.

**Verdict: server path (bind + listen + accept).** Limitation: indirect calls (vtable/fn-pointer) are not
followed, so a connect path reached only through them would be invisible here.

Not a port encoding: the one `0x2020` immediate at `0x1400b5c33` (`mov eax,0x2020; call 0x140e673d0`)
is a stack-probe frame size, not 8224. The 2-byte blob `\xc0\x04` in `http://127.0.0.1:\xc0\x04/mcp`
decodes to 0x04C0 = 1216, not 8224, and has no xref. Port-8224 provenance is the literal only.

### 1.4 `/mcp`

- `/mcp\0` at VA `0x1415f7f3a` (`.rdata`). A second `/mcp` at `0x14157534c` lies inside a blob
  `http://127.0.0.1:\xc0\x04/mcp`, with no xref.
- Single xref: `0x1405dd2ca` `lea rdx,[rip+0x101ac69]`, `mov r8d,4` (len 4), then `call 0x140273b10`.
  Enclosing proc `[0x1405dcb20, 0x1405dd616)`, size 2806.
- Same proc, `0x1405dcefd` `movups xmm0,[rip+0x101b026]` copies 16 bytes from `0x1415f7f2a` =
  `http://127.0.0.1` (16 chars). So the proc assembles the URL `http://127.0.0.1` + `/mcp` (no port).
- That proc has 60 direct call targets, no IAT calls, and no ws2 reach within 6 hops.
- `0x1415f7f40` (the `lea rax` target in the same proc) is binary struct bytes, not an ASCII verb.

Server-side strings present in the exe (ASCII search, byte-cited by file offset VA):
- `POST and OPTIONS are allowed` at `0x14157c54d`
- `Content-Type must be application/json` at `0x14156f230`
- `application/json and text/event-stream` at `0x14156f1b9`; `text/event-stream` at `0x14156f00b`, `0x14156f1ce`, `0x1415b3288`
- `Mcp-Session-Id` + `Bad Request: Session ID is required` at `0x14156f048`
- `Not Acceptable: Client must acc...` at `0x14156f180`
- `WWW-Authenticate`: 0 hits in the exe.

Xrefs to those strings (`task1e.py`):
- `Mcp-Session-Id` (4 RIP xrefs) and `Not Acceptable` (2 RIP xrefs) land in two large procs:
  `[0x140295430, 0x14029bef8)` (size 27336; xrefs `0x1402989b2`, `0x14029a1cf`, `0x140295553`) and
  `[0x1402a46e0, 0x1402a8f03)` (size 18467; xrefs `0x1402a4925`, `0x1402a563b`, `0x1402a561b`).
  Neither reaches a ws2 IAT slot within 6 direct hops.
- `POST and OPTIONS` and `Content-Type must be application/json`: 0 RIP xrefs (referenced some other way;
  not resolved).

**Verdict for `/mcp`:** request path of an MCP streamable-HTTP endpoint. Evidence: POST-allowed check,
JSON content-type check, `Mcp-Session-Id` handling, `text/event-stream` (SSE) negotiation. It is NOT an
auth-challenge subpath (no `WWW-Authenticate` string). The proc at `0x1405dcb20` builds
`http://127.0.0.1/mcp` (no port); whether that proc is the client self-call or a server route is not verified.
The link from bind/listen (port 8224) to the MCP router is by inference only; not statically proven.

---

## Section 2: Task 2, `RobloxPlayerBeta.dll` (4a551a3e, 17,910,768 B)

### 2.1 Layout (`task2.py`)

| section | VA | VirtualSize | exec | entropy |
|---|---|---|---|---|
| `.data` | 0x180010000 | 0x3fc16 | no | 0.18 |
| `.fptable` | 0x180050000 | 0x100 | no | 0.00 |
| `.byfron` | 0x180060000 | 0xedf376 | yes | 6.78 |
| `.rdata` | 0x180f40000 | 0x1e4814 | no | 5.86 |
| `.rsrc` | 0x181130000 | 0x6ff8 | no | 7.99 |
| `.reloc` | 0x181140000 | 0x6ec8 | no | 5.45 |

- Exec sections: 1 (`.byfron` only; there is no `.text`). Total exec VSize = 15,594,358 B (0xEDF376).
- `.pdata` entries read raw: 1810, against 15.6 MB of code. Most of `.byfron` has no unwind entries.

### 2.2 Luau strings (ASCII, case-insensitive; UTF-16 for two)

- `luau_load` 0, `luau_compile` 0, `lua_newstate` 0, `lua_pcall` 0, `LUAU_VERSION` 0
- `bytecode version mismatch` 0, `type version mismatch` 0, `bytecode corrupted` 0
- UTF-16 `bytecode version mismatch` 0, UTF-16 `luau_load` 0
- Any-case `lua` substring: 3 hits, all noise (`Lua.`, `%LuA`, and a code-byte run).

Xref scan: no needles, so no xrefs (LEA, absolute qword, RVA32). Nothing to classify.

### 2.3 Exports

- 1 export: `run` at VA `0x1807F5CE0` (RVA `0x7F5CE0`, inside `.byfron`).
- No Luau C-API exports.
- Conflict with MEMORY: MEMORY #14 says `run` @ RVA `0xEA0190`. This build's export `run` is RVA `0x7F5CE0`.
  `0xEA0190` may be an internal function or another build; NOT reconciled here.
- Hyperion/byfron name substring: 1 hit.

### 2.4 Conclusion

No plaintext Luau strings or Luau exports exist in this DLL. Gap 8's error strings were in the exe, not here.
The `.byfron` section (entropy 6.78, one exec section) is consistent with an encoded/obfuscated loader,
but encryption/obfuscation is not verified. Next step would be decoding `.byfron`, which is out of scope here.

---

## Section 3: Task 3, Build A (e3a33383) vs Build B (2f7e7a1c) `Potassium.dll`

### 3.1 Layout and count

- ImageBase: A `0x180000000`, B `0x180000000` (same).
- Sections shifted. `.text` VirtualSize A `0x3e9c41` -> B `0x3f0a61`. `.rdata` VA A `0x3eb000` -> B `0x3f2000`.
  `.data` VA A `0x4de000` -> B `0x4e6000`. `.pdata` VA A `0x4fa000` -> B `0x502000`.
- `.pdata` entries: A 11147, B 11215, delta +68. **The Gap-4 "+68" is the net entry-count delta, confirmed.**

### 3.2 Why a begin-RVA set diff is not usable

Set difference by `BeginAddress`: only 299 begins are common; 10916 are B-only; 10848 are A-only.
Because the layout shifted, the begin-RVA diff measures layout, not new code. Not used for classification.

### 3.3 Content-based diff (`task3b.py`, `task3c.py`)

Each function body is disassembled (capstone). RIP-relative and branch targets are masked to in/ext,
then SHA1 of the normalized mnemonic+operand list. Matching by body hash:

- Unique normalized bodies: A 10068, B 10119.
- Bodies in both: 8717.
- **Bodies only in B: 1402 (1432 function entries) = new-in-B.**
- Bodies only in A: 1351 (1388 function entries) = dropped.
- Same begin-RVA, body changed: 282; of which |size delta| > 8: 220.

So real new content is 1432 function entries, not 68. The +68 is the net of 1432 added and 1388 removed.

### 3.4 Top 20 new-in-B functions by VA

All 20 are one shape: 30-byte RVA-store thunks, consecutive from `0x1800010a0` to `0x1800013b0`.
Example bytes at `0x1800010a0`: `4883ec28 33c9 ff150c133f00 4805904fbf01 4889057f4b4f00 4883c428`
(`sub rsp,0x28; xor ecx,ecx; call [rip+0x3f130c]; add rax,0x1bf4f90; mov [rip+0x4f4b7f],rax; add rsp,0x28`).

- Indirect call slot for `0x1800010a0`: `0x1803f23b8` (`.rdata`, computed from `0x1800010ac+0x3f130c`).
- That slot VA is outside the pefile import directory (`0x1804e1904..0x1804e1b20`). Its callee is NOT identified.
- Classification: **unknown** (RVA-store thunk: resolve via slot, add constant, store to global).
  No evidence for UNC bridge, RTTI helper, net helper, or string init; no string refs in these 20.

| # | VA | size | shape |
|---|---|---|---|
| 1 | 0x1800010a0 | 30 | rva-store-thunk |
| 2 | 0x1800010f0 | 30 | rva-store-thunk |
| 3 | 0x180001120 | 30 | rva-store-thunk |
| 4 | 0x180001140 | 30 | rva-store-thunk |
| 5 | 0x180001160 | 30 | rva-store-thunk |
| 6 | 0x180001180 | 30 | rva-store-thunk |
| 7 | 0x1800011a0 | 30 | rva-store-thunk |
| 8 | 0x180001200 | 30 | rva-store-thunk |
| 9 | 0x180001240 | 30 | rva-store-thunk |
| 10 | 0x180001260 | 30 | rva-store-thunk |
| 11 | 0x180001280 | 30 | rva-store-thunk |
| 12 | 0x1800012a0 | 30 | rva-store-thunk |
| 13 | 0x1800012c0 | 30 | rva-store-thunk |
| 14 | 0x1800012e0 | 30 | rva-store-thunk |
| 15 | 0x180001300 | 30 | rva-store-thunk |
| 16 | 0x180001320 | 30 | rva-store-thunk |
| 17 | 0x180001340 | 30 | rva-store-thunk |
| 18 | 0x180001370 | 30 | rva-store-thunk |
| 19 | 0x180001390 | 30 | rva-store-thunk |
| 20 | 0x1800013b0 | 30 | rva-store-thunk |

### 3.5 Classification of all 1432 new-in-B entries (byte evidence)

| class (rule, first match wins) | count |
|---|---|
| other (none of the rules below) | 601 |
| movabs-constant-obf (>= 3 `movabs` imm64) | 580 |
| tiny-leaf (<= 16 insns, no IAT, no slot, no rdata refs) | 99 |
| indirect-call via unresolved rip slot | 86 |
| rva-store-thunk (<= 40 B, call + `add rax,imm` + store to rip) | 66 |
| **total** | **1432** |

Caveat: "other" (601) is not further classified. The categories are byte-shape only, not semantic. No UNC /
RTTI / net labels assigned without evidence.

Unresolved rip call slots referenced by new-in-B functions: 169 distinct. Most used:
`0x1804e6140` (`.data`, 77 fns), `0x1803f23b8` (`.rdata`, 66), `0x1803f2bb8` (`.rdata`, 54),
`0x1803f2d38` (`.rdata`, 32), `0x1803f2bb0` (`.rdata`, 28), `0x1803f2508` (`.rdata`, 26).
These slots are outside the pefile-visible import directory, so they are likely filled at runtime.
Not verified (slot contents not read).

### 3.6 Matched-VA functions whose body changed, |size delta| > 8 (top 20 of 220)

| VA | A size | B size | delta | B shape |
|---|---|---|---|---|
| 0x180019ec0 | 119 | 248834 | +248715 | movabs-constant-obf |
| 0x180125460 | 6933 | 359 | -6574 | other |
| 0x1803071e0 | 30 | 5720 | +5690 | indirect-call via unresolved slot |
| 0x1802ed100 | 171 | 5730 | +5559 | other |
| 0x1800d9bb0 | 4733 | 145 | -4588 | indirect-call via unresolved slot |
| 0x1802ef4b0 | 48 | 4172 | +4124 | other |
| 0x1802658f0 | 4053 | 369 | -3684 | other |
| 0x18012b9a0 | 363 | 3568 | +3205 | indirect-call via unresolved slot |
| 0x1802842b0 | 100 | 2346 | +2246 | movabs-constant-obf |
| 0x1802f30a0 | 2230 | 50 | -2180 | tiny-leaf |
| 0x1803c0110 | 87 | 1878 | +1791 | other |
| 0x180294410 | 2408 | 653 | -1755 | movabs-constant-obf |
| 0x18011ce60 | 1710 | 80 | -1630 | other |
| 0x18035a640 | 1509 | 22 | -1487 | tiny-leaf |
| 0x18023aba0 | 233 | 1488 | +1255 | movabs-constant-obf |
| 0x1801faaf0 | 1320 | 75 | -1245 | other |
| 0x180322ce0 | 1288 | 54 | -1234 | other |
| 0x1800fe5a0 | 1197 | 164 | -1033 | other |
| 0x18017ad70 | 3520 | 2528 | -992 | movabs-constant-obf |
| 0x1802e3ac0 | 180 | 1098 | +918 | other |

Largest growth: VA `0x180019ec0` from 119 B in A to 248834 B in B (movabs-constant-obf shape).
Size deltas are from `.pdata` only; the bodies themselves were not diffed beyond the body-hash match.

---

## Open items and caveats

- Task 1: bind/listen/accept server classification relies on direct-call reach; indirect calls not followed.
  The bind -> MCP router link is inferred, not proven. `POST and OPTIONS` and `Content-Type` strings have no RIP xrefs.
- Task 2: no Luau strings in the DLL. `.byfron` encoding not decoded. Export `run` RVA conflicts with MEMORY #14 (0xEA0190).
- Task 3: "new function" = body-hash-unmatched entry, not a semantic function. 1402 new bodies vs 68 net; 601 "other"
  not classified. Unresolved call slots not read.
