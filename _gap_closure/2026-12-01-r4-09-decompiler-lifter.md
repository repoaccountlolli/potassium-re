# R4-09: Decompiler.exe lifter pipeline, v14 failure, port disclosure

Date: 2026-12-01. Scope: static only. Tools: pefile 2024.8.26 + capstone 5.0.7. No REA. Nothing executed.

Target: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\bin\Decompiler.exe`, SHA-256 prefix `eb9cdc23`, 2,788,352 bytes, x64 PE, ImageBase `0x140000000`, EP `0x1E2570`.
Outer: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 bytes.

Scratch index (rebuildable): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r4-09\` (`index.pkl`, `qptr.pkl`, `strings.txt`, `outer_index.pkl`).

Method: `.pdata` gives 9,379 function bounds in Decompiler `.text`. Every function is disassembled with capstone. rip-relative xrefs and direct call edges are indexed. Strings are reached by `lea` or by qword pointers in `.rdata` (Rust `Location` and `fmt::Arguments` structs), so both were scanned.

---

## 0. Corrections to round-3 (R3-6)

| # | R3-6 claim | This session | Byte evidence |
|---|---|---|---|
| C1 | Version gate accepts v4..v15 `(v-4) <= 0xB` | **Accepts v4..v14.** v15 is rejected. The compare is `cmp al,0xB` with `jae` to the panic block. | `0x140035540: 8D 41 FC` (`lea eax,[rcx-4]`), `0x140035543: 3C 0B` (`cmp al,0xB`), `0x140035545: 0F 83 4D 01 00 00` (`jae 0x140035698`). Accept iff `((v-4)&0xFF) < 0x0B`, so 4..14. |
| C2 | v14 "passes gate, fails downstream" | v14 passes the gate. No v14-only rejection found at the chunk or constant layer (section 4). The failing VA is **not located**. | See section 4. |
| C3 | Port source "ephemeral" (brief premise) | **Refuted.** The Decompiler binds `127.0.0.1:56535` (`0xDCD7`) on every path. No port is discovered or printed. | Section 5. |

---

## 1. Entry, dispatch, and call chain (verified edges)

```
POST /decompile  (route registration in 0x1401BBE80, handler edge 0x1401BC160 -> 0x140008B30)
 0x1401BC160                    handler; calls 0x140008B30 (direct edge)
 0x140008B30                    decompile entry; r8b flag stored at [rbp+0x75] (0x140008B51)
   -> 0x14001F0B0               driver; "Decompilation failed" lea @0x14001F165 -> 0x1401FA1D0
      -> 0x140003D50            dispatcher; Result-niche test (0x140003D83..0x140003D92)
         -> 0x14003EBA0         deserializer entry (returns Result)
            -> 0x140035500      bytecode version gate
               -> 0x140118730  chunk parse (types version; v>=12 varint path)
                  -> 0x14011A820   function/proto parse (version passed on stack @0x1401191CC)
                     -> 0x1401170D0 -> 0x14003F400   constant table parse
         -> 0x140072E00         lifter entry (direct edge from 0x140003D50)
            -> 0x140062840      opcode lifter body
         -> 0x14007B570         lib driver ("Unknown Source of Error" lea @0x14007B949)
```

Route and bind (server setup `0x1401BBE80`):
- `/decompile` literal at `0x14021C320`, loaded by `lea` at `0x1401BC089` (length `r8d=0xA`).
- Handler closure vtable `lea` at `0x1401BC066` -> `0x14021D4C0`.
- `"127.0.0.1"` literal at `0x14021C330`, loaded by `lea` at `0x1401BC0D2` (length `r8d=9`).

---

## 2. Lifter pipeline: stage, VA, role

Stage is assigned from the owning source-file string of each `panic`/`assert` `Location` (section 6). Stage order follows the crate's pass structure as the source paths show it. **Per-function role within a stage is inferred from the file, not read per function.**

| # | Stage | Source file (Location) | Representative VAs | Role |
|---|---|---|---|---|
| 1 | HTTP route / bind | cpp-httplib (`httplib::Server`) | `0x1401BBE80`, `0x1401B77E0`, `0x1401BE4D0`, `0x1401B7940` | Register `POST /decompile`, bind `127.0.0.1:56535`, accept loop (`WSAAccept` IAT `0x1401F74D0`) |
| 2 | Entry | `luau-lifter\src\lib.rs` | `0x140008B30`, `0x14001F0B0`, `0x140003D50` | Flag byte, driver, dispatch |
| 3 | Header / version gate | `deserializer\bytecode.rs` | `0x140035500` (+ `0x140053D50` for the byte-0 error-message path) | Version byte; accept 4..14 |
| 4 | Chunk / types | `deserializer\chunk.rs` | `0x140118730` | Types-version byte must be `<=3` (`0x140118776: cmp r10b,3; ja 0x1401197E9`) |
| 5 | Function / proto | `deserializer\function.rs` | `0x14011A820`, `0x1401170D0` | Per-proto records |
| 6 | Constants | `deserializer\constant.rs` | `0x14003F400`, `0x140040C50`, `0x140116990`, `0x140117FA0` | Tag dispatch, tags `0x00..0x10` (section 4) |
| 7 | Lifter (bytecode -> IR) | `luau-lifter\src\lifter.rs` | `0x140062840` (body), `0x1400606F0`, `0x140072E00`, `0x140076100` | Opcode decode, `LOP_*` dispatch, `assert!(matches!(... LOP_FORGLOOP ...))` |
| 8 | CFG + SSA build | `cfg\src\ssa\construct.rs` | `0x140086830`, `0x14008EAB0`, `0x140154000` | SSA construction |
| 9 | SSA structuring | `cfg\src\ssa\structuring.rs` | `0x1400954C0`, `0x140095AE0`, `0x1400978C0` | Structure SSA regions |
| 10 | SSA inline / destruct | `cfg\src\ssa\inline.rs`, `cfg\src\ssa\destruct.rs` | `0x1400A29A0`, `0x1400AEEC0`, `0x1400B4920` (`cfg\src\function.rs`) | Inline SSA, destruct phis, `remove_node(fake_exit)` assert @`0x140208298` (fn `0x1400BE5E0`) |
| 11 | Restructure | `restructure\src\conditional.rs`, `jump.rs`, `loop.rs`, `loop_recovery.rs`, `goto_lowering.rs` | `0x1400C1AE0`, `0x1400C9940`, `0x1400CBAD0`, `0x14016C550`, `0x140177740` | Recover if/loop/goto |
| 12 | AST locals / globals | `ast\src\name_locals.rs`, `inline_locals.rs`, `local_declarations.rs`, `global.rs` | `0x14007E170`, `0x1400DAB40`, `0x1400E45D0`, `0x1400816E0` | Name, inline, and declare locals |
| 13 | Emit (Rust source) | `ast\src\formatter.rs` | `0x1401076C0`, `0x140107B80`, `0x14010C300` | Pretty-print the AST |

Parallelism: string `Rayon: detected unexpected panic; aborting` at `0x14020A6D0`. Per-function work is run on a rayon pool. Inferred from the string, not traced.

---

## 3. Error strings (VA, text, referencing site)

| VA | String | Reference | Owner |
|---|---|---|---|
| `0x1401FD3C8` | `Unsupported bytecode version: ` (panic piece, len `0x1E`) | `lea` `0x1400356AB` -> `0x1401FD3C8` | `0x140035500` (gate) |
| `0x14020FAFE` | `unsupported types version` | `lea` `0x1401197E9` | `0x140118730` (chunk) |
| `0x1401FA1D0` | `Decompilation failed` | `lea` `0x14001F165` | `0x14001F0B0` |
| `0x1401F798E` | `-- Decompilation failed: ` | no direct `lea`; reached via `fmt` struct | driver |
| `0x1401F7A90` | `-- Deserialization failed: ` | no direct `lea`; reached via `fmt` struct | driver |
| `0x1401F7AE8` | `failed to decompile: function too large to decompile (` | `lea` `0x14000605A` | `0x140005FC0` |
| `0x1402042F0` | `failed to decompile: ` | no direct `lea` | driver |
| `0x1402042D8` | `Unknown Source of Error` | `lea` `0x14007B949` | `0x14007B570` (lib driver) |
| `0x14020FB88` | LOP table, `LOP_NOP ... LOP__COUNT` (91 names incl. `_COUNT`) | data | lifter |

Other `panic`/`assert` strings in the lifter (no v14 relevance): `no entry found for key` with `luau-lifter\src\lib.rs` `Location`s at `0x1401FCE04`, `0x1401FD380`, `0x1401FDE1C`, `0x1401FE900`, `0x1401FF208`, `0x140203E68`, `0x14020C588`.

---

## 4. v14 failure trace

### 4.1 What a v14 input does, byte-cited

1. **Gate (0x140035500).** v14 is `0x0E`. `(0x0E-4)&0xFF = 0x0A < 0x0B`, so it takes the accept path. Accept is `jae` not taken at `0x140035545`. The success branch calls the chunk parser `0x140118730` at `0x140035553` with the version stored at `[rsp+0x20]` (`0x14003554B`).
2. **Types version (0x140118730).** For version `>= 4` (`0x140118760: cmp byte [rbp+0x240],4; jb 0x14011879F`), the types byte is read at `0x140118772` (`movzx r10d, byte [rdx]`). Types byte must be `<=3`: `0x140118776: cmp r10b,3; ja 0x1401197E9`. **Types byte > 3 would fail with `unsupported types version`.** A v14 sample's types byte is not known (section 4.3).
3. **Version >= 12 branch (0x140118CAB).** `0x140118CAB: cmp byte [rbp+0x240],0xB; 0x140118CB2: jbe 0x1401190B4`. Versions `<=11` take `0x1401190B4`. **Versions `>=12` (v14 included) take `0x140118CB8`.** Both branches read a varint (`movzx edx, byte [r12]`, `test dl,dl`, `js` for continuation).
   - `0x140118CBB: je 0x1401192A0` (no data).
   - `0x140118CC8: js 0x14011933A` (varint continuation error).
   - `0x140118CE3: jb 0x1401199FD` (length underflow; Rust overflow panic with a `Location` struct at `0x1401FD4B0`, not a string).
   - `0x140118D0C: call 0x1400783C0` reads a length into a `Result` at `[rbp+0xA8]`. `0x140118D18: cmp dword [rbp+0xA8],1; je 0x140119A33` (error).
4. **Constant tags (0x14003F400).** Tags `<=0xC` go through the main table. `0x14003F8FE: cmp r9,0xC; 0x14003F902: ja 0x14003FCB3`. Tags `0xD..0x10` are handled at `0x14003FCB3`: `cmp r9,0x10; ja 0x14003FD5A`. **Tags `>0x10` leave the parser at `0x14003FD5A`.** Unknown-tag panic site is `Location constant.rs` at `0x14004040C`.

### 4.2 Verdict

- **No v14-only rejection found** in the gate, chunk, or constant layers, provided the types byte is `<=3` and the constant tags are `<=0x10`.
- **The first v14-only divergence is the `>=12` varint path, `0x140118CB8`** (versus `0x1401190B4` for `<=11`). That is the only version-keyed branch in the chunk parser.
- **Failing VA: not located.** Static reading can't pin it without a v14 input. The v14 comment in the dump ("stopped understanding Luau bytecode v14") is therefore **not reproduced** at the gate, and the lifter (section 2, stages 7-13) is the remaining candidate.

### 4.3 Open items (not verified)

- v14 sample's types-version byte (is it `<=3`?).
- v14 sample's constant tags (any `>0x10`?).
- The function-parser `0x14011A820` reads the version from its stack argument. The offset was not read, so no further version-keyed branch there is confirmed.
- Lifter opcode validity check (`LOP__COUNT` bound) not located. A v14-only opcode would fail there, if it exists.

To close: feed one v14 chunk to the Decompiler under a debugger, breakpoint `0x140118CB8`, `0x14003FD5A`, `0x140062840`, and record the first one hit.

---

## 5. Port disclosure (byte-cited)

### 5.1 Decompiler side: fixed port, no disclosure

Bind chain:
1. `0x1401BC0D2 lea rdx,[rip+...]` -> `"127.0.0.1"`, `mov r8d,9`, then `call 0x1401BE3D0` (builds `std::string`).
2. `0x1401BC0F0 call 0x1401B77E0` (bind helper, arg `rdx=host`).
3. `0x1401B78D7 call 0x1401BE4D0` (socket create + bind), with `r9d=[rbx+0x398]`. This field is written once, in the ctor `0x1401B4020` at `0x1401B4219: mov [rdi+0x398],esi`.
4. In `0x1401BE4D0`, **every path reaches `0x1401BE559: mov edx, 0xDCD7`** (entry `0x1401BE4D0` at `0x1401BE51F/0x1401BE523/0x1401BE539`, all converge on `0x1401BE559`).
5. `0x1401BE562 call 0x1401AC0A0`: integer-to-decimal formatter (`mov r8d,edx; test edx,edx; neg; cmp r8d,0xA` at `0x1401AC0BD..0x1401AC0CE`). Output is the string `"56535"`.
6. `0x1401BE582 call [0x1401F74C0]` = **`getaddrinfo`** (IAT confirmed). Host = `rbx`, service = the `"56535"` string, hints at `[rbp-0x58]`.
7. `bind` IAT `0x1401F74F0` and `listen` IAT `0x1401F74D8` are both called from `0x1401BE4D0` (IAT xref).
8. `0x1401B790F: mov eax,0xDCD7` returns `56535` on success (`cmove` gives `-1` on failure). Caller `0x1401BBE80` checks `-1` at `0x1401BC0F5`, then calls the accept loop `0x1401B7940` at `0x1401BC113` (`WSAAccept` IAT `0x1401F74D0`).

**Result:** the listen port is `127.0.0.1:56535` (`0xDCD7`). Port 0 / ephemeral is not used. The `[rbp-0x54]` store of `r9d` at `0x1401BE551` is part of the hints struct and does not change the service string.

### 5.2 Decompiler stdio: no port text

- Only stderr is written. Writer `0x1401DC690` gets `GetStdHandle(-12)` via `mov ecx,0xFFFFFFF4` at `0x1401DC6D3`. `-12` is `STD_ERROR_HANDLE`.
- Callers of the writer: `0x1401CFDA4` (call at `0x1401CFE64`) and `0x1401DC560`. The string is a shared buffer (`[rip+0xC02BC]`). I did not read the buffer contents, so the banner text is not verified.
- Other console writers exist: `WriteConsoleW` in `0x14005BC80`, `NtWriteFile` in `0x140057F70`. Not traced.
- No `"listening"`, `"port"`, or `%d` format string tied to the bind path. The only int-to-string on the bind path is `0x1401BE562`.

### 5.3 Outer side

Child spawn is in `0x140B85C30` (size 18,029 bytes). `CreateProcessW` IAT `0x140EA1AC8`; call at **`0x140B89AEC`** (matches R3-6).

STARTUPINFOEXW at `[rbp+0x4F0]`:
- `0x140B89A96: mov dword [rbp+0x4F0],0x68` (`cb`).
- `0x140B89A28: mov dword [rbp+0x52C],0x100`. `dwFlags` at `+0x3C` = `0x100` = `STARTF_USESTDHANDLES`. Branch `0x140B89A74` ORs `0x20`.
- `0x140B89A40: mov [rbp+0x548],r14` = **hStdOutput** (`+0x58`).
- `0x140B89A47: mov [rbp+0x550],rbx` = hStdError (`+0x60`).
- `0x140B89A32..`: hStdInput `[rbp+0x540]` from `[rbp+0x4B0]`.
- `bInheritHandles` = dword `[rbp+0x3F8]` (`0x140B89AD5`). Command line `[rbp+0x4D8]`, app name `[rbp+0x5C8]`.

The `r14` source is path-dependent. Many writers exist in the function (`0x140B85D0D`, `0x140B85ECD`, `0x140B85F90`, `0x140B86623`, ... `0x140B89324`). Which one reaches `0x140B89A40` on the taken path is **not resolved**. `NtCreateNamedPipeFile` is imported, consistent with an anonymous pipe, not traced.

Outer `/decompile` client:
- Strings: `src\decompiler.rs` (`0x15B3AA4` area), `could not start `, `# is missing from the bin directory.`, `/decompiler: exited unexpectedly, restarting in `, `decompiler: restart failed: `, route `/decompile` at `0x15B3AD0`.
- `connect` IAT `0x140EA20F0`: one wrapper `0x140AE4D50` (14 instructions, takes sockaddr from its caller, sets no port). Its callers `0x140794F80`, `0x1407E3B70`, `0x140828140` contain **no `0xDCD7` / `0xD7DC` immediate**. Where the outer gets `56535` is **not located**.
- The string `"56535"` does not exist in `Potassium.exe` (0 hits). `127.0.0.1` occurs 9 times, including `127.0.0.1:8224` (MCP) and `127.0.0.1:0` in `net.rs`. Those are not the Decompiler port.

### 5.4 Answer to "how does outer learn the ephemeral port?"

It doesn't need to. The port is fixed at `127.0.0.1:56535` (byte-cited, 5.1). Stdout is not used for port disclosure (5.2). The outer's stdout pipe (STARTF_USESTDHANDLES, 5.3) has no port text on the Decompiler's side. **What the outer uses to build the client address is not located** (5.3), so the client side is an open item.

---

## 6. Supported Luau opcodes (lifter dispatch table)

Source: `LOP_*` names at `0x14020FB88`, 91 entries including `_COUNT`. Lifter asserts reference `OpCode::LOP_NOP`, `LOP_FORGLOOP`, and `LOP_NAMECALL` (VAs `0x140203...`).

Order as stored (opcode index = position): NOP BREAK LOADNIL LOADB LOADN LOADK MOVE GETGLOBAL SETGLOBAL GETUPVAL SETUPVAL CLOSEUPVALS GETIMPORT GETTABLE SETTABLE GETTABLEKS SETTABLEKS GETTABLEN SETTABLEN NEWCLOSURE NAMECALL CALL RETURN JUMP JUMPBACK JUMPIF JUMPIFNOT JUMPIFEQ JUMPIFLE JUMPIFLT JUMPIFNOTEQ JUMPIFNOTLE JUMPIFNOTLT ADD SUB MUL DIV MOD POW ADDK SUBK MULK DIVK MODK POWK AND OR ANDK ORK CONCAT NOT MINUS LENGTH NEWTABLE DUPTABLE SETLIST FORNPREP FORNLOOP FORGLOOP FORGPREP_INEXT FASTCALL3 FORGPREP_NEXT NATIVECALL GETVARARGS DUPCLOSURE PREPVARARGS LOADKX JUMPX FASTCALL COVERAGE CAPTURE SUBRK DIVRK FASTCALL1 FASTCALL2 FASTCALL2K FORGPREP JUMPXEQKNIL JUMPXEQKB JUMPXEQKN JUMPXEQKS IDIV IDIVK GETUDATAKS SETUDATAKS NAMECALLUDATA NEWCLASSMEMBER CALLFB CMPPROTO FASTPCALL _COUNT.

This is the set the lifter knows. Whether the opcode decoder rejects bytes `>=` `LOP__COUNT` was not verified (section 4.3).

---

## 7. Unknowns and next steps

1. **v14 failing VA.** Not located. Needs one v14 chunk and a debugger breakpoint list (section 4.3).
2. **Outer client port source.** Not located (section 5.3). Next: trace the `/decompile` request builder in `src\decompiler.rs` (strings at `0x15B3AA4`..`0x15B3B21`).
3. **Outer `r14` stdout handle.** Path-dependent writers; needs a path-sensitive pass or dynamic capture.
4. **Decompiler banner text.** Buffer `[rip+0xC02BC]` contents not read.
5. **Flags byte `0xCB`** (R3-6) and **`0x140035500` gate as the only version gate** were not re-checked here.
