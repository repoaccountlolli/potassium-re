# r3-12 Potassium deep reads (2026-12-01)

Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (prefix e3a33383 matches), 10,548,736 bytes, ImageBase `0x180000000`.
Tools: pefile 2024.8.26 + capstone 5.0.7. No REA, no execution. Function bounds from `.pdata` RUNTIME_FUNCTION (read in this session).
Raw disasm listings (full bodies, bytes column stripped): `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r3-12-potassium-deep-reads-disasm.md`.

Sections: 0 corrections to prior notes, 1 installers and state machine, 2 XOR-C4 tables, 3 import thunks at 0x1803D76A0, 4 getOpLength and encoder, 5 opcode-table size, 6 open items.

Decode rule used: XOR-C4 = byte-wise `^ 0xC4` (qword `^ 0xC4C4C4C4C4C4C4C4`). Verified: decoded pointers land in `.text` and decoded strings are ASCII (e.g. `0x180407790` slot 1 -> `SERVERGREET`).

---

## 0. Corrections to prior notes (byte-cited)

| Prior label | Verdict | Evidence |
|---|---|---|
| FUN_180343AE0 = "smtp_statemach_act" (Gap 6b, 0x5D8, 32 calls) | **CONFIRMED** libcurl SMTP state machine. Size 0x5D8 = pdata `[0x180343AE0,0x1803440B8)`. Exactly 32 `call` instructions. | 13-entry state-name table + reply/error strings (sec 1.1) |
| FUN_180342380 = "preresume installer" (Luau) | **REFUTED as Luau.** It is libcurl `smtp_connect`. It writes `+0x6F8 = &FUN_180343AE0` (the SMTP state machine) and `+0x700 = &FUN_180342B80` (SMTP end-of-response check). | strings `AUTH=`, `localhost`, `SERVERGREET`, `state change from %s to %s`; sec 1.2 |
| FUN_18034BB50 = "userthread installer" (Luau) | **REFUTED as Luau.** It is a libcurl SMB request-state handler. Its `+0x6B8` store is a value read from an out-parameter of call `0x1803255A0`, not a callback pointer. | strings `SMB upload needs to know the size up front`, `\\%s\%s%c%s`, `Invalid input packet`; sec 1.3 |
| `0x1803D76A0` = "encode call site, 337 bytes" | **REFUTED as encoder.** `0x1803D76A0..0x1803D77F1` (337 bytes) = 35 CRT import thunks + int3 padding + one unlabeled 113-byte helper. No `0xE3` and no string refs. | sec 3 |
| `getOpLength` at unpinned VA, table at `0x180159ED0` | **PINNED.** `getOpLength` = code at `0x180159ED0`. The table is NOT at that VA. Its data is at `0x180159F04` (dword targets) and `0x180159F0C` (byte index). | sec 4.1 |
| Encoder slot 1 `0x1802C9AC0`, perm `op*0xE3 mod 256` | **CONFIRMED.** vftable `0x18048E078` decodes slot0 `0x1802C9A90`, slot1 `0x1802C9AC0`. Loop body reads `imul ecx, r10d, 0xE3` and stores `cl`. | sec 4.2 |
| Prompt's "standard AUX table" (JUMPIF, JUMPIFNOT, CALL, RETURN, LOADK, JUMPX, CAPTURE, DUPCLOSURE, TABLESET, ...) | **NOT the binary's table.** Those ops return length 1 here. Binary len-2 set is in sec 4.3 and matches the local Luau reference exactly (31 of 31 for ops 7..91). | sec 4.3 |

---

## 1. Uncharacterized function bodies (Task 1)

### 1.1 FUN_180343AE0 (0x5D8 bytes) = libcurl `smtp_statemach_act`

Full disasm: appendix section A.

Entry: `rcx = P` (easy-handle-like), `rdx = C` (connection-like). `rbx = [P+0x18]` (call it D). `r14 = C+0x668`. Dispatch key: `[r14+0xd0]` (SMTP state, cases 1..12). Logged state name index: `[D+0x738]`.

Dispatch jump table: `0x180344088`, 12 signed dwords relative to image base, indexed `state-1`, guarded by `cmp eax,0xb; ja` (state 0 and >12 fall to the default at 0x180344005).

| state | case target | behaviour (from the case body) |
|---|---|---|
| 1 SERVERGREET | 0x180343C2F | 2xx: call 0x180343010 (`EHLO %s`). else error `Got unexpected smtp-server response: %d` |
| 2 EHLO | 0x180343C62 | call 0x1803437C0 (EHLO result handling, `HELO %s` fallback, `Remote access denied: %d`) |
| 3 HELO | 0x180343C77 | 2xx: continue. else error `Remote access denied: %d` |
| 4 STARTTLS | 0x180343CA5 | code 220 (0xDC) -> set state 5 path (`[rsi+0x738]=5`). Else `STARTTLS denied, code %d` |
| 5 UPGRADETLS | 0x180344005 | default path: state -> STOP, log `state change from %s to %s` |
| 6 AUTH | 0x180343D45 | call 0x180361560 (SASL dispatcher, contains `Unsupported SASL authentication mechanism`). code 0 -> `Authentication cancelled` |
| 7 COMMAND | 0x180343D9F | send path: call 0x18010CD70, then 0x18031A7F0 (`client_write(type=%x, len=%zu) -> %d`) |
| 8 MAIL | 0x180343E8D | 2xx: next. else `MAIL failed: %d` |
| 9 RCPT | 0x180343EB4 | 2xx: next RCPT or DATA. else `RCPT failed: %d` (last-error variant at 0x180343F29) |
| 10 DATA | 0x180343F71 | 354 (0x162) -> call 0x18032FBE0 + 0x180325680 (payload). else `DATA failed: %d` |
| 11 POSTDATA | 0x180343FBA | 250 (0xFA) -> done (ebp=0), else ebp=8 |
| 12 QUIT | 0x180344005 | same default path as state 5 |

Reply-code constants compared directly in the body: `0xDC`=220, `0x162`=354, `0xFA`=250, `0x229`=553, `1`, and the class test `(code-0xC8) < 0x64` = 2xx.

Logging: state changes go through `call 0x180319360` with `rdx = "state change from %s to %s"` (0x180407A18), and the names come from the table at `0x180407790` (sec 2.1). 0x180407790 is XOR-C4 encoded; its decoded entries are used as `%s` arguments.

Callee classification (32 call sites, 20 unique targets; sizes from pdata):

| callee | size | class | basis |
|---|---|---|---|
| 0x180318F90 (x9) | 0xDF | error/log helper (inferred: first arg = P, format string in rdx, code in r8d) | 9 sites each pass a format string in rdx |
| 0x180319360 (x3) | 0x62 | state-change logger | 3 sites pass `state change from %s to %s` |
| 0x180343010 (x2) | 0x4D | EHLO sender (`EHLO %s`) | string in body |
| 0x1803437C0 | 0x17D | EHLO-fail / HELO fallback (`HELO %s`, `Remote access denied`) | strings |
| 0x180343620 | 0x14B | RCPT sender (`RCPT TO:<%s@%s>`, `RCPT TO:<%s>`) | strings |
| 0x180343770 | 0x48 | state-change wrapper | string |
| 0x180342CB0 | 0xD2 | auth-mechanism selection (`No known authentication mechanisms supported`) | string |
| 0x180342D90 | 0xED | EHLO capability keyword parser (`EXPN`, ` SMTPUTF8`) | strings |
| 0x180361560 | 0x558 | SASL dispatcher (19 callees) | `Unsupported SASL authentication mechanism` |
| 0x180360C10 | 0x272 | response reader (11 callees) | `response reading failed (errno: %d)` |
| 0x1803610B0 | 0xE8 | response wait | `server response timeout` |
| 0x18031A7F0 | 0x8F | client write | `client_write(type=%x, len=%zu) -> %d` |
| 0x180313650 | 0x200 | connection shutdown | `shutdown start on%s connection` |
| 0x180360AB0, 0x180360E90, 0x180360BC0, 0x180310C40, 0x180312BC0, 0x18010CD70, 0x18032FBE0, 0x180325680 | various | unlabeled | no strings. Not classified |

### 1.2 FUN_180342380 (0x1F3 bytes) = libcurl `smtp_connect`

Full disasm: appendix section B. pdata `[0x180342380,0x180342573)`.

Writes into D = `[rcx+0x18]`:
- `+0x6A0 = 0x1D4C0` (120000, a millisecond timeout constant)
- `+0x6F8 = 0x180343AE0` (lea of FUN_180343AE0, the SMTP state machine)
- `+0x700 = 0x180342B80` (end-of-response checker, sec 1.4)
- `+0x710`: passed to init `0x180361BA0`. `+0x668` init: `0x180360B70`

Logic:
- Parses `AUTH=` options from the option string at `[D+0x208]`. Prefix check: 5 bytes via call `0x1803211D0` (rdx = `AUTH=`). Separators: `;` and `=`.
- Host-string default: `localhost` (0x1803FE190) is selected by `cmov` on the result of call `0x180362540`.
- Sets state `[D+0x738] = 1` (SERVERGREET) and logs `state change from %s to %s` via `0x180319360`.
- Then calls `0x180324980` (unlabeled), and `0x1803610B0` (response wait, `server response timeout`).

Conclusion: the `+0x6F8` label "preresume" is not supported. The bytes show a libcurl function pointer stored at that offset. Whether D is a Luau global_State is not established by any byte in this function. D carries SMTP state at `+0x738`.

### 1.3 FUN_18034BB50 = libcurl SMB request-state handler

Full disasm (first 1024 bytes): appendix section C. Pdata has a split: chunk `[0x18034BB50,0x18034BBC2)` (0x72 bytes) plus continuation `[0x18034BBC2,0x18034C4C6)`. Full body is about 2.4 KB. Only the first 1024 bytes were dumped, per task.

Writes into D = `[rsi+0x18]`:
- `+0x6A8 = 0` (cleared on the success path)
- `+0x6B0 = rdi` (a length computed from the URL path)
- `+0x6B8 = [rbp-0x80]` (out-parameter of call `0x1803255A0`)
- `+0x6C0 = 0`

Strings: `SMB upload needs to know the size up front`, `\\%s\%s%c%s` (path build), `Invalid input packet`, `?????`. Callees include `0x1803D76B8` (memcpy thunk, sec 3) and `0x18034C5A0`, `0x18034C640` (called with the state and the response buffer).

Conclusion: the `+0x6B8` "userthread callback" label is not supported. The store is a return value from SMB handling.

### 1.4 Adjacent SMTP/SMB functions reached from the XOR-C4 tables (sec 2)

- `0x180342B80` (0x99 bytes, 0 calls): checks 3 ASCII digits, then space, `-`, or length 5. Compares `[arg2+0x738]` against 2 and 7 (EHLO and COMMAND state indices). Writes `[out]=1` on the multi-line branch. This is the end-of-response checker stored at `D+0x700` by FUN_180342380.

---

## 2. XOR-C4 function-pointer tables (Task 2)

Four bases: `0x180407888`, `0x180407928`, `0x180409708`, `0x1804097A8`. Each 0xA0 bytes read as 20 qwords. Decoded = raw `^ 0xC4C4C4C4C4C4C4C4`.

### 2.1 Table `0x180407888` (T1)

| slot | decoded | target (classification) |
|---|---|---|
| 0 | 0x180342380 | smtp_connect (sec 1.2) |
| 1 | 0x180342670 | 0x3A bytes, 1 call, unlabeled |
| 2 | 0x1803426B0 | smtp_doing (`smtp_doing() -> %d, done=%d`) |
| 3 | 0x18033E9D0 | smtp auth (`AUTHENTICATE %s %s`; string found in a 0x200 fallback window, no pdata entry) |
| 4 | 0x18033E9D0 | same as slot 3 |
| 5, 6, 8..12, 19 | 0 | null |
| 7 | 0x180342580 | QUIT sender (`QUIT`) |
| 13 | 0x0001000000000019 | port-like constant 25 (low dword) |
| 14 | 0x0000044400010000 | scalar 0x444, unclassified |
| 15 | 0x180407740 | data pointer (.rdata), not code |
| 16 | 0x180342750 | smtp_setup_connection (`smtp_setup_connection() -> %d`) |
| 17 | 0x1803420D0 | 0x45 bytes, 1 call, unlabeled |
| 18 | 0x1803422A0 | smtp_done (`smtp_done(status=%d, premature=%d) -> %d`) |

Slot 13 and 14 are scalars, slot 15 is a data pointer, slots 16..18 are code. No string data in T1's own slots.

### 2.2 Table `0x180407928` (T2)

Slots 0..4 and 7 are identical to T1. Slot 13 = 0x00020000000001D1 -> port-like constant **465** (0x1D1). Slot 14 = scalar 0x445. Slots 15..18 decode to SMTP-protocol ASCII fragments: `STOP`, `SERVERGR`, `EET` + `EHLO`, `HELO`. Reading "same shape, different port" as an SMTPS-style duplicate is an inference, not a byte fact.

### 2.3 Table `0x180409708` (T3)

| slot | decoded | target |
|---|---|---|
| 0 | 0x18034BB50 | SMB request-state handler (sec 1.3) |
| 1, 2 | 0x18034C590 | 0x200 window, no pdata entry, unlabeled |
| 5 | 0x18034C520 | 0x6C bytes, 0 calls, unlabeled |
| 11 | 0x04000000000001BD | port-like constant **445** (0x1BD) |
| 14 | 0x18034B6F0 | SMB URL-path parse (`missing share in URL path for SMB`) |
| 15 | 0x18034BB30 | no pdata entry. Unclassified (the nearby SMB string is in FUN_18034BB50's continuation, so do not attribute it here) |
| 18 | 0x18034B830 | 0x24 bytes, 0 calls, unlabeled |
| 19 | 0x18034B960 | 0x1C4 bytes, 6 calls, unlabeled |
| 3, 4, 6..10 | 0 | null |

Slot 12 = 0x0000000004000000 (flag-like, unclassified). Slot 13 = 0x180409814 (data pointer, .rdata).

### 2.4 Table `0x1804097A8` (T4)

Slots 0..10 identical to T3 (duplicate, 0xA0 apart). Slot 11 = 0x08000000000001BD (port 445, high dword differs from T3). Slot 12 = 0x0000000104000000. Slot 13 decodes to `smb` NUL `smbs` (protocol-name ASCII). Slots 15..19 decode to SMB ASCII fragments: `NT LM 0.12`, `M 0.12`, `curl`, `Windows`, `%s%c%s%c`. The 0xA0 window overlaps the SMB string pool, so these slots are data, not handlers.

### 2.5 Shape verdict

- Not a vtable. There is no per-object class dispatch. Rows are protocol descriptors with duplicated fn pointers.
- Not a plain dispatch table. Slots mix function pointers, port constants, flag words, data pointers and encoded ASCII.
- Struct array of per-protocol handler descriptors, mostly SMTP (T1/T2) and SMB (T3/T4). Record size is NOT established. The 0xA0 read window crosses into neighbouring string data at slot 13+, so the 0xA0 stride is the read window, not a verified record size.
- Consumer NOT located. Scans: 0 rip-relative code refs to any of the four bases (full `.text` scan). 0 plain qword refs and 0 RVA32 refs to any base in the whole file. Consumer is reached through indirection. Not verified.

---

## 3. Encode call site `0x1803D76A0` (337 bytes) = CRT import thunks

Full disasm: appendix section D.

- `0x1803D76A0..0x1803D776F`: 35 `jmp qword ptr [rip+disp]` thunks, 6 bytes each.
- `0x1803D7772..0x1803D777F`: int3 padding.
- `0x1803D7780..0x1803D77F0`: unlabeled helper (113 bytes). Calls `0x180374450`, `0x1803776D0`, `0x180370E70`, `0x180370EC0`, `0x180373770` (one call each). No strings, no `0xE3`. Not the encoder.

Thunk-to-import resolution (slot value is XOR-C4 encoded RVA of an IMAGE_IMPORT_BY_NAME in `.rdata`, names decode as ASCII):

`_purecall`, `__std_type_info_name`, `_CxxThrowException`, `memcmp`, `memcpy` (0x1803D76B8), `memmove`, `memset`, `__RTDynamicCast`, `strrchr`, `memchr`, `wcschr`, `__current_exception`, `__current_exception_context`, `__std_type_info_destroy_list`, `calloc`, `free`, `malloc`, `realloc`, `terminate`, `strncmp`, `strcmp`, `log`, `pow`, `_callnewh`, `_seh_filter_dll`, `_configure_narrow_argv`, `_initialize_narrow_environment`, `_initialize_onexit_table`, `_register_onexit_function`, `_execute_onexit_table`, `_crt_atexit`, `_cexit`, `_initterm`, `_initterm_e`, `_strdup`.

Callers of the memcpy thunk `0x1803D76B8`: `0x18034BCC4` and `0x18034C1BB` (SMB handler). This is the only verified use.

---

## 4. getOpLength and the encoder (Task 3)

### 4.1 getOpLength = `0x180159ED0` (code)

Full listing: appendix section E.

```
add ecx,-7 ; cmp ecx,0x57 ; ja  0x180159EFC     ; op outside 7..0x5E -> return 1
movsxd rax,ecx
lea rdx,[rip-...]          ; rdx = 0x180000000 (image base)
movzx eax, byte [rdx+rax+0x159F0C]   ; v = table[op-7]  (table VA 0x180159F0C, 88 bytes)
mov ecx, dword [rdx+rax*4+0x159F04] ; target offset
add rcx,rdx ; jmp rcx
0x180159EF6: mov eax,2 ; ret       (dword[0] -> v=0)
0x180159EFC: mov eax,1 ; ret       (dword[1] -> v=1)
```

Verified in-process by decoding: `dword[0]` -> `0x180159EF6`, `dword[1]` -> `0x180159EFC`.

Byte table values at `0x180159F0C`, index = op-7 (88 entries): only 0 and 1 appear.

### 4.2 Encoder loop = `0x1802C9AC0` (RobloxEncoder vftable slot 1)

`0x18048E078` (XOR-C4 vftable) decodes slot0 `0x1802C9A90`, slot1 `0x1802C9AC0`. Full listing: appendix section F.

```
r9 = 0                                  ; word index i
loop:
  r10d = byte [rbx + r9*4]              ; op = LOW BYTE of word i (stride 4 = Luau instruction word)
  ecx  = op
  call getOpLength(ecx)                 ; eax = 1 or 2 (in words)
  ecx  = op * 0xE3                      ; imul ecx, r10d, 0xE3
  byte [rbx + r11*4] = cl               ; store (op*0xE3) mod 256 into the word's low byte
  r9  += eax
  while (r9 < r8)
```

- The permutation is `op' = (op * 0xE3) mod 256`. Inverse of 0xE3 mod 256 is 0xCB (203). This is arithmetic, not a read; it matches the prior note's inverse value only by computation.
- Stride is 4 bytes (Luau instruction word). Op = byte 0 of each word.
- Args: `rdx` = buffer, `r8` = length in 4-byte words (checked `test r8,r8` on entry). Counting in words, not bytes.

### 4.3 Length-2 opcode set (Potassium helper, decimal)

Potassium returns 2 for ops: **7, 8, 12, 15, 16, 20, 27, 28, 29, 30, 31, 32, 53, 55, 58, 60, 66, 74, 75, 77, 78, 79, 80, 83, 84, 85, 86, 87, 88, 90, 91, 93, 94**. Count 33. All other ops return 1.

Comparison with the local Luau reference in `C:\Users\dasti\Desktop\CorvusExec\refs\luau-master\Common\include\Luau\BytecodeUtils.h` (`getOpLength`) and `Bytecode.h` (`enum LuauOpcode`, 94 entries, index 93 = `LOP__COUNT`). Reference version is not pinned to Potassium's build.

- Reference len-2 set: 31 entries. Exactly matches Potassium's set for ops 7..91 (31 of 31).
- Potassium additionally returns 2 for **93** (`LOP__COUNT` in the reference) and **94** (beyond the reference enum). Not explained by the reference.

Names (reference enum, by index; script-verified): 7 GETGLOBAL, 8 SETGLOBAL, 12 GETIMPORT, 15 GETTABLEKS, 16 SETTABLEKS, 20 NAMECALL, 27 JUMPIFEQ, 28 JUMPIFLE, 29 JUMPIFLT, 30 JUMPIFNOTEQ, 31 JUMPIFNOTLE, 32 JUMPIFNOTLT, 53 NEWTABLE, 55 SETLIST, 58 FORGLOOP, 60 FASTCALL3, 66 LOADKX, 74 FASTCALL2, 75 FASTCALL2K, 77 JUMPXEQKNIL, 78 JUMPXEQKB, 79 JUMPXEQKN, 80 JUMPXEQKS, 83 GETUDATAKS, 84 SETUDATAKS, 85 NAMECALLUDATA, 86 NEWCLASSMEMBER, 87 CALLFB, 88 CMPPROTO, 90 NEWCLASS, 91 CONSTRUCT.

Script-verified len-1 (not in Potassium's list): JUMPIF (25), JUMPIFNOT (26), CALL (21), RETURN (22), LOADK (5), JUMPX (67), CAPTURE (70), DUPCLOSURE (64), SETTABLE (14), GETTABLE (13), NEWCLOSURE (19). The prompt's "AUX" list is wrong for this binary on those ops. `TABLESET` does not exist in the reference enum. LOADKX (66) is len-2 in both.

---

## 5. Opcode-table size

- Helper has an explicit table for ops **7..94** (88 entries, `add ecx,-7; cmp ecx,0x57` range check). Every op outside that range, including 0..6, returns 1.
- Reference Luau enum: 93 real opcodes (0..92) with `LOP__COUNT = 93`.
- Potassium VM dispatch count is NOT established here (not read: the VM dispatch table was out of scope for this pass). Do not treat 95 as the supported opcode count.

---

## 6. Open items (not verified)

1. Consumer of XOR-C4 tables T1..T4: not located (sec 2.5).
2. Record size of the handler descriptors: not established (0xA0 read window crosses data).
3. Slot names for T1 slot 1 (0x180342670), slot 17 (0x1803420D0), T3 slots 1/2/5/15/18/19 (0x18034C590, 0x18034C520, 0x18034B830, 0x18034B960, 0x18034BB30): unlabeled.
4. D = `[param+0x18]`: identity as Luau global_State (prior note) is NOT established by any byte in these functions.
5. Potassium opcode 93 and 94 length-2 entries: unexplained versus the local reference. Needs the Potassium VM dispatch table to settle.
6. Reference Luau version vs Potassium build: not pinned.
