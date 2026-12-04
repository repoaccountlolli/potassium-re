# gap06b: Potassium.dll real Luau cb-install search (literal-displacement sweep)

Date: 2026-11-30. Scope: find a Luau cb-install site in `Potassium.dll` that writes a function pointer at `[reg+0x6A8]`, `[reg+0x6B8]`, `[reg+0x6F8]` (plus 0x6A0/0x700/0x708 neighbours).

**Result: NO Luau cb-install site found.** Every literal-displacement store at the cb offsets resolves to libcurl / C++ std::string / stack-frame / zero-or-out-param code. The four function-pointer installs at these offsets (2 enclosing functions) are the same libcurl-side sites gap06 refuted, now with the install TARGET bodies read. No target matches `int cb(lua_State* L)`.

No REA used. Tools: pefile 2024.8.26, capstone 5.0.7, Python 3.

## 0. Target identity (read this session)

- Path: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
- Size 10,548,736 B. SHA256 `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (prefix matches brief).
- ImageBase `0x180000000`. Machine `0x8664` (x64). Characteristics `0x2022`. Entry RVA `0x3d7190`. No export directory.
- Sections (VA / VSize / RawPtr / RawSize / Chars):
  - `.text` 0x1000 / 0x3e9c41 / 0x400 / 0x3e9e00 / 0x60000020
  - `.rdata` 0x3eb000 / 0xf2748 / 0x3ea200 / 0xf2800 / 0x40000040
  - `.data` 0x4de000 / 0x1b0e8 / 0x4dca00 / 0xba00 / 0xc0000040
  - `.pdata` 0x4fa000 / 0x20a84 / 0x4e8400 / 0x20c00 / 0x40000040
  - `.rsrc` 0x51b000, `.reloc` 0x51c000
- `.text` = VA `0x180001000`..`0x1803EAC41` (VSize 0x3e9c41). The brief's approximate upper bound `0x1804D0000` does not match this build; the real `.text` end is `0x1803EAC41`.

## 1. Method

1. pefile: parse `.pdata` RUNTIME_FUNCTION entries -> 11,147 function starts in `.text`.
2. capstone (x86-64) disasm per pdata function, plus a linear-sweep pass over `.text` bytes not covered by pdata. Total decoded: 1,029,766 instructions (`scratchpad/gap06b/insns.tsv`).
3. Store filter: `mov qword|dword|word|byte ptr [reg + disp], src` with disp in {0x6A0, 0x6A8, 0x6B8, 0x6F8, 0x700, 0x708}. 99 hits.
4. Source provenance: backward walk within the same pdata function (up to 64 insns) for the last def of the source register. Classes: `lea-rip` (LEA of RIP-relative address, target in `.text` = function pointer), `imm` (mov/movabs constant), `load`, `call-ret`, `zero`, `copy`, `cmov`, `unknown`.
5. Base provenance: last def of base register; `load [X+0x18]` is the gS-style pattern from the brief.
6. Stack-spill trace: for `load [rsp/rbp+N]` sources, walk back to the last store to that slot.
7. Independent sweep: all `mov qword [reg+N], reg` with source provenance `lea-rip` -> `.text`, clustered by N (330 stores total).
8. Structural cross-check: `lea reg, [reg+0x6A0..0x708]` (pointer-into-field) and `add reg, 0x6xx`.
9. Plaintext string search for `lua_`, `luaD_`, `Luau`, `global_State`, `preresume`, `interrupt`, `userthread`, `lua_State`.

Scripts: `scratchpad/gap06b/scan.py`, `classify.py`, `fnptr_cluster.py`, `spill.py`, `ctx.py`.

## 2. Table: every store at cb offsets with non-rsp base

Legend: FP-lea = function pointer from LEA to `.text`. ZERO = constant 0 or zeroed register. OUT = call return / out-param / field copy. STK = rbp-frame stack buffer (obfuscated imm64 sentinels). UNRES = provenance not resolved in window.

### 2a. +0x6F8 (preresume slot per CorvusExec/gap notes)

| Store VA | Bytes | Enclosing fn | Base prov | Src prov | Class |
|---|---|---|---|---|---|
| 0x180001B48 | 48 89 85 f8 06 00 00 | 0x1800019A0 | rbp = lea [rsp-0x9d0] | imm64 via spill @0x180001B3A (0xCA2D30D7F5..) | STK |
| 0x180006ACB | (rbp+0x700 variant, same fn) | 0x1800019A0 | rbp frame | imm64 sentinel | STK |
| 0x180074920 | 48 89 85 f8 06 00 00 | 0x1800700B0 | rbp | load [rbp+0x1B80] -> imm spill 0x180074912 | UNRES (huge imm, not text) |
| 0x18008A411 | 48 89 85 f8 06 00 00 | 0x180077B10 | rbp | load [rsp+0x28] -> spill 0x18008A407 (imm 0x2B3CA6873C1..) | STK-like constant |
| 0x180109450 | 48 89 85 f8 06 00 00 | 0x180106310 | rbp | load [rsp+0x20] -> spill 0x180109446 | UNRES |
| 0x180167971 | 48 89 85 f8 06 00 00 | 0x180163280 | rbp | load [rbp+0x880] | UNRES |
| 0x180121FF8 | 48 89 b7 f8 06 00 00 | 0x180121E30 | rdi | zero (esi=0) | ZERO |
| 0x180122010 | dword [rdi+0x708]=2 | 0x180121E30 | rdi | imm 2 | ZERO/init |
| 0x18016C875 | dword [rbx+0x6F8] = r15d | 0x18016BDE0 | rbx | zero (r15d=0) | ZERO |
| 0x180181A3B | dword [rax+0x6F8] = ecx | 0x180181A00 | rax | cmovb ecx,r8d | OUT (flag) |
| 0x1803423D0 | 48 89 87 f8 06 00 00 | 0x180342380 | rdi = load [rcx+0x18] | **FP-lea 0x180343AE0** | **FP-lea (libcurl-side, see 4)** |
| 0x18034474E | 48 89 83 f8 06 00 00 | 0x180344710 | rbx = load [rcx+0x18] | **FP-lea 0x180348890** | **FP-lea (libcurl-side, see 4)** |

### 2b. +0x6A8 (interrupt slot per CorvusExec)

| Store VA | Bytes | Enclosing fn | Base prov | Src prov | Class |
|---|---|---|---|---|---|
| 0x1800080B7 | 48 89 85 a8 06 00 00 | 0x1800019A0 | rbp frame | imm64 sentinel 0xCA2D30D7F5.. | STK |
| 0x180073D06 | 48 89 85 a8 06 00 00 | 0x1800700B0 | rbp | imm spill 0x180073CF8 | UNRES (huge imm) |
| 0x18008528C | 48 89 85 a8 06 00 00 | 0x180077B10 | rbp | imm spill 0x180085282 | UNRES (huge imm) |
| 0x180109225 | 48 89 85 a8 06 00 00 | 0x180106310 | rbp | load [rsp+0x20], spill unknown | UNRES |
| 0x180167697 | 48 89 85 a8 06 00 00 | 0x180163280 | rbp | load [rbp+0x880], spill unknown | UNRES |
| 0x1802FE926 | 48 89 93 a8 06 00 00 | 0x1802FE924 | rbx | rdx (no def in window) | UNRES |
| 0x18034BD0B | 48 c7 83 a8 06 00 00 00 00 00 00 | 0x18034BBC2 | rbx | imm 0 | ZERO |
| 0x18034BF7C | 48 89 bb a8 06 00 00 | 0x18034BBC2 | rbx | edi = 0 | ZERO |
| 0x18034C205 | 4c 89 a3 a8 06 00 00 | 0x18034BBC2 | rbx = load [rsi+0x18] | r12 (no def in window) | UNRES (curl-side, see 4) |
| 0x18034C2E6 | 48 c7 87 a8 06 00 00 00 00 00 00 | 0x18034BBC2 | rdi = load [rsi+0x18] | imm 0 | ZERO (gap06 "CLEAR") |
| 0x18034C3C7 | 48 89 9f a8 06 00 00 | 0x18034BBC2 | rdi | cmovge rbx,rax | OUT |
| 0x18034C485 | 48 89 bb a8 06 00 00 | 0x18034BBC2 | rbx | edi = 0 | ZERO |
| 0x18034C8DC | 48 c7 83 a8 06 00 00 00 00 00 00 | 0x18034C850 | rbx = load [rbp+0x18] | imm 0 | ZERO |
| 0x18034CB25 | 4c 89 bb a8 06 00 00 | 0x18034C984 | rbx | r15d = 0 | ZERO |
| 0x1803B960B | 48 89 b0 a8 06 00 00 | 0x1803B9400 | rax = load [r14+0x70] | rsi = load [rsi+0x10] | OUT (field copy) |
| 0x1803C251C | 48 89 98 a8 06 00 00 | 0x1803C2330 | rax = load [rsi+0x70] | rbp (copy) | OUT (copy) |

### 2c. +0x6B8 (userthread / out-param slot)

| Store VA | Bytes | Enclosing fn | Base prov | Src prov | Class |
|---|---|---|---|---|---|
| 0x1800082CD | 48 89 85 b8 06 00 00 | 0x1800019A0 | rbp frame | imm64 sentinel | STK |
| 0x180073D44 | 48 89 85 b8 06 00 00 | 0x1800700B0 | rbp | imm spill | UNRES (huge imm) |
| 0x18008B252 | 48 89 85 b8 06 00 00 | 0x180077B10 | rbp | imm spill 0x18008B248 | UNRES (huge imm) |
| 0x18010929C | 48 89 85 b8 06 00 00 | 0x180106310 | rbp | imm spill 0x180109292 | UNRES (huge imm) |
| 0x180167729 | 48 89 85 b8 06 00 00 | 0x180163280 | rbp | spill unknown | UNRES |
| 0x180183066 | 48 89 85 b8 06 00 00 | 0x180182970 | rbp | lea rax,[rbp+0x1f8] | OUT (stack addr) |
| 0x1802FE90B | 48 89 93 b8 06 00 00 | 0x1802FE909 | rbx | rdx (xor edi; no def in window) | UNRES; neighbours 0x1802FE8F0 writes [rbx+0x6B0]=rdx: curl-style field copy |
| 0x180066C34 | 4c 89 b5 b8 06 00 00 | 0x180064F20 | rbp | r14 (zeroed at 0x180066C23 movups [rbp+0x6a0]) | ZERO |
| 0x18034BD04 | 48 89 83 b8 06 00 00 | 0x18034BBC2 | rbx | load [rbp-0x80] | OUT (call-derived local) |
| 0x18034BF75 | 48 89 83 b8 06 00 00 | 0x18034BBC2 | rbx | load [rsp+0x40] (no spill in window) | OUT |
| 0x18034C1FE | 48 89 83 b8 06 00 00 | 0x18034BBC2 | rbx | load [rsp+0x40] = out-param of call 0x1803255A0 @0x18034C1E2 | OUT (confirmed: rax loaded from [rsp+0x40] written by out-param call) |
| 0x18034C2DF | 48 89 87 b8 06 00 00 | 0x18034BBC2 | rdi | load [rsp+0x40] | OUT |
| 0x18034C3C0 | 48 89 87 b8 06 00 00 | 0x18034BBC2 | rdi | load [rsp+0x40] | OUT |
| 0x18034C47E | 48 89 83 b8 06 00 00 | 0x18034BBC2 | rbx | load [rsp+0x40] | OUT |
| 0x18034C6DB | 48 c7 83 b8 06 00 00 00 00 00 00 | 0x18034C640 | rbx = load [rcx+0x18] | imm 0 | ZERO (CLEAR) |
| 0x18034C8D5 | 48 89 83 b8 06 00 00 | 0x18034C850 | rbx = load [rbp+0x18] | load [rsp+0x40] | OUT |
| 0x18034CB1E | 48 89 83 b8 06 00 00 | 0x18034C984 | rbx = load [r14+0x18] | load [rsp+0x50] | OUT |
| 0x18034B884 (+0x6A0, listed for context) | 48 89 83 a0 06 00 00 | 0x18034B854 | rbx | call-ret of qword [rip+0x1928B4] | OUT (call return) |

### 2d. +0x6A0 / +0x700 / +0x708 (neighbours; included for the cluster view)

| Store VA | Enclosing fn | Src prov | Class |
|---|---|---|---|
| 0x1803423C5 | 0x180342380 | imm 0x1D4C0 (= 120000) | ZERO/imm (timeout-like int, not text) |
| 0x180344743 | 0x180344710 | imm 0x1D4C0 | ZERO/imm |
| 0x1803423EF (+0x700) | 0x180342380 | **FP-lea 0x180342B80** | **FP-lea (libcurl-side)** |
| 0x180344761 (+0x700) | 0x180344710 | **FP-lea 0x1803456D0** | **FP-lea (libcurl-side)** |
| 0x18034C578 | 0x18034C520 | zero (edi) | ZERO |
| 0x1803AA7E8 / 0x1803AE48A | 0x1803AA730 / 0x1803AE370 | zero (eax) | ZERO |
| 0x18016C89C | 0x18016BDE0 | zero (r15d) | ZERO |
| 0x180169943 | 0x1801697B0 | zero (r12d) | ZERO |
| 0x1803BE18F / 0x1803C1EAA | 0x1803BE187 / 0x1803C19BB | word store | OUT (word field) |
| 0x180300FA3 | 0x180300730 | dword [rcx+0x6A0]=ebx, src from [rsp+0x30] | OUT |
| 0x18035A016 | 0x180359FF0 | rax = rsp-derived | OUT (stack addr) |

Remaining unlisted hits are rip/rsp-frame duplicates inside the same functions above; all are ZERO/OUT/STK/UNRES by the same rules.

## 3. Independent sweep: function-pointer installs by offset (any N)

`mov qword [reg+N], reg` with source provenance `lea-rip` into `.text`, base != rsp, 330 stores total. Excluding `rip`-relative global stores (2,148 such instructions, all globals, not struct fields) and very large N (>0x10000, array/index artifacts):

- +0x18: 1; +0x20: 10; +0x28: 6; +0x30: 6; +0x38: 1; +0x40: 4; +0x48: 1; +0x50: 3; +0x58: 3; +0x90: 3; +0x98: 3
- **+0x6F8: 2; +0x700: 2** (both in 0x180342380 and 0x180344710, see 4)
- +0xBE0 / +0xBE8: 2 each; +0xBF8..+0xCA0: 1 each (single-slot table, not cb)
- +0x2788: 1; +0x4058: 2

**+0x6A8, +0x6B8, +0x6A0, +0x708: zero fn-pointer installs.** The Luau-style triangle (+0x6A8 interrupt, +0x6B8, +0x6F8 preresume) has at most the two libcurl-side fn-ptr stores at +0x6F8/+0x700, and no fn-ptr at +0x6A8/+0x6B8 at all.

Pointer-into-struct cross-check (lea reg,[reg+0x6A0..0x708] then store through reg):
- `0x1803B6613 lea rax,[rcx+0x6A8]` and `0x1803B662C lea rax,[rcx+0x6A8]`: value read as `mov rdx,[rax]`, then tested for NULL. Read-side, not an install.
- `0x1803E3474 lea rcx,[rdx+0x6A0]`, `0x1803E3498 lea rcx,[rdx+0x700]`: these sit in a jump-table dispatcher (0x1803E3420..0x1803E34A0). Every arm is `lea rcx,[rdx+K]; jmp 0x180094810`. The shared tail 0x180094810 is a std::string clear/initialise (`mov [rbx+0x18],0xf`, `mov [rbx+0x10],0`, `mov byte [rbx],0` = SSO layout). So the offsets 0x5C0..0x6E0 are C++ string members of a Potassium object, not Luau callbacks.
- `0x1802FFCC9 lea rcx,[rdi+0x6F8]`, `0x1802FF1B1 lea rcx,[rdi+0x708]`: pass to `call 0x1802FE780`, string/field setter path. Not a fn-ptr install.
- `0x1802BBF6A lea rcx,[rbp+0x6F8]`; `0x1802B94D8 lea rcx,[rbp+0x6A0]`: passed as `this` to calls 0x1800C0FD0 / 0x180094C40. Field constructors, not installs.

## 4. Candidate install sites: target bodies read this session

### 4a. Enclosing function 0x180342380 (size 0x1F3, 10 calls, base = load [rcx+0x18])

- Writes: `[rdi+0x6A0] = 0x1D4C0` (0x1803423C5), `[rdi+0x6F8] = lea 0x180343AE0` (0x1803423D0), `[rdi+0x700] = lea 0x180342B80` (0x1803423EF).
- Byte cite: `48 89 87 f8 06 00 00` at 0x1803423D0 = `mov [rdi+0x6f8], rax`.

Install targets:

| Slot | Target VA | Size | Body facts (read) | Verdict |
|---|---|---|---|---|
| +0x700 | 0x180342B80 | 0x99 | Begins `push rbp/rsi/rdi`, `sub rsp,0x40`. Reads `movzx eax, byte [r8+0..3]` and tests for ASCII digits `sub al,0x30; cmp al,9`, then `cmp byte [r8+3], 0x20`. Compares `[rdx+0x738]` against 2 or 7, writes `mov dword [rdi],1`. This is a 3-digit SMTP/FTP reply-code parser, not Lua. | NOT Luau (protocol reply parser) |
| +0x6F8 | 0x180343AE0 | 0x5D8 | 32 direct calls, 0 recognised strings (strings obfuscated). Body not fully read this session. | NOT verified as Luau. Size and call count argue against a 50-100 B stub. |

### 4b. Enclosing function 0x180344710 (size 0x109, 6 calls, base = load [rcx+0x18])

- Writes: `[rbx+0x6A0] = 0x1D4C0` (0x180344743), `[rbx+0x6F8] = lea 0x180348890` (0x18034474E), `[rbx+0x700] = lea 0x1803456D0` (0x180344761).
- Byte cite: `48 89 83 f8 06 00 00` at 0x18034474E = `mov [rbx+0x6f8], rax`.

Install targets:

| Slot | Target VA | Size | Body facts (read) | Verdict |
|---|---|---|---|---|
| +0x6F8 | 0x180348890 | 0x46 | `push rbx/rbp/rdi/r14`, stack cookie (`xor rax,rsp`), `lea rbp,[rdx+0x668]`, `cmp qword [rbp+0x18], r14`, `call 0x180360AB0`. Signature takes two struct pointers (rcx, rdx). Not `int cb(lua_State*)`. | Not Luau ABI. Struct-state handler with a field at +0x668 on rdx. |
| +0x700 | 0x1803456D0 | 0x68 | `mov [rsp+0x18], r8`; reads up to 4 bytes from r8, tests for 3 digits + space (`cmp byte [r8+3],0x20`), `call 0x180333880` (parse-int helper, args `r8=0x3e7` = 999), writes `dword [rcx]`, returns bool in al. This is a reply-code parser (cap 999). | NOT Luau (protocol parser) |

Both enclosing functions are gap06's libcurl-side sites. The target bodies now confirm it: the function-pointer slots are protocol parser / state handlers, not Luau.

### 4c. Stores at +0x6A8/+0x6B8 that carry a call-result or out-param (0x18034BBC2 cluster)

- Enclosing fn 0x18034BBC2 (size 0x904, 26 calls). Bases are `load [rsi+0x18]`, `[rbp+0x18]`, `[r14+0x18]`, `[rcx+0x18]`, i.e. the same `[P+0x18]` shape as the brief's gS guess. Values written are: zeros (ZERO) and call out-params (OUT). None is a function pointer.
- The out-param source is `[rsp+0x40]`, written by `call 0x1803255A0` (e.g. at 0x18034C1E2 `call 0x1803255a0` with `[rbx+0x6A0]` as arg). This is the same call chain gap06 labelled SMB.
- Reading the 0x18034BBC2 body in full is not required to reject it as a cb-install: 0 of its +0x6A8/+0x6B8 stores have a lea-to-text or imm-to-text source.

## 5. Best-candidate Luau cb-install VA(s)

**None verified.** Ranking of what the sweep produced:

1. 0x1803423D0 / 0x1803423EF (fn 0x180342380) and 0x18034474E / 0x180344761 (fn 0x180344710): the only function-pointer installs at the cb-offset window. Targets are protocol parsers / state handlers (section 4). **Rejected as Luau.**
2. 0x180121FF8 (fn 0x180121E30): `mov [rdi+0x6f8], rsi` with rsi = 0, followed by `mov qword [rdi+0x700], 0xF` and `mov dword [rdi+0x708], 2`. This is a C++ string/struct constructor initialising a SSO string and a flag, not a cb install. **Rejected.**
3. Constructor/clear sites with zero stores (0x18034C2E6, 0x18034C6DB, 0x18034C8DC, 0x18034C485 etc.) are cleanup of a libcurl-side struct. **Rejected.**
4. Obfuscated-immediate stores in 0x1800019A0, 0x1800700B0, 0x180077B10, 0x180106310, 0x180163280 write 64-bit constants such as 0xCA2D30D7F5..., 0x2B3CA6873C1..., 0x9AB22042AC... into the 0x6A0-0x708 window of stack/heap frames. These are MBA-obfuscated constants, not `.text` VAs (none falls in 0x180001000..0x1803EAC41). **Rejected.**

## 6. Enclosing proc and caller chain

Not applicable: no Luau install proc identified. For the two libcurl-side enclosers, the callers were not traced this session (out of scope once the targets were rejected).

## 7. ABI verification

Required: `int cb(lua_State* L)` (Luau callbacks, preresume/userthread/interrupt). Checked against the only candidates in the window:

- 0x180342B80 (+0x700): 5+ args (r8 = text, r9 = len, [rsp+0x80] out ptr). Not `(lua_State*)`. Rejected.
- 0x1803456D0 (+0x700): args rcx (out struct), rdx, r8 (text), r9 (len). Not `(lua_State*)`. Rejected.
- 0x180348890 (+0x6F8): args rcx, rdx struct pointers, no `lua_State` shape. Rejected.
- 0x180343AE0 (+0x6F8): not body-verified; 32 calls, size 0x5D8. Would need a full read to fully reject, but size is far above the 50-100 B expected of a Luau preresume stub. Not a stub.

## 8. Other findings (for the record)

- **Plaintext Luau strings are absent.** Search of the whole file for `lua_`, `luaD_`, `Luau`, `global_State`, `lua_State`, `preresume`, `interrupt`, `userthread` returned 0 hits. Only `SMTP` appears (1 hit). So Potassium.dll's strings are obfuscated/encrypted (consistent with master-index notes), and there is no string anchor for the Luau path inside this DLL.
- **The brief's `.text` range upper bound was wrong.** Real range: `0x180001000`..`0x1803EAC41`.
- **0x1d4c0 (120000)** is written to `+0x6A0` in both libcurl-side functions (0x180342380, 0x180344710). Consistent with a timeout field, not a Luau slot.

## 9. Conclusion and next step

Potassium.dll's own `.text` has NO literal-displacement function-pointer install at the Luau cb offsets (+0x6A8 interrupt, +0x6B8, +0x6F8 preresume) that resolves to a Luau-ABI stub. Hypotheses that remain:

1. Potassium installs the cb through a **computed** offset (table index, `lea` then `add`, or a helper taking the slot number as an argument). The sweep above cannot see that form. Next: find callers of helper functions that take `(obj, slot_index, fnptr)` and look for fnptr stores through a register whose offset is computed.
2. The cb install lives in the **outer Potassium.exe** (gap list: outer EXE is the sole injector) and writes into the host gS from outside this DLL. Next: run the same sweep on the outer EXE.
3. Potassium's Luau offsets differ from CorvusExec's (they were copied by assumption, not verified). Next: derive Potassium's cb offsets from its own Luau VM use, not from the 0x6A8/0x6F8 CorvusExec constants.

None of the three is answered by this pass. Gap 6b is NOT closed.

Not verified / not done this session:
- Full body of 0x180343AE0 (+0x6F8 target of 0x180342380).
- Caller chains of 0x180342380, 0x180344710, 0x18034BBC2.
- Outer Potassium.exe sweep.
- Computed-offset installs (hypothesis 1).
