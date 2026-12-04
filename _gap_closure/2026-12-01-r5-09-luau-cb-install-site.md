# r5-09: Luau callback-install site hunt in Potassium.dll

Date: 2026-12-01. Target: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`, 10,548,736 B, SHA256 `E3A33383 8DAA64D2...` (prefix `e3a33383` verified this session via Get-FileHash).
Tools: pefile 2024.8.26, capstone 5.0.7, python 3.12. No REA. Read-only on the target.
Scratch scripts (not in tree): `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r509\` (`scan.py`, `analyze.py`, `strs.py`, `disasm_fn.py`, `usesite.py`, `census.py`, `decode_rdata.py`, `cbstores.py`, `srcclass.py`). Outputs: `scan1.json`, `analysis1.txt`, `usesite_6f8.txt`, `cbstores.txt`, `srcclass2.txt`, `dis_fn_6f8.txt`.

## 0. Verdict

**(A) NOT FOUND. (B) partially supported, not proven.**

- No Luau callback install (cb.interrupt / cb.preresume / any `lua_Callbacks` slot) is visible in the on-disk `Potassium.dll`. Every lea-sourced `.text` function-pointer store with disp `0..0x1000` was enumerated (115 stores). The only two fn-ptr installs into the `0x6F8`/`0x700` pair are a libcurl SMTP state machine (section 4).
- No store into `[reg+0x680..0x720]` takes its value from a call return within an 80-insn window (section 5). 141 stores in that range have no writer found in the window and remain unresolved.
- Luau VM literals (`attempt to compare`, `luaD_`, `lua_pcall`, `global_State`, `Luau`, ...) are absent in plain ASCII and in the XOR-0xC4 string encoding the DLL uses. Only libcurl/SMTP/cryptopp/OpenSSL-style literals decode (section 6).
- Therefore the Luau hookup is either (i) computed at runtime (encrypted pointer table or a resolver whose result is stored through a path this static scan cannot see), or (ii) done outside this file. Which one is **not verified**. Outer-EXE evidence (section 8) is from a different on-disk copy.
- Hypothesis 1 (different slot offset): **open**. No Luau-shaped slot offset surfaces in the static census.
- Hypothesis 2 (outer EXE does it): **open for this bin copy** (no `Potassium.exe` in `bin\`). The previously analysed outer EXE (r3-04) also had no cb-install.
- Hypothesis 3 (a slot other than cb.interrupt/cb.preresume): **open**. No candidate slot in the 0x680..0x720 range carries a fn pointer with Luau-type context.

## 1. PE layout (verified, pefile)

ImageBase `0x180000000`. Entry RVA `0x3D7190`. Machine `0x8664`. TimeDateStamp `1794438009`.

| Section | VA | VirtSize | RawOff | RawSize | Chars |
|---|---|---|---|---|---|
| .text | 0x180001000 | 0x3E9C41 | 0x400 | 0x3E9E00 | 0x60000020 |
| .rdata | 0x1803EB000 | 0xF2748 | 0x3EA200 | 0xF2800 | 0x40000040 |
| .data | 0x1804DE000 | 0x1B0E8 | 0x4DCA00 | 0xBA00 | 0xC0000040 |
| .pdata | 0x1804FA000 | 0x20A84 | 0x4E8400 | 0x20C00 | 0x40000040 |
| .rsrc | 0x18051B000 | 0xF8 | 0x509000 | 0x200 | 0x40000040 |
| .reloc | 0x18051C000 | 0x6338 | 0x509200 | 0x6400 | 0x42000040 |

- pefile reports no import directory and no export directory. Imports are not in plaintext (consistent with the XOR-C4 IAT noted in the round-2/3 docs).
- `.pdata`: 11,147 RUNTIME_FUNCTION entries (used for enclosing-function bounds).

## 2. Method

1. Linear sweep of `.text` (VirtSize 0x3E9C41) with capstone x86-64. Resync on undecodable bytes (skip 1 byte, reset tracking). Result: **1,035,759 instructions decoded, 2,452 bad-byte skips** (about 0.06% of `.text`). First plain sweep stopped at `0x18009350B` (bytes `0x16` fill); the resync fixed it.
2. Register tracker (per straight run, cleared on call/ret/jmp, on function start from `.pdata`, on implicit-writer mnemonics). Sources recognised: `lea reg,[rip+X]` with X in `.text`; `mov reg,imm64` in `.text`; `mov reg,[rip+X]` loading a `.text` VA from data; reg copies.
3. Every `mov qword ptr [base+disp], reg` with `disp` in `[0, 0x1000]` and a tracked `.text` source is recorded with VA, base, disp, source VA, enclosing function.
4. Separate census: every `mov qword ptr [base+disp], reg` with `disp` in `[0x680, 0x720]` (any source), classified by the most recent writer of the source reg (call-return / movabs / lea-rip / mov-from-mem / xor / other), window 80 insns.
5. String decode: `.rdata` split on `0xC4` runs, XOR `0xC4`, printable check.

Limits (stated so the negatives are read correctly):
- The fn-ptr histogram is a floor: only `lea`-to-`.text` and `mov-from-.text-VA` sources are counted. Pointers decoded at runtime, loaded through computed bases (`[base+idx*s+d]`, 3,723 indexed stores skipped), or read from encrypted tables are invisible.
- Only 336 qwords across `.rdata`+`.data` decode to a `.text` VA. That is far below a normal C++ vtable/IAT count, which suggests function-pointer tables are encrypted on disk. **Not verified** beyond this count.
- Register tracker is straight-line; jump-target entries are not modelled.

## 3. Fn-ptr store histogram (`.text` lea-sourced, disp 0x0..0x1000)

Totals: **115 fn-ptr qword stores**, **46 distinct displacements**, in functions across `.text`. Full list: `scan1.json` (`stores`).

| disp | fn-ptr stores | all qword stores at disp |
|---|---|---|
| 0x20 | 20 | 8781 |
| 0x90 | 13 | 431 |
| 0x28 | 8 | 5140 |
| 0x18 | 7 | 2869 |
| 0x30 | 7 | 4846 |
| 0x10 | 4 | 3538 |
| 0x40 | 4 | 2806 |
| 0x00 | 3 | 4684 |
| 0x50 | 3 | 2199 |
| 0x58 | 3 | 1383 |
| 0x98 | 3 | 255 |
| 0x38 | 2 | 2325 |
| **0x6F8** | **2** | 10 |
| **0x700** | **2** | 16 |
| 0xBE0 | 2 | 5 |
| 0xBE8 | 2 | 5 |
| 0x8, 0x48, 0x210, 0x250, 0x258, 0x260, 0x268, 0x9C0, 0xBF8, 0xC08, 0xC28..0xC88 (step 8), 0xCA0, 0xCA8, 0xCC0..0xCE0 | 1 each | |

The bulk of fn-ptr stores are stack/local (`rsp`) or small-object initialisers. Candidate Luau slots in the `gS+0x690..0x708` window:

| slot (gS+) | all qword stores (all sources) | fn-ptr stores (lea) | enclosing fns |
|---|---|---|---|
| 0x680 | 15 | 0 | n/a |
| 0x688 | 13 | 0 | n/a |
| 0x690 | 12 | 0 | n/a |
| 0x6A0 | 13 | 0 | `0x180342380` writes imm `0x1D4C0` here (section 4) |
| 0x6A8 (cb.interrupt in CorvusExec) | 19 | **0** | n/a |
| 0x6B0 | 19 | 0 | n/a |
| 0x6B8 | 19 | 0 | n/a |
| 0x6C0 | 18 | 0 | n/a |
| 0x6C8 | 9 | 0 | n/a |
| 0x6D0 | 8 | 0 | n/a |
| 0x6D8 | 7 | 0 | n/a |
| 0x6E0 | 170 | 0 (1 lea-to-.data, see section 5) | `0x180064F20` (store loop) |
| 0x6E8 | 16 | 0 | n/a |
| 0x6F0 | 9 | 0 | n/a |
| 0x6F8 (cb.preresume in CorvusExec) | 10 | **2** | `0x180342380`, `0x180344710` (SMTP, section 4) |
| 0x700 | 16 | **2** | same two fns |
| 0x708 | 8 | 0 | n/a |
| 0x710..0x720 | 13 / 12 / 11 | 0 | n/a |

Note on 0x6F8 writes in `0x1800019A0` (DLL init, 4073 insns): `mov qword ptr [rbp+0x6F8], rax` at `0x180001B48` and `mov qword ptr [rbp+0x700], rax` at `0x180006ACB`. Both values come from `movabs rax, imm64` via a `[rbp+0x9E0]` scratch slot, e.g. `movabs rax,0xca2d30d7f5a7d0bf` at `0x180001B30`, `0x4a9aef22aa50c40c` at `0x180006ABD`. They are 64-bit constants, not `.text` pointers. Classified as **data (encoded constants)**, not callbacks.

## 4. Candidate cb-install sites at +0x6F8 / +0x700: both rejected (libcurl SMTP)

### Site A: installer `0x180342380` (size 499)

- Store `0x1803423D0`: `mov qword ptr [rdi+0x6F8], rax`, `rax = lea [rip+0x171B]` at `0x1803423BE` -> **handler `0x180343AE0`**.
- Store `0x1803423EF`: `mov qword ptr [rdi+0x700], rax`, `rax = lea [rip+0x79B]` at `0x1803423DE` -> **handler `0x180342B80`**.
- Also in the same function: `mov qword ptr [rdi+0x6A0], 0x1D4C0` at `0x1803423C5` (immediate 120000 stored at +0x6A0; meaning **not verified**).
- `rdi = [rcx+0x18]` (`0x1803423A7`). `rdx` is an output-bool pointer (`mov byte ptr [rdx],0` at `0x1803423AE`).
- Strings referenced (decoded from `.rdata`, see section 6 for encoding): `AUTH=` (`0x1804071DC`), `localhost` (`0x1803FE190`), `SERVERGREET` (`0x1804079A8`), `state change from %s to %s` (`0x180407A18`).
- Parses a `=` / `;` separated string from `[rdi+0x208]` (lines `0x180342411`..`0x180342489`), i.e. a key=value parser of the kind used by SMTP/HTTP headers.

**Rejected**: strings are SMTP/libcurl (`AUTH=`, `SERVERGREET`, `state change`). The handler `0x180343AE0` (below) emits `Got unexpected smtp-server response: %d`, `STARTTLS denied, code %d`, `UPGRADETLS`, `Authentication cancelled`, `MAIL failed: %d`, `RCPT failed: %d`, `DATA failed: %d`, `STOP`. These are libcurl `smtp.c` state-machine messages. The handler takes `(rcx, rdx)` where `rdx` is an object with `+0x668` and `rcx` is an object with `+0x18`, not a `lua_State*`.

### Site B: installer `0x180344710` (size 265)

- Store `0x18034474E`: `mov qword ptr [rbx+0x6F8], rax`, `rax = lea [rip+0x414D]` at `0x18034473C` -> **`0x180348890`**.
- Store `0x180344761`: `mov qword ptr [rbx+0x700], rax`, `rax = lea [rip+0xF72]` at `0x180344757` -> **`0x1803456D0`**.
- Also `mov qword ptr [rbx+0x6A0], 0x1D4C0` at `0x180344743`.
- Strings: `WAIT220` (`0x180407FB0`), `[%s] -> [%s]` (`0x1804080D8`), `???` (`0x1804080D0`). `WAIT220` is the libcurl SMTP reply-wait state.

**Rejected**: same SMTP/libcurl family (state `WAIT220`, `[%s] -> [%s]` state-change log).

### Handler disasm (256 B each, full text in `analysis1.txt`)

Handler `0x180343AE0`, first 0x71 bytes (verified capstone output):
```
180343ae0: 48895c2408        mov qword ptr [rsp + 8], rbx
180343ae5: 55                push rbp
180343ae6: 56                push rsi
180343ae7: 57                push rdi
180343ae8: 4154              push r12
180343aea: 4155              push r13
180343aec: 4156              push r14
180343aee: 4157              push r15
180343af0: 4883ec40          sub rsp, 0x40
180343af4: 4533e4            xor r12d, r12d
180343af7: 4c8db268060000    lea r14, [rdx + 0x668]
180343b03: 4c8bea            mov r13, rdx
180343b06: 488bf9            mov rdi, rcx
180343b20: 4183bed000000005  cmp dword ptr [r14 + 0xd0], 5
180343b2e: 488b5f18          mov rbx, qword ptr [rdi + 0x18]
180343b3f: e80cfbfcff        call 0x180313650
```
Handler `0x180342B80` and the `0x180348890` / `0x1803456D0` pair: 256-B disasm in `analysis1.txt` (per `.pdata`: `0x180342B80` = 0x99 B, `0x180348890` = 0x46 B, `0x1803456D0` = 0x68 B). None of them has a RIP-lea to a decodable `.rdata` string.

### Caller/use check of slots 0x6F8/0x700

`usesite_6f8.txt` lists 90 instructions touching `[reg+0x6F8]`/`[reg+0x700]`. Two pure loads of a slot that could be the invoke side of a cb: `0x18031105E` (`mov rax,[rcx+0x6F8]`) and `0x1803110B2` (`mov rax,[rcx+0x700]`), both inside fn `0x180310F40`. Not verified as an invoker (no indirect call traced, no strings or caller trace done). The other sites are xor/movdqa struct copies, 16-byte swaps, and stack slots (`rsp+0x6F8`). **No invocation is traced to a Luau-typed context.**

## 5. Store census at 0x680..0x720 with source classification

Total qword stores at disp `0x680..0x720` (any base, any source): **435**. Source-writer classification (window 80 insns, `srcclass2.txt`):

| kind | count |
|---|---|
| call-return (value from `call`) | **0** |
| movabs / imm-const | 52 |
| mov-from-mem (struct copy) | 164 |
| lea-rip (`.text` or `.data`) | 5 |
| xor / lea / other | ~50 |
| no writer found in window | 141 |

The 5 lea-rip stores: four are the SMTP fn-ptr sites (section 4). The fifth is `0x180066C98`: `mov qword ptr [rbp+0x6E0], rcx`, with `rcx = lea [rip+0x487C10]` at `0x180066C91` -> `0x1804EE8A8` (`.data`, data pointer, not code). Enclosing fn `0x180064F20`; its 170 stores at 0x6E0 are a struct-copy loop (`rsi`/`rax` sources), not callbacks.

**The 141 "no writer in window" stores are not resolved.** A call-return could sit outside an 80-insn window. Not verified for those 141.

## 6. String encoding and Luau literal census

`.rdata` strings are XOR `0xC4` encoded with `0xC4` as NUL. Verified: `0x1804071DC` bytes `85 91 90 8C F9 C4` XOR `C4` = `AUTH=`; `0x180407A18` = `state change from %s to %s`.

Census (whole file, both plain ASCII and XOR-C4-encoded; `census.py`):

| needle | plain | XOR-C4 |
|---|---|---|
| `attempt to compare`, `attempt to index`, `attempt to call` | 0 | 0 |
| `luaD_`, `luaV_`, `luaC_`, `luaL_`, `luaO_`, `luaS_`, `lua_pcall`, `lua_resume`, `lua_` | 0 | 0 |
| `lua_State`, `global_State`, `lua_Callbacks` | 0 | 0 |
| `preresume`, `useratom`, `debugbreak`, `onallocate`, `userthread`, `debuginterrupt`, `mainthread` | 0 | 0 |
| `interrupt` | 0 | 1 (decodes `Call interrupted`, libcurl) |
| `Luau`, `luau`, `bytecode`, `LOP_`, `luau_load`, `stack overflow` | 0 | 0 |
| `Roblox`, `RobloxPlayer`, `ScriptContext`, `TaskScheduler` | 0 | 0 |
| `loadstring`, `getgenv`, `hookfunction`, `syn_` | 0 | 0 |
| `AUTH=`, `SERVERGREET`, `libcurl`, `Curl_`, `curl_` | 0 | 3, 1, 12, 7, 1 |

Full decode (`decode_rdata.py`): 34,188 `0xC4`-delimited segments, **5,135 decode to printable text**. Sample non-libcurl matches: `Cryptographic algorithms are disabled...`, `BER decode error`, `PK - Type mismatch...`, `X509 - A fatal error occurred...`, `global function name` / `global function declaration` / `global variable name` (`0x1804815D0`, `0x180481610`, `0x180481650`, `0x180481688`; Monaco/TS-style analysis labels, not a VM).

Caveat: 29,053 segments did not decode to printable text. Those may be binary tables or a second string encoding. The census proves absence only in the encoding used for the decoded strings.

## 7. Dead ends in this sweep (rule-shaped, for 00 DEAD.md candidates)

- The round-2 Gap 6b claim (no Luau cb-install in Potassium.dll) is **consistent** with this sweep, but this sweep does not prove it. The 0x6F8/0x700 pair is shown to be SMTP, not Luau.
- Searching only `lea`-sourced fn pointers misses runtime-resolved pointers. This is the next gap, not a closed question.

## 8. Outer EXE side-check

- `bin\` contains `Decompiler.exe` and `Potassium.dll`. **No `Potassium.exe`** in this copy.
- The outer EXE analysed in r3-04 is a different on-disk copy: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`, 28,502,528 B, SHA `f598bb94` (r3-04 section 0). Verdict there: no Luau VM, no Luau cb-install, fn-ptr stores at 0x6F8/0x6B8 are Rust-side or non-lua (r3-04 section 6). **Not re-verified here.**
- The injection primitive list the task refers to as "R5-2's 19 unresolved GetProcAddress names" does not exist as a doc. The 19 unresolved names are from **R4-1** (`2026-12-01-gap-list-v4.md` line 16 and line 50: "19 unresolved (5 wrapper + 14 thunk)"). Not re-analysed here.

## 9. What would close this

1. Decode the encrypted head blob (round-2 "head blob @ `0x180470000`", inside `.rdata`) and rerun section 3-5 on the decoded image. Not done here.
2. Runtime trace of `Potassium.dll` in the host (requires the owner's "go" for live runs per CLAUDE.md. Not done here).
3. Trace the invoke side: `0x180310F40` loads from `[rcx+0x6F8]` / `[rcx+0x700]` (section 4). Not done here.
4. Identify the `0x180064F20` store loop (170 stores at 0x6E0): the largest unexplained slot-range writer.

## 10. Summary

- (A) cb-install site in Potassium.dll: **not found**. Candidates at 0x6F8/0x700 are libcurl SMTP.
- (B) cb-install elsewhere: **consistent but not proven**; the outer EXE copy in `bin\` is absent, and the copy analysed by r3-04 had no install.
- Open: runtime-computed slots (141 unresolved store writers, 3,723 indexed stores, encrypted fn tables).
