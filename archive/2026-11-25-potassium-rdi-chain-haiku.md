# Potassium rdi chain: FUN_180342380 (preresume installer)

- Date: 2026-11-25
- Binary: `C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll`
- SHA256: `e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233` (matches task digest)
- Image base `0x180000000`, SizeOfImage `0x523000`, PE x86_64
- Task: trace rdi (cb base for `mov [rdi+0x6F8], rax` at 0x1803423d0) back to an anchor

Tools used:
- REA `open_binary` on `C:/Users/...` (forward slash, no leading `/c/`) succeeded. Digest matched.
- REA `procedure_info` (0x180342380) and `read_bytes` worked once. Later calls hit `provider_timeout` / `resource_constraint` (procedure_pseudo_code, procedure_callers, procedure_assembly) and then "No app is open".
- Bytes and disasm below come from pefile (file offset `0x341780` = RVA `0x342380`, `.text` raw `0x400`) plus capstone. The bytes match REA's `read_bytes` output for the first 48 bytes.
- Callers were scanned by byte search over all sections (see §3), not by xref tooling.

## §1 Entry prologue and function body

Function: `FUN_180342380`, entry `0x180342380`, length 499 (`0x180342380`..`0x180342572`), 25 basic blocks, signature `undefined FUN_180342380()` (Ghidra; real params not recovered). REA procedure_info reports one body range, contains_entry=true.

Raw bytes of the first 96 bytes (REA read_bytes, verified against pefile):
```
48 89 5c 24 18 48 89 6c 24 20 56 57 41 56 48 81 ec 50 04 00 00 48 8b 05 24 c9 19 00 48 33 c4 48 89 84 24 40 04 00 00 48 8b 79 18 4c 8b f2 c6 02 00 48 8b f1 33 d2 48 8b cf e8 c2 9f fd ff 48 8d 05 1b 17 00 00 48 c7 87 a0 06 00 00 c0 d4 01 00 48 89 87 f8 06 00 00 48 8d af 10 07 00 00
```

Disasm of the prologue and the cb-write region (capstone, verified):
```
180342380: 48 89 5c 24 18          mov [rsp+0x18], rbx
180342385: 48 89 6c 24 20          mov [rsp+0x20], rbp
18034238a: 56                      push rsi
18034238b: 57                      push rdi
18034238c: 41 56                   push r14
18034238e: 48 81 ec 50 04 00 00    sub rsp, 0x450
180342395: 48 8b 05 24 c9 19 00    mov rax, [rip+0x19c924]     ; __security_cookie
18034239c: 48 33 c4                xor rax, rsp
18034239f: 48 89 84 24 40 04 00 00 mov [rsp+0x440], rax         ; cookie save
1803423a7: 48 8b 79 18             mov rdi, [rcx+0x18]          ; rdi = *(P+0x18)   (P = rcx on entry)
1803423ab: 4c 8b f2                mov r14, rdx                 ; r14 = out* (rdx on entry)
1803423ae: c6 02 00                mov byte [rdx], 0            ; *out = 0
1803423b1: 48 8b f1                mov rsi, rcx                 ; rsi = P
1803423b4: 33 d2                   xor edx, edx
1803423b6: 48 8b cf                mov rcx, rdi
1803423b9: e8 c2 9f fd ff          call 0x18031c380            ; call(gS, 0)
1803423be: 48 8d 05 1b 17 00 00    lea rax, [rip+0x171b]        ; -> 0x180343AE0
1803423c5: 48 c7 87 a0 06 00 00 c0 d4 01 00  mov qword [rdi+0x6a0], 0x1d4c0
1803423d0: 48 89 87 f8 06 00 00    mov [rdi+0x6f8], rax         ; <- cb[0x6F8] write (task's 0x1803423d0)
1803423d7: 48 8d af 10 07 00 00    lea rbp, [rdi+0x710]
1803423de: 48 8d 05 9b 07 00 00    lea rax, [rip+0x79b]         ; -> 0x180342B80
1803423e5: 48 8b d6                mov rdx, rsi
1803423e8: 4c 8d 05 61 53 0c 00    lea r8, [rip+0xc5361]
1803423ef: 48 89 87 00 07 00 00    mov [rdi+0x700], rax
1803423f6: 48 8b cd                mov rcx, rbp
1803423f9: e8 a2 f7 01 00          call 0x180361ba0
```
Remaining body (0x1803423fe..0x180342572): reads `[rsi+0x1240]`, `[rsi+0x18]` again, parses a `;`/`=`-separated string from `[rdi+0x208]`, calls `0x180324980`, `0x1803610b0`, `0x180361c40`, `0x180360b70`, `0x1803211d0`. Epilogue: `mov rcx,[rsp+0x440]; xor rcx,rsp; call 0x1803d6420` (cookie check), `ret` at 0x180342572.

## §2 rdi-defining instructions

Only one instruction writes rdi before the cb write at 0x1803423d0:
- `0x1803423a7: 48 8b 79 18  mov rdi, [rcx+0x18]`

Between that and 0x1803423d0 rdi is not reassigned. The intervening `call 0x18031c380` uses rdi as rcx (`mov rcx, rdi` at 0x1803423b6). rdi is nonvolatile in the MS x64 ABI, so it survives the call.

Input to this function: rcx = P (first param), rdx = `bool*` out.
- `rdi = *(P + 0x18)`
- `rsi = P`
- `r14 = out`

Writes to the object at rdi that matter for preresume:
- `[rdi+0x6A0] = 0x1D4C0` (imm qword, 0x1803423c5)
- `[rdi+0x6F8] = 0x180343AE0` (lea target via rip+0x171b, store at 0x1803423d0)
- `[rdi+0x700] = 0x180342B80` (lea target via rip+0x79b, store at 0x1803423ef)
- `rbp = rdi+0x710`, `[rdi+0x668]` used as a sub-object for call 0x180360b70 / 0x1803610b0

Note on the lea targets: I computed them as next-ip + disp32. The instruction lengths were taken from capstone. Not verified by the disassembler's own operand resolution.

## §3 back-trace to anchor

### 3a. Direct callers: none found
Scanned every section with the executable flag for E8/E9 rel32 whose computed target equals `0x180342380`. Result: zero hits. Scanned all sections for a qword equal to `0x180342380` (vtable or function pointer table): zero hits. Scanned all sections for a dword equal to RVA `0x00342380`: one hit, `0x180511d30` in `.pdata` (a RUNTIME_FUNCTION begin entry, i.e. unwind info, not a caller).

Conclusion: the function is not called by a direct relative call anywhere in the image, and no static data table holds its address. Callers must be indirect (a runtime-built pointer, a callback passed into another function, or an encoded call). Static caller tracing does not resolve rdi on this build.

Not verified: whether Ghidra xrefs show something the byte scan misses (for example `call qword [reg+disp]` with a computed pointer). REA `procedure_callers` timed out and could not confirm.

### 3b. What P is
P is `*(P+0x18)` -> gS-like object (rdi). Two other fields of P are read: `[P+0x1240]` (string pointer into a `mov rcx,[rsi+0x1240]; inc rcx; cmp byte [rcx],0` check) and `[P+0x18]` again (rbx). No type information is recovered for P. Its layout is not identified.

Caution on "L+0x90": the task asserted `gS = *(L + 0x90)`. This function does NOT load gS from +0x90. It loads from P+0x18. Whether P is a lua_State and whether +0x18 is the `global` pointer is not verified here. Do not port the +0x90 assumption to 0.748 without a separate check.

### 3c. Anchor
Not resolved. The chain stops at P, the rcx parameter of FUN_180342380.

## §4 BYTE-CERTAIN CHAIN SUMMARY

Verified (bytes read):
- `0x1803423a7`: `48 8b 79 18` -> `rdi = *(rcx + 0x18)`, where rcx on entry = P.
- `0x1803423d0`: `48 89 87 f8 06 00 00` -> `[rdi + 0x6F8] = rax`, rax = `0x180343AE0` (lea at 0x1803423be, rip+0x171b).
- `0x1803423c5`: `48 c7 87 a0 06 00 00 c0 d4 01 00` -> `[rdi + 0x6A0] = 0x1D4C0`.
- `0x1803423ef`: `48 89 87 00 07 00 00` -> `[rdi + 0x700] = 0x180342B80`.

So for this installer: preresume slot is `rdi+0x6F8`, with `rdi = *(P+0x18)`. With the CorvusExec layout (cb_base = gS + 0x6A0, preresume = gS + 0x6F8), this matches if rdi is gS. That identification is an inference from the offsets, not from a verified type.

Not verified:
- What P is (lua_State? ScriptContext? custom struct).
- Who calls FUN_180342380 (no direct caller in the image).
- Whether P+0x18 is a global_State* on Luau.

## §5 port notes

To replicate on RobloxPlayerBeta.dll 0.748:
1. Do not assume `L + 0x90`. The only verified load in this installer is `rdi = [P+0x18]`. Check the Roblox lua_State layout against the 0.748 RE notes before using either offset.
2. Stable byte pattern to locate the installer on 0.748 is the cb-write pair, not the prologue. `mov qword [reg+0x6A0], imm32` followed by `mov [reg+0x6F8], rax` (opcodes `48 c7 87 a0 06 00 00` and `48 89 87 f8 06 00 00`). The prologue (`48 89 5c 24 18 48 89 6c 24 20 56 57 41 56`) is Potassium's own compile output and will not match Roblox code.
3. Anchor still needed: find the code that produces P (or the gS directly). Candidate routes:
   - Trace the indirect caller of FUN_180342380. Not in this binary's static direct-call graph. Try a dynamic observation (out of scope for this RE pass).
   - Look at the three sibling installers from the task (FUN_1802fe820, FUN_18034bb50, FUN_180121e30, FUN_180344710) for a shared P source. Not done in this pass.
4. Dead ends for this pass: static direct-call scan finds nothing; static function-pointer scan finds nothing.

## Tool notes (for the next RE pass)
- REA on this binary: `procedure_pseudo_code`, `procedure_callers`, `procedure_assembly` (whole-binary Ghidra analysis) all returned provider_timeout / resource_constraint. `procedure_info` and `read_bytes` work.
- REA session dropped after the timeouts ("No app is open"). Re-open before each use.
- pefile + capstone are available on this machine and are reliable for byte reads and rel32 scanning.
