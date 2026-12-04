# R3-01: outer Potassium.exe XOR decode stub with memory-sourced key

Date: 2026-12-01. Gap: Gap 1 / 1b follow-up (Round-3). Owner brief: find the XOR decode stub in outer `Potassium.exe` whose key comes from memory, not an immediate.

**Target**: `C:\Users\dasti\Downloads\OpXOyuApWKTlFzrV (1)\Potassium.exe`
- SHA256 `f598bb944f5b83171dddd29e2633c1be0e37c9e9b1ae7d22d41d4843897259d1` (begins `f598bb94`, verified via sha256sum this session)
- Size 28,502,528 bytes (verified via ls this session). ImageBase `0x140000000`, Machine `0x8664`, EntryRVA `0xE673A0`.

**Method**: no REA. pefile 2024.8.26 + capstone 5.0.7, Python 3.x run with `-I`. Script: `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r3-01-walk.py` (copy of the walk used). Raw output: scratchpad `walk_result.json`. Linear sweep over the full `.text` VirtualSize (`0xE9F2C7`), 3,185,469 instructions decoded. Key-source tracing = last writer of the source register inside the previous 256 decoded instructions (linear, no CFG). Backward jumps <=256 bytes define loops.

## 1. Section list (all sections, from pefile)

| name | VA (RVA) | VirtualSize | RawSize | Characteristics | perms |
|---|---|---|---|---|---|
| .text | 0x1000 | 0xe9f2c7 | 0xe9f400 | 0x60000020 | R-X |
| .rdata | 0xea1000 | 0xb8c2c0 | 0xb8c400 | 0x40000040 | R-- |
| .data | 0x1a2e000 | 0xb470 | 0x8c00 | 0xc0000040 | RW- |
| .pdata | 0x1a3a000 | 0xd1574 | 0xd1600 | 0x40000040 | R-- |
| .rsrc | 0x1b0c000 | 0x1bae0 | 0x1bc00 | 0x40000040 | R-- |
| .reloc | 0x1b28000 | 0xcfe4 | 0xd000 | 0x42000040 | R-- |

No RWX section. No `.text$zy` / `__LCOLDE` / other cold-code section exists: `.text` is the only executable section. Writable data is `.data` only (RW, 0xB470 bytes VSize). `.pdata` holds 71,455 RUNTIME_FUNCTION entries, used below for proc bounds.

## 2. Walk totals

| class | count |
|---|---|
| instructions decoded | 3,185,469 |
| xor-family instructions (mnem `xor`/`pxor`/`vpxor`/`vxor`) | 39,247 |
| of which zero-idiom `xor r,r` (same reg) | 29,146 |
| non-trivial xor records | 10,101 |
| add/sub with low byte 0xC4 | 4 (2 `add r?b,0xc4`, 2 `add r?d,-0x3c`) |
| backward-jump loops <=256 B containing xor/rol/ror (all lengths) | 8,017 |
| of those, body <=24 insns containing xor | 2,118 |

Count note: round-2 quoted 65,168 "xor-family with memory operands". This walk finds 1,649 xor-family instructions with a memory operand (1,610 `reg,mem` + 39 `mem,reg`). The 65,168 figure is not reproduced; its definition is unknown to this session and was not checked. Treat it as not verified.

## 3. Key-source classification (all 10,101 non-trivial xor records)

Key source = the register or memory operand that is not the data operand. "rip-mem" = read the bytes at the resolved RIP-relative address and check for 0xC4. "imm" = writer loads an immediate, checked as `imm & 0xFF == 0xC4`.

| shape | n | key-source classes (count) | 0xC4 hits |
|---|---|---|---|
| reg,reg | 5,507 | computed 3,599; imm 1,180 (none ==0xC4); indirect-mem 696; rip-mem 27 (all != C4); no-writer-in-256 5 | 0 |
| reg,imm | 1,738 | immediate operand; `imm & 0xFF == 0xC4` count = 0 (exact `0xC4` count = 0) | 0 |
| reg,mem | 1,610 | rip-mem 505 (all bytes != C4); indirect-mem 1,105 | 0 |
| mem,reg | 39 | writer: indirect-mem 23; imm 11 (none ==C4); computed 5 | 0 |
| reg,reg,reg (AVX 3-op) | 1,207 | computed 595; imm 503 (none ==C4); indirect-mem 95; rip-mem 6 (all != C4); no-writer 8 | 0 |

**Result: zero xor records resolve to a 0xC4 key.** Unresolved key-source records = 6,131 of 10,101 (computed 4,199 across shapes, indirect-mem 1,919, no-writer 13) because the 256-insn linear backtrack does not follow control flow. This is the honest gap: 6,131 unresolved sites are not proven non-0xC4.

rip-mem key bytes of the 505 `reg,mem` sites are ASCII literal bytes (first byte distribution: `a`=71, `u`=56, `m`=52, `_`=47, `t`=42, `l`=35 ...). Read in the walk output as comparison literals. No 0xC4.

## 4. Tight loops with XOR (2,118 small loops, re-decoded)

Re-decoded each loop body from head to tail and checked every xor operand. Results:
- xor operand kinds inside small loops: rip-mem 25, indirect 40.
- Loops with a C4 rip-mem key or a C4 imm/arith operand: **0**.
- The 25 rip-mem key sites split into 16 ASCII literal compares and 9 sign-mask XORs:
  - 16 ASCII compares: keys at `0x14149B518`, `0x14149B51A`, `0x14149B51F`, `0x14149B523`, `0x14149B866`, `0x14149B869`, `0x14149B96E`, `0x14149B972`, `0x14149B7D0`, `0x14149B7D8` (bytes `7572`=`ur`, `69`=`i`, `636f6e74`=`cont`, `74657874`=`text`, `5f6d6574`=`_met`, `61`=`a`, `72656173`=`reas`, `6f6e`=`on`, `617267756d656e74`=`argument`, `73`=`s`). Checked for "uri", "context" and "_meta": each literal also appears as a `cmp byte ptr [..], imm8` chain in the same proc. Read as XOR-based string equality tests. Not checked for the other 7 keys.
  - 9 sign-mask XORs: key at `0x141494B30`, bytes `00000000000000800000000000000080` (float/double negation mask), at sites `0x1402BDAEE`, `0x1402BDD5A`, `0x1402BE10F`, `0x1402BEDDA`, `0x1402BF27A`, `0x1402BF4FA`, `0x140B6C49A`, `0x140B6CBEA`, `0x140BADA69`.

## 5. Top-5 candidates (memory-sourced key sites inside tight loops)

Ranked by "memory-sourced key in a loop". None is a C4 decoder. Windows are trimmed to site +-48 bytes for length. Full 256-byte dumps are in scratchpad `analyze5.out`.

### site 0x1401c1b1b
- enclosing proc (from .pdata): 0x1401c1910 .. 0x1401c1b99
- key address 0x14149b518 bytes 7572
- verdict: XOR-compare: `movzx edx,word [rcx]` vs literal word `0x7572`="ur", compared with `cmp byte [rcx],0x75`/`cmp byte [rcx+1],0x72` in the same proc. Verdict: literal-string match, not a decoder.
```
   0x1401c1aeb  02884e01c606  add cl, byte ptr [rax + 0x6c6014e]
   0x1401c1af1  004889  add byte ptr [rax - 0x77], cl
   0x1401c1af4  d1e8  shr eax, 1
   0x1401c1af6  f612  not byte ptr [rdx]
   0x1401c1af8  0400  add al, 0
   0x1401c1afa  4889f0  mov rax, rsi
   0x1401c1afd  4883c430  add rsp, 0x30
   0x1401c1b01  5e  pop rsi
   0x1401c1b02  c3  ret 
   0x1401c1b03  803975  cmp byte ptr [rcx], 0x75
   0x1401c1b06  7530  jne 0x1401c1b38
   0x1401c1b08  80790172  cmp byte ptr [rcx + 1], 0x72
   0x1401c1b0c  752a  jne 0x1401c1b38
   0x1401c1b0e  b201  mov dl, 1
   0x1401c1b10  80790269  cmp byte ptr [rcx + 2], 0x69
   0x1401c1b14  7522  jne 0x1401c1b38
   0x1401c1b16  eb22  jmp 0x1401c1b3a
   0x1401c1b18  0fb711  movzx edx, word ptr [rcx]
>> 0x1401c1b1b  663315f6992d01  xor dx, word ptr [rip + 0x12d99f6]
   0x1401c1b22  440fb64102  movzx r8d, byte ptr [rcx + 2]
   0x1401c1b27  443205ec992d01  xor r8b, byte ptr [rip + 0x12d99ec]
   0x1401c1b2e  450fb6c0  movzx r8d, r8b
   0x1401c1b32  664109d0  or r8w, dx
   0x1401c1b36  742b  je 0x1401c1b63
   0x1401c1b38  b202  mov dl, 2
   0x1401c1b3a  885601  mov byte ptr [rsi + 1], dl
   0x1401c1b3d  c60600  mov byte ptr [rsi], 0
   0x1401c1b40  4885c0  test rax, rax
   0x1401c1b43  74b5  je 0x1401c1afa
   0x1401c1b45  41b801000000  mov r8d, 1
```

### site 0x1401c1b27
- enclosing proc (from .pdata): 0x1401c1910 .. 0x1401c1b99
- key address 0x14149b51a bytes 69
- verdict: XOR-compare: byte key `0x69`="i" (the third char of "uri"). Same proc and same idiom as 0x1401C1B1B. Verdict: literal-string match.
```
   0x1401c1af7  120400  adc al, byte ptr [rax + rax]
   0x1401c1afa  4889f0  mov rax, rsi
   0x1401c1afd  4883c430  add rsp, 0x30
   0x1401c1b01  5e  pop rsi
   0x1401c1b02  c3  ret 
   0x1401c1b03  803975  cmp byte ptr [rcx], 0x75
   0x1401c1b06  7530  jne 0x1401c1b38
   0x1401c1b08  80790172  cmp byte ptr [rcx + 1], 0x72
   0x1401c1b0c  752a  jne 0x1401c1b38
   0x1401c1b0e  b201  mov dl, 1
   0x1401c1b10  80790269  cmp byte ptr [rcx + 2], 0x69
   0x1401c1b14  7522  jne 0x1401c1b38
   0x1401c1b16  eb22  jmp 0x1401c1b3a
   0x1401c1b18  0fb711  movzx edx, word ptr [rcx]
   0x1401c1b1b  663315f6992d01  xor dx, word ptr [rip + 0x12d99f6]
   0x1401c1b22  440fb64102  movzx r8d, byte ptr [rcx + 2]
>> 0x1401c1b27  443205ec992d01  xor r8b, byte ptr [rip + 0x12d99ec]
   0x1401c1b2e  450fb6c0  movzx r8d, r8b
   0x1401c1b32  664109d0  or r8w, dx
   0x1401c1b36  742b  je 0x1401c1b63
   0x1401c1b38  b202  mov dl, 2
   0x1401c1b3a  885601  mov byte ptr [rsi + 1], dl
   0x1401c1b3d  c60600  mov byte ptr [rsi], 0
   0x1401c1b40  4885c0  test rax, rax
   0x1401c1b43  74b5  je 0x1401c1afa
   0x1401c1b45  41b801000000  mov r8d, 1
   0x1401c1b4b  4889c2  mov rdx, rax
   0x1401c1b4e  e83df5e3ff  call 0x140001090
   0x1401c1b53  4889f0  mov rax, rsi
```

### site 0x1401c1dbd
- enclosing proc (from .pdata): 0x1401c1ba0 .. 0x1401c1ef0
- key address 0x14149b866 bytes 636f6e74
- verdict: XOR-compare: dword key `636f6e74`="cont" against `[rcx]`. The next xor (0x1401C1DC7) uses `74657874`="text" on `[rcx+3]`. Together "context", matched by a `cmp byte [rax+k]` chain in the same proc (0x63 0x6f 0x6e 0x74 0x65 0x78 0x74). Verdict: literal-string match.
```
   0x1401c1d8d  85b8000000e9  test dword ptr [rax - 0x17000000], edi
   0x1401c1d93  b500  mov ch, 0
   0x1401c1d95  0000  add byte ptr [rax], al
   0x1401c1d97  8b08  mov ecx, dword ptr [rax]
   0x1401c1d99  330d80972d01  xor ecx, dword ptr [rip + 0x12d9780]
   0x1401c1d9f  0fb64004  movzx eax, byte ptr [rax + 4]
   0x1401c1da3  32057a972d01  xor al, byte ptr [rip + 0x12d977a]
   0x1401c1da9  0fb6c0  movzx eax, al
   0x1401c1dac  09c8  or eax, ecx
   0x1401c1dae  0f8596000000  jne 0x1401c1e4a
   0x1401c1db4  31c9  xor ecx, ecx
   0x1401c1db6  e991000000  jmp 0x1401c1e4c
   0x1401c1dbb  8b01  mov eax, dword ptr [rcx]
>> 0x1401c1dbd  3305a39a2d01  xor eax, dword ptr [rip + 0x12d9aa3]
   0x1401c1dc3  448b4103  mov r8d, dword ptr [rcx + 3]
   0x1401c1dc7  4433059b9a2d01  xor r8d, dword ptr [rip + 0x12d9a9b]
   0x1401c1dce  4109c0  or r8d, eax
   0x1401c1dd1  0f85c5000000  jne 0x1401c1e9c
   0x1401c1dd7  b003  mov al, 3
   0x1401c1dd9  884601  mov byte ptr [rsi + 1], al
   0x1401c1ddc  c60600  mov byte ptr [rsi], 0
   0x1401c1ddf  4885d2  test rdx, rdx
   0x1401c1de2  0f85c1000000  jne 0x1401c1ea9
   0x1401c1de8  eb70  jmp 0x1401c1e5a
   0x1401c1dea  80385f  cmp byte ptr [rax], 0x5f
```

### site 0x1401c1dc7
- enclosing proc (from .pdata): 0x1401c1ba0 .. 0x1401c1ef0
- key address 0x14149b869 bytes 74657874
- verdict: XOR-compare: dword key `74657874`="text" on `[rcx+3]`. Second half of the "context" literal above. Verdict: literal-string match.
```
   0x1401c1d97  8b08  mov ecx, dword ptr [rax]
   0x1401c1d99  330d80972d01  xor ecx, dword ptr [rip + 0x12d9780]
   0x1401c1d9f  0fb64004  movzx eax, byte ptr [rax + 4]
   0x1401c1da3  32057a972d01  xor al, byte ptr [rip + 0x12d977a]
   0x1401c1da9  0fb6c0  movzx eax, al
   0x1401c1dac  09c8  or eax, ecx
   0x1401c1dae  0f8596000000  jne 0x1401c1e4a
   0x1401c1db4  31c9  xor ecx, ecx
   0x1401c1db6  e991000000  jmp 0x1401c1e4c
   0x1401c1dbb  8b01  mov eax, dword ptr [rcx]
   0x1401c1dbd  3305a39a2d01  xor eax, dword ptr [rip + 0x12d9aa3]
   0x1401c1dc3  448b4103  mov r8d, dword ptr [rcx + 3]
>> 0x1401c1dc7  4433059b9a2d01  xor r8d, dword ptr [rip + 0x12d9a9b]
   0x1401c1dce  4109c0  or r8d, eax
   0x1401c1dd1  0f85c5000000  jne 0x1401c1e9c
   0x1401c1dd7  b003  mov al, 3
   0x1401c1dd9  884601  mov byte ptr [rsi + 1], al
   0x1401c1ddc  c60600  mov byte ptr [rsi], 0
   0x1401c1ddf  4885d2  test rdx, rdx
   0x1401c1de2  0f85c1000000  jne 0x1401c1ea9
   0x1401c1de8  eb70  jmp 0x1401c1e5a
   0x1401c1dea  80385f  cmp byte ptr [rax], 0x5f
   0x1401c1ded  755b  jne 0x1401c1e4a
   0x1401c1def  8078016d  cmp byte ptr [rax + 1], 0x6d
   0x1401c1df3  7555  jne 0x1401c1e4a
```

### site 0x1401c1e66
- enclosing proc (from .pdata): 0x1401c1ba0 .. 0x1401c1ef0
- key address 0x14149b51f bytes 5f6d6574
- verdict: XOR-compare: dword key `5f6d6574`="_met" on `[rcx]`. The next xor (0x1401C1E71) uses byte `61`="a" on `[rcx+4]`. Together "_meta", matched by a `cmp byte [rax+k]` chain (0x5f 0x6d 0x65 0x74 0x61) in the same proc. Verdict: literal-string match.
```
   0x1401c1e36  80780565  cmp byte ptr [rax + 5], 0x65
   0x1401c1e3a  750e  jne 0x1401c1e4a
   0x1401c1e3c  8078066e  cmp byte ptr [rax + 6], 0x6e
   0x1401c1e40  7508  jne 0x1401c1e4a
   0x1401c1e42  b102  mov cl, 2
   0x1401c1e44  80780774  cmp byte ptr [rax + 7], 0x74
   0x1401c1e48  7402  je 0x1401c1e4c
   0x1401c1e4a  b104  mov cl, 4
   0x1401c1e4c  884e01  mov byte ptr [rsi + 1], cl
   0x1401c1e4f  c60600  mov byte ptr [rsi], 0
   0x1401c1e52  4c89c9  mov rcx, r9
   0x1401c1e55  e8960f0400  call 0x140202df0
   0x1401c1e5a  4889f0  mov rax, rsi
   0x1401c1e5d  4883c458  add rsp, 0x58
   0x1401c1e61  5e  pop rsi
   0x1401c1e62  5d  pop rbp
   0x1401c1e63  c3  ret 
   0x1401c1e64  8b01  mov eax, dword ptr [rcx]
>> 0x1401c1e66  3305b3962d01  xor eax, dword ptr [rip + 0x12d96b3]
   0x1401c1e6c  440fb64104  movzx r8d, byte ptr [rcx + 4]
   0x1401c1e71  443205ab962d01  xor r8b, byte ptr [rip + 0x12d96ab]
   0x1401c1e78  450fb6c0  movzx r8d, r8b
   0x1401c1e7c  4109c0  or r8d, eax
   0x1401c1e7f  751b  jne 0x1401c1e9c
   0x1401c1e81  31c0  xor eax, eax
   0x1401c1e83  884601  mov byte ptr [rsi + 1], al
   0x1401c1e86  c60600  mov byte ptr [rsi], 0
   0x1401c1e89  4885d2  test rdx, rdx
   0x1401c1e8c  751b  jne 0x1401c1ea9
   0x1401c1e8e  ebca  jmp 0x1401c1e5a
   0x1401c1e90  488b01  mov rax, qword ptr [rcx]
```

## 6. The 0x140A84014 / 0x140A84020 sites (round-2 finding)

Round-2 flagged `add r11b, 0xC4` at `0x140A84014` and `add r11b, 0xC4` at `0x140A84020` (actually `add r10b, 0xC4`). Verified from the decode:

- `0x140A84014`: `4180C3C4` = `add r11b, 0xc4`. `0x140A84020`: `4180C2C4` = `add r10b, 0xc4`.
- Both are inside one .pdata proc: **0x140A83570 .. 0x140A841D9** (size 0xC69 = 3,177 bytes). Verified via .pdata RUNTIME_FUNCTION lookup.
- The paired instructions in the same proc are `add r11b, 0x3c` @ `0x140A84033` and `add r10b, 0x3c` @ `0x140A8403F`. Since `0xC4` as int8 equals `-0x3C` (`0xC4 = 196`, `256-196 = 60`), each site is "add -60" and its `0x3C` twin is "add +60".
- Constants in the proc: `imul r9, rbx, 0x5b5` (1461 = 4 years of days), `add r14d, 0x16d` (365), `cmp eax, 0x2a2`, `0x20003d7` / `0x6007c0f` mask pairs, `mov eax, 0x3b9aca00` (1e9 = ns per s), `cmp r10w,0x3c`-style checks in the sibling proc. Shape: jump table (`movsxd rax,[rcx+rax*4]` / `jmp rax` at `0x140A83F3D`) plus `inc/dec` of byte counters. Reading: calendar/time normalization (days -> y/m/d, seconds/minutes wrap at 60). This is an interpretation from the constants. It is not verified against a named function.
- The second hit `add r10d, -0x3c` @ `0x140A899E4` and `add r11d, -0x3c` @ `0x140A899FC` sit in proc **0x140A897E0 .. 0x140A89AC1**. It contains `cmp r10w, 0x3c` @ `0x140A89886` and `sar edi,0xa` / `and esi,0x1ff` field extraction. Same reading: time field normalization.
- **Not a decode stub.** No xor, no memory key, no loop around either site. Disassembly below.

512-byte window centred on `0x140A84014` (site at offset +0x100). The proc start is 0x140A83570, so the window is not the proc head. Full proc head disasm is in scratchpad `analyze2.out`.

```
   0x140a83f14  7566  jne 0x140a83f7c
   0x140a83f16  0fb69799000000  movzx edx, byte ptr [rdi + 0x99]
   0x140a83f1d  80fa02  cmp dl, 2
   0x140a83f20  740d  je 0x140a83f2f
   0x140a83f22  488d4df8  lea rcx, [rbp - 8]
   0x140a83f26  e8159e0700  call 0x140afdd40
   0x140a83f2b  85d2  test edx, edx
   0x140a83f2d  754d  jne 0x140a83f7c
   0x140a83f2f  0fb6879b000000  movzx eax, byte ptr [rdi + 0x9b]
   0x140a83f36  488d0d8b32c400  lea rcx, [rip + 0xc4328b]
   0x140a83f3d  48630481  movsxd rax, dword ptr [rcx + rax*4]
   0x140a83f41  4801c8  add rax, rcx
   0x140a83f44  ffe0  jmp rax
   0x140a83f46  ba02000000  mov edx, 2
   0x140a83f4b  eb09  jmp 0x140a83f56
   0x140a83f4d  ba01000000  mov edx, 1
   0x140a83f52  eb02  jmp 0x140a83f56
   0x140a83f54  31d2  xor edx, edx
   0x140a83f56  488d4df8  lea rcx, [rbp - 8]
   0x140a83f5a  e8b19d0700  call 0x140afdd10
   0x140a83f5f  85d2  test edx, edx
   0x140a83f61  7519  jne 0x140a83f7c
   0x140a83f63  0fb69798000000  movzx edx, byte ptr [rdi + 0x98]
   0x140a83f6a  80fa02  cmp dl, 2
   0x140a83f6d  7455  je 0x140a83fc4
   0x140a83f6f  488d4df8  lea rcx, [rbp - 8]
   0x140a83f73  e8689d0700  call 0x140afdce0
   0x140a83f78  85d2  test edx, edx
   0x140a83f7a  7448  je 0x140a83fc4
   0x140a83f7c  488906  mov qword ptr [rsi], rax
   0x140a83f7f  895608  mov dword ptr [rsi + 8], edx
   0x140a83f82  488d4df8  lea rcx, [rbp - 8]
   0x140a83f86  e8d5d50700  call 0x140b01560
   0x140a83f8b  488d4dd8  lea rcx, [rbp - 0x28]
   0x140a83f8f  e86ce00700  call 0x140b02000
   0x140a83f94  488d4de8  lea rcx, [rbp - 0x18]
   0x140a83f98  e863e00700  call 0x140b02000
   0x140a83f9d  488d4df0  lea rcx, [rbp - 0x10]
   0x140a83fa1  e85ae00700  call 0x140b02000
   0x140a83fa6  488d4de0  lea rcx, [rbp - 0x20]
   0x140a83faa  e851e00700  call 0x140b02000
   0x140a83faf  90  nop 
   0x140a83fb0  4881c488000000  add rsp, 0x88
   0x140a83fb7  5b  pop rbx
   0x140a83fb8  5f  pop rdi
   0x140a83fb9  5e  pop rsi
   0x140a83fba  415c  pop r12
   0x140a83fbc  415d  pop r13
   0x140a83fbe  415e  pop r14
   0x140a83fc0  415f  pop r15
   0x140a83fc2  5d  pop rbp
   0x140a83fc3  c3  ret 
   0x140a83fc4  488b45f8  mov rax, qword ptr [rbp - 8]
   0x140a83fc8  488906  mov qword ptr [rsi], rax
   0x140a83fcb  c7460800000000  mov dword ptr [rsi + 8], 0
   0x140a83fd2  488d4dd8  lea rcx, [rbp - 0x28]
   0x140a83fd6  e825e00700  call 0x140b02000
   0x140a83fdb  488d4de8  lea rcx, [rbp - 0x18]
   0x140a83fdf  e81ce00700  call 0x140b02000
   0x140a83fe4  488d4df0  lea rcx, [rbp - 0x10]
   0x140a83fe8  e813e00700  call 0x140b02000
   0x140a83fed  ebb7  jmp 0x140a83fa6
   0x140a83fef  488d0d0a2fc400  lea rcx, [rip + 0xc42f0a]
   0x140a83ff6  4c8d058331c400  lea r8, [rip + 0xc43183]
   0x140a83ffd  ba20000000  mov edx, 0x20
   0x140a84002  e8d99c4100  call 0x140e9dce0
   0x140a84007  e9cb010000  jmp 0x140a841d7
   0x140a8400c  41fec3  inc r11b
   0x140a8400f  e94afcffff  jmp 0x140a83c5e
>> 0x140a84014  4180c3c4  add r11b, 0xc4
   0x140a84018  41fec2  inc r10b
   0x140a8401b  e954fcffff  jmp 0x140a83c74
   0x140a84020  4180c2c4  add r10b, 0xc4
   0x140a84024  fec1  inc cl
   0x140a84026  e95ffcffff  jmp 0x140a83c8a
   0x140a8402b  41fecb  dec r11b
   0x140a8402e  e92bfcffff  jmp 0x140a83c5e
   0x140a84033  4180c33c  add r11b, 0x3c
   0x140a84037  41feca  dec r10b
   0x140a8403a  e935fcffff  jmp 0x140a83c74
   0x140a8403f  4180c23c  add r10b, 0x3c
   0x140a84043  fec9  dec cl
   0x140a84045  e940fcffff  jmp 0x140a83c8a
   0x140a8404a  b800ca9a3b  mov eax, 0x3b9aca00
   0x140a8404f  4429e8  sub eax, r13d
   0x140a84052  41f6d4  not r12b
   0x140a84055  4189c5  mov r13d, eax
   0x140a84058  4180c43c  add r12b, 0x3c
   0x140a8405c  f6d1  not cl
   0x140a8405e  4c89c0  mov rax, r8
   0x140a84061  48c1e826  shr rax, 0x26
   0x140a84065  3da2020000  cmp eax, 0x2a2
   0x140a8406a  0f8735010000  ja 0x140a841a5
   0x140a84070  80c13c  add cl, 0x3c
   0x140a84073  41b217  mov r10b, 0x17
   0x140a84076  e960f8ffff  jmp 0x140a838db
   0x140a8407b  488d0dbd2ec400  lea rcx, [rip + 0xc42ebd]
   0x140a84082  4c8d050f31c400  lea r8, [rip + 0xc4310f]
   0x140a84089  ba27000000  mov edx, 0x27
   0x140a8408e  e84d9c4100  call 0x140e9dce0
   0x140a84093  e93f010000  jmp 0x140a841d7
   0x140a84098  3d6d3d9c00  cmp eax, 0x9c3d6d
   0x140a8409d  0f842afcffff  je 0x140a83ccd
   0x140a840a3  c1f80a  sar eax, 0xa
   0x140a840a6  8d4801  lea ecx, [rax + 1]
   0x140a840a9  83f8ff  cmp eax, -1
   0x140a840ac  f7d0  not eax
   0x140a840ae  0f4dc1  cmovge eax, ecx
   0x140a840b1  69c0d7030002  imul eax, eax, 0x20003d7
   0x140a840b7  250f7c0006  and eax, 0x6007c0f
   0x140a840bc  31d2  xor edx, edx
   0x140a840be  3d017c0000  cmp eax, 0x7c01
   0x140a840c3  0f92c2  setb dl
   0x140a840c6  c1e10a  shl ecx, 0xa
   0x140a840c9  c1e209  shl edx, 9
   0x140a840cc  8d040a  lea eax, [rdx + rcx]
   0x140a840cf  ffc0  inc eax
   0x140a840d1  e99afdffff  jmp 0x140a83e70
   0x140a840d6  4181fe01c463ff  cmp r14d, 0xff63c401
   0x140a840dd  0f84dc000000  je 0x140a841bf
   0x140a840e3  0500c0c26e  add eax, 0x6ec2c000
   0x140a840e8  c1f80a  sar eax, 0xa
   0x140a840eb  8d50ff  lea edx, [rax - 1]
   0x140a840ee  41b801000000  mov r8d, 1
   0x140a840f4  4129c0  sub r8d, eax
   0x140a840f7  85c0  test eax, eax
   0x140a840f9  440f4fc2  cmovg r8d, edx
   0x140a840fd  4169c0d7030002  imul eax, r8d, 0x20003d7
   0x140a84104  250f7c0006  and eax, 0x6007c0f
   0x140a84109  4531c0  xor r8d, r8d
   0x140a8410c  3d017c0000  cmp eax, 0x7c01
```

## 7. Winning candidate

**None.** No xor in `.text` resolves to a 0xC4 key from memory (rip-mem or indirect-resolved), and none from an immediate. No pseudocode to reconstruct.

## 8. Verdict

**The outer EXE does not do XOR-0xC4 anywhere this walk can resolve.**
- 0xC4 appears only as arithmetic: `add r?b, 0xc4` (= -60) paired with `add r?b, 0x3c` (= +60) in time/calendar code, plus two `add r?d, -0x3c`.
- .rdata: 28,280 C4 bytes, longest run 3. .data: 1 C4 byte. .pdata/.rsrc/.reloc: no C4 runs >=4. No 0xC4-filled key table exists in any data section, so a 16/32-byte C4 splat key is excluded by data inspection too.
- Caveat, not verified: 6,131 xor sites have an unresolved key (computed or indirect), so 0xC4 keys in those sites are not excluded by this walk. To close that, do a CFG-based def-use trace or dynamic key capture on those sites, not a larger linear window.
- Outer EXE XOR content is therefore either a non-0xC4 scheme, or a key moved through the 6,131 unresolved sites. Which one is not determined here.

## 9. Files

- Walk script (copied): `C:\Users\dasti\Desktop\Potassium-RE\_gap_closure\2026-12-01-r3-01-walk.py`
- Raw walk output: `C:\Users\dasti\AppData\Local\Temp\claude\c18e829cfefb2a51\b51beb3a-1a4c-47e8-bb02-b599fd089418\scratchpad\r3\walk_result.json`
- Verification scripts and outputs: same scratchpad `r3\` directory (`analyze2.out`, `analyze4.out`, `analyze5.out`)

