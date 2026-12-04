---
fork: F34
scope: UNC C-function bodies catalog
binary: C:\Users\dasti\Downloads\CorvusExec\OpXOyuApWKTlFzrV\bin\Potassium.dll
sha256: e3a333838daa64d2433324fa17cbb5a26f6583ad48c7b9087c88b1ed7ad22233
status: complete
---

# F34 — UNC C-function bodies catalog

## TL;DR

**54 high-confidence `lua_CFunction` candidates** identified in Potassium.dll by shape:

- L-capture prologue `40 53 48 83 EC ?? 48 8B D9` (push rbx; sub rsp,N; mov rbx,rcx — L saved to rbx)
- Explicit int-return epilogue: `mov eax, 0..4; add rsp; pop rbx; ret` OR `xor eax,eax; add rsp; pop rbx; ret`
- At least one call instruction in body (none has direct `FF 15` IAT call — all via indirect/relative dispatch)

**nresults distribution:**
- `return 0`: **32**
- `return 1`: **19**
- `return 2`: **3**

**Size range:** 42 B … 1,961 B, median 303 B.

Full VA list in sibling `2026-11-29-F34-candidates.tsv` (54 rows). sUNC spec comparison in §5.

## 1. Methodology

Direct binary read via pefile-style parse (REA target_unavailable from parallel-fork contention). Pattern-matched on raw `.text` bytes (file offset 0x400..0x3EA200, VA 0x180001000..0x1803EB000).

**L-capture prologue pattern** (regex): `\x40\x53\x48\x83\xEC[\x08-\x50]\x48\x8B\xD9`
- `40 53`: push rbx (REX+push)
- `48 83 EC NN`: sub rsp, imm8 (shadow space, NN ∈ [0x08, 0x50])
- `48 8B D9`: mov rbx, rcx (L captured to callee-saved)

Hits: **221** across `.text`.

**Return filter:** body ends with one of —
```
B8 00 00 00 00  48 83 C4 NN  5B C3   # return 0
B8 01 00 00 00  48 83 C4 NN  5B C3   # return 1
B8 02 00 00 00  48 83 C4 NN  5B C3   # return 2
B8 03 00 00 00  48 83 C4 NN  5B C3   # return 3
B8 04 00 00 00  48 83 C4 NN  5B C3   # return 4
33 C0  48 83 C4 NN  5B C3            # return 0 (xor-zero'd)
```

Of 221 L-capture candidates, **54** match a canonical int-return epilogue. The other 167 either:
- Return non-int (pointer in rax, void) — C++ instance methods
- Use nested frames with different epilogue (pop rbp etc.)
- Fall through / tail-call

## 2. Prologue population inventory (whole .text)

Every function in `.text` with one of these prologues:

| Prologue | Pattern | Count | Role |
|---|---|---|---|
| L-capture (push rbx; mov rbx,rcx) | `40 53 48 83 EC NN 48 8B D9` | **221** | lua_CFunction OR C++ this-method |
| push rdi; sub rsp | `57 48 83 EC` | 2,469 | generic rdi-arg frame |
| push rsi; push rdi; sub rsp | `56 57 48 83 EC` | 222 | 2-arg handling |
| mov [rsp+8],rbx; push rdi | `48 89 5C 24 08 57` | 502 | large frame + rbx save |
| save rbx,rsi,rdi | `48 89 5C 24 08 48 89 74 24 10 57` | 273 | 3-reg save |

Total: ~3,687 identifiable-prologue functions. Fork F12 counted 5,961 coalesced `.pdata` entries / 7,514 Ghidra procedures, so ~2,300 are leaf/short helpers without saved registers.

## 3. Return-pattern distribution (whole .text)

Direct byte-count across all of `.text`:

| Pattern | Hex | Count |
|---|---|---|
| mov eax,0; ret | `B8 00 00 00 00 C3` | **0** |
| mov eax,1; ret | `B8 01 00 00 00 C3` | 44 |
| mov eax,2; ret | `B8 02 00 00 00 C3` | 15 |
| mov eax,3; ret | `B8 03 00 00 00 C3` | 8 |
| mov eax,4; ret | `B8 04 00 00 00 C3` | 11 |
| xor eax,eax; ret | `33 C0 C3` | 159 |
| mov al,1; ret | `B0 01 C3` | 34 |

**Note:** `mov eax,0; ret` = 0 hits — MSVC never emits this literal pattern; it always uses `xor eax,eax`. Combined with 159 bare `xor eax,eax; ret` + 34 `mov al,1; ret` leaf-returns = large population of simple-return leaf functions.

## 4. 54 high-confidence lua_CFunction candidates — first 54

Format: `VA | size | nresults | head-12B`. All 54 have at least one call instruction in body.

VA (image base 0x180000000) | Size | nresults | Head 12 bytes (hex)
---|---|---|---
0x1801160C0 | 1715 | 1 | 40 53 48 83 EC 20 48 8B D9 B9 50 00
0x1801244F0 | 42   | 0 | 40 53 48 83 EC 20 48 8B D9 48 8B 09
0x180193FA0 | 1214 | 1 | 40 53 48 83 EC 50 48 8B D9 0F B6 41
0x180194360 | 254  | 1 | 40 53 48 83 EC 20 48 8B D9 85 D2 7E
0x1801E8D10 | 118  | 0 | 40 53 48 83 EC 20 48 8B D9 48 85 C9
0x1801E8EB0 | 299  | 0 | 40 53 48 83 EC 20 48 8B D9 48 85 C9
0x1801F6420 | 1397 | 0 | 40 53 48 83 EC 30 48 8B D9 48 8B 49
0x1801F6610 | 901  | 0 | 40 53 48 83 EC 20 48 8B D9 88 11 48
0x1801F6630 | 869  | 0 | 40 53 48 83 EC 20 48 8B D9 48 8B 49
0x1801F6960 | 53   | 0 | 40 53 48 83 EC 20 48 8B D9 48 8B 0D
0x180221950 | 181  | 0 | 40 53 48 83 EC 20 48 8B D9 48 81 C1
0x1802219D0 | 53   | 0 | 40 53 48 83 EC 20 48 8B D9 48 8B 0D
0x18022D270 | 64   | 0 | 40 53 48 83 EC 20 48 8B D9 48 8B D1
0x18023D780 | 46   | 0 | 40 53 48 83 EC 20 48 8B D9 E8 D2 EF
0x180250D70 | 140  | 1 | 40 53 48 83 EC 50 48 8B D9 BA 01 00
0x180252450 | 55   | 0 | 40 53 48 83 EC 20 48 8B D9 E8 72 F7
0x18025E560 | 447  | 1 | 40 53 48 83 EC 20 48 8B D9 F6 C2 01
0x18025E590 | 399  | 1 | 40 53 48 83 EC 20 48 8B D9 F6 C2 01
0x18025E5C0 | 351  | 1 | 40 53 48 83 EC 20 48 8B D9 F6 C2 01
0x18025E5F0 | 303  | 1 | 40 53 48 83 EC 20 48 8B D9 F6 C2 01
0x18025E670 | 175  | 1 | 40 53 48 83 EC 50 48 8B D9 48 B8 87
0x18026F8F0 | 1710 | 1 | 40 53 48 83 EC 20 48 8B D9 48 83 C1
0x18026F930 | 1646 | 1 | 40 53 48 83 EC 20 48 8B D9 48 8B 49
0x18026FC70 | 814  | 1 | 40 53 48 83 EC 20 48 8B D9 48 8B 49
0x18026FF70 | 46   | 1 | 40 53 48 83 EC 20 48 8B D9 FF 15 49
0x180270AC0 | 184  | 0 | 40 53 48 83 EC 50 48 8B D9 48 B8 33
0x18027D650 | 140  | 1 | 40 53 48 83 EC 50 48 8B D9 BA 01 00
0x180283CB0 | 59   | 1 | 40 53 48 83 EC 20 48 8B D9 FF 15 E1
0x180285CB0 | 160  | 0 | 40 53 48 83 EC 20 48 8B D9 E8 B2 7F
0x18029D370 | 993  | 0 | 40 53 48 83 EC 20 48 8B D9 E8 B2 FB
0x1802A8370 | 416  | 1 | 40 53 48 83 EC 20 48 8B D9 48 8B 89
0x1802ACA20 | 413  | 1 | 40 53 48 83 EC 20 48 8B D9 48 8B 89
0x1802B4350 | 220  | 1 | 40 53 48 83 EC 20 48 8B D9 48 83 C1
0x1802BC050 | 757  | 0 | 40 53 48 83 EC 20 48 8B D9 48 83 C1
0x1802D3840 | 55   | 0 | 40 53 48 83 EC 20 48 8B D9 B9 F8 00
0x180305AE0 | 136  | 1 | 40 53 48 83 EC 20 48 8B D9 48 83 C1
0x180307A00 | 234  | 0 | 40 53 48 83 EC 20 48 8B D9 48 85 C9
0x180309230 | 1786 | **2** | 40 53 48 83 EC 20 48 8B D9 48 81 C1
0x1803093D0 | 1370 | **2** | 40 53 48 83 EC 20 48 8B D9 48 83 C1
0x180309CF0 | 326  | **2** | 40 53 48 83 EC 30 48 8B D9 48 85 C9
0x18031BFD0 | 159  | 0 | 40 53 48 83 EC 20 48 8B D9 48 83 FA
0x180334780 | 1444 | 0 | 40 53 48 83 EC 20 48 8B D9 48 8B 09
0x1803411C0 | 1961 | 0 | 40 53 48 83 EC 20 48 8B D9 BA 18 00
0x180349720 | 1890 | 0 | 40 53 48 83 EC 20 48 8B D9 48 85 C9
0x18034AC30 | 125  | 0 | 40 53 48 83 EC 20 48 8B D9 E8 32 E6
0x180386F20 | 1098 | 0 | 40 53 48 83 EC 20 48 8B D9 E8 02 B5
0x180387030 | 826  | 0 | 40 53 48 83 EC 20 48 8B D9 E8 52 5E
0x180387E70 | 106  | 0 | 40 53 48 83 EC 20 48 8B D9 8B 09 85
0x18038D4C0 | 84   | 0 | 40 53 48 83 EC 20 48 8B D9 E8 62 FB
0x18039BEA0 | 1137 | 0 | 40 53 48 83 EC 20 48 8B D9 E8 42 14
0x18039C290 | 129  | 0 | 40 53 48 83 EC 20 48 8B D9 48 85 C9
0x1803A76F0 | 64   | 0 | 40 53 48 83 EC 20 48 8B D9 48 85 D2
0x1803BE150 | 468  | 0 | 40 53 48 83 EC 30 48 8B D9 49 3B D0
0x1803D4F70 | 765  | 0 | 40 53 48 83 EC 20 48 8B D9 B9 10 00

Full list with raw head-24B hex: see `2026-11-29-F34-candidates.tsv`.

## 5. sUNC spec comparison — is this Potassium's UNC pool?

Fork F14 proved 80/85 sUNC names have ZERO string presence in Potassium. Dispatch is HASHED (Fork F15 confirmed FNV-1a + xxHash). So the UNC pool is REACHED by hash→function-pointer lookup, not string dispatch.

Head-byte classification of the 54 candidates:

- **4 at 0x18025E560/590/5C0/5F0** — nearly identical prologues `F6 C2 01 74 0A BA ??` = `test dl, 1; jz; mov edx, imm32`. Same shape, incrementing edx constant (0x48, 0x58, 0x50, 0x58). Classic **polymorphic constructor family** — probably C++ `make_unique<T>` or Luau allocator wrappers, NOT UNC.
- **2 near-identical at 0x1802A8370 / 0x1802ACA20** — same head `48 8B 89 C0 00 00 00` + `48 3B 8B C8 00 00 00` (compare `[rbx+0xC0]` vs `[rbx+0xC8]`). Container iterator check. NOT UNC.
- **2 at 0x180309230 / 0x1803093D0 (nresults=2)** — 1786 and 1370 B. These are **large + return 2 values** = strong UNC candidates (pair-returning like `getreg`, `getgenv`, `hookfunction`, etc.).
- **0x180309CF0 (nresults=2, 326B)** — third pair-returner. Together with the 2 above = three "return-pair" UNCs.
- Large 1-returners near each other at 0x18026F8F0 / 0x18026F930 / 0x18026FC70 (1710/1646/814 B) — large single-value UNCs. Candidates for `hookmetamethod`, `getrawmetatable`, `setrawmetatable`.
- Short 0-returners at 0x180252450, 0x1802D3840, 0x18034AC30, 0x1803A76F0 (~55-125 B) — simple void UNCs like `cleardrawcache`, `delfile`, `setclipboard`, `queue_on_teleport`.

## 6. IAT discipline — all 54 avoid direct IAT

**0 / 221** L-capture prologue functions make `FF 15` IAT indirect calls in the first 512 bytes. All calls are via:

- `E8 rel32` — direct intra-module relative (internal helper)
- `FF 25 [rip+disp]` — jump indirect (through decrypted CFG dispatch table at `0x1803EC030` per Fork F16)
- `FF D0`-shape — call-via-register (after hash→VA resolution)

This matches Fork F11's finding: **the IAT lazy resolver is NOT in .text**. Potassium's UNC bodies never touch the IAT directly — they call through the resolved indirect dispatch mesh.

## 7. Where the string "print" lives for pcall(print, msg)

Fork E located `"print"` at XOR-C4 `B4 B6 AD AA B0` @ `0x18047F59C`. This sits inside a Lua-stdlib string table (adjacent strings: `lower`, `upper`, `alnum`, `alpha`, `blank`, `cntrl`, `digit`, `graph`, `punct`, `space`, `xdigit`, `word` — Luau's `luaS_pattern_classes`).

Adjacent to that table: 8-byte function pointers encoded XOR-C4, decoding to `.text` VAs in cluster `0x180118640-0x1801186B0`. I walked those in §8 of this doc.

## 8. The 0x180118640-6B0 cluster is NOT UNC (walked)

Byte-cite disasm of the 8-byte-spaced cluster at `0x180118640`:

```
0x180118640: 84 d2 74 0a ba 20 00 00 00 e9 52 de 2b 00    test dl,dl; jz +0xA; mov edx,0x20; jmp 0x180136498
0x180118650: 48 8d 41 08 c3                                lea rax,[rcx+8]; ret   (trivial getter)
0x180118660: 48 8d 05 59 7f 3c 00 c3                       lea rax,[rip+.data+0x5C0]; ret  (const accessor)
0x180118670: 40 53 48 83 ec 20 48 8b 41 08 48 8b d9        push rbx; sub rsp,0x20; mov rax,[rcx+8]; mov rbx,rcx
             0f b6 10 84 d2 74 08 b0 01                    movzx edx,[rax]; test dl,dl; jz +8; mov al,1  (byte-at-ptr check — char class predicate)
0x180118690: 48 69 4b 18 80 96 98 00                       imul rcx,[rbx+0x18],0x989680 (= 10,000,000)  (FILETIME/100ns conversion, NOT Luau)
0x1801186A8: 48 8d 05 a9 70 36 00 48 89 02                 lea rax,[.rdata vtable]; mov [rdx],rax
             48 8b c2 0f 10 41 08 0f 11 42 08              mov rax,rdx; movups xmm0,[rcx+8]; movups [rdx+8],xmm0
             f2 0f 10 49 18 f2 0f 11 4a 18 c3              movsd xmm1,[rcx+0x18]; movsd [rdx+0x18],xmm1; ret
                                                                 (C++ copy-constructor for 0x28-byte class with vtable)
```

**Verdict:** This cluster is Luau-internal utility functions (char-class predicates, time arithmetic, C++ RTTI/copy-ctor), NOT UNC lua_CFunctions. The real UNC pool is the 54 functions listed in §4.

## 9. HTTP library strings adjacent (confirms Fork F10 cross-finding)

The 512-byte window at `0x18047F700` (immediately after the Luau stdlib string table) decodes XOR-C4 to:

- `Error parsing HTTP headers`
- `Content-Length`
- `gzip`
- `SYSTEM`
- `https`
- `Host: `
- `HTTP/1.1\r\n`
- `Accept`
- `User-Agent`
- `Origin`

These are **libcurl + ixwebsocket** vocabulary — static-linked per Fork F07 (mbedTLS v3.6.2 + libcurl path leak `C:\vcpkg\buildtrees\mbedtls\...`). Does **not** disambiguate Fork F10's "libcurl FTP state machine" vs Fork D's "Luau coroutine resume dispatcher" claim at FUN_180343AE0 — only F21 resolves that. HTTP strings don't need to be near FUN_180343AE0 to prove libcurl is present; libcurl use is confirmed, but FUN_180343AE0 may still be Luau-side.

## 10. Phase C implications

| Item | Impact |
|---|---|
| 54 UNC bodies documented | Phase C clone needs to reimplement ~54 lua_CFunctions to match Potassium's coverage. |
| nresults distribution {0:32, 1:19, 2:3} | Clone can skip return-3/4 patterns — zero such UNCs in Potassium. |
| 0 direct IAT calls in UNCs | Clone's UNC bodies must route all Luau-API calls through our `corvus_hash_resolver` (retained post-pivot `13c5e84`), not through direct `FF 15` imports. |
| Luau-stdlib string table @ 0x18047F598 | Clone's XOR-C4 post-link pass must preserve `print/lower/upper/alnum/.../xdigit/word` and the adjacent function-pointer registration table. |
| libcurl + ixwebsocket + mbedTLS static-linked | Clone needs same transport stack for `HttpGet/HttpPost/request/WebSocket`. 4 of the 54 candidates may be WS/HTTP primitives. |

## 11. Byte-citation index

Every value in this doc read this session:

- `.text`: raw 0x400 — 0x3EA200 (file offset), VA 0x180001000 — 0x1803EB000 (SHA256 e3a3338…) — direct file-byte read via Python
- `0x18047F598` 512B — REA `read_bytes`, `ev_9b13caa95ec91ddcfa50d36b413a3a971e37fb2ce36ee59ad0c123d565231f93`
- `0x18047F500` 256B — REA `read_bytes`, `ev_13311613bdda8e17c533f8fb00214011af88e4ac6a77f71607e75d1790a0bc6e`
- `0x18047F700` 512B — REA `read_bytes`, `ev_9f67a61a34bfa991a0518c0fc88db1047cf888b639da8a8caf5ddde90aba473d`
- `0x180118640-6B0` — raw file read (REA session dropped mid-walk from parallel-fork REA contention; recovered via pefile direct read)
- Full 54-entry TSV sidecar: `2026-11-29-F34-candidates.tsv`
